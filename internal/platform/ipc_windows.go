//go:build windows

package platform

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipeRejectRemoteClients = 0x00000008
	pipeBufferSize          = 64 * 1024
)

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type namedPipeListener struct {
	name       string
	nameUTF16  *uint16
	sd         *windows.SECURITY_DESCRIPTOR
	closeEvent windows.Handle
	closed     atomic.Bool
	mu         sync.Mutex
}

// ListenIPC creates a hardened Windows Named Pipe restricted by SDDL DACL to
// LocalSystem, Administrators, and the owning user SID, rejecting remote clients.
func ListenIPC(pipePath string) (net.Listener, error) {
	pipePath = strings.TrimSpace(pipePath)
	if !strings.HasPrefix(strings.ToLower(pipePath), `\\.\pipe\`) {
		return nil, fmt.Errorf("invalid Windows named pipe path %q (must start with \\\\.\\pipe\\)", pipePath)
	}
	namePtr, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)")
	if err != nil {
		return nil, fmt.Errorf("build named pipe SDDL: %w", err)
	}
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("create close event: %w", err)
	}
	ln := &namedPipeListener{
		name:       pipePath,
		nameUTF16:  namePtr,
		sd:         sd,
		closeEvent: closeEv,
	}
	return ln, nil
}

func (l *namedPipeListener) createInstance() (windows.Handle, error) {
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: l.sd,
		InheritHandle:      0,
	}
	openMode := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	pipeMode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | pipeRejectRemoteClients)
	h, err := windows.CreateNamedPipe(
		l.nameUTF16,
		openMode,
		pipeMode,
		windows.PIPE_UNLIMITED_INSTANCES,
		pipeBufferSize,
		pipeBufferSize,
		0,
		&sa,
	)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("CreateNamedPipe(%s): %w", l.name, err)
	}
	return h, nil
}

func (l *namedPipeListener) Accept() (net.Conn, error) {
	if l.closed.Load() {
		return nil, net.ErrClosed
	}
	h, err := l.createInstance()
	if err != nil {
		return nil, err
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	err = windows.ConnectNamedPipe(h, &ov)
	if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		if !errors.Is(err, windows.ERROR_IO_PENDING) {
			_ = windows.CloseHandle(h)
			return nil, err
		}
		handles := []windows.Handle{ev, l.closeEvent}
		waitRes, werr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if werr != nil {
			_ = windows.CancelIoEx(h, &ov)
			_ = windows.CloseHandle(h)
			return nil, werr
		}
		if waitRes == windows.WAIT_OBJECT_0+1 || l.closed.Load() {
			_ = windows.CancelIoEx(h, &ov)
			_ = windows.CloseHandle(h)
			return nil, net.ErrClosed
		}
		var transferred uint32
		if gerr := windows.GetOverlappedResult(h, &ov, &transferred, false); gerr != nil {
			_ = windows.CloseHandle(h)
			return nil, gerr
		}
	}

	return newNamedPipeConn(h, l.name)
}

func (l *namedPipeListener) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	_ = windows.SetEvent(l.closeEvent)
	return windows.CloseHandle(l.closeEvent)
}

func (l *namedPipeListener) Addr() net.Addr {
	return pipeAddr(l.name)
}

type namedPipeConn struct {
	handle        windows.Handle
	name          string
	closeEvent    windows.Handle
	closed        atomic.Bool
	readDeadline  atomic.Int64
	writeDeadline atomic.Int64
	mu            sync.Mutex
}

func newNamedPipeConn(h windows.Handle, name string) (*namedPipeConn, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &namedPipeConn{
		handle:     h,
		name:       name,
		closeEvent: ev,
	}, nil
}

func (c *namedPipeConn) waitIO(ov *windows.Overlapped, ioEvent windows.Handle, deadlineNanos int64) (int, error) {
	timeoutMs := uint32(windows.INFINITE)
	if deadlineNanos > 0 {
		rem := time.Until(time.Unix(0, deadlineNanos))
		if rem <= 0 {
			_ = windows.CancelIoEx(c.handle, ov)
			return 0, osTimeoutError{}
		}
		timeoutMs = uint32(rem.Milliseconds())
		if timeoutMs == 0 {
			timeoutMs = 1
		}
	}
	handles := []windows.Handle{ioEvent, c.closeEvent}
	res, err := windows.WaitForMultipleObjects(handles, false, timeoutMs)
	if err != nil {
		_ = windows.CancelIoEx(c.handle, ov)
		return 0, err
	}
	if res == uint32(windows.WAIT_TIMEOUT) {
		_ = windows.CancelIoEx(c.handle, ov)
		return 0, osTimeoutError{}
	}
	if res == windows.WAIT_OBJECT_0+1 || c.closed.Load() {
		_ = windows.CancelIoEx(c.handle, ov)
		return 0, net.ErrClosed
	}
	var n uint32
	if err := windows.GetOverlappedResult(c.handle, ov, &n, false); err != nil {
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_HANDLE_EOF) {
			return int(n), io.EOF
		}
		return int(n), err
	}
	return int(n), nil
}

func (c *namedPipeConn) Read(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	var done uint32
	err = windows.ReadFile(c.handle, b, &done, &ov)
	if err == nil {
		return int(done), nil
	}
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_HANDLE_EOF) {
		return int(done), io.EOF
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	return c.waitIO(&ov, ev, c.readDeadline.Load())
}

func (c *namedPipeConn) Write(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	var done uint32
	err = windows.WriteFile(c.handle, b, &done, &ov)
	if err == nil {
		return int(done), nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	return c.waitIO(&ov, ev, c.writeDeadline.Load())
}

func (c *namedPipeConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = windows.SetEvent(c.closeEvent)
	_ = windows.CancelIoEx(c.handle, nil)
	_ = windows.DisconnectNamedPipe(c.handle)
	err1 := windows.CloseHandle(c.handle)
	err2 := windows.CloseHandle(c.closeEvent)
	if err1 != nil {
		return err1
	}
	return err2
}

func (c *namedPipeConn) LocalAddr() net.Addr  { return pipeAddr(c.name) }
func (c *namedPipeConn) RemoteAddr() net.Addr { return pipeAddr(c.name) }

func (c *namedPipeConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *namedPipeConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDeadline.Store(0)
	} else {
		c.readDeadline.Store(t.UnixNano())
	}
	return nil
}

func (c *namedPipeConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDeadline.Store(0)
	} else {
		c.writeDeadline.Store(t.UnixNano())
	}
	return nil
}

type osTimeoutError struct{}

func (osTimeoutError) Error() string   { return "i/o timeout" }
func (osTimeoutError) Timeout() bool   { return true }
func (osTimeoutError) Temporary() bool { return true }
