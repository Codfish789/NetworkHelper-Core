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
	pipeBufferSize          = 64 * 1024
	pipeRejectRemoteClients = 0x00000008 // PIPE_REJECT_REMOTE_CLIENTS
	pipeFirstPipeInstance   = 0x00080000 // FILE_FLAG_FIRST_PIPE_INSTANCE
)

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type namedPipeListener struct {
	name       string
	nameUTF16  *uint16
	sd         *windows.SECURITY_DESCRIPTOR
	closeEvent windows.Handle

	mu            sync.Mutex
	closed        bool
	firstCreated  bool
	activeAccepts sync.WaitGroup
}

// ListenIPC creates a Windows Named Pipe listener restricted to SYSTEM, Administrators, and current Owner,
// blocking remote SMB clients and enforcing FILE_FLAG_FIRST_PIPE_INSTANCE on initial bind to prevent pipe squatting.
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
	// Pre-create and validate the first pipe instance immediately so squatting/conflicts fail fast in ListenIPC.
	h, err := ln.createInstance(true)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		return nil, err
	}
	_ = windows.CloseHandle(h)
	ln.firstCreated = false // Next Accept creates the live first instance cleanly if none exist, or standard instance.
	return ln, nil
}

func (l *namedPipeListener) createInstance(first bool) (windows.Handle, error) {
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: l.sd,
		InheritHandle:      0,
	}
	openMode := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		openMode |= pipeFirstPipeInstance
	}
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
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	first := !l.firstCreated
	l.firstCreated = true
	l.activeAccepts.Add(1)
	closeEv := l.closeEvent
	l.mu.Unlock()
	defer l.activeAccepts.Done()

	h, err := l.createInstance(first)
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
		handles := []windows.Handle{ev, closeEv}
		waitRes, werr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if werr != nil {
			cancelAndWaitOverlapped(h, &ov)
			_ = windows.CloseHandle(h)
			return nil, werr
		}
		if waitRes == windows.WAIT_OBJECT_0+1 {
			cancelAndWaitOverlapped(h, &ov)
			_ = windows.CloseHandle(h)
			return nil, net.ErrClosed
		}
		var transferred uint32
		if gerr := windows.GetOverlappedResult(h, &ov, &transferred, true); gerr != nil {
			_ = windows.CloseHandle(h)
			return nil, gerr
		}
	}

	return newNamedPipeConn(h, l.name)
}

func (l *namedPipeListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	closeEv := l.closeEvent
	_ = windows.SetEvent(closeEv)
	l.mu.Unlock()

	// Wait until all active Accept calls exit WaitForMultipleObjects before closing the event handle.
	l.activeAccepts.Wait()
	return windows.CloseHandle(closeEv)
}

func (l *namedPipeListener) Addr() net.Addr {
	return pipeAddr(l.name)
}

func cancelAndWaitOverlapped(h windows.Handle, ov *windows.Overlapped) {
	_ = windows.CancelIoEx(h, ov)
	var transferred uint32
	// Block until kernel guarantees it will no longer write into stack-allocated ov.
	_ = windows.GetOverlappedResult(h, ov, &transferred, true)
}

type namedPipeConn struct {
	handle        windows.Handle
	name          string
	closeEvent    windows.Handle
	readDeadline  atomic.Int64
	writeDeadline atomic.Int64

	mu       sync.Mutex
	closed   bool
	activeIO sync.WaitGroup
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

func (c *namedPipeConn) beginIO() (windows.Handle, windows.Handle, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return windows.InvalidHandle, windows.InvalidHandle, false
	}
	c.activeIO.Add(1)
	return c.handle, c.closeEvent, true
}

func (c *namedPipeConn) waitIO(h, closeEv windows.Handle, ov *windows.Overlapped, ioEvent windows.Handle, deadlineNanos int64) (int, error) {
	timeoutMs := uint32(windows.INFINITE)
	if deadlineNanos > 0 {
		rem := time.Until(time.Unix(0, deadlineNanos))
		if rem <= 0 {
			cancelAndWaitOverlapped(h, ov)
			return 0, osTimeoutError{}
		}
		timeoutMs = uint32(rem.Milliseconds())
		if timeoutMs == 0 {
			timeoutMs = 1
		}
	}
	handles := []windows.Handle{ioEvent, closeEv}
	res, err := windows.WaitForMultipleObjects(handles, false, timeoutMs)
	if err != nil {
		cancelAndWaitOverlapped(h, ov)
		return 0, err
	}
	if res == uint32(windows.WAIT_TIMEOUT) {
		cancelAndWaitOverlapped(h, ov)
		return 0, osTimeoutError{}
	}
	if res == windows.WAIT_OBJECT_0+1 {
		cancelAndWaitOverlapped(h, ov)
		return 0, net.ErrClosed
	}
	var n uint32
	if err := windows.GetOverlappedResult(h, ov, &n, true); err != nil {
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_HANDLE_EOF) {
			return int(n), io.EOF
		}
		return int(n), err
	}
	return int(n), nil
}

func (c *namedPipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	h, closeEv, ok := c.beginIO()
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.activeIO.Done()

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	var done uint32
	err = windows.ReadFile(h, b, &done, &ov)
	if err == nil {
		return int(done), nil
	}
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_HANDLE_EOF) {
		return int(done), io.EOF
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	return c.waitIO(h, closeEv, &ov, ev, c.readDeadline.Load())
}

func (c *namedPipeConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	h, closeEv, ok := c.beginIO()
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.activeIO.Done()

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	var done uint32
	err = windows.WriteFile(h, b, &done, &ov)
	if err == nil {
		return int(done), nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	return c.waitIO(h, closeEv, &ov, ev, c.writeDeadline.Load())
}

func (c *namedPipeConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	h := c.handle
	closeEv := c.closeEvent
	_ = windows.SetEvent(closeEv)
	_ = windows.CancelIoEx(h, nil)
	c.mu.Unlock()

	// Wait until all active Read/Write goroutines have completed overlapped cancellation before closing handles.
	c.activeIO.Wait()
	_ = windows.DisconnectNamedPipe(h)
	err1 := windows.CloseHandle(h)
	err2 := windows.CloseHandle(closeEv)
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
