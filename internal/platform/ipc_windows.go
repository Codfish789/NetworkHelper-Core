//go:build windows

package platform

import (
	"errors"
	"fmt"
	"io"
	"math"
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
	pendingHandle windows.Handle
	activeAccepts sync.WaitGroup
}

// ListenIPC creates a Windows Named Pipe listener restricted to SYSTEM, Administrators, and current Owner,
// blocking remote SMB clients and retaining the FILE_FLAG_FIRST_PIPE_INSTANCE handle to prevent pipe squatting.
func ListenIPC(pipePath string) (net.Listener, error) {
	pipePath = strings.TrimSpace(pipePath)
	if !strings.HasPrefix(strings.ToLower(pipePath), `\\.\pipe\`) {
		return nil, fmt.Errorf("invalid Windows named pipe path %q (must start with \\\\.\\pipe\\)", pipePath)
	}
	name := pipePath[len(`\\.\pipe\`):]
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, "\r\n\x00") {
		return nil, fmt.Errorf("unsafe Windows named pipe path %q", pipePath)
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
		name:          pipePath,
		nameUTF16:     namePtr,
		sd:            sd,
		closeEvent:    closeEv,
		pendingHandle: windows.InvalidHandle,
	}
	// Retain the initial FILE_FLAG_FIRST_PIPE_INSTANCE handle for the first Accept() so zero squatting window exists.
	h, err := ln.createInstance(true)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		return nil, err
	}
	ln.pendingHandle = h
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

func (l *namedPipeListener) takeOrCreateHandle() (windows.Handle, windows.Handle, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return windows.InvalidHandle, windows.InvalidHandle, net.ErrClosed
	}
	var h windows.Handle
	if l.pendingHandle != windows.InvalidHandle {
		h = l.pendingHandle
		l.pendingHandle = windows.InvalidHandle
	} else {
		var err error
		h, err = l.createInstance(false)
		if err != nil {
			return windows.InvalidHandle, windows.InvalidHandle, err
		}
	}
	return h, l.closeEvent, nil
}

func (l *namedPipeListener) precreateNextHandle() {
	l.mu.Lock()
	if l.closed || l.pendingHandle != windows.InvalidHandle {
		l.mu.Unlock()
		return
	}
	l.mu.Unlock()

	nextH, err := l.createInstance(false)
	if err != nil {
		return
	}
	l.mu.Lock()
	if l.closed || l.pendingHandle != windows.InvalidHandle {
		l.mu.Unlock()
		_ = windows.CloseHandle(nextH)
		return
	}
	l.pendingHandle = nextH
	l.mu.Unlock()
}

func isTransientPipeAcceptErr(err error) bool {
	return errors.Is(err, windows.ERROR_NO_DATA) ||
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) ||
		errors.Is(err, windows.ERROR_BROKEN_PIPE)
}

func (l *namedPipeListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	l.activeAccepts.Add(1)
	l.mu.Unlock()
	defer l.activeAccepts.Done()

	for {
		h, closeEv, err := l.takeOrCreateHandle()
		if err != nil {
			return nil, err
		}

		ev, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			_ = windows.CloseHandle(h)
			return nil, err
		}

		var ov windows.Overlapped
		ov.HEvent = ev
		err = windows.ConnectNamedPipe(h, &ov)
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			if !errors.Is(err, windows.ERROR_IO_PENDING) {
				_ = windows.CloseHandle(ev)
				if isTransientPipeAcceptErr(err) {
					// Pre-create replacement instance BEFORE closing h so kernel never drops to 0 instances.
					l.precreateNextHandle()
					_ = windows.CloseHandle(h)
					continue
				}
				_ = windows.CloseHandle(h)
				return nil, err
			}
			handles := []windows.Handle{ev, closeEv}
			waitRes, werr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
			if werr != nil {
				_, _ = cancelAndWaitOverlapped(h, &ov)
				_ = windows.CloseHandle(ev)
				_ = windows.CloseHandle(h)
				return nil, werr
			}
			if waitRes == windows.WAIT_OBJECT_0+1 {
				_, _ = cancelAndWaitOverlapped(h, &ov)
				_ = windows.CloseHandle(ev)
				_ = windows.CloseHandle(h)
				return nil, net.ErrClosed
			}
			var transferred uint32
			if gerr := windows.GetOverlappedResult(h, &ov, &transferred, true); gerr != nil {
				_ = windows.CloseHandle(ev)
				if isTransientPipeAcceptErr(gerr) {
					l.precreateNextHandle()
					_ = windows.CloseHandle(h)
					continue
				}
				_ = windows.CloseHandle(h)
				return nil, gerr
			}
		}
		_ = windows.CloseHandle(ev)

		// Pre-create next listening instance before handing off connected pipe so concurrent clients never hit a 0-instance gap.
		l.precreateNextHandle()
		return newNamedPipeConn(h, l.name)
	}
}

func (l *namedPipeListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	closeEv := l.closeEvent
	pending := l.pendingHandle
	l.pendingHandle = windows.InvalidHandle
	_ = windows.SetEvent(closeEv)
	l.mu.Unlock()

	if pending != windows.InvalidHandle {
		_ = windows.CloseHandle(pending)
	}
	// Wait until all active Accept calls exit WaitForMultipleObjects before closing the event handle.
	l.activeAccepts.Wait()
	return windows.CloseHandle(closeEv)
}

func (l *namedPipeListener) Addr() net.Addr {
	return pipeAddr(l.name)
}

// cancelAndWaitOverlapped cancels an overlapped I/O request and blocks until the kernel finishes.
// If the I/O actually completed before cancellation took effect, it returns the completed bytes
// so callers never silently drop data and desynchronize HTTP/1.1 framing.
func cancelAndWaitOverlapped(h windows.Handle, ov *windows.Overlapped) (int, error) {
	_ = windows.CancelIoEx(h, ov)
	var transferred uint32
	gerr := windows.GetOverlappedResult(h, ov, &transferred, true)
	if gerr == nil {
		return int(transferred), nil
	}
	if errors.Is(gerr, windows.ERROR_BROKEN_PIPE) || errors.Is(gerr, windows.ERROR_HANDLE_EOF) {
		return int(transferred), io.EOF
	}
	return int(transferred), gerr
}

func clampTimeoutMs(d time.Duration) uint32 {
	ms := d.Milliseconds()
	if ms <= 0 {
		return 1
	}
	if ms >= math.MaxUint32 {
		return math.MaxUint32 - 1
	}
	return uint32(ms)
}

type namedPipeConn struct {
	handle          windows.Handle
	name            string
	closeEvent      windows.Handle
	readDeadlineEv  windows.Handle
	writeDeadlineEv windows.Handle
	readDeadline    atomic.Int64
	writeDeadline   atomic.Int64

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
	rEv, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(ev)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	wEv, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(rEv)
		_ = windows.CloseHandle(ev)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &namedPipeConn{
		handle:          h,
		name:            name,
		closeEvent:      ev,
		readDeadlineEv:  rEv,
		writeDeadlineEv: wEv,
	}, nil
}

func (c *namedPipeConn) beginIO(isWrite bool) (windows.Handle, windows.Handle, windows.Handle, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return windows.InvalidHandle, windows.InvalidHandle, windows.InvalidHandle, false
	}
	c.activeIO.Add(1)
	dlEv := c.readDeadlineEv
	if isWrite {
		dlEv = c.writeDeadlineEv
	}
	return c.handle, c.closeEvent, dlEv, true
}

func (c *namedPipeConn) waitIO(h, closeEv, dlEv windows.Handle, ov *windows.Overlapped, ioEvent windows.Handle, deadline *atomic.Int64) (int, error) {
	handles := []windows.Handle{ioEvent, closeEv, dlEv}
	for {
		timeoutMs := uint32(windows.INFINITE)
		if dl := deadline.Load(); dl > 0 {
			rem := time.Until(time.Unix(0, dl))
			if rem <= 0 {
				n, cerr := cancelAndWaitOverlapped(h, ov)
				if cerr == nil && n > 0 {
					return n, nil
				}
				if errors.Is(cerr, io.EOF) {
					return n, io.EOF
				}
				return 0, osTimeoutError{}
			}
			timeoutMs = clampTimeoutMs(rem)
		}
		res, err := windows.WaitForMultipleObjects(handles, false, timeoutMs)
		if err != nil {
			n, cerr := cancelAndWaitOverlapped(h, ov)
			if cerr == nil && n > 0 {
				return n, nil
			}
			return 0, err
		}
		switch res {
		case windows.WAIT_OBJECT_0:
			var n uint32
			if gerr := windows.GetOverlappedResult(h, ov, &n, true); gerr != nil {
				if errors.Is(gerr, windows.ERROR_BROKEN_PIPE) || errors.Is(gerr, windows.ERROR_HANDLE_EOF) {
					return int(n), io.EOF
				}
				return int(n), gerr
			}
			return int(n), nil
		case windows.WAIT_OBJECT_0 + 1:
			n, cerr := cancelAndWaitOverlapped(h, ov)
			if cerr == nil && n > 0 {
				return n, nil
			}
			return 0, net.ErrClosed
		case windows.WAIT_OBJECT_0 + 2:
			continue
		case uint32(windows.WAIT_TIMEOUT):
			n, cerr := cancelAndWaitOverlapped(h, ov)
			if cerr == nil && n > 0 {
				return n, nil
			}
			if errors.Is(cerr, io.EOF) {
				return n, io.EOF
			}
			return 0, osTimeoutError{}
		default:
			_, _ = cancelAndWaitOverlapped(h, ov)
			return 0, fmt.Errorf("unexpected pipe wait result: %d", res)
		}
	}
}

func (c *namedPipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	h, closeEv, dlEv, ok := c.beginIO(false)
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.activeIO.Done()

	if dl := c.readDeadline.Load(); dl > 0 && time.Until(time.Unix(0, dl)) <= 0 {
		return 0, osTimeoutError{}
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	err = windows.ReadFile(h, b, nil, &ov)
	if err == nil {
		var done uint32
		_ = windows.GetOverlappedResult(h, &ov, &done, false)
		return int(done), nil
	}
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_HANDLE_EOF) {
		return 0, io.EOF
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	return c.waitIO(h, closeEv, dlEv, &ov, ev, &c.readDeadline)
}

func (c *namedPipeConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	h, closeEv, dlEv, ok := c.beginIO(true)
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.activeIO.Done()

	if dl := c.writeDeadline.Load(); dl > 0 && time.Until(time.Unix(0, dl)) <= 0 {
		return 0, osTimeoutError{}
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	err = windows.WriteFile(h, b, nil, &ov)
	if err == nil {
		var done uint32
		_ = windows.GetOverlappedResult(h, &ov, &done, false)
		return int(done), nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	return c.waitIO(h, closeEv, dlEv, &ov, ev, &c.writeDeadline)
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
	rEv := c.readDeadlineEv
	wEv := c.writeDeadlineEv
	_ = windows.SetEvent(closeEv)
	_ = windows.CancelIoEx(h, nil)
	c.mu.Unlock()

	// Wait until all active Read/Write goroutines have completed overlapped cancellation before closing handles.
	c.activeIO.Wait()
	_ = windows.DisconnectNamedPipe(h)
	err1 := windows.CloseHandle(h)
	err2 := windows.CloseHandle(closeEv)
	_ = windows.CloseHandle(rEv)
	_ = windows.CloseHandle(wEv)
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

func encodeDeadlineNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	ns := t.UnixNano()
	if ns <= 0 {
		return 1 // Non-zero past sentinel so pre-epoch deadlines expire immediately instead of becoming infinite.
	}
	return ns
}

func (c *namedPipeConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Store(encodeDeadlineNano(t))
	c.mu.Lock()
	if !c.closed {
		_ = windows.SetEvent(c.readDeadlineEv)
	}
	c.mu.Unlock()
	return nil
}

func (c *namedPipeConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Store(encodeDeadlineNano(t))
	c.mu.Lock()
	if !c.closed {
		_ = windows.SetEvent(c.writeDeadlineEv)
	}
	c.mu.Unlock()
	return nil
}

type osTimeoutError struct{}

func (osTimeoutError) Error() string   { return "i/o timeout" }
func (osTimeoutError) Timeout() bool   { return true }
func (osTimeoutError) Temporary() bool { return true }
