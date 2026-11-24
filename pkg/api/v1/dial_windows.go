//go:build windows

package v1

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

// DialIPC connects to a local Windows Named Pipe (\\.\pipe\...) for Control API v1.
func DialIPC(ctx context.Context, pipePath string) (net.Conn, error) {
	namePtr, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		return nil, err
	}
	for {
		h, err := windows.CreateFile(
			namePtr,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED,
			0,
		)
		if err == nil {
			ev, cerr := windows.CreateEvent(nil, 1, 0, nil)
			if cerr != nil {
				_ = windows.CloseHandle(h)
				return nil, cerr
			}
			return &winPipeClientConn{handle: h, name: pipePath, closeEvent: ev}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, fmt.Errorf("open named pipe %s: %w", pipePath, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

type winPipeAddr string

func (a winPipeAddr) Network() string { return "pipe" }
func (a winPipeAddr) String() string  { return string(a) }

type winPipeClientConn struct {
	handle        windows.Handle
	name          string
	closeEvent    windows.Handle
	closed        atomic.Bool
	readDeadline  atomic.Int64
	writeDeadline atomic.Int64
	mu            sync.Mutex
}

func (c *winPipeClientConn) waitIO(ov *windows.Overlapped, ioEvent windows.Handle, deadlineNanos int64) (int, error) {
	timeoutMs := uint32(windows.INFINITE)
	if deadlineNanos > 0 {
		rem := time.Until(time.Unix(0, deadlineNanos))
		if rem <= 0 {
			_ = windows.CancelIoEx(c.handle, ov)
			return 0, pipeTimeoutErr{}
		}
		timeoutMs = uint32(rem.Milliseconds())
		if timeoutMs == 0 {
			timeoutMs = 1
		}
	}
	res, err := windows.WaitForMultipleObjects([]windows.Handle{ioEvent, c.closeEvent}, false, timeoutMs)
	if err != nil {
		_ = windows.CancelIoEx(c.handle, ov)
		return 0, err
	}
	if res == uint32(windows.WAIT_TIMEOUT) {
		_ = windows.CancelIoEx(c.handle, ov)
		return 0, pipeTimeoutErr{}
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

func (c *winPipeClientConn) Read(b []byte) (int, error) {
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

func (c *winPipeClientConn) Write(b []byte) (int, error) {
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

func (c *winPipeClientConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = windows.SetEvent(c.closeEvent)
	_ = windows.CancelIoEx(c.handle, nil)
	e1 := windows.CloseHandle(c.handle)
	e2 := windows.CloseHandle(c.closeEvent)
	if e1 != nil {
		return e1
	}
	return e2
}

func (c *winPipeClientConn) LocalAddr() net.Addr  { return winPipeAddr(c.name) }
func (c *winPipeClientConn) RemoteAddr() net.Addr { return winPipeAddr(c.name) }
func (c *winPipeClientConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *winPipeClientConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDeadline.Store(0)
	} else {
		c.readDeadline.Store(t.UnixNano())
	}
	return nil
}
func (c *winPipeClientConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDeadline.Store(0)
	} else {
		c.writeDeadline.Store(t.UnixNano())
	}
	return nil
}

type pipeTimeoutErr struct{}

func (pipeTimeoutErr) Error() string   { return "i/o timeout" }
func (pipeTimeoutErr) Timeout() bool   { return true }
func (pipeTimeoutErr) Temporary() bool { return true }
