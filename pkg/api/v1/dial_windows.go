//go:build windows

package v1

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

const (
	// SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS prevents a rogue pipe server from impersonating the caller.
	pipeClientSecurityFlags = windows.SECURITY_SQOS_PRESENT | windows.SECURITY_ANONYMOUS
)

func validatePipePath(pipePath string) (string, error) {
	pipePath = strings.TrimSpace(pipePath)
	if !strings.HasPrefix(strings.ToLower(pipePath), `\\.\pipe\`) {
		return "", fmt.Errorf("invalid Windows named pipe path %q (must start with \\\\.\\pipe\\)", pipePath)
	}
	name := pipePath[len(`\\.\pipe\`):]
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, "\r\n\x00") {
		return "", fmt.Errorf("unsafe Windows named pipe path %q", pipePath)
	}
	return pipePath, nil
}

// DialIPC connects to a local Windows Named Pipe for Control API v1.
func DialIPC(ctx context.Context, pipePath string) (net.Conn, error) {
	cleanPath, err := validatePipePath(pipePath)
	if err != nil {
		return nil, err
	}
	pipePath = cleanPath
	namePtr, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		return nil, err
	}
	timer := time.NewTimer(25 * time.Millisecond)
	defer timer.Stop()
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(
			namePtr,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|pipeClientSecurityFlags,
			0,
		)
		if err == nil {
			return newWinPipeClientConn(h, pipePath)
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, fmt.Errorf("open named pipe %s: %w", pipePath, err)
		}
		timer.Reset(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

type winPipeAddr string

func (a winPipeAddr) Network() string { return "pipe" }
func (a winPipeAddr) String() string  { return string(a) }

type winPipeClientConn struct {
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

func newWinPipeClientConn(h windows.Handle, name string) (*winPipeClientConn, error) {
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	rEv, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	wEv, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(rEv)
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &winPipeClientConn{
		handle:          h,
		name:            name,
		closeEvent:      closeEv,
		readDeadlineEv:  rEv,
		writeDeadlineEv: wEv,
	}, nil
}

func cancelAndWaitOverlappedClient(h windows.Handle, ov *windows.Overlapped) (int, error) {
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

func (c *winPipeClientConn) beginIO(isWrite bool) (windows.Handle, windows.Handle, windows.Handle, bool) {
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

func (c *winPipeClientConn) waitIO(h, closeEv, dlEv windows.Handle, ov *windows.Overlapped, ioEvent windows.Handle, deadline *atomic.Int64) (int, error) {
	handles := []windows.Handle{ioEvent, closeEv, dlEv}
	for {
		timeoutMs := uint32(windows.INFINITE)
		if dl := deadline.Load(); dl > 0 {
			rem := time.Until(time.Unix(0, dl))
			if rem <= 0 {
				n, cerr := cancelAndWaitOverlappedClient(h, ov)
				if cerr == nil && n > 0 {
					return n, nil
				}
				if errors.Is(cerr, io.EOF) {
					return n, io.EOF
				}
				return 0, pipeTimeoutErr{}
			}
			timeoutMs = clampTimeoutMs(rem)
		}
		res, err := windows.WaitForMultipleObjects(handles, false, timeoutMs)
		if err != nil {
			n, cerr := cancelAndWaitOverlappedClient(h, ov)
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
			n, cerr := cancelAndWaitOverlappedClient(h, ov)
			if cerr == nil && n > 0 {
				return n, nil
			}
			return 0, net.ErrClosed
		case windows.WAIT_OBJECT_0 + 2:
			continue
		case uint32(windows.WAIT_TIMEOUT):
			n, cerr := cancelAndWaitOverlappedClient(h, ov)
			if cerr == nil && n > 0 {
				return n, nil
			}
			if errors.Is(cerr, io.EOF) {
				return n, io.EOF
			}
			return 0, pipeTimeoutErr{}
		default:
			_, _ = cancelAndWaitOverlappedClient(h, ov)
			return 0, fmt.Errorf("unexpected pipe wait result: %d", res)
		}
	}
}

func (c *winPipeClientConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	h, closeEv, dlEv, ok := c.beginIO(false)
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.activeIO.Done()

	if dl := c.readDeadline.Load(); dl > 0 && time.Until(time.Unix(0, dl)) <= 0 {
		return 0, pipeTimeoutErr{}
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

func (c *winPipeClientConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	h, closeEv, dlEv, ok := c.beginIO(true)
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.activeIO.Done()

	if dl := c.writeDeadline.Load(); dl > 0 && time.Until(time.Unix(0, dl)) <= 0 {
		return 0, pipeTimeoutErr{}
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

func (c *winPipeClientConn) Close() error {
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

	// Wait for every active Read/Write goroutine to complete overlapped cancellation before closing handles.
	c.activeIO.Wait()
	e1 := windows.CloseHandle(h)
	e2 := windows.CloseHandle(closeEv)
	_ = windows.CloseHandle(rEv)
	_ = windows.CloseHandle(wEv)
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

func encodeDeadlineNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	ns := t.UnixNano()
	if ns <= 0 {
		return 1
	}
	return ns
}

func (c *winPipeClientConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Store(encodeDeadlineNano(t))
	c.mu.Lock()
	if !c.closed {
		_ = windows.SetEvent(c.readDeadlineEv)
	}
	c.mu.Unlock()
	return nil
}

func (c *winPipeClientConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Store(encodeDeadlineNano(t))
	c.mu.Lock()
	if !c.closed {
		_ = windows.SetEvent(c.writeDeadlineEv)
	}
	c.mu.Unlock()
	return nil
}

type pipeTimeoutErr struct{}

func (pipeTimeoutErr) Error() string   { return "i/o timeout" }
func (pipeTimeoutErr) Timeout() bool   { return true }
func (pipeTimeoutErr) Temporary() bool { return true }
