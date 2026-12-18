//go:build windows

package v1

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS prevents a rogue pipe server from impersonating the caller.
	pipeClientSecurityFlags = windows.SECURITY_SQOS_PRESENT | windows.SECURITY_ANONYMOUS
	clientPipeMaxIOChunk    = 1 << 30
)

var (
	clientKernel32DLL       = windows.NewLazySystemDLL("kernel32.dll")
	procClientPipeReadFile  = clientKernel32DLL.NewProc("ReadFile")
	procClientPipeWriteFile = clientKernel32DLL.NewProc("WriteFile")
)

func clientOverlappedReadFile(h windows.Handle, b []byte, ov *windows.Overlapped) error {
	if err := procClientPipeReadFile.Find(); err != nil {
		return err
	}
	var bufPtr uintptr
	if len(b) > 0 {
		bufPtr = uintptr(unsafe.Pointer(&b[0]))
	}
	r1, _, callErr := syscall.SyscallN(
		procClientPipeReadFile.Addr(),
		uintptr(h),
		bufPtr,
		uintptr(uint32(len(b))),
		0, // lpNumberOfBytesRead MUST be NULL for overlapped I/O
		uintptr(unsafe.Pointer(ov)),
	)
	if r1 != 0 {
		return nil
	}
	if callErr != 0 {
		return callErr
	}
	return windows.ERROR_IO_INCOMPLETE
}

func clientOverlappedWriteFile(h windows.Handle, b []byte, ov *windows.Overlapped) error {
	if err := procClientPipeWriteFile.Find(); err != nil {
		return err
	}
	var bufPtr uintptr
	if len(b) > 0 {
		bufPtr = uintptr(unsafe.Pointer(&b[0]))
	}
	r1, _, callErr := syscall.SyscallN(
		procClientPipeWriteFile.Addr(),
		uintptr(h),
		bufPtr,
		uintptr(uint32(len(b))),
		0, // lpNumberOfBytesWritten MUST be NULL for overlapped I/O
		uintptr(unsafe.Pointer(ov)),
	)
	if r1 != 0 {
		return nil
	}
	if callErr != 0 {
		return callErr
	}
	return windows.ERROR_IO_INCOMPLETE
}

func mapClientPipeReadErr(err error, closed bool) error {
	if err == nil {
		return nil
	}
	if closed && errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
		return net.ErrClosed
	}
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) ||
		errors.Is(err, windows.ERROR_HANDLE_EOF) ||
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
		return io.EOF
	}
	return err
}

func mapClientPipeWriteErr(err error, closed bool) error {
	if err == nil {
		return nil
	}
	if closed && errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
		return net.ErrClosed
	}
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) ||
		errors.Is(err, windows.ERROR_NO_DATA) ||
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
		return io.ErrClosedPipe
	}
	return err
}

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

// isTrustedPipeOwnerSID reports whether ownerSID belongs to LocalSystem, Builtin Administrators,
// or the current process user, preventing named-pipe squatting / Bearer token theft on multi-user Windows.
func isTrustedPipeOwnerSID(ownerSID, systemSID, adminsSID, currentUserSID *windows.SID) bool {
	if ownerSID == nil {
		return false
	}
	if systemSID != nil && ownerSID.Equals(systemSID) {
		return true
	}
	if adminsSID != nil && ownerSID.Equals(adminsSID) {
		return true
	}
	if currentUserSID != nil && ownerSID.Equals(currentUserSID) {
		return true
	}
	return false
}

func verifyPipeServerOwner(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("inspect named pipe owner SID: %w", err)
	}
	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil {
		return fmt.Errorf("resolve named pipe owner SID: %w", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("resolve LocalSystem SID: %w", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("resolve Administrators SID: %w", err)
	}
	var currentUserSID *windows.SID
	if tokUser, terr := windows.GetCurrentProcessToken().GetTokenUser(); terr == nil && tokUser != nil {
		currentUserSID = tokUser.User.Sid
	}
	if !isTrustedPipeOwnerSID(ownerSID, systemSID, adminsSID, currentUserSID) {
		return fmt.Errorf("untrusted named pipe server owner SID %s", ownerSID.String())
	}
	return nil
}

// DialIPC connects to a local Windows Named Pipe for Control API v1 and verifies
// the pipe server's Owner SID before returning the connection.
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
			windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
			0,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|pipeClientSecurityFlags,
			0,
		)
		if err == nil {
			if verr := verifyPipeServerOwner(h); verr != nil {
				_ = windows.CloseHandle(h)
				return nil, fmt.Errorf("verify named pipe %s owner: %w", pipePath, verr)
			}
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

type clientDeadlineBroadcaster struct {
	mu     sync.Mutex
	closed bool
	gen    uint64
	ev     windows.Handle
	refs   map[windows.Handle]int
}

func newClientDeadlineBroadcaster() (*clientDeadlineBroadcaster, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	return &clientDeadlineBroadcaster{
		ev:   ev,
		refs: map[windows.Handle]int{ev: 1},
	}, nil
}

func (b *clientDeadlineBroadcaster) acquire() (windows.Handle, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ev == 0 {
		return 0, false
	}
	b.refs[b.ev]++
	return b.ev, true
}

func (b *clientDeadlineBroadcaster) release(ev windows.Handle) {
	b.mu.Lock()
	b.releaseLocked(ev)
	b.mu.Unlock()
}

func (b *clientDeadlineBroadcaster) releaseLocked(ev windows.Handle) {
	if ev == 0 {
		return
	}
	n := b.refs[ev] - 1
	if n <= 0 {
		delete(b.refs, ev)
		_ = windows.CloseHandle(ev)
		return
	}
	b.refs[ev] = n
}

func (b *clientDeadlineBroadcaster) notify() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ev == 0 {
		return
	}
	oldEv := b.ev
	newEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.SetEvent(oldEv)
		return
	}
	b.ev = newEv
	b.refs[newEv] = 1
	b.gen++
	_ = windows.SetEvent(oldEv)
	b.releaseLocked(oldEv)
}

func (b *clientDeadlineBroadcaster) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	if b.ev != 0 {
		oldEv := b.ev
		b.ev = 0
		_ = windows.SetEvent(oldEv)
		b.releaseLocked(oldEv)
	}
}

type winPipeClientConn struct {
	handle        windows.Handle
	name          string
	closeEvent    windows.Handle
	readDeadlineB *clientDeadlineBroadcaster
	writeDeadlB   *clientDeadlineBroadcaster
	readIOEv      windows.Handle
	writeIOEv     windows.Handle
	readIOInUse   atomic.Bool
	writeIOInUse  atomic.Bool
	readDeadline  atomic.Pointer[time.Time]
	writeDeadline atomic.Pointer[time.Time]
	closedFlag    atomic.Bool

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
	rB, err := newClientDeadlineBroadcaster()
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	wB, err := newClientDeadlineBroadcaster()
	if err != nil {
		rB.close()
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	rIOEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		wB.close()
		rB.close()
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	wIOEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(rIOEv)
		wB.close()
		rB.close()
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &winPipeClientConn{
		handle:        h,
		name:          name,
		closeEvent:    closeEv,
		readDeadlineB: rB,
		writeDeadlB:   wB,
		readIOEv:      rIOEv,
		writeIOEv:     wIOEv,
	}, nil
}

func (c *winPipeClientConn) mapIOErr(err error, isWrite bool) error {
	if isWrite {
		return mapClientPipeWriteErr(err, c.closedFlag.Load())
	}
	return mapClientPipeReadErr(err, c.closedFlag.Load())
}

func (c *winPipeClientConn) acquireIOEvent(isWrite bool) (windows.Handle, bool, error) {
	if isWrite {
		if c.writeIOInUse.CompareAndSwap(false, true) {
			_ = windows.ResetEvent(c.writeIOEv)
			return c.writeIOEv, false, nil
		}
	} else {
		if c.readIOInUse.CompareAndSwap(false, true) {
			_ = windows.ResetEvent(c.readIOEv)
			return c.readIOEv, false, nil
		}
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, false, err
	}
	return ev, true, nil
}

func (c *winPipeClientConn) releaseIOEvent(isWrite bool, ev windows.Handle, owned bool) {
	if owned {
		_ = windows.CloseHandle(ev)
		return
	}
	if isWrite {
		c.writeIOInUse.Store(false)
	} else {
		c.readIOInUse.Store(false)
	}
}

func cancelAndWaitOverlappedClient(h windows.Handle, ov *windows.Overlapped) (int, error) {
	_ = windows.CancelIoEx(h, ov)
	var transferred uint32
	gerr := windows.GetOverlappedResult(h, ov, &transferred, true)
	if gerr == nil {
		return int(transferred), nil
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

func (c *winPipeClientConn) beginIO(isWrite bool) (windows.Handle, windows.Handle, *clientDeadlineBroadcaster, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return windows.InvalidHandle, windows.InvalidHandle, nil, false
	}
	c.activeIO.Add(1)
	dlB := c.readDeadlineB
	if isWrite {
		dlB = c.writeDeadlB
	}
	return c.handle, c.closeEvent, dlB, true
}

func (c *winPipeClientConn) waitIO(h, closeEv windows.Handle, dlB *clientDeadlineBroadcaster, ov *windows.Overlapped, ioEvent windows.Handle, deadline *atomic.Pointer[time.Time], isWrite bool) (int, error) {
	for {
		dlEv, ok := dlB.acquire()
		if !ok {
			n, cerr := cancelAndWaitOverlappedClient(h, ov)
			if cerr == nil && n > 0 {
				return n, nil
			}
			return 0, net.ErrClosed
		}

		timeoutMs := uint32(windows.INFINITE)
		if dl := deadline.Load(); dl != nil {
			rem := time.Until(*dl)
			if rem <= 0 {
				dlB.release(dlEv)
				n, cerr := cancelAndWaitOverlappedClient(h, ov)
				if cerr == nil && n > 0 {
					return n, nil
				}
				mapped := c.mapIOErr(cerr, isWrite)
				if errors.Is(mapped, io.EOF) || errors.Is(mapped, io.ErrClosedPipe) || errors.Is(mapped, net.ErrClosed) {
					return n, mapped
				}
				return 0, pipeTimeoutErr{}
			}
			timeoutMs = clampTimeoutMs(rem)
		}

		handles := []windows.Handle{ioEvent, closeEv, dlEv}
		res, err := windows.WaitForMultipleObjects(handles, false, timeoutMs)
		dlB.release(dlEv)
		if err != nil {
			n, cerr := cancelAndWaitOverlappedClient(h, ov)
			if cerr == nil && n > 0 {
				return n, nil
			}
			if c.closedFlag.Load() {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		switch res {
		case windows.WAIT_OBJECT_0:
			var n uint32
			if gerr := windows.GetOverlappedResult(h, ov, &n, true); gerr != nil {
				return int(n), c.mapIOErr(gerr, isWrite)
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
			// Re-check deadline in case it was extended, cleared, or clamped above MaxUint32 ms.
			if dl := deadline.Load(); dl == nil || time.Until(*dl) > 0 {
				continue
			}
			n, cerr := cancelAndWaitOverlappedClient(h, ov)
			if cerr == nil && n > 0 {
				return n, nil
			}
			mapped := c.mapIOErr(cerr, isWrite)
			if errors.Is(mapped, io.EOF) || errors.Is(mapped, io.ErrClosedPipe) || errors.Is(mapped, net.ErrClosed) {
				return n, mapped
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
	if len(b) > clientPipeMaxIOChunk {
		b = b[:clientPipeMaxIOChunk]
	}
	h, closeEv, dlB, ok := c.beginIO(false)
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.activeIO.Done()

	if c.closedFlag.Load() {
		return 0, net.ErrClosed
	}
	if dl := c.readDeadline.Load(); dl != nil && time.Until(*dl) <= 0 {
		return 0, pipeTimeoutErr{}
	}

	ev, owned, err := c.acquireIOEvent(false)
	if err != nil {
		return 0, err
	}
	defer c.releaseIOEvent(false, ev, owned)

	ov := new(windows.Overlapped)
	ov.HEvent = ev

	var pinner runtime.Pinner
	pinner.Pin(&b[0])
	pinner.Pin(ov)
	defer func() {
		pinner.Unpin()
		runtime.KeepAlive(b)
		runtime.KeepAlive(ov)
	}()

	err = clientOverlappedReadFile(h, b, ov)
	if err == nil {
		var done uint32
		if gerr := windows.GetOverlappedResult(h, ov, &done, true); gerr != nil {
			return int(done), c.mapIOErr(gerr, false)
		}
		return int(done), nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, c.mapIOErr(err, false)
	}
	return c.waitIO(h, closeEv, dlB, ov, ev, &c.readDeadline, false)
}

func (c *winPipeClientConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	h, closeEv, dlB, ok := c.beginIO(true)
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.activeIO.Done()

	ev, owned, err := c.acquireIOEvent(true)
	if err != nil {
		return 0, err
	}
	defer c.releaseIOEvent(true, ev, owned)

	ov := new(windows.Overlapped)
	var pinner runtime.Pinner
	pinner.Pin(&b[0])
	pinner.Pin(ov)
	defer func() {
		pinner.Unpin()
		runtime.KeepAlive(b)
		runtime.KeepAlive(ov)
	}()

	total := 0
	for total < len(b) {
		if c.closedFlag.Load() {
			return total, net.ErrClosed
		}
		if dl := c.writeDeadline.Load(); dl != nil && time.Until(*dl) <= 0 {
			return total, pipeTimeoutErr{}
		}
		chunk := b[total:]
		if len(chunk) > clientPipeMaxIOChunk {
			chunk = chunk[:clientPipeMaxIOChunk]
		}
		_ = windows.ResetEvent(ev)
		*ov = windows.Overlapped{HEvent: ev}

		werr := clientOverlappedWriteFile(h, chunk, ov)
		if werr == nil {
			var done uint32
			if gerr := windows.GetOverlappedResult(h, ov, &done, true); gerr != nil {
				total += int(done)
				return total, c.mapIOErr(gerr, true)
			}
			total += int(done)
			if done == 0 {
				return total, io.ErrShortWrite
			}
			continue
		}
		if !errors.Is(werr, windows.ERROR_IO_PENDING) {
			return total, c.mapIOErr(werr, true)
		}
		n, ierr := c.waitIO(h, closeEv, dlB, ov, ev, &c.writeDeadline, true)
		total += n
		if ierr != nil {
			return total, ierr
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (c *winPipeClientConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.closedFlag.Store(true)
	h := c.handle
	closeEv := c.closeEvent
	rB := c.readDeadlineB
	wB := c.writeDeadlB
	rIOEv := c.readIOEv
	wIOEv := c.writeIOEv
	_ = windows.SetEvent(closeEv)
	rB.close()
	wB.close()
	_ = windows.CancelIoEx(h, nil)
	c.mu.Unlock()

	// Wait for every active Read/Write goroutine to complete overlapped cancellation before closing handles.
	c.activeIO.Wait()
	e1 := windows.CloseHandle(h)
	e2 := windows.CloseHandle(closeEv)
	_ = windows.CloseHandle(rIOEv)
	_ = windows.CloseHandle(wIOEv)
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

func storeClientPipeDeadline(dst *atomic.Pointer[time.Time], t time.Time) {
	if t.IsZero() {
		dst.Store(nil)
		return
	}
	cp := t
	dst.Store(&cp)
}

func (c *winPipeClientConn) SetReadDeadline(t time.Time) error {
	storeClientPipeDeadline(&c.readDeadline, t)
	c.readDeadlineB.notify()
	return nil
}

func (c *winPipeClientConn) SetWriteDeadline(t time.Time) error {
	storeClientPipeDeadline(&c.writeDeadline, t)
	c.writeDeadlB.notify()
	return nil
}

type pipeTimeoutErr struct{}

func (pipeTimeoutErr) Error() string        { return "i/o timeout" }
func (pipeTimeoutErr) Timeout() bool        { return true }
func (pipeTimeoutErr) Temporary() bool      { return true }
func (pipeTimeoutErr) Is(target error) bool { return target == os.ErrDeadlineExceeded }
