//go:build windows

package platform

import (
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
	pipeBufferSize          = 64 * 1024
	pipeMaxIOChunk          = 1 << 30    // 1 GiB cap to avoid uint32 length overflow
	pipeRejectRemoteClients = 0x00000008 // PIPE_REJECT_REMOTE_CLIENTS
	pipeFirstPipeInstance   = 0x00080000 // FILE_FLAG_FIRST_PIPE_INSTANCE
)

var (
	kernel32PipeDLL   = windows.NewLazySystemDLL("kernel32.dll")
	procPipeReadFile  = kernel32PipeDLL.NewProc("ReadFile")
	procPipeWriteFile = kernel32PipeDLL.NewProc("WriteFile")
)

func overlappedReadFile(h windows.Handle, b []byte, ov *windows.Overlapped) error {
	if err := procPipeReadFile.Find(); err != nil {
		return err
	}
	var bufPtr uintptr
	if len(b) > 0 {
		bufPtr = uintptr(unsafe.Pointer(&b[0]))
	}
	r1, _, callErr := syscall.SyscallN(
		procPipeReadFile.Addr(),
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

func overlappedWriteFile(h windows.Handle, b []byte, ov *windows.Overlapped) error {
	if err := procPipeWriteFile.Find(); err != nil {
		return err
	}
	var bufPtr uintptr
	if len(b) > 0 {
		bufPtr = uintptr(unsafe.Pointer(&b[0]))
	}
	r1, _, callErr := syscall.SyscallN(
		procPipeWriteFile.Addr(),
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

func mapPipeReadErr(err error, closed bool) error {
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

func mapPipeWriteErr(err error, closed bool) error {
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

func (l *namedPipeListener) isClosed() bool {
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	return closed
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
			if !l.isClosed() {
				l.precreateNextHandle()
			}
			_ = windows.CloseHandle(h)
			return nil, err
		}

		ov := new(windows.Overlapped)
		ov.HEvent = ev
		var pinner runtime.Pinner
		pinner.Pin(ov)

		err = windows.ConnectNamedPipe(h, ov)
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			if !errors.Is(err, windows.ERROR_IO_PENDING) {
				pinner.Unpin()
				runtime.KeepAlive(ov)
				_ = windows.CloseHandle(ev)
				if l.isClosed() {
					_ = windows.CloseHandle(h)
					return nil, net.ErrClosed
				}
				// Pre-create replacement instance BEFORE closing h so kernel never drops to 0 instances.
				l.precreateNextHandle()
				_ = windows.CloseHandle(h)
				if isTransientPipeAcceptErr(err) {
					continue
				}
				return nil, err
			}
			handles := []windows.Handle{ev, closeEv}
			waitRes, werr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
			if werr != nil {
				_, _ = cancelAndWaitOverlapped(h, ov)
				pinner.Unpin()
				runtime.KeepAlive(ov)
				_ = windows.CloseHandle(ev)
				if !l.isClosed() {
					l.precreateNextHandle()
				}
				_ = windows.CloseHandle(h)
				return nil, werr
			}
			if waitRes == windows.WAIT_OBJECT_0+1 {
				_, _ = cancelAndWaitOverlapped(h, ov)
				pinner.Unpin()
				runtime.KeepAlive(ov)
				_ = windows.CloseHandle(ev)
				_ = windows.CloseHandle(h)
				return nil, net.ErrClosed
			}
			var transferred uint32
			if gerr := windows.GetOverlappedResult(h, ov, &transferred, true); gerr != nil {
				pinner.Unpin()
				runtime.KeepAlive(ov)
				_ = windows.CloseHandle(ev)
				if l.isClosed() {
					_ = windows.CloseHandle(h)
					return nil, net.ErrClosed
				}
				l.precreateNextHandle()
				_ = windows.CloseHandle(h)
				if isTransientPipeAcceptErr(gerr) {
					continue
				}
				return nil, gerr
			}
		}
		pinner.Unpin()
		runtime.KeepAlive(ov)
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
	return int(transferred), gerr
}

// deadlineBroadcaster broadcasts deadline updates to all concurrent waiting readers/writers
// using generation-stamped manual-reset events with reference-counted cleanup, avoiding both
// auto-reset starvation and manual-reset busy spinning.
type deadlineBroadcaster struct {
	mu     sync.Mutex
	closed bool
	gen    uint64
	ev     windows.Handle
	refs   map[windows.Handle]int
}

func newDeadlineBroadcaster() (*deadlineBroadcaster, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	return &deadlineBroadcaster{
		ev:   ev,
		refs: map[windows.Handle]int{ev: 1},
	}, nil
}

func (b *deadlineBroadcaster) acquire() (windows.Handle, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.ev == 0 {
		return 0, false
	}
	b.refs[b.ev]++
	return b.ev, true
}

func (b *deadlineBroadcaster) release(ev windows.Handle) {
	b.mu.Lock()
	b.releaseLocked(ev)
	b.mu.Unlock()
}

func (b *deadlineBroadcaster) releaseLocked(ev windows.Handle) {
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

func (b *deadlineBroadcaster) notify() {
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

func (b *deadlineBroadcaster) close() {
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
	handle        windows.Handle
	name          string
	closeEvent    windows.Handle
	readDeadlineB *deadlineBroadcaster
	writeDeadlB   *deadlineBroadcaster
	readIOEv      windows.Handle
	writeIOEv     windows.Handle
	readIOInUse   atomic.Bool
	writeIOInUse  atomic.Bool
	readDeadline  atomic.Int64
	writeDeadline atomic.Int64
	closedFlag    atomic.Bool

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
	rB, err := newDeadlineBroadcaster()
	if err != nil {
		_ = windows.CloseHandle(ev)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	wB, err := newDeadlineBroadcaster()
	if err != nil {
		rB.close()
		_ = windows.CloseHandle(ev)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	rIOEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		wB.close()
		rB.close()
		_ = windows.CloseHandle(ev)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	wIOEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(rIOEv)
		wB.close()
		rB.close()
		_ = windows.CloseHandle(ev)
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &namedPipeConn{
		handle:        h,
		name:          name,
		closeEvent:    ev,
		readDeadlineB: rB,
		writeDeadlB:   wB,
		readIOEv:      rIOEv,
		writeIOEv:     wIOEv,
	}, nil
}

func (c *namedPipeConn) mapIOErr(err error, isWrite bool) error {
	if isWrite {
		return mapPipeWriteErr(err, c.closedFlag.Load())
	}
	return mapPipeReadErr(err, c.closedFlag.Load())
}

func (c *namedPipeConn) acquireIOEvent(isWrite bool) (windows.Handle, bool, error) {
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

func (c *namedPipeConn) releaseIOEvent(isWrite bool, ev windows.Handle, owned bool) {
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

func (c *namedPipeConn) beginIO(isWrite bool) (windows.Handle, windows.Handle, *deadlineBroadcaster, bool) {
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

func (c *namedPipeConn) waitIO(h, closeEv windows.Handle, dlB *deadlineBroadcaster, ov *windows.Overlapped, ioEvent windows.Handle, deadline *atomic.Int64, isWrite bool) (int, error) {
	for {
		dlEv, ok := dlB.acquire()
		if !ok {
			n, cerr := cancelAndWaitOverlapped(h, ov)
			if cerr == nil && n > 0 {
				return n, nil
			}
			return 0, net.ErrClosed
		}

		timeoutMs := uint32(windows.INFINITE)
		if dl := deadline.Load(); dl > 0 {
			rem := time.Until(time.Unix(0, dl))
			if rem <= 0 {
				dlB.release(dlEv)
				n, cerr := cancelAndWaitOverlapped(h, ov)
				if cerr == nil && n > 0 {
					return n, nil
				}
				mapped := c.mapIOErr(cerr, isWrite)
				if errors.Is(mapped, io.EOF) || errors.Is(mapped, io.ErrClosedPipe) || errors.Is(mapped, net.ErrClosed) {
					return n, mapped
				}
				return 0, osTimeoutError{}
			}
			timeoutMs = clampTimeoutMs(rem)
		}

		handles := []windows.Handle{ioEvent, closeEv, dlEv}
		res, err := windows.WaitForMultipleObjects(handles, false, timeoutMs)
		dlB.release(dlEv)
		if err != nil {
			n, cerr := cancelAndWaitOverlapped(h, ov)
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
			n, cerr := cancelAndWaitOverlapped(h, ov)
			if cerr == nil && n > 0 {
				return n, nil
			}
			return 0, net.ErrClosed
		case windows.WAIT_OBJECT_0 + 2:
			continue
		case uint32(windows.WAIT_TIMEOUT):
			// Re-check deadline in case it was extended, cleared, or clamped above MaxUint32 ms.
			if dl := deadline.Load(); dl == 0 || time.Until(time.Unix(0, dl)) > 0 {
				continue
			}
			n, cerr := cancelAndWaitOverlapped(h, ov)
			if cerr == nil && n > 0 {
				return n, nil
			}
			mapped := c.mapIOErr(cerr, isWrite)
			if errors.Is(mapped, io.EOF) || errors.Is(mapped, io.ErrClosedPipe) || errors.Is(mapped, net.ErrClosed) {
				return n, mapped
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
	if len(b) > pipeMaxIOChunk {
		b = b[:pipeMaxIOChunk]
	}
	h, closeEv, dlB, ok := c.beginIO(false)
	if !ok {
		return 0, net.ErrClosed
	}
	defer c.activeIO.Done()

	if c.closedFlag.Load() {
		return 0, net.ErrClosed
	}
	if dl := c.readDeadline.Load(); dl > 0 && time.Until(time.Unix(0, dl)) <= 0 {
		return 0, osTimeoutError{}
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

	err = overlappedReadFile(h, b, ov)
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

func (c *namedPipeConn) Write(b []byte) (int, error) {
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
		if dl := c.writeDeadline.Load(); dl > 0 && time.Until(time.Unix(0, dl)) <= 0 {
			return total, osTimeoutError{}
		}
		chunk := b[total:]
		if len(chunk) > pipeMaxIOChunk {
			chunk = chunk[:pipeMaxIOChunk]
		}
		_ = windows.ResetEvent(ev)
		*ov = windows.Overlapped{HEvent: ev}

		werr := overlappedWriteFile(h, chunk, ov)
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

func (c *namedPipeConn) Close() error {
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

	// Wait until all active Read/Write goroutines have completed overlapped cancellation before closing handles.
	// Do NOT call DisconnectNamedPipe(h) here: each accepted connection owns a dedicated pipe instance
	// handle, and DisconnectNamedPipe discards unread buffered bytes before the client drains them
	// (causing ERROR_PIPE_NOT_CONNECTED instead of a clean drain + ERROR_BROKEN_PIPE / io.EOF).
	c.activeIO.Wait()
	err1 := windows.CloseHandle(h)
	err2 := windows.CloseHandle(closeEv)
	_ = windows.CloseHandle(rIOEv)
	_ = windows.CloseHandle(wIOEv)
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
	c.readDeadlineB.notify()
	return nil
}

func (c *namedPipeConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Store(encodeDeadlineNano(t))
	c.writeDeadlB.notify()
	return nil
}

type osTimeoutError struct{}

func (osTimeoutError) Error() string        { return "i/o timeout" }
func (osTimeoutError) Timeout() bool        { return true }
func (osTimeoutError) Temporary() bool      { return true }
func (osTimeoutError) Is(target error) bool { return target == os.ErrDeadlineExceeded }
