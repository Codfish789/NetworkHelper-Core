//go:build windows

package platform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestWindowsNamedPipeCloseReturnsNetErrClosedAndDeadlineMatchesErrDeadlineExceeded(t *testing.T) {
	pipePath := fmt.Sprintf(`\\.\pipe\nh-core-io-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := ListenIPC(pipePath)
	if err != nil {
		t.Fatalf("ListenIPC(%s): %v", pipePath, err)
	}
	defer ln.Close()

	srvConnCh := make(chan net.Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			srvConnCh <- c
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cliConn, err := v1.DialIPC(ctx, pipePath)
	if err != nil {
		t.Fatalf("v1.DialIPC: %v", err)
	}
	srvConn := <-srvConnCh

	// 1. Read deadline on BOTH server conn and client conn must match errors.Is(err, os.ErrDeadlineExceeded).
	_ = srvConn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	buf := make([]byte, 16)
	_, rerr := srvConn.Read(buf)
	if !errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("server Read timeout must satisfy errors.Is(err, os.ErrDeadlineExceeded), got: %v", rerr)
	}
	_ = srvConn.SetReadDeadline(time.Time{})

	_ = cliConn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	_, crerr := cliConn.Read(buf)
	if !errors.Is(crerr, os.ErrDeadlineExceeded) {
		t.Fatalf("client Read timeout must satisfy errors.Is(err, os.ErrDeadlineExceeded), got: %v", crerr)
	}
	_ = cliConn.SetReadDeadline(time.Time{})

	// 2. Concurrent readers must ALL wake up on SetReadDeadline (manual-reset broadcast, no auto-reset starvation).
	var readWG sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		readWG.Add(1)
		go func() {
			defer readWG.Done()
			b := make([]byte, 8)
			_, err := cliConn.Read(b)
			errs <- err
		}()
	}
	time.Sleep(40 * time.Millisecond)
	_ = cliConn.SetReadDeadline(time.Now().Add(-time.Second))

	doneBroadcast := make(chan struct{})
	go func() {
		readWG.Wait()
		close(doneBroadcast)
	}()
	select {
	case <-doneBroadcast:
	case <-time.After(2 * time.Second):
		_ = cliConn.Close()
		_ = srvConn.Close()
		t.Fatal("concurrent readers starved on SetReadDeadline (auto-reset event bug)")
	}
	close(errs)
	for e := range errs {
		if !errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded for concurrent reader, got: %v", e)
		}
	}
	_ = cliConn.SetReadDeadline(time.Time{})

	// 3. Closing connection while a Read is blocked must return net.ErrClosed (never raw ERROR_OPERATION_ABORTED).
	blockedReadErr := make(chan error, 1)
	go func() {
		b := make([]byte, 16)
		_, e := srvConn.Read(b)
		blockedReadErr <- e
	}()
	time.Sleep(40 * time.Millisecond)
	_ = srvConn.Close()

	select {
	case e := <-blockedReadErr:
		if !errors.Is(e, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed when closing server pipe conn during active Read, got: %v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server Read did not unblock on Close()")
	}

	// Client side: writing to closed peer pipe must return io.ErrClosedPipe (not io.EOF),
	// and closing client conn during active Read must return net.ErrClosed.
	_, werr := cliConn.Write([]byte("after-peer-close"))
	if werr != nil && !errors.Is(werr, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe (or buffered nil) on write to closed peer pipe, got: %v", werr)
	}
	_ = cliConn.Close()

	// Fresh pair to verify client Close() during active Read returns net.ErrClosed.
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			srvConnCh <- c
		}
	}()
	cliConn2, err := v1.DialIPC(ctx, pipePath)
	if err != nil {
		t.Fatalf("second DialIPC: %v", err)
	}
	srvConn2 := <-srvConnCh
	defer srvConn2.Close()

	cliReadErr := make(chan error, 1)
	go func() {
		b := make([]byte, 16)
		_, e := cliConn2.Read(b)
		cliReadErr <- e
	}()
	time.Sleep(40 * time.Millisecond)
	_ = cliConn2.Close()

	select {
	case e := <-cliReadErr:
		if !errors.Is(e, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed when closing client pipe conn during active Read, got: %v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client Read did not unblock on Close()")
	}
}
