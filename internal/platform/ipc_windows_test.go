//go:build windows

package platform

import (
	"context"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestWindowsNamedPipeRoundTripAndReadDeadline(t *testing.T) {
	pipePath := fmt.Sprintf(`\\.\pipe\nh-core-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := ListenIPC(pipePath)
	if err != nil {
		t.Fatalf("ListenIPC(%s): %v", pipePath, err)
	}
	defer ln.Close()

	srvDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvDone <- err
			return
		}
		defer conn.Close()
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		if err != nil {
			srvDone <- err
			return
		}
		if _, err := conn.Write(buf[:n]); err != nil {
			srvDone <- err
			return
		}
		// Keep connection open briefly so client deadline test triggers cleanly.
		time.Sleep(300 * time.Millisecond)
		srvDone <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := v1.DialIPC(ctx, pipePath)
	if err != nil {
		t.Fatalf("DialIPC: %v", err)
	}
	defer cli.Close()

	if _, err := io.WriteString(cli, "ping-pipe"); err != nil {
		t.Fatalf("client write: %v", err)
	}
	got := make([]byte, 9)
	if _, err := io.ReadFull(cli, got); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(got) != "ping-pipe" {
		t.Fatalf("unexpected echo %q", string(got))
	}

	// Verify short read deadline returns timeout without corrupting handle.
	if err := cli.SetReadDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if _, err := cli.Read(make([]byte, 4)); err == nil {
		t.Fatal("expected read deadline timeout error")
	}

	if err := <-srvDone; err != nil {
		t.Fatalf("server goroutine error: %v", err)
	}
}
