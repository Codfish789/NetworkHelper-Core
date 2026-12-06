//go:build windows

package platform

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestWindowsNamedPipeRoundtripAndCleanEOF(t *testing.T) {
	pipePath := fmt.Sprintf(`\\.\pipe\nh-core-ipc-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := ListenIPC(pipePath)
	if err != nil {
		t.Fatalf("ListenIPC(%s): %v", pipePath, err)
	}
	defer ln.Close()

	const workers = 4
	payload := bytes.Repeat([]byte("NetworkHelper-Pipe-Frame-0123456789\n"), 256)

	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for i := 0; i < workers; i++ {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			srvWG.Add(1)
			go func(conn io.ReadWriteCloser) {
				defer srvWG.Done()
				defer conn.Close()
				buf := make([]byte, len(payload))
				if _, rerr := io.ReadFull(conn, buf); rerr != nil {
					t.Errorf("server ReadFull: %v", rerr)
					return
				}
				if _, werr := conn.Write(buf); werr != nil {
					t.Errorf("server Write: %v", werr)
				}
			}(c)
		}
	}()

	var cliWG sync.WaitGroup
	for i := 0; i < workers; i++ {
		cliWG.Add(1)
		go func() {
			defer cliWG.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, derr := v1.DialIPC(ctx, pipePath)
			if derr != nil {
				t.Errorf("v1.DialIPC: %v", derr)
				return
			}
			defer conn.Close()
			if _, werr := conn.Write(payload); werr != nil {
				t.Errorf("client Write: %v", werr)
				return
			}
			got, rerr := io.ReadAll(conn)
			if rerr != nil {
				t.Errorf("client ReadAll (expected clean EOF): %v", rerr)
				return
			}
			if !bytes.Equal(got, payload) {
				t.Errorf("payload mismatch: got %d bytes, want %d bytes", len(got), len(payload))
			}
		}()
	}

	cliWG.Wait()
	_ = ln.Close()
	srvWG.Wait()
}
