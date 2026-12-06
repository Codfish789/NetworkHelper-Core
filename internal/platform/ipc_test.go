package platform

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestIPCHTTPListener(t *testing.T) {
	var addr string
	if runtime.GOOS == "windows" {
		var rnd [6]byte
		_, _ = rand.Read(rnd[:])
		addr = fmt.Sprintf(`\\.\pipe\nh-core-test-%s`, hex.EncodeToString(rnd[:]))
	} else {
		addr = filepath.Join(t.TempDir(), "core.sock")
	}

	ln, err := ListenIPC(addr)
	if err != nil {
		t.Fatalf("ListenIPC(%s) failed: %v", addr, err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	client := v1.NewClient("http://ipc.local",
		v1.WithTimeout(3*time.Second),
		v1.WithDialContext(func(ctx context.Context, _, _ string) (net.Conn, error) {
			return v1.DialIPC(ctx, addr)
		}),
	)
	if err := client.Healthz(context.Background()); err != nil {
		t.Fatalf("IPC Healthz failed: %v", err)
	}
}
