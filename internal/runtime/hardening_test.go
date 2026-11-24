package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestMutationCoordinatorSerializesConcurrentCalls(t *testing.T) {
	mc := NewMutationCoordinator()
	var active atomic.Int32
	var maxSeen atomic.Int32

	done := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func() {
			done <- mc.Do(context.Background(), "worker", func() error {
				cur := active.Add(1)
				for {
					prev := maxSeen.Load()
					if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(25 * time.Millisecond)
				active.Add(-1)
				return nil
			})
		}()
	}
	for i := 0; i < 4; i++ {
		if err := <-done; err != nil {
			t.Fatalf("coordinator error: %v", err)
		}
	}
	if maxSeen.Load() != 1 {
		t.Fatalf("expected strict mutual exclusion (max=1), got %d", maxSeen.Load())
	}
}

func TestSubscriptionPreviewAndCryptoIntegrity(t *testing.T) {
	restore := netguard.SetAllowLoopbackForTesting(true)
	defer restore()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	packYAML := []byte(`name: Verified Pack
cloudflareCustomIPs:
  - 104.16.132.229
  - 127.0.0.1
rules:
  - id: verified-rule-1
    name: Verified Target
    group: Cloud
    enabled: true
    domains:
      - example.org
`)
	sum := sha256.Sum256(packYAML)
	shaHex := hex.EncodeToString(sum[:])
	sig := ed25519.Sign(priv, packYAML)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-NH-Signature", hex.EncodeToString(sig))
		_, _ = w.Write(packYAML)
	}))
	defer srv.Close()

	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	_ = os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644)

	d, err := NewDaemon(DaemonOptions{DataDir: dir, HostsPath: hostsFile, Mode: "user"})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer d.Close(context.Background())

	ctx := context.Background()
	_, err = d.Subscriptions().Upsert(ctx, v1.Subscription{
		ID:               "verified-sub",
		Name:             "Verified Sub",
		URL:              srv.URL,
		Enabled:          true,
		ExpectedSHA256:   shaHex,
		Ed25519PublicKey: hex.EncodeToString(pub),
	})
	if err != nil {
		t.Fatalf("Upsert verified subscription: %v", err)
	}

	prev, err := d.Subscriptions().Preview(ctx, "verified-sub")
	if err != nil {
		t.Fatalf("Preview failed: %v", err)
	}
	if prev.SHA256 != shaHex || prev.IncomingRules != 1 || prev.SignatureValid == nil || !*prev.SignatureValid {
		t.Fatalf("unexpected preview result: %+v", prev)
	}
	if prev.CustomIPsCount != 1 {
		t.Fatalf("expected loopback 127.0.0.1 filtered out leaving 1 public custom IP, got %d", prev.CustomIPsCount)
	}

	// Verify wrong SHA-256 fails closed.
	badSHA := "0000000000000000000000000000000000000000000000000000000000000000"
	_, err = d.Subscriptions().Patch(ctx, "verified-sub", v1.SubscriptionPatch{ExpectedSHA256: &badSHA})
	if err != nil {
		t.Fatalf("Patch bad sha: %v", err)
	}
	if _, err := d.Subscriptions().Preview(ctx, "verified-sub"); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
}

func TestResolveCADirContainment(t *testing.T) {
	base := t.TempDir()
	defaultDir := filepath.Join(base, "ca")
	for _, attempt := range []string{"/etc/ssl", `C:\Windows\Temp`, "../../escape", "../outside"} {
		got := config.ResolveCADir(base, v1.Config{Proxy: v1.ProxyConfig{CADir: attempt}})
		if got != defaultDir {
			t.Fatalf("ResolveCADir(%q) = %q, expected safe default %q", attempt, got, defaultDir)
		}
	}
	safeSub := config.ResolveCADir(base, v1.Config{Proxy: v1.ProxyConfig{CADir: "custom-ca"}})
	if safeSub != filepath.Join(base, "custom-ca") {
		t.Fatalf("expected valid relative subdir inside dataDir, got %q", safeSub)
	}
}
