//go:build linux

package proxy

import (
	"os"
	"path/filepath"
	"testing"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestResolveNSSTargetForEUIDSkipsAmbientHomeAsRoot(t *testing.T) {
	home := t.TempDir()
	nssDir := filepath.Join(home, ".pki", "nssdb")
	if err := os.MkdirAll(nssDir, 0o700); err != nil {
		t.Fatalf("mkdir nssdb: %v", err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))

	// Running as root (euid == 0) with no explicit NSSUser/NSSDataHome MUST NOT touch ambient $HOME.
	if got := resolveNSSTargetForEUID(v1.ProxyConfig{}, 0); got.dir != "" {
		t.Fatalf("expected root without explicit NSS config to skip ambient HOME, got %q", got.dir)
	}

	// Non-root user mode resolves $HOME/.pki/nssdb as expected.
	if got := resolveNSSTargetForEUID(v1.ProxyConfig{}, 1000); got.dir != nssDir {
		t.Fatalf("expected non-root ambient lookup to find %q, got %q", nssDir, got.dir)
	}

	// Explicit NSSDataHome works even when euid == 0.
	if got := resolveNSSTargetForEUID(v1.ProxyConfig{NSSDataHome: home}, 0); got.dir != nssDir {
		t.Fatalf("expected explicit NSSDataHome to resolve %q for euid=0, got %q", nssDir, got.dir)
	}
}

func TestValidateNSSDirAndOwnerRejectsSymlinksAndOwnerMismatch(t *testing.T) {
	base := t.TempDir()
	nssDir := filepath.Join(base, "nssdb")
	if err := os.MkdirAll(nssDir, 0o700); err != nil {
		t.Fatalf("mkdir nssdb: %v", err)
	}
	euid := os.Geteuid()
	euid32 := uint32(euid)

	// Clean regular NSS DB files owned by current user pass validation.
	for _, f := range []string{"cert9.db", "key4.db", "pkcs11.txt"} {
		if err := os.WriteFile(filepath.Join(nssDir, f), []byte("stub"), 0o600); err != nil {
			t.Fatalf("write %s: %v", f, err)
		}
	}
	uid, _, err := validateNSSDirAndOwner(nssDir, &euid32, euid)
	if err != nil || uid != euid32 {
		t.Fatalf("expected clean NSS dir to pass validation: uid=%d err=%v", uid, err)
	}

	// Expected UID mismatch fails closed.
	wrongUID := euid32 + 1
	if _, _, err := validateNSSDirAndOwner(nssDir, &wrongUID, 0); err == nil {
		t.Fatal("expected validateNSSDirAndOwner to reject owner UID mismatch")
	}

	// Non-root caller whose euid != dirUID fails closed.
	if _, _, err := validateNSSDirAndOwner(nssDir, nil, int(euid32+1)); err == nil {
		t.Fatal("expected validateNSSDirAndOwner to reject non-root euid mismatch")
	}

	// Symlinked pkcs11.txt fails closed.
	evilTarget := filepath.Join(base, "evil.txt")
	if err := os.WriteFile(evilTarget, []byte("library=/tmp/pwn.so"), 0o600); err != nil {
		t.Fatalf("write evil target: %v", err)
	}
	pkcsPath := filepath.Join(nssDir, "pkcs11.txt")
	if err := os.Remove(pkcsPath); err != nil {
		t.Fatalf("remove pkcs11.txt: %v", err)
	}
	if err := os.Symlink(evilTarget, pkcsPath); err != nil {
		t.Fatalf("symlink pkcs11.txt: %v", err)
	}
	if _, _, err := validateNSSDirAndOwner(nssDir, &euid32, euid); err == nil {
		t.Fatal("expected validateNSSDirAndOwner to reject symlinked pkcs11.txt")
	}
	_ = os.Remove(pkcsPath)

	// Symlinked cert9.db fails closed.
	certDBPath := filepath.Join(nssDir, "cert9.db")
	_ = os.Remove(certDBPath)
	if err := os.Symlink(evilTarget, certDBPath); err != nil {
		t.Fatalf("symlink cert9.db: %v", err)
	}
	if _, _, err := validateNSSDirAndOwner(nssDir, &euid32, euid); err == nil {
		t.Fatal("expected validateNSSDirAndOwner to reject symlinked cert9.db")
	}
}
