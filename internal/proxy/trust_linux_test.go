//go:build linux

package proxy

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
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

func TestValidateNSSDirAndOwnerPermissionsAncestorsGIDAndStaging(t *testing.T) {
	base := t.TempDir()
	euid := os.Geteuid()
	euid32 := uint32(euid)

	// 1. Group/world-writable nssDir rejected (even with sticky bit on nssDir itself).
	nssDir := filepath.Join(base, "nssdb")
	if err := os.MkdirAll(nssDir, 0o700); err != nil {
		t.Fatalf("mkdir nssdb: %v", err)
	}
	for _, badMode := range []os.FileMode{0o775, 0o777, 0o777 | os.ModeSticky} {
		if err := os.Chmod(nssDir, badMode); err != nil {
			t.Fatalf("chmod nssDir %#o: %v", badMode, err)
		}
		if _, _, err := validateNSSDirAndOwner(nssDir, &euid32, euid); err == nil {
			t.Fatalf("expected validateNSSDirAndOwner to reject nssDir mode %#o", badMode)
		}
	}
	if err := os.Chmod(nssDir, 0o700); err != nil {
		t.Fatalf("restore nssDir 0700: %v", err)
	}

	// 2. Group/world-writable pkcs11.txt rejected.
	pkcsPath := filepath.Join(nssDir, "pkcs11.txt")
	if err := os.WriteFile(pkcsPath, []byte("stub"), 0o600); err != nil {
		t.Fatalf("write pkcs11.txt: %v", err)
	}
	for _, badMode := range []os.FileMode{0o664, 0o620, 0o602} {
		if err := os.Chmod(pkcsPath, badMode); err != nil {
			t.Fatalf("chmod pkcs11.txt %#o: %v", badMode, err)
		}
		if _, _, err := validateNSSDirAndOwner(nssDir, &euid32, euid); err == nil {
			t.Fatalf("expected validateNSSDirAndOwner to reject pkcs11.txt mode %#o", badMode)
		}
	}
	if err := os.Chmod(pkcsPath, 0o600); err != nil {
		t.Fatalf("restore pkcs11.txt 0600: %v", err)
	}

	// 3. Non-sticky group/world-writable ancestor rejected; sticky ancestor allowed.
	parent := filepath.Join(base, "parent")
	nested := filepath.Join(parent, "nssdb")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	if err := os.Chmod(parent, 0o775); err != nil {
		t.Fatalf("chmod parent 0775: %v", err)
	}
	if _, _, err := validateNSSDirAndOwner(nested, &euid32, euid); err == nil {
		t.Fatal("expected validateNSSDirAndOwner to reject non-sticky group-writable ancestor")
	}
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatalf("restore parent 0755: %v", err)
	}

	// 4. Symlinked ancestor rejected.
	symParent := filepath.Join(base, "sym-parent")
	if err := os.Symlink(parent, symParent); err != nil {
		t.Fatalf("symlink parent: %v", err)
	}
	if _, _, err := validateNSSDirAndOwner(filepath.Join(symParent, "nssdb"), &euid32, euid); err == nil {
		t.Fatal("expected validateNSSDirAndOwner to reject symlinked ancestor")
	}

	// 5. Privilege-drop GID resolution uses lookupNSSUserByID (not st.Gid) and fails closed on error.
	if euid != 0 {
		origLookup := lookupNSSUserByID
		t.Cleanup(func() { lookupNSSUserByID = origLookup })

		lookupNSSUserByID = func(id string) (*user.User, error) {
			if id != strconv.FormatUint(uint64(euid32), 10) {
				t.Fatalf("unexpected lookup id %q", id)
			}
			return &user.User{Uid: id, Gid: "42424"}, nil
		}
		gotUID, gotGID, err := validateNSSDirAndOwner(nssDir, &euid32, 0)
		if err != nil || gotUID != euid32 || gotGID != 42424 {
			t.Fatalf("expected looked-up primary GID 42424, got uid=%d gid=%d err=%v", gotUID, gotGID, err)
		}

		lookupNSSUserByID = func(string) (*user.User, error) {
			return nil, user.UnknownUserIdError(euid)
		}
		if _, _, err := validateNSSDirAndOwner(nssDir, &euid32, 0); err == nil {
			t.Fatal("expected validateNSSDirAndOwner to fail closed when primary GID lookup fails")
		}
	}

	// 6. stageNSSImportCert writes into explicit /tmp (ignoring TMPDIR) with mode 0644 owned by caller.
	fakeTmp := filepath.Join(base, "untrusted-tmp")
	if err := os.MkdirAll(fakeTmp, 0o700); err != nil {
		t.Fatalf("mkdir fakeTmp: %v", err)
	}
	t.Setenv("TMPDIR", fakeTmp)
	staged, err := stageNSSImportCert(nssStageDir, []byte("-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----\n"))
	if err != nil {
		t.Fatalf("stageNSSImportCert: %v", err)
	}
	defer func() { _ = os.Remove(staged) }()
	if filepath.Dir(staged) != "/tmp" {
		t.Fatalf("expected staged CA cert in /tmp (ignoring TMPDIR), got %q", staged)
	}
	fi, err := os.Lstat(staged)
	if err != nil {
		t.Fatalf("lstat staged: %v", err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("expected staged CA cert mode 0644, got %#o", fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != euid32 {
		t.Fatalf("expected staged CA cert owned by uid %d, got %d", euid32, st.Uid)
	}
}
