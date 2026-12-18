package proxy

import (
	"errors"
	"os"
	"os/user"
	"reflect"
	"testing"
)

func TestNSSPolicyPermissionsAndAncestors(t *testing.T) {
	// Standard (non-root-dropped) mode rejects any group/world write bit, allows read-only bits.
	for _, okMode := range []os.FileMode{0o700, 0o755, 0o600, 0o644, 0o500, 0o400} {
		if err := checkNSSEntryPerm("/home/u/.pki/nssdb", okMode, false); err != nil {
			t.Fatalf("expected mode %#o accepted in non-strict mode, got %v", okMode, err)
		}
	}
	for _, badMode := range []os.FileMode{0o720, 0o702, 0o775, 0o777, 0o777 | os.ModeSticky, 0o664, 0o620, 0o602, 0o666} {
		if err := checkNSSEntryPerm("/home/u/.pki/nssdb", badMode, false); err == nil {
			t.Fatalf("expected writable mode %#o rejected", badMode)
		}
	}

	// Strict root-owned mode (euid == 0 && dirUID == 0) rejects any group/world bit.
	for _, okMode := range []os.FileMode{0o700, 0o600, 0o500, 0o400} {
		if err := checkNSSEntryPerm("/root/.pki/nssdb", okMode, true); err != nil {
			t.Fatalf("expected mode %#o accepted in strict mode, got %v", okMode, err)
		}
	}
	for _, badMode := range []os.FileMode{0o755, 0o750, 0o710, 0o644, 0o640, 0o604} {
		if err := checkNSSEntryPerm("/root/.pki/nssdb", badMode, true); err == nil {
			t.Fatalf("expected mode %#o rejected in strict root mode", badMode)
		}
	}

	// Ancestor validation.
	if err := checkNSSAncestorEntry("/tmp", os.ModeDir|os.ModeSticky|0o777, 0, 1000); err != nil {
		t.Fatalf("expected sticky root-owned /tmp accepted, got %v", err)
	}
	if err := checkNSSAncestorEntry("/home/u", os.ModeDir|0o755, 1000, 1000); err != nil {
		t.Fatalf("expected owner-owned ancestor accepted, got %v", err)
	}
	if err := checkNSSAncestorEntry("/tmp/shared", os.ModeDir|0o777, 0, 1000); err == nil {
		t.Fatal("expected non-sticky world-writable ancestor rejected")
	}
	if err := checkNSSAncestorEntry("/tmp/shared-grp", os.ModeDir|0o775, 1000, 1000); err == nil {
		t.Fatal("expected non-sticky group-writable ancestor rejected")
	}
	if err := checkNSSAncestorEntry("/tmp/link", os.ModeSymlink|0o777, 0, 1000); err == nil {
		t.Fatal("expected symlink ancestor rejected")
	}
	if err := checkNSSAncestorEntry("/tmp/file", 0o644, 0, 1000); err == nil {
		t.Fatal("expected non-directory ancestor rejected")
	}
	if err := checkNSSAncestorEntry("/home/other", os.ModeDir|0o755, 1001, 1000); err == nil {
		t.Fatal("expected foreign-owned ancestor rejected")
	}
	if err := checkNSSAncestorEntry("/home/u", os.ModeDir|0o700, 1000, 0); err == nil {
		t.Fatal("expected non-root ancestor for root-owned NSS dir rejected")
	}

	gotAnc := nssAncestors("/home/alice/.pki/nssdb")
	wantAnc := []string{"/home/alice/.pki", "/home/alice", "/home", "/"}
	if !reflect.DeepEqual(gotAnc, wantAnc) {
		t.Fatalf("nssAncestors mismatch: got %v want %v", gotAnc, wantAnc)
	}
}

func TestResolveNSSDropGIDAndStagingConstants(t *testing.T) {
	gid, err := resolveNSSDropGID(1000, func(id string) (*user.User, error) {
		if id != "1000" {
			t.Fatalf("unexpected lookup id %q", id)
		}
		return &user.User{Uid: "1000", Gid: "1001"}, nil
	})
	if err != nil || gid != 1001 {
		t.Fatalf("expected gid=1001, got gid=%d err=%v", gid, err)
	}

	// Lookup error fails closed.
	if _, err := resolveNSSDropGID(1000, func(string) (*user.User, error) {
		return nil, errors.New("no such user")
	}); err == nil {
		t.Fatal("expected lookup error to fail closed")
	}

	// Nil user fails closed.
	if _, err := resolveNSSDropGID(1000, func(string) (*user.User, error) {
		return nil, nil
	}); err == nil {
		t.Fatal("expected nil user to fail closed")
	}

	// Invalid / malformed GIDs and non-root dropping into gid 0 fail closed.
	for _, badGID := range []string{"", "   ", "abc", "-1", "4294967296", "0"} {
		g := badGID
		if _, err := resolveNSSDropGID(1000, func(string) (*user.User, error) {
			return &user.User{Uid: "1000", Gid: g}, nil
		}); err == nil {
			t.Fatalf("expected bad GID %q for uid 1000 to fail closed", badGID)
		}
	}

	if nssStageDir != "/tmp" {
		t.Fatalf("expected explicit /tmp staging dir, got %q", nssStageDir)
	}
	if nssStageFileMode != 0o644 {
		t.Fatalf("expected staging file mode 0644, got %#o", nssStageFileMode)
	}
}
