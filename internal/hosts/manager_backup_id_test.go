package hosts

import "testing"

func TestIsValidBackupIDRejectsNTFSADSAndTraversal(t *testing.T) {
	valid := []string{
		InitialBackupID,
		"hosts.orig-20260101-120000.000-deadbeef.bak",
		"hosts.orig-20261204-235959.999-0123abcd.bak",
		"hosts.orig-20260101-120000.bak",
	}
	for _, id := range valid {
		if !isValidBackupID(id) {
			t.Fatalf("expected valid backup ID %q to be accepted", id)
		}
	}

	invalid := []string{
		"",
		"hosts.initial.bak:ads",
		"hosts.orig-20260101-120000.000-deadbeef.bak:stream",
		"hosts.orig-foo:bar.bak",
		"hosts.orig-..\\evil.bak",
		"hosts.orig-../evil.bak",
		"../hosts.initial.bak",
		"hosts.orig-UPPERCASE.bak",
		"hosts.orig-20260101-120000.000-deadbeef.bak ",
		"hosts.orig-abc.bak",
	}
	for _, id := range invalid {
		if isValidBackupID(id) {
			t.Fatalf("expected invalid/ADS backup ID %q to be rejected", id)
		}
	}
}
