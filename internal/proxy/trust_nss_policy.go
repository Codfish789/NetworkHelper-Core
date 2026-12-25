package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

// nssStageDir is the fixed directory used to stage the public CA certificate before a
// privilege-dropped certutil import. Ambient $TMPDIR is intentionally ignored because it is
// inherited from an untrusted environment and may point at an attacker-controlled directory.
const nssStageDir = "/tmp"

// nssStagePattern is the os.CreateTemp pattern for the staged public CA certificate.
const nssStagePattern = "nh-ca-*.pem"

// nssStageFileMode keeps the staged certificate owned by the privileged process while still
// letting the dropped certutil UID read it. The dropped UID must never own (and therefore never
// be able to rewrite or re-permission) a file that the privileged process later unlinks.
const nssStageFileMode os.FileMode = 0o644

// nssWritableBits are the group/other write bits that let a non-owner tamper with an entry.
const nssWritableBits os.FileMode = 0o022

// nssGroupOtherBits are all group/other permission bits, rejected when certutil executes as root
// against a root-owned NSS database (requiring strict 0700/0600 or tighter permissions).
const nssGroupOtherBits os.FileMode = 0o077

// checkNSSEntryPerm rejects an NSS database directory or database file whose permission bits
// allow group or world writes (and rejects any group/world access when strictPrivate is true).
// Such entries let another local user inspect or inject PKCS#11 modules or trust records.
func checkNSSEntryPerm(path string, mode os.FileMode, strictPrivate bool) error {
	perm := mode.Perm()
	if perm&nssWritableBits != 0 {
		return fmt.Errorf("unsafe permissions %#o on NSS path %s: group/world-writable", perm, path)
	}
	if strictPrivate && perm&nssGroupOtherBits != 0 {
		return fmt.Errorf("unsafe permissions %#o on root-owned NSS path %s: must not be group/world-accessible", perm, path)
	}
	return nil
}

// checkNSSAncestorEntry validates a single ancestor directory of an NSS database directory.
// Ancestors must be real directories (never symlinks), owned by root or by the NSS directory
// owner, and must not be group/world-writable unless the sticky bit prevents foreign renames.
func checkNSSAncestorEntry(path string, mode os.FileMode, ownerUID, dirUID uint32) error {
	if mode&os.ModeSymlink != 0 {
		return fmt.Errorf("unsafe NSS ancestor %s: symlink", path)
	}
	if !mode.IsDir() {
		return fmt.Errorf("unsafe NSS ancestor %s: not a directory", path)
	}
	if mode.Perm()&nssWritableBits != 0 && mode&os.ModeSticky == 0 {
		return fmt.Errorf("unsafe NSS ancestor %s: group/world-writable without sticky bit (%#o)", path, mode.Perm())
	}
	if ownerUID != 0 && ownerUID != dirUID {
		return fmt.Errorf("unsafe NSS ancestor %s: owned by uid %d (expected root or uid %d)", path, ownerUID, dirUID)
	}
	return nil
}

// nssAncestors returns every ancestor directory of a cleaned absolute slash-separated path,
// from the immediate parent up to and including "/".
func nssAncestors(dir string) []string {
	dir = strings.TrimRight(dir, "/")
	var out []string
	for {
		idx := strings.LastIndex(dir, "/")
		if idx <= 0 {
			out = append(out, "/")
			return out
		}
		dir = dir[:idx]
		out = append(out, dir)
	}
}

// parseNSSGID parses a numeric primary group ID, failing closed on any malformed value.
func parseNSSGID(gid string) (uint32, error) {
	gid = strings.TrimSpace(gid)
	if gid == "" {
		return 0, errors.New("empty primary group id")
	}
	v, err := strconv.ParseUint(gid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid primary group id %q: %w", gid, err)
	}
	return uint32(v), nil
}

// resolveNSSDropGID resolves the primary group of the target UID from the account database
// rather than trusting the (possibly attacker-chosen) group of the NSS directory itself.
func resolveNSSDropGID(uid uint32, lookup func(string) (*user.User, error)) (uint32, error) {
	if lookup == nil {
		lookup = user.LookupId
	}
	u, err := lookup(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return 0, fmt.Errorf("lookup NSS owner uid %d: %w", uid, err)
	}
	if u == nil {
		return 0, fmt.Errorf("lookup NSS owner uid %d: no such user", uid)
	}
	gid, err := parseNSSGID(u.Gid)
	if err != nil {
		return 0, fmt.Errorf("resolve primary group of NSS owner uid %d: %w", uid, err)
	}
	if uid != 0 && gid == 0 {
		return 0, fmt.Errorf("refusing to drop privileges for NSS owner uid %d into root group", uid)
	}
	return gid, nil
}

// BuildFirefoxPolicy builds a ready-to-use Firefox Enterprise policies.json payload
// enabling OS Enterprise Roots and explicitly installing the local NetworkHelper Root CA PEM.
func BuildFirefoxPolicy(certPath string) v1.FirefoxPolicyResponse {
	certPath = strings.TrimSpace(certPath)
	type certPolicy struct {
		ImportEnterpriseRoots bool     `json:"ImportEnterpriseRoots"`
		Install               []string `json:"Install,omitempty"`
	}
	type policyRoot struct {
		Policies struct {
			Certificates certPolicy `json:"Certificates"`
		} `json:"policies"`
	}
	var doc policyRoot
	doc.Policies.Certificates.ImportEnterpriseRoots = true
	if certPath != "" {
		doc.Policies.Certificates.Install = []string{certPath}
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	return v1.FirefoxPolicyResponse{
		PolicyJSON: string(raw) + "\n",
		Paths: map[string]string{
			"windows": `C:\Program Files\Mozilla Firefox\distribution\policies.json`,
			"darwin":  "/Applications/Firefox.app/Contents/Resources/distribution/policies.json",
			"linux":   "/etc/firefox/policies/policies.json",
		},
		CertPath: certPath,
	}
}
