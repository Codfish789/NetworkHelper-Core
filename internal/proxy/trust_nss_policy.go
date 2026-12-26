package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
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

const maxFirefoxPolicyBytes = 1 << 20 // 1 MiB cap for policies.json

// defaultFirefoxPolicyPathFn resolves the target policies.json path (overridable in unit tests).
var defaultFirefoxPolicyPathFn = DefaultFirefoxPolicyPath

// DefaultFirefoxPolicyPath returns the canonical OS path for Firefox Enterprise policies.json.
func DefaultFirefoxPolicyPath() string {
	switch runtime.GOOS {
	case "windows":
		pf := strings.TrimSpace(os.Getenv("ProgramFiles"))
		if pf == "" {
			pf = `C:\Program Files`
		}
		pf86 := strings.TrimSpace(os.Getenv("ProgramFiles(x86)"))
		if pf86 == "" {
			pf86 = `C:\Program Files (x86)`
		}
		cand64 := filepath.Join(pf, "Mozilla Firefox")
		if info, err := os.Stat(cand64); err == nil && info.IsDir() {
			return filepath.Join(cand64, "distribution", "policies.json")
		}
		cand86 := filepath.Join(pf86, "Mozilla Firefox")
		if info, err := os.Stat(cand86); err == nil && info.IsDir() {
			return filepath.Join(cand86, "distribution", "policies.json")
		}
		return filepath.Join(cand64, "distribution", "policies.json")
	case "darwin":
		return "/Applications/Firefox.app/Contents/Resources/distribution/policies.json"
	default:
		return "/etc/firefox/policies/policies.json"
	}
}

func samePolicyCertPath(a, b string) bool {
	ca := filepath.Clean(strings.TrimSpace(a))
	cb := filepath.Clean(strings.TrimSpace(b))
	if ca == "" || cb == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// validateFirefoxPolicyPath verifies that neither policyPath nor any of its existing ancestor
// directories (skipping standard macOS top-level OS symlinks /var, /tmp, /etc) are symlinks or
// Windows reparse points.
func validateFirefoxPolicyPath(policyPath string) error {
	policyPath = strings.TrimSpace(policyPath)
	if policyPath == "" {
		return fmt.Errorf("%w: empty Firefox policy path", atomic.ErrUnsafeTarget)
	}
	if !filepath.IsAbs(policyPath) {
		return fmt.Errorf("%w: Firefox policy path %q must be absolute", atomic.ErrUnsafeTarget, policyPath)
	}
	cleaned := filepath.Clean(policyPath)

	// Walk every existing ancestor from immediate parent up to root, rejecting symlinks/reparse points.
	for cur := filepath.Dir(cleaned); ; {
		if runtime.GOOS == "darwin" && (cur == "/var" || cur == "/tmp" || cur == "/etc") {
			// Standard macOS system root symlinks -> /private/...
		} else {
			if isLink, err := isSymlinkOrReparsePoint(cur); err != nil {
				return fmt.Errorf("inspect parent directory %s: %w", cur, err)
			} else if isLink {
				return fmt.Errorf("%w: Firefox policy parent directory %s is a symlink or reparse point", atomic.ErrUnsafeTarget, cur)
			}
			if info, err := os.Lstat(cur); err == nil && !info.IsDir() {
				return fmt.Errorf("%w: Firefox policy parent %s is not a directory", atomic.ErrUnsafeTarget, cur)
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	if isLink, err := isSymlinkOrReparsePoint(cleaned); err != nil {
		return fmt.Errorf("inspect Firefox policy path %s: %w", cleaned, err)
	} else if isLink {
		return fmt.Errorf("%w: Firefox policy file %s is a symlink or reparse point", atomic.ErrUnsafeTarget, cleaned)
	}
	if err := atomic.VerifySafeRegularOrAbsent(cleaned); err != nil {
		return err
	}
	return nil
}

// InspectFirefoxPolicy performs a strictly read-only check of whether certPath is installed in
// the default OS Firefox Enterprise policies.json file.
func InspectFirefoxPolicy(certPath string) (installed bool, policyPath string) {
	return InspectFirefoxPolicyAt(defaultFirefoxPolicyPathFn(), certPath)
}

// InspectFirefoxPolicyAt performs a strictly read-only check of whether certPath is installed in
// the specified policies.json path (returning installed=false if absent, symlinked, or missing entry).
func InspectFirefoxPolicyAt(policyPath, certPath string) (installed bool, resolvedPath string) {
	policyPath = strings.TrimSpace(policyPath)
	certPath = strings.TrimSpace(certPath)
	if policyPath == "" || certPath == "" {
		return false, ""
	}
	if err := validateFirefoxPolicyPath(policyPath); err != nil {
		return false, ""
	}
	raw, err := atomic.ReadBoundedRegularFile(policyPath, maxFirefoxPolicyBytes)
	if err != nil {
		return false, ""
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, ""
	}
	policies, ok := doc["policies"].(map[string]any)
	if !ok {
		return false, ""
	}
	certs, ok := policies["Certificates"].(map[string]any)
	if !ok {
		return false, ""
	}
	imp, _ := certs["ImportEnterpriseRoots"].(bool)
	if !imp {
		return false, ""
	}
	installList, ok := certs["Install"].([]any)
	if !ok {
		return false, ""
	}
	for _, entry := range installList {
		if s, ok := entry.(string); ok && samePolicyCertPath(s, certPath) {
			return true, policyPath
		}
	}
	return false, ""
}

// ApplyFirefoxPolicy merges NetworkHelper's Root CA certificate into the OS default Firefox
// Enterprise policies.json while preserving all existing unrelated enterprise policies.
func ApplyFirefoxPolicy(certPath string) (v1.FirefoxPolicyApplyResponse, error) {
	return ApplyFirefoxPolicyAt(defaultFirefoxPolicyPathFn(), certPath)
}

// ApplyFirefoxPolicyAt merges certPath into policies.json at policyPath atomically (0644),
// rejecting symlinks/reparse points and preserving all unrelated policies intact.
func ApplyFirefoxPolicyAt(policyPath, certPath string) (v1.FirefoxPolicyApplyResponse, error) {
	policyPath = strings.TrimSpace(policyPath)
	certPath = strings.TrimSpace(certPath)
	if certPath == "" {
		return v1.FirefoxPolicyApplyResponse{Path: policyPath}, fmt.Errorf("CA certificate path is empty")
	}
	if err := validateFirefoxPolicyPath(policyPath); err != nil {
		return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, err
	}

	doc := make(map[string]any)
	if raw, err := atomic.ReadBoundedRegularFile(policyPath, maxFirefoxPolicyBytes); err == nil {
		if len(strings.TrimSpace(string(raw))) > 0 {
			if uerr := json.Unmarshal(raw, &doc); uerr != nil {
				return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("parse existing Firefox policies.json %s: %w", policyPath, uerr)
			}
			if doc == nil {
				doc = make(map[string]any)
			}
		}
	} else if !os.IsNotExist(err) {
		return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("read existing Firefox policies.json %s: %w", policyPath, err)
	}

	var policies map[string]any
	if existing, ok := doc["policies"]; ok && existing != nil {
		m, ok := existing.(map[string]any)
		if !ok {
			return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("existing Firefox policies.json has non-object \"policies\" field")
		}
		policies = m
	} else {
		policies = make(map[string]any)
		doc["policies"] = policies
	}

	var certs map[string]any
	if existing, ok := policies["Certificates"]; ok && existing != nil {
		m, ok := existing.(map[string]any)
		if !ok {
			return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("existing Firefox policies.json has non-object \"policies.Certificates\" field")
		}
		certs = m
	} else {
		certs = make(map[string]any)
		policies["Certificates"] = certs
	}

	certs["ImportEnterpriseRoots"] = true

	var installList []any
	alreadyPresent := false
	if rawInstall, ok := certs["Install"]; ok && rawInstall != nil {
		arr, ok := rawInstall.([]any)
		if !ok {
			return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("existing Firefox policies.json has non-array \"policies.Certificates.Install\" field")
		}
		for _, item := range arr {
			if s, ok := item.(string); ok {
				if samePolicyCertPath(s, certPath) {
					if !alreadyPresent {
						installList = append(installList, certPath)
						alreadyPresent = true
					}
					continue
				}
			}
			installList = append(installList, item)
		}
	}
	if !alreadyPresent {
		installList = append(installList, certPath)
	}
	certs["Install"] = installList

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("encode Firefox policies.json: %w", err)
	}
	encoded = append(encoded, '\n')

	if err := atomic.WriteFile(policyPath, encoded, 0o644); err != nil {
		return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("write Firefox policies.json %s: %w", policyPath, err)
	}
	return v1.FirefoxPolicyApplyResponse{
		Applied:         true,
		Removed:         false,
		Installed:       true,
		Path:            policyPath,
		CertPath:        certPath,
		Message:         fmt.Sprintf("Firefox enterprise policy applied at %s (restart Firefox to take effect)", policyPath),
		RestartRequired: true,
	}, nil
}

// RemoveFirefoxPolicy removes NetworkHelper's Root CA certificate entry from the OS default
// Firefox Enterprise policies.json while preserving all unrelated policies intact.
func RemoveFirefoxPolicy(certPath string) (v1.FirefoxPolicyApplyResponse, error) {
	return RemoveFirefoxPolicyAt(defaultFirefoxPolicyPathFn(), certPath)
}

// RemoveFirefoxPolicyAt removes certPath from policies.json at policyPath atomically,
// deleting ImportEnterpriseRoots only when Install becomes empty and no other cert entries remain,
// and removing policies.json only when no other policies remain.
func RemoveFirefoxPolicyAt(policyPath, certPath string) (v1.FirefoxPolicyApplyResponse, error) {
	policyPath = strings.TrimSpace(policyPath)
	certPath = strings.TrimSpace(certPath)
	if certPath == "" {
		return v1.FirefoxPolicyApplyResponse{Path: policyPath}, fmt.Errorf("CA certificate path is empty")
	}
	if err := validateFirefoxPolicyPath(policyPath); err != nil {
		return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, err
	}

	raw, err := atomic.ReadBoundedRegularFile(policyPath, maxFirefoxPolicyBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return v1.FirefoxPolicyApplyResponse{
				Applied:         false,
				Removed:         false,
				Installed:       false,
				Path:            policyPath,
				CertPath:        certPath,
				Message:         "Firefox enterprise policy file not found",
				RestartRequired: false,
			}, nil
		}
		return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("read Firefox policies.json %s: %w", policyPath, err)
	}

	var doc map[string]any
	if uerr := json.Unmarshal(raw, &doc); uerr != nil {
		return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("parse Firefox policies.json %s: %w", policyPath, uerr)
	}
	if doc == nil {
		return v1.FirefoxPolicyApplyResponse{
			Removed:   false,
			Installed: false,
			Path:      policyPath,
			CertPath:  certPath,
			Message:   "Firefox enterprise policy was empty",
		}, nil
	}

	policies, ok := doc["policies"].(map[string]any)
	if !ok {
		return v1.FirefoxPolicyApplyResponse{
			Removed:   false,
			Installed: false,
			Path:      policyPath,
			CertPath:  certPath,
			Message:   "NetworkHelper CA entry not present in Firefox policies.json",
		}, nil
	}
	certs, ok := policies["Certificates"].(map[string]any)
	if !ok {
		return v1.FirefoxPolicyApplyResponse{
			Removed:   false,
			Installed: false,
			Path:      policyPath,
			CertPath:  certPath,
			Message:   "NetworkHelper CA entry not present in Firefox policies.json",
		}, nil
	}

	removedAny := false
	if rawInstall, hasInstall := certs["Install"]; hasInstall {
		if arr, ok := rawInstall.([]any); ok {
			kept := make([]any, 0, len(arr))
			for _, item := range arr {
				if s, ok := item.(string); ok && samePolicyCertPath(s, certPath) {
					removedAny = true
					continue
				}
				kept = append(kept, item)
			}
			if len(kept) == 0 {
				delete(certs, "Install")
			} else {
				certs["Install"] = kept
			}
		}
	}

	if !removedAny {
		return v1.FirefoxPolicyApplyResponse{
			Removed:   false,
			Installed: false,
			Path:      policyPath,
			CertPath:  certPath,
			Message:   "NetworkHelper CA entry not present in Firefox policies.json",
		}, nil
	}

	// Remove ImportEnterpriseRoots only if Install is now empty AND no other Certificates entries remain.
	_, hasInstallLeft := certs["Install"]
	hasOtherCertKeys := false
	for k := range certs {
		if k != "ImportEnterpriseRoots" && k != "Install" {
			hasOtherCertKeys = true
			break
		}
	}
	if !hasInstallLeft && !hasOtherCertKeys {
		delete(certs, "ImportEnterpriseRoots")
	}
	if len(certs) == 0 {
		delete(policies, "Certificates")
	}
	if len(policies) == 0 {
		delete(doc, "policies")
	}

	if len(doc) == 0 {
		if rerr := os.Remove(policyPath); rerr != nil && !os.IsNotExist(rerr) {
			return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("remove empty Firefox policies.json %s: %w", policyPath, rerr)
		}
		return v1.FirefoxPolicyApplyResponse{
			Applied:         false,
			Removed:         true,
			Installed:       false,
			Path:            policyPath,
			CertPath:        certPath,
			Message:         fmt.Sprintf("Removed empty Firefox enterprise policy file %s (restart Firefox to take effect)", policyPath),
			RestartRequired: true,
		}, nil
	}

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("encode Firefox policies.json: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := atomic.WriteFile(policyPath, encoded, 0o644); err != nil {
		return v1.FirefoxPolicyApplyResponse{Path: policyPath, CertPath: certPath}, fmt.Errorf("write updated Firefox policies.json %s: %w", policyPath, err)
	}
	return v1.FirefoxPolicyApplyResponse{
		Applied:         false,
		Removed:         true,
		Installed:       false,
		Path:            policyPath,
		CertPath:        certPath,
		Message:         fmt.Sprintf("Removed NetworkHelper CA from Firefox enterprise policy %s while preserving existing policies (restart Firefox to take effect)", policyPath),
		RestartRequired: true,
	}, nil
}
