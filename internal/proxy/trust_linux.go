//go:build linux

package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const nssNickname = "NetworkHelper-Local-Root-CA"

var nssDBFileNames = []string{
	"cert9.db",
	"key4.db",
	"pkcs11.txt",
	"secmod.db",
	"cert8.db",
	"key3.db",
}

func linuxAnchorPath() (anchorPath, updateBin, updateName string) {
	if p, err := platform.ResolveSystemBinary("update-ca-certificates"); err == nil {
		// openSUSE / SLES store trust anchors in /etc/pki/trust/anchors/ with update-ca-certificates.
		if info, err := os.Stat("/etc/pki/trust/anchors"); err == nil && info.IsDir() {
			return "/etc/pki/trust/anchors/networkhelper-ca.pem", p, "update-ca-certificates"
		}
		return "/usr/local/share/ca-certificates/networkhelper-ca.crt", p, "update-ca-certificates"
	}
	if p, err := platform.ResolveSystemBinary("update-ca-trust"); err == nil {
		// Arch Linux uses /etc/ca-certificates/trust-source/anchors/; RHEL/Fedora use /etc/pki/ca-trust/source/anchors/.
		if info, err := os.Stat("/etc/ca-certificates/trust-source/anchors"); err == nil && info.IsDir() {
			return "/etc/ca-certificates/trust-source/anchors/networkhelper-ca.crt", p, "update-ca-trust"
		}
		return "/etc/pki/ca-trust/source/anchors/networkhelper-ca.pem", p, "update-ca-trust"
	}
	return "/usr/local/share/ca-certificates/networkhelper-ca.crt", "", ""
}

func platformInspectSystemTrust(_ context.Context, pair *CAPair) (trusted bool, untrusted bool, detail string) {
	anchor, _, _ := linuxAnchorPath()
	return inspectLinuxAnchorAndBundle(anchor, linuxCABundlePaths, pair)
}

func platformInstallSystemTrust(ctx context.Context, pair *CAPair) error {
	anchor, updateBin, updateName := linuxAnchorPath()
	if updateBin == "" {
		return fmt.Errorf("neither update-ca-certificates nor update-ca-trust found")
	}
	if err := atomic.WriteFile(anchor, pair.CertPEM, 0o644); err != nil {
		return fmt.Errorf("write anchor %s: %w", anchor, err)
	}
	var args []string
	if updateName == "update-ca-trust" {
		args = []string{"extract"}
	}
	out, err := platform.RunCommand(ctx, updateBin, args...)
	if err != nil {
		_ = os.Remove(anchor)
		return fmt.Errorf("%s failed: %w (%s)", updateName, err, strings.TrimSpace(out))
	}
	return nil
}

func platformRemoveSystemTrust(ctx context.Context, pair *CAPair) error {
	anchor, updateBin, updateName := linuxAnchorPath()
	if err := os.Remove(anchor); err != nil {
		if os.IsNotExist(err) {
			// Even when the anchor file is already missing, rebuild the OS bundle if the CA
			// certificate is still orphaned inside the compiled system trust bundle.
			if pair == nil || pair.Cert == nil {
				return nil
			}
			if verified, _ := certTrustedInBundle(pair.Cert, linuxCABundlePaths); !verified {
				return nil
			}
		} else {
			return fmt.Errorf("remove anchor %s: %w", anchor, err)
		}
	}
	if updateBin == "" {
		return nil
	}
	var args []string
	if updateName == "update-ca-trust" {
		args = []string{"extract"}
	} else {
		args = []string{"--fresh"}
	}
	out, err := platform.RunCommand(ctx, updateBin, args...)
	if err != nil {
		return fmt.Errorf("%s failed: %w (%s)", updateName, err, strings.TrimSpace(out))
	}
	return nil
}

func isSafeExistingDir(dir string) bool {
	if !filepath.IsAbs(dir) || strings.Contains(dir, "..") {
		return false
	}
	cleaned := filepath.Clean(dir)
	parts := strings.Split(strings.TrimPrefix(cleaned, "/"), "/")
	cur := "/"
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return false
		}
	}
	info, err := os.Lstat(cleaned)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir()
}

type nssTarget struct {
	dir         string
	expectedUID *uint32
	ownerHome   string
}

func lookupNSSUser(uName string) (*user.User, uint32, bool) {
	if uName == "" || strings.ContainsAny(uName, "/\\ \t\r\n\x00") || strings.Contains(uName, "..") {
		return nil, 0, false
	}
	u, err := user.Lookup(uName)
	if err != nil || u == nil || !isSafeExistingDir(u.HomeDir) {
		return nil, 0, false
	}
	uid64, perr := strconv.ParseUint(u.Uid, 10, 32)
	if perr != nil {
		return nil, 0, false
	}
	return u, uint32(uid64), true
}

func resolveNSSTargetForEUID(cfg v1.ProxyConfig, euid int) nssTarget {
	uName := strings.TrimSpace(cfg.NSSUser)
	var expectedUID *uint32
	var userHome string
	if uName != "" {
		u, uid, ok := lookupNSSUser(uName)
		if !ok {
			return nssTarget{}
		}
		expectedUID = &uid
		userHome = u.HomeDir
	}

	if base := strings.TrimSpace(cfg.NSSDataHome); base != "" {
		if !isSafeExistingDir(base) {
			return nssTarget{}
		}
		ownerHome := userHome
		if ownerHome == "" {
			ownerHome = base
		}
		for _, cand := range []string{
			filepath.Join(base, ".pki", "nssdb"),
			filepath.Join(base, "pki", "nssdb"),
		} {
			if isSafeExistingDir(cand) {
				return nssTarget{dir: cand, expectedUID: expectedUID, ownerHome: ownerHome}
			}
		}
		return nssTarget{}
	}

	if uName != "" {
		for _, cand := range []string{
			filepath.Join(userHome, ".pki", "nssdb"),
			filepath.Join(userHome, ".local", "share", "pki", "nssdb"),
		} {
			if isSafeExistingDir(cand) {
				return nssTarget{dir: cand, expectedUID: expectedUID, ownerHome: userHome}
			}
		}
		return nssTarget{}
	}

	// Never fall back to ambient $HOME / $XDG_DATA_HOME when running as root (service or sudo mode)
	// unless proxy.nssUser or proxy.nssDataHome was explicitly configured.
	if euid == 0 {
		return nssTarget{}
	}

	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nssTarget{}
	}
	homeNSS := filepath.Join(home, ".pki", "nssdb")
	if isSafeExistingDir(homeNSS) {
		return nssTarget{dir: homeNSS, ownerHome: home}
	}
	xdg := os.Getenv("XDG_DATA_HOME")
	if xdg == "" {
		xdg = filepath.Join(home, ".local", "share")
	}
	cand := filepath.Join(xdg, "pki", "nssdb")
	if isSafeExistingDir(cand) {
		return nssTarget{dir: cand, ownerHome: home}
	}
	return nssTarget{}
}

func resolveNSSDir(cfg v1.ProxyConfig) string {
	return resolveNSSTargetForEUID(cfg, os.Geteuid()).dir
}

func validateNSSDirAndOwner(nssDir string, expectedUID *uint32, euid int) (dirUID, dirGID uint32, err error) {
	if !isSafeExistingDir(nssDir) || filepath.Clean(nssDir) == "/" {
		return 0, 0, fmt.Errorf("unsafe NSS directory %s", nssDir)
	}
	info, err := os.Lstat(nssDir)
	if err != nil {
		return 0, 0, fmt.Errorf("stat NSS directory %s: %w", nssDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return 0, 0, fmt.Errorf("NSS path %s is not a safe directory", nssDir)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("inspect NSS directory owner %s: unsupported stat metadata", nssDir)
	}
	dirUID = st.Uid
	if expectedUID != nil && dirUID != *expectedUID {
		return 0, 0, fmt.Errorf("NSS directory %s owned by uid %d (expected uid %d)", nssDir, dirUID, *expectedUID)
	}
	if euid != 0 && dirUID != uint32(euid) {
		return 0, 0, fmt.Errorf("NSS directory %s owned by uid %d (expected current euid %d)", nssDir, dirUID, euid)
	}
	strictRoot := euid == 0 && dirUID == 0
	if perr := checkNSSEntryPerm(nssDir, info.Mode(), strictRoot); perr != nil {
		return 0, 0, perr
	}
	if aerr := validateNSSAncestors(nssDir, dirUID); aerr != nil {
		return 0, 0, aerr
	}
	for _, name := range nssDBFileNames {
		p := filepath.Join(nssDir, name)
		fi, lerr := os.Lstat(p)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				continue
			}
			return 0, 0, fmt.Errorf("stat NSS database file %s: %w", p, lerr)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return 0, 0, fmt.Errorf("unsafe NSS database file %s: symlink or non-regular file", p)
		}
		fst, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, 0, fmt.Errorf("inspect NSS database file owner %s: unsupported stat metadata", p)
		}
		if fst.Uid != dirUID && fst.Uid != 0 {
			return 0, 0, fmt.Errorf("unsafe owner uid %d on NSS database file %s (expected %d)", fst.Uid, p, dirUID)
		}
		if fst.Nlink > 1 {
			return 0, 0, fmt.Errorf("unsafe NSS database file %s: multiple hard links", p)
		}
		if perr := checkNSSEntryPerm(p, fi.Mode(), strictRoot); perr != nil {
			return 0, 0, perr
		}
	}
	if euid == 0 && dirUID != 0 {
		// Drop into the owner's primary group from the account database; never inherit the
		// group of the NSS directory, which the directory owner can chgrp to any of its groups.
		gid, gerr := resolveNSSDropGID(dirUID, lookupNSSUserByID)
		if gerr != nil {
			return 0, 0, gerr
		}
		return dirUID, gid, nil
	}
	return dirUID, uint32(os.Getegid()), nil
}

// lookupNSSUserByID is the account database lookup used to resolve the privilege-drop group.
var lookupNSSUserByID = user.LookupId

// validateNSSAncestors walks every ancestor of nssDir up to "/" and rejects symlinked,
// foreign-owned, or non-sticky group/world-writable directories that would allow another
// local user to swap the NSS database out from under the privileged process.
func validateNSSAncestors(nssDir string, dirUID uint32) error {
	for _, anc := range nssAncestors(filepath.Clean(nssDir)) {
		fi, err := os.Lstat(anc)
		if err != nil {
			return fmt.Errorf("stat NSS ancestor %s: %w", anc, err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("inspect NSS ancestor %s: unsupported stat metadata", anc)
		}
		if cerr := checkNSSAncestorEntry(anc, fi.Mode(), st.Uid, dirUID); cerr != nil {
			return cerr
		}
	}
	return nil
}

// stageNSSImportCert writes the public CA certificate PEM to a fresh root-owned 0644 file inside
// the fixed sticky staging directory so a privilege-dropped certutil can read but never modify it.
func stageNSSImportCert(stageDir string, certPEM []byte) (string, error) {
	fi, err := os.Lstat(stageDir)
	if err != nil {
		return "", fmt.Errorf("stat NSS staging directory %s: %w", stageDir, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("inspect NSS staging directory %s: unsupported stat metadata", stageDir)
	}
	if cerr := checkNSSAncestorEntry(stageDir, fi.Mode(), st.Uid, uint32(os.Geteuid())); cerr != nil {
		return "", cerr
	}
	tmp, err := os.CreateTemp(stageDir, nssStagePattern)
	if err != nil {
		return "", fmt.Errorf("create temp CA cert for NSS import: %w", err)
	}
	tmpPath := tmp.Name()
	fail := func(e error) (string, error) {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", e
	}
	if _, werr := tmp.Write(certPEM); werr != nil {
		return fail(fmt.Errorf("write temp CA cert for NSS import: %w", werr))
	}
	if cerr := tmp.Chmod(nssStageFileMode); cerr != nil {
		return fail(fmt.Errorf("chmod temp CA cert for NSS import: %w", cerr))
	}
	if serr := tmp.Sync(); serr != nil {
		return fail(fmt.Errorf("sync temp CA cert for NSS import: %w", serr))
	}
	if cerr := tmp.Close(); cerr != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close temp CA cert for NSS import: %w", cerr)
	}
	return tmpPath, nil
}

func resolveOwnerHome(dirUID uint32, hint string) string {
	if hint != "" && isSafeExistingDir(hint) {
		return hint
	}
	if u, err := user.LookupId(strconv.FormatUint(uint64(dirUID), 10)); err == nil && u != nil && isSafeExistingDir(u.HomeDir) {
		return u.HomeDir
	}
	return "/"
}

// runCertutilForNSSDir validates the NSS database directory and inner DB files, dropping root
// privileges to the directory's owning UID/GID with a sanitized environment before invoking
// certutil so untrusted user-writable PKCS#11 modules (pkcs11.txt) can never execute as root.
func runCertutilForNSSDir(ctx context.Context, certutilBin string, target nssTarget, args ...string) (string, error) {
	euid := os.Geteuid()
	dirUID, dirGID, err := validateNSSDirAndOwner(target.dir, target.expectedUID, euid)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, certutilBin, args...)
	cmd.Dir = "/"
	cmd.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + resolveOwnerHome(dirUID, target.ownerHome),
		"LANG=C",
		"LC_ALL=C",
	}
	if euid == 0 && dirUID != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid: dirUID,
				Gid: dirGID,
			},
		}
	}
	out, runErr := cmd.CombinedOutput()
	return string(out), runErr
}

func platformInspectNSSTrust(ctx context.Context, pair *CAPair, cfg v1.ProxyConfig) (bool, string) {
	certutilBin, err := platform.ResolveSystemBinary("certutil")
	if err != nil {
		return false, "certutil (libnss3-tools) not installed"
	}
	target := resolveNSSTargetForEUID(cfg, os.Geteuid())
	if target.dir == "" {
		return false, "no existing Chromium NSS database found"
	}
	if _, _, verr := validateNSSDirAndOwner(target.dir, target.expectedUID, os.Geteuid()); verr != nil {
		return false, fmt.Sprintf("unsafe NSS db %s: %v", target.dir, verr)
	}
	out, err := runCertutilForNSSDir(ctx, certutilBin, target, "-d", "sql:"+target.dir, "-L", "-n", nssNickname, "-a")
	if err != nil {
		return false, fmt.Sprintf("not installed in NSS db %s", target.dir)
	}
	block, _ := pem.Decode([]byte(out))
	if block == nil {
		return false, fmt.Sprintf("not verified in NSS db %s", target.dir)
	}
	sum := sha256.Sum256(block.Bytes)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), pair.Fingerprint) {
		return false, fmt.Sprintf("NSS db %s contains a different certificate under %s", target.dir, nssNickname)
	}
	listOut, lerr := runCertutilForNSSDir(ctx, certutilBin, target, "-d", "sql:"+target.dir, "-L")
	if lerr != nil || !nssHasSSLTrustAttr(listOut, nssNickname) {
		return false, fmt.Sprintf("certificate in NSS db %s lacks SSL CA trust attribute (C,,)", target.dir)
	}
	return true, fmt.Sprintf("verified in NSS db %s", target.dir)
}

func platformInstallNSSTrust(ctx context.Context, pair *CAPair, cfg v1.ProxyConfig) error {
	certutilBin, err := platform.ResolveSystemBinary("certutil")
	if err != nil {
		return nil
	}
	euid := os.Geteuid()
	target := resolveNSSTargetForEUID(cfg, euid)
	if target.dir == "" {
		return nil
	}
	dirUID, _, verr := validateNSSDirAndOwner(target.dir, target.expectedUID, euid)
	if verr != nil {
		return verr
	}
	certInputPath := pair.CertPath
	if euid == 0 && dirUID != 0 {
		// caDir may be 0700 root-only; stage only the public CA certificate PEM in a root-owned
		// world-readable temporary file so the unprivileged certutil can read but never alter it.
		tmpPath, serr := stageNSSImportCert(nssStageDir, pair.CertPEM)
		if serr != nil {
			return serr
		}
		defer func() { _ = os.Remove(tmpPath) }()
		certInputPath = tmpPath
	}
	// Remove any pre-existing certificate under nssNickname so repeated installs do not leave duplicates.
	_, _ = runCertutilForNSSDir(ctx, certutilBin, target, "-d", "sql:"+target.dir, "-D", "-n", nssNickname)
	out, rerr := runCertutilForNSSDir(ctx, certutilBin, target, "-d", "sql:"+target.dir, "-A", "-t", "C,,", "-n", nssNickname, "-i", certInputPath)
	if rerr != nil {
		return fmt.Errorf("certutil install failed: %w (%s)", rerr, strings.TrimSpace(out))
	}
	return nil
}

func platformRemoveNSSTrust(ctx context.Context, _ *CAPair, cfg v1.ProxyConfig) error {
	certutilBin, err := platform.ResolveSystemBinary("certutil")
	if err != nil {
		return nil
	}
	euid := os.Geteuid()
	target := resolveNSSTargetForEUID(cfg, euid)
	if target.dir == "" {
		return nil
	}
	if _, _, verr := validateNSSDirAndOwner(target.dir, target.expectedUID, euid); verr != nil {
		return verr
	}
	// If the nickname is absent from NSS db, removal is a no-op rather than a failure.
	if _, lerr := runCertutilForNSSDir(ctx, certutilBin, target, "-d", "sql:"+target.dir, "-L", "-n", nssNickname); lerr != nil {
		return nil
	}
	out, rerr := runCertutilForNSSDir(ctx, certutilBin, target, "-d", "sql:"+target.dir, "-D", "-n", nssNickname)
	if rerr != nil {
		return fmt.Errorf("certutil remove failed: %w (%s)", rerr, strings.TrimSpace(out))
	}
	return nil
}
