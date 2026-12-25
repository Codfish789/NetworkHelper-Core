//go:build windows

package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Codfish789/NetworkHelper-Core/internal/platform"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
	"golang.org/x/sys/windows"
)

const (
	certStoreProvSystemW        = 10
	certSystemStoreCurrentUser  = 0x00010000
	certSystemStoreLocalMachine = 0x00020000
	certStoreReadOnlyFlag       = 0x00008000
	certStoreOpenExistingFlag   = 0x00004000
	certStoreAddReplaceExisting = 3
	certEncodingX509AndPKCS7    = windows.X509_ASN_ENCODING | windows.PKCS_7_ASN_ENCODING
	cryptErrNotFound            = 0x80092004
)

var (
	crypt32DLL                    = windows.NewLazySystemDLL("crypt32.dll")
	procCertAddEncodedCertToStore = crypt32DLL.NewProc("CertAddEncodedCertificateToStore")
	procCertDeleteCertFromStore   = crypt32DLL.NewProc("CertDeleteCertificateFromStore")
	procCertDuplicateCertContext  = crypt32DLL.NewProc("CertDuplicateCertificateContext")
	procCertFreeCertContext       = crypt32DLL.NewProc("CertFreeCertificateContext")
)

func openWinCertStore(storeName string, flags uint32) (windows.Handle, error) {
	namePtr, err := windows.UTF16PtrFromString(storeName)
	if err != nil {
		return 0, err
	}
	store, err := windows.CertOpenStore(
		certStoreProvSystemW,
		0,
		0,
		flags,
		uintptr(unsafe.Pointer(namePtr)),
	)
	runtime.KeepAlive(namePtr)
	return store, err
}

func certContextSHA256(cc *windows.CertContext) string {
	if cc == nil || cc.EncodedCert == nil || cc.Length == 0 {
		return ""
	}
	der := unsafe.Slice(cc.EncodedCert, cc.Length)
	sum := sha256.Sum256(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func storeHasCert(storeName string, locationFlag uint32, targetFP string) (bool, error) {
	store, err := openWinCertStore(storeName, locationFlag|certStoreReadOnlyFlag|certStoreOpenExistingFlag)
	if err != nil {
		return false, err
	}
	defer func() { _ = windows.CertCloseStore(store, 0) }()

	var prev *windows.CertContext
	for {
		cur, err := windows.CertEnumCertificatesInStore(store, prev)
		if err != nil {
			if errno, ok := err.(windows.Errno); ok && uint32(errno) == cryptErrNotFound {
				return false, nil
			}
			return false, err
		}
		if cur == nil {
			return false, nil
		}
		if certContextSHA256(cur) == targetFP {
			_ = windows.CertFreeCertificateContext(cur)
			return true, nil
		}
		prev = cur
	}
}

func platformInspectSystemTrust(_ context.Context, pair *CAPair) (trusted bool, untrusted bool, detail string) {
	fp := strings.ToUpper(pair.Fingerprint)
	disLM, _ := storeHasCert("Disallowed", certSystemStoreLocalMachine, fp)
	disCU, _ := storeHasCert("Disallowed", certSystemStoreCurrentUser, fp)
	if disLM || disCU {
		return false, true, "Certificate is listed in Windows Disallowed (Untrusted) store"
	}
	rootLM, _ := storeHasCert("Root", certSystemStoreLocalMachine, fp)
	rootCU, _ := storeHasCert("Root", certSystemStoreCurrentUser, fp)
	if rootLM {
		return true, false, "Trusted in Windows LocalMachine Root Certificate Store"
	}
	if rootCU {
		return true, false, "Trusted in Windows CurrentUser Root Certificate Store"
	}
	return false, false, "Not installed in Windows Root Certificate Store"
}

func isWindowsAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, syscall.EACCES) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "access is denied") || strings.Contains(low, "access denied")
}

func installCurrentUserRootWithCertutil(ctx context.Context, certPath string) error {
	if strings.TrimSpace(certPath) == "" {
		return fmt.Errorf("CA certificate path is empty")
	}
	certutilBin, err := platform.ResolveSystemBinary("certutil.exe")
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, runErr := platform.RunCommand(runCtx, certutilBin, "-user", "-addstore", "Root", certPath)
	if runErr != nil {
		detail := strings.TrimSpace(out)
		if detail != "" {
			return fmt.Errorf("certutil -user -addstore Root failed (%v): %s", runErr, detail)
		}
		return fmt.Errorf("certutil -user -addstore Root failed: %w", runErr)
	}
	return nil
}

func platformInstallSystemTrust(ctx context.Context, pair *CAPair) error {
	if pair == nil || pair.Cert == nil || len(pair.Cert.Raw) == 0 {
		return fmt.Errorf("CA certificate is empty")
	}
	store, err := openWinCertStore("Root", certSystemStoreLocalMachine|certStoreOpenExistingFlag)
	if err != nil {
		if isWindowsAccessDenied(err) {
			if fbErr := installCurrentUserRootWithCertutil(ctx, pair.CertPath); fbErr == nil {
				return nil
			} else {
				return fmt.Errorf("open Windows LocalMachine Root store failed (%v) and CurrentUser\\Root fallback failed: %w", err, fbErr)
			}
		}
		return fmt.Errorf("open Windows LocalMachine Root store (Administrator privileges required): %w", err)
	}
	defer func() { _ = windows.CertCloseStore(store, 0) }()

	if err := procCertAddEncodedCertToStore.Find(); err != nil {
		return fmt.Errorf("resolve CertAddEncodedCertificateToStore: %w", err)
	}
	raw := pair.Cert.Raw
	r1, _, callErr := syscall.SyscallN(
		procCertAddEncodedCertToStore.Addr(),
		uintptr(store),
		uintptr(certEncodingX509AndPKCS7),
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		uintptr(certStoreAddReplaceExisting),
		0,
	)
	runtime.KeepAlive(raw)
	if r1 == 0 {
		if callErr != 0 {
			if isWindowsAccessDenied(callErr) {
				if fbErr := installCurrentUserRootWithCertutil(ctx, pair.CertPath); fbErr == nil {
					return nil
				} else {
					return fmt.Errorf("LocalMachine\\Root install failed (%v) and CurrentUser\\Root fallback failed: %w", callErr, fbErr)
				}
			}
			return fmt.Errorf("CertAddEncodedCertificateToStore failed: %w", callErr)
		}
		return fmt.Errorf("CertAddEncodedCertificateToStore failed")
	}
	return nil
}

func removeCertFromStore(storeName string, locationFlag uint32, targetFP string) (removed int, err error) {
	// First check read-only whether the certificate is present so non-elevated runs don't fail
	// when LocalMachine does not even contain the cert.
	present, herr := storeHasCert(storeName, locationFlag, targetFP)
	if herr != nil {
		return 0, herr
	}
	if !present {
		return 0, nil
	}
	store, err := openWinCertStore(storeName, locationFlag|certStoreOpenExistingFlag)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CertCloseStore(store, 0) }()

	for _, proc := range []*windows.LazyProc{procCertDuplicateCertContext, procCertDeleteCertFromStore, procCertFreeCertContext} {
		if err := proc.Find(); err != nil {
			return 0, fmt.Errorf("resolve %s: %w", proc.Name, err)
		}
	}

	// Collect matching duplicated contexts before deleting so store mutation never skips entries.
	var toDelete []uintptr
	var prev *windows.CertContext
	for {
		cur, enumErr := windows.CertEnumCertificatesInStore(store, prev)
		if enumErr != nil {
			if errno, ok := enumErr.(windows.Errno); ok && uint32(errno) == cryptErrNotFound {
				break
			}
			for _, dup := range toDelete {
				_, _, _ = syscall.SyscallN(procCertFreeCertContext.Addr(), dup)
			}
			return 0, enumErr
		}
		if cur == nil {
			break
		}
		if certContextSHA256(cur) == targetFP {
			dup, _, _ := syscall.SyscallN(procCertDuplicateCertContext.Addr(), uintptr(unsafe.Pointer(cur)))
			runtime.KeepAlive(cur)
			if dup == 0 {
				_ = windows.CertFreeCertificateContext(cur)
				for _, d := range toDelete {
					_, _, _ = syscall.SyscallN(procCertFreeCertContext.Addr(), d)
				}
				return 0, fmt.Errorf("CertDuplicateCertificateContext failed")
			}
			toDelete = append(toDelete, dup)
		}
		prev = cur
	}
	for i, dup := range toDelete {
		// CertDeleteCertificateFromStore always frees the passed context, even on failure.
		r1, _, delErr := syscall.SyscallN(procCertDeleteCertFromStore.Addr(), dup)
		if r1 == 0 {
			for _, rem := range toDelete[i+1:] {
				_, _, _ = syscall.SyscallN(procCertFreeCertContext.Addr(), rem)
			}
			if delErr != 0 {
				return removed, fmt.Errorf("CertDeleteCertificateFromStore failed: %w", delErr)
			}
			return removed, fmt.Errorf("CertDeleteCertificateFromStore failed")
		}
		removed++
	}
	return removed, nil
}

func platformRemoveSystemTrust(_ context.Context, pair *CAPair) error {
	fp := strings.ToUpper(pair.Fingerprint)
	var errs []string
	if _, err := removeCertFromStore("Root", certSystemStoreLocalMachine, fp); err != nil {
		errs = append(errs, fmt.Sprintf("LocalMachine\\Root: %v", err))
	}
	if _, err := removeCertFromStore("Root", certSystemStoreCurrentUser, fp); err != nil {
		errs = append(errs, fmt.Sprintf("CurrentUser\\Root: %v", err))
	}
	if len(errs) > 0 {
		return fmt.Errorf("Windows CA removal failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

func platformInspectNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) (bool, string) {
	return false, "Windows browsers use the Windows OS certificate store (Firefox requires manual PEM import)"
}

func platformInstallNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error { return nil }
func platformRemoveNSSTrust(_ context.Context, _ *CAPair, _ v1.ProxyConfig) error  { return nil }
