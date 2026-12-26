package proxy

import (
	"container/list"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/atomic"
	"github.com/Codfish789/NetworkHelper-Core/internal/storage/lock"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	caCertFileName = "networkhelper-ca.pem"
	caKeyFileName  = "networkhelper-ca-key.pem"
	maxLeafCache   = 512
	maxCAFileBytes = 1 << 20 // 1 MiB strict read cap for CA PEM files
)

// ErrCANotInitialized indicates CA files are absent.
var ErrCANotInitialized = errors.New("local root CA is not initialized")

// Package-level trust store hooks (overridable in unit tests to verify atomic/fail-closed behavior).
var (
	inspectSystemTrustFn   = platformInspectSystemTrust
	inspectNSSTrustFn      = platformInspectNSSTrust
	inspectFirefoxPolicyFn = InspectFirefoxPolicy
	installSystemTrustFn   = platformInstallSystemTrust
	removeSystemTrustFn    = platformRemoveSystemTrust
	installNSSTrustFn      = platformInstallNSSTrust
	removeNSSTrustFn       = platformRemoveNSSTrust
	writeCACertFileFn      = func(path string, data []byte) error { return atomic.WriteFile(path, data, 0o644) }
	writeCAKeyFileFn       = atomic.WritePrivateFile
)

// CAPair holds a validated local Root CA certificate and private key.
type CAPair struct {
	Cert        *x509.Certificate
	CertPEM     []byte
	Key         *ecdsa.PrivateKey
	Fingerprint string
	CertPath    string
	KeyPath     string
}

// CAPaths returns the canonical certificate and private key paths inside caDir.
func CAPaths(caDir string) (certPath, keyPath string) {
	return filepath.Join(caDir, caCertFileName), filepath.Join(caDir, caKeyFileName)
}

// InspectCA performs a strictly read-only inspection of caDir and OS/browser trust stores.
// It NEVER creates directories, keys, certificates, or lock files, and NEVER alters permissions.
func InspectCA(ctx context.Context, caDir string, cfg v1.ProxyConfig) v1.CAStatus {
	certPath, keyPath := CAPaths(caDir)
	st := v1.CAStatus{
		CADir:    caDir,
		CertPath: certPath,
		KeyPath:  keyPath,
	}

	certInfo, certErr := os.Lstat(certPath)
	keyInfo, keyErr := os.Lstat(keyPath)
	if os.IsNotExist(certErr) && os.IsNotExist(keyErr) {
		st.Error = "CA not initialized (run ca init or install)"
		return st
	}
	if certErr != nil || keyErr != nil {
		st.Exists = true
		st.Error = "incomplete CA file pair (one of cert/key is missing)"
		return st
	}
	st.Exists = true
	if certInfo.Mode()&os.ModeSymlink != 0 || keyInfo.Mode()&os.ModeSymlink != 0 || !certInfo.Mode().IsRegular() || !keyInfo.Mode().IsRegular() {
		st.Error = "CA cert or key path is not a regular file"
		return st
	}

	if err := atomic.CheckPrivateFile(keyPath); err == nil {
		st.PermissionsSafe = true
	} else {
		st.Error = fmt.Sprintf("unsafe private key permissions: %v", err)
	}

	pair, err := LoadCA(caDir)
	if err != nil {
		st.Error = err.Error()
		if certOnly, cerr := loadExistingCACert(caDir); cerr == nil && certOnly != nil && certOnly.Cert != nil {
			st.FingerprintSHA256 = certOnly.Fingerprint
			st.Subject = certOnly.Cert.Subject.String()
			st.NotBefore = certOnly.Cert.NotBefore
			st.NotAfter = certOnly.Cert.NotAfter
		}
		return st
	}
	st.Valid = st.PermissionsSafe
	st.FingerprintSHA256 = pair.Fingerprint
	st.Subject = pair.Cert.Subject.String()
	st.NotBefore = pair.Cert.NotBefore
	st.NotAfter = pair.Cert.NotAfter

	trusted, untrusted, detail := inspectSystemTrustFn(ctx, pair)
	st.SystemTrusted = trusted
	st.SystemUntrusted = untrusted
	st.SystemTrustDetail = detail

	nssTrusted, nssDetail := inspectNSSTrustFn(ctx, pair, cfg)
	st.NSSTrusted = nssTrusted
	st.NSSDetail = nssDetail

	bundlePath := CABundlePath(caDir)
	if bInfo, berr := os.Lstat(bundlePath); berr == nil && bInfo.Mode()&os.ModeSymlink == 0 && bInfo.Mode().IsRegular() {
		st.BundlePath = bundlePath
	}
	ffInstalled, ffPath := inspectFirefoxPolicyFn(certPath)
	st.FirefoxPolicyInstalled = ffInstalled
	st.FirefoxPolicyPath = ffPath
	return st
}

// LoadCA reads and strictly validates an existing CA cert+key pair without modifying disk.
// Symlinks, non-regular files, oversized files, and insecure private key permissions are rejected fail-closed.
func LoadCA(caDir string) (*CAPair, error) {
	certPath, keyPath := CAPaths(caDir)
	certPEM, err := atomic.ReadBoundedRegularFile(certPath, maxCAFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrCANotInitialized
		}
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	keyPEM, err := atomic.ReadBoundedPrivateFile(keyPath, maxCAFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("read CA key: %w", err)
		}
		return nil, fmt.Errorf("unsafe or unreadable CA private key %s: %w", keyPath, err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, fmt.Errorf("certificate is not a CA")
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, fmt.Errorf("CA certificate is expired or not yet valid")
	}

	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return nil, fmt.Errorf("invalid CA key PEM")
	}
	var priv *ecdsa.PrivateKey
	if k, err := x509.ParseECPrivateKey(kBlock.Bytes); err == nil {
		priv = k
	} else if pkcs8, err2 := x509.ParsePKCS8PrivateKey(kBlock.Bytes); err2 == nil {
		ec, ok := pkcs8.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("unsupported CA private key algorithm")
		}
		priv = ec
	} else {
		return nil, fmt.Errorf("parse CA private key: %w", err)
	}

	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.X.Cmp(priv.PublicKey.X) != 0 || pub.Y.Cmp(priv.PublicKey.Y) != 0 {
		return nil, fmt.Errorf("CA certificate and private key do not match")
	}
	sum := sha256.Sum256(cert.Raw)
	return &CAPair{
		Cert:        cert,
		CertPEM:     certPEM,
		Key:         priv,
		Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])),
		CertPath:    certPath,
		KeyPath:     keyPath,
	}, nil
}

// generateCAKeyPair creates a fresh 10-year self-signed ECDSA P-256 Root CA keypair purely in memory.
func generateCAKeyPair() (certPEM, keyPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal CA public key: %w", err)
	}
	skiHash := sha256.Sum256(spki)
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "NetworkHelper Local Root CA",
			Organization: []string{"NetworkHelper"},
		},
		SubjectKeyId:          skiHash[:20],
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("sign CA certificate: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal CA key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// InitCA explicitly generates a new local Root CA pair under a cross-process lock when neither file exists.
// Existing valid pairs are returned unchanged; partial or corrupt pairs fail safely instead of silently replacing.
func InitCA(caDir string) (*CAPair, error) {
	if err := atomic.EnsurePrivateDir(caDir); err != nil {
		return nil, fmt.Errorf("create CA dir: %w", err)
	}
	lockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lh, err := lock.Acquire(lockCtx, filepath.Join(caDir, "ca.nh.lock"), lock.DefaultOptions())
	if err != nil {
		return nil, fmt.Errorf("acquire CA lock: %w", err)
	}
	defer lh.Release()
	return initCALocked(caDir)
}

func initCALocked(caDir string) (*CAPair, error) {
	certPath, keyPath := CAPaths(caDir)
	_, certErr := os.Lstat(certPath)
	_, keyErr := os.Lstat(keyPath)
	if certErr == nil && keyErr == nil {
		if err := atomic.CheckPrivateFile(keyPath); err != nil {
			return nil, fmt.Errorf("existing CA key has unsafe permissions: %w", err)
		}
		pair, lerr := LoadCA(caDir)
		if lerr != nil {
			return nil, lerr
		}
		bundlePath := CABundlePath(caDir)
		if _, berr := os.Lstat(bundlePath); os.IsNotExist(berr) {
			_, _ = EnsureCombinedCABundle(pair.CertPEM, bundlePath)
		}
		return pair, nil
	}
	if !os.IsNotExist(certErr) || !os.IsNotExist(keyErr) {
		return nil, fmt.Errorf("incomplete CA files in %s: refuse to overwrite partial state", caDir)
	}

	certPEM, keyPEM, err := generateCAKeyPair()
	if err != nil {
		return nil, err
	}

	if err := writeCAKeyFileFn(keyPath, keyPEM); err != nil {
		return nil, fmt.Errorf("write CA key: %w", err)
	}
	if err := writeCACertFileFn(certPath, certPEM); err != nil {
		_ = os.Remove(keyPath)
		return nil, fmt.Errorf("write CA cert: %w", err)
	}
	pair, err := LoadCA(caDir)
	if err != nil {
		return nil, err
	}
	_, _ = EnsureCombinedCABundle(pair.CertPEM, CABundlePath(caDir))
	return pair, nil
}

// InstallCATrust initializes (if absent) and installs the local Root CA into OS and Chromium NSS trust stores
// under ca.nh.lock so concurrent CA rotation/removal cannot race with trust mutations.
func InstallCATrust(ctx context.Context, caDir string, cfg v1.ProxyConfig) (v1.CAStatus, error) {
	if err := atomic.EnsurePrivateDir(caDir); err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("create CA dir: %w", err)
	}
	lockCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lh, err := lock.Acquire(lockCtx, filepath.Join(caDir, "ca.nh.lock"), lock.DefaultOptions())
	if err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("acquire CA lock: %w", err)
	}
	defer lh.Release()

	pair, err := initCALocked(caDir)
	if err != nil {
		return InspectCA(ctx, caDir, cfg), err
	}
	if err := installSystemTrustFn(ctx, pair); err != nil {
		return InspectCA(ctx, caDir, cfg), err
	}
	if err := installNSSTrustFn(ctx, pair, cfg); err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("install Chromium NSS CA trust: %w", err)
	}
	_, _ = EnsureCombinedCABundle(pair.CertPEM, CABundlePath(caDir))
	return InspectCA(ctx, caDir, cfg), nil
}

// ReadCACertPEM reads and validates the public Root CA certificate PEM bytes from caDir.
func ReadCACertPEM(caDir string) ([]byte, error) {
	pair, err := loadExistingCACert(caDir)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), pair.CertPEM...), nil
}

// loadExistingCACert parses an existing CA certificate PEM from caDir independently of expiry
// or private key checks so expired or mismatched CAs can still be cleanly removed from OS/NSS
// trust stores during rotation or removal.
func loadExistingCACert(caDir string) (*CAPair, error) {
	certPath, keyPath := CAPaths(caDir)
	certPEM, err := atomic.ReadBoundedRegularFile(certPath, maxCAFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrCANotInitialized
		}
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	sum := sha256.Sum256(cert.Raw)
	return &CAPair{
		Cert:        cert,
		CertPEM:     certPEM,
		Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])),
		CertPath:    certPath,
		KeyPath:     keyPath,
	}, nil
}

// RemoveCATrust removes the local Root CA from OS and Chromium NSS trust stores under ca.nh.lock.
func RemoveCATrust(ctx context.Context, caDir string, cfg v1.ProxyConfig) (v1.CAStatus, error) {
	if _, err := os.Stat(caDir); err != nil {
		if os.IsNotExist(err) {
			return InspectCA(ctx, caDir, cfg), ErrCANotInitialized
		}
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("stat CA dir: %w", err)
	}
	lockCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lh, err := lock.Acquire(lockCtx, filepath.Join(caDir, "ca.nh.lock"), lock.DefaultOptions())
	if err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("acquire CA lock: %w", err)
	}
	defer lh.Release()

	pair, err := LoadCA(caDir)
	if err != nil {
		// Allow removing expired CAs whose cert PEM is still present on disk.
		certOnly, cerr := loadExistingCACert(caDir)
		if cerr != nil {
			return InspectCA(ctx, caDir, cfg), err
		}
		pair = certOnly
	}
	if err := removeSystemTrustFn(ctx, pair); err != nil {
		return InspectCA(ctx, caDir, cfg), err
	}
	if err := removeNSSTrustFn(ctx, pair, cfg); err != nil {
		return InspectCA(ctx, caDir, cfg), err
	}
	return InspectCA(ctx, caDir, cfg), nil
}

type leafInflight struct {
	done chan struct{}
	cert *tls.Certificate
	err  error
}

// LeafCertCache dynamically issues and LRU-caches per-hostname TLS leaf certificates signed by CAPair.
type LeafCertCache struct {
	ca       *CAPair
	gen      uint64
	capacity int

	mu       sync.Mutex
	order    *list.List
	items    map[string]*list.Element
	inflight map[string]*leafInflight
}

type leafCacheItem struct {
	host      string
	cert      *tls.Certificate
	expiresAt time.Time
}

// NewLeafCertCache creates a bounded LRU leaf certificate cache (default 512 entries).
func NewLeafCertCache(ca *CAPair, capacity int) *LeafCertCache {
	if capacity <= 0 {
		capacity = maxLeafCache
	}
	return &LeafCertCache{
		ca:       ca,
		capacity: capacity,
		order:    list.New(),
		items:    make(map[string]*list.Element, capacity),
		inflight: make(map[string]*leafInflight),
	}
}

// Size returns the current number of cached leaf certificates.
func (c *LeafCertCache) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// ReloadCA atomically swaps the signing Root CA pair and clears cached leaf certificates so
// rotated CAs take effect immediately for new TLS handshakes without dropping active connections.
func (c *LeafCertCache) ReloadCA(newPair *CAPair) {
	if c == nil || newPair == nil {
		return
	}
	c.mu.Lock()
	c.ca = newPair
	c.gen++
	c.order.Init()
	clear(c.items)
	clear(c.inflight)
	c.mu.Unlock()
}

// RotateCA atomically rotates the local Root CA under ca.nh.lock:
// 1. Acquires ca.nh.lock before inspecting/modifying trust stores or disk.
// 2. Generates the new 10-year ECDSA P-256 keypair in memory first.
// 3. Fails closed if removing existing OS/NSS trust fails (preventing orphaned trusted roots).
// 4. Atomically swaps key and cert on disk with rollback of the previous key if cert write fails.
// 5. Optionally reinstalls OS/NSS trust for the newly rotated CA.
func RotateCA(ctx context.Context, caDir string, cfg v1.ProxyConfig, reinstallTrust bool) (v1.CAStatus, error) {
	if err := atomic.EnsurePrivateDir(caDir); err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("create CA dir: %w", err)
	}
	lockCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lh, err := lock.Acquire(lockCtx, filepath.Join(caDir, "ca.nh.lock"), lock.DefaultOptions())
	if err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("acquire CA lock: %w", err)
	}
	defer lh.Release()

	// Generate the new keypair completely in memory before touching trust stores or disk.
	newCertPEM, newKeyPEM, err := generateCAKeyPair()
	if err != nil {
		return InspectCA(ctx, caDir, cfg), err
	}

	certPath, keyPath := CAPaths(caDir)
	// Parse existing CA cert independently of LoadCA expiry checks so expired CAs are always
	// cleaned from OS/NSS trust stores rather than orphaned.
	existing, existingErr := loadExistingCACert(caDir)

	var oldCertPEM []byte
	var oldKeyPEM []byte
	hadOldKey := false
	wasSystemTrusted := false
	wasNSSTrusted := false
	if existingErr == nil && existing != nil {
		oldCertPEM = existing.CertPEM
		if rawKey, rerr := atomic.ReadBoundedRegularFile(keyPath, maxCAFileBytes); rerr == nil {
			oldKeyPEM = rawKey
			hadOldKey = true
		}
		sysTrusted, _, _ := inspectSystemTrustFn(ctx, existing)
		wasSystemTrusted = sysTrusted
		nssTrusted, _ := inspectNSSTrustFn(ctx, existing, cfg)
		wasNSSTrusted = nssTrusted

		// Fail closed if existing OS or NSS trust cannot be cleanly removed so old roots are never orphaned.
		if err := removeSystemTrustFn(ctx, existing); err != nil {
			return InspectCA(ctx, caDir, cfg), fmt.Errorf("remove existing OS CA trust before rotation: %w", err)
		}
		if err := removeNSSTrustFn(ctx, existing, cfg); err != nil {
			if wasSystemTrusted {
				_ = installSystemTrustFn(ctx, existing)
			}
			return InspectCA(ctx, caDir, cfg), fmt.Errorf("remove existing NSS CA trust before rotation: %w", err)
		}
	}

	rollbackOldFilesAndTrust := func(restoreCertFile bool) {
		if restoreCertFile && len(oldCertPEM) > 0 {
			_ = writeCACertFileFn(certPath, oldCertPEM)
		}
		if hadOldKey {
			_ = writeCAKeyFileFn(keyPath, oldKeyPEM)
		} else {
			_ = os.Remove(keyPath)
		}
		if existing != nil {
			if wasSystemTrusted {
				_ = installSystemTrustFn(ctx, existing)
			}
			if wasNSSTrusted {
				_ = installNSSTrustFn(ctx, existing, cfg)
			}
		}
	}

	// Atomically swap key then cert without pre-deleting old files; roll back files and trust on failure.
	if err := writeCAKeyFileFn(keyPath, newKeyPEM); err != nil {
		if existing != nil {
			if wasSystemTrusted {
				_ = installSystemTrustFn(ctx, existing)
			}
			if wasNSSTrusted {
				_ = installNSSTrustFn(ctx, existing, cfg)
			}
		}
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("write CA key: %w", err)
	}
	if err := writeCACertFileFn(certPath, newCertPEM); err != nil {
		rollbackOldFilesAndTrust(false)
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("write CA cert: %w", err)
	}

	if reinstallTrust {
		pair, lerr := LoadCA(caDir)
		if lerr != nil {
			rollbackOldFilesAndTrust(true)
			return InspectCA(ctx, caDir, cfg), lerr
		}
		if err := installSystemTrustFn(ctx, pair); err != nil {
			if hadOldKey {
				rollbackOldFilesAndTrust(true)
			}
			return InspectCA(ctx, caDir, cfg), err
		}
		if err := installNSSTrustFn(ctx, pair, cfg); err != nil {
			return InspectCA(ctx, caDir, cfg), fmt.Errorf("install Chromium NSS CA trust after rotation: %w", err)
		}
	}
	_, _ = EnsureCombinedCABundle(newCertPEM, CABundlePath(caDir))
	return InspectCA(ctx, caDir, cfg), nil
}

// CertificateFor returns a cached or freshly signed leaf certificate for host (with singleflight deduplication).
func (c *LeafCertCache) CertificateFor(host string) (*tls.Certificate, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if !netguard.IsValidDNSName(host) {
		return nil, fmt.Errorf("refusing to sign leaf certificate for invalid hostname %q", host)
	}

	c.mu.Lock()
	if elem, ok := c.items[host]; ok {
		it := elem.Value.(*leafCacheItem)
		if time.Now().Add(time.Hour).Before(it.expiresAt) {
			c.order.MoveToFront(elem)
			cert := it.cert
			c.mu.Unlock()
			return cert, nil
		}
		c.order.Remove(elem)
		delete(c.items, host)
	}
	if call, ok := c.inflight[host]; ok {
		c.mu.Unlock()
		<-call.done
		return call.cert, call.err
	}
	call := &leafInflight{done: make(chan struct{})}
	c.inflight[host] = call
	ca := c.ca
	gen := c.gen
	c.mu.Unlock()

	leaf, expires, err := signLeafWithCA(ca, host)

	c.mu.Lock()
	if cur, ok := c.inflight[host]; ok && cur == call {
		delete(c.inflight, host)
	}
	if err == nil && c.gen == gen {
		if existing, ok := c.items[host]; ok {
			c.order.MoveToFront(existing)
			existing.Value.(*leafCacheItem).cert = leaf
			existing.Value.(*leafCacheItem).expiresAt = expires
		} else {
			elem := c.order.PushFront(&leafCacheItem{host: host, cert: leaf, expiresAt: expires})
			c.items[host] = elem
			for c.order.Len() > c.capacity {
				oldest := c.order.Back()
				if oldest == nil {
					break
				}
				c.order.Remove(oldest)
				delete(c.items, oldest.Value.(*leafCacheItem).host)
			}
		}
	}
	call.cert = leaf
	call.err = err
	close(call.done)
	c.mu.Unlock()
	return leaf, err
}

func signLeafWithCA(ca *CAPair, host string) (*tls.Certificate, time.Time, error) {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return nil, time.Time{}, ErrCANotInitialized
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}
	now := time.Now().UTC()
	exp := now.AddDate(0, 6, 0)
	if !ca.Cert.NotAfter.IsZero() && exp.After(ca.Cert.NotAfter) {
		exp = ca.Cert.NotAfter
	}
	subj := pkix.Name{
		Organization: []string{"NetworkHelper Local Proxy"},
	}
	// RFC 5280 caps CommonName at 64 octets; DNSNames carries any valid hostname up to 253 bytes.
	if len(host) <= 64 {
		subj.CommonName = host
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      subj,
		NotBefore:    now.Add(-10 * time.Minute),
		NotAfter:     exp,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &priv.PublicKey, ca.Key)
	if err != nil {
		return nil, time.Time{}, err
	}
	parsedLeaf, _ := x509.ParseCertificate(der)
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.Cert.Raw},
		PrivateKey:  priv,
		Leaf:        parsedLeaf,
	}
	return tlsCert, exp, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}
