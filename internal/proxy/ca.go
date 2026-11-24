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
)

// ErrCANotInitialized indicates CA files are absent.
var ErrCANotInitialized = errors.New("local root CA is not initialized")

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
		return st
	}
	st.Valid = st.PermissionsSafe
	st.FingerprintSHA256 = pair.Fingerprint
	st.Subject = pair.Cert.Subject.String()
	st.NotBefore = pair.Cert.NotBefore
	st.NotAfter = pair.Cert.NotAfter

	trusted, untrusted, detail := platformInspectSystemTrust(ctx, pair)
	st.SystemTrusted = trusted
	st.SystemUntrusted = untrusted
	st.SystemTrustDetail = detail

	nssTrusted, nssDetail := platformInspectNSSTrust(ctx, pair, cfg)
	st.NSSTrusted = nssTrusted
	st.NSSDetail = nssDetail
	return st
}

// LoadCA reads and strictly validates an existing CA cert+key pair without modifying disk.
// Symlinks, non-regular files, and insecure private key permissions are rejected fail-closed.
func LoadCA(caDir string) (*CAPair, error) {
	certPath, keyPath := CAPaths(caDir)
	certInfo, err := os.Lstat(certPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrCANotInitialized
		}
		return nil, fmt.Errorf("stat CA cert: %w", err)
	}
	if certInfo.Mode()&os.ModeSymlink != 0 || !certInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("CA cert path %s is not a regular file", certPath)
	}
	if err := atomic.CheckPrivateFile(keyPath); err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("read CA key: %w", err)
		}
		return nil, fmt.Errorf("unsafe CA private key %s: %w", keyPath, err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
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

// InitCA explicitly generates a new local Root CA pair under a cross-process lock when neither file exists.
// Existing valid pairs are returned unchanged; partial or corrupt pairs fail safely instead of silently replacing.
func InitCA(caDir string) (*CAPair, error) {
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		return nil, fmt.Errorf("create CA dir: %w", err)
	}
	lockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lh, err := lock.Acquire(lockCtx, filepath.Join(caDir, "ca.nh.lock"), lock.DefaultOptions())
	if err != nil {
		return nil, fmt.Errorf("acquire CA lock: %w", err)
	}
	defer lh.Release()

	certPath, keyPath := CAPaths(caDir)
	_, certErr := os.Lstat(certPath)
	_, keyErr := os.Lstat(keyPath)
	if certErr == nil && keyErr == nil {
		if err := atomic.CheckPrivateFile(keyPath); err != nil {
			return nil, fmt.Errorf("existing CA key has unsafe permissions: %w", err)
		}
		return LoadCA(caDir)
	}
	if !os.IsNotExist(certErr) || !os.IsNotExist(keyErr) {
		return nil, fmt.Errorf("incomplete CA files in %s: refuse to overwrite partial state", caDir)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal CA public key: %w", err)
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
		return nil, fmt.Errorf("sign CA certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := atomic.WritePrivateFile(keyPath, keyPEM); err != nil {
		return nil, fmt.Errorf("write CA key: %w", err)
	}
	if err := atomic.WriteFile(certPath, certPEM, 0o644); err != nil {
		_ = os.Remove(keyPath)
		return nil, fmt.Errorf("write CA cert: %w", err)
	}
	return LoadCA(caDir)
}

// InstallCATrust initializes (if absent) and installs the local Root CA into OS and Chromium NSS trust stores.
func InstallCATrust(ctx context.Context, caDir string, cfg v1.ProxyConfig) (v1.CAStatus, error) {
	pair, err := InitCA(caDir)
	if err != nil {
		return InspectCA(ctx, caDir, cfg), err
	}
	if err := platformInstallSystemTrust(ctx, pair); err != nil {
		return InspectCA(ctx, caDir, cfg), err
	}
	_ = platformInstallNSSTrust(ctx, pair, cfg)
	return InspectCA(ctx, caDir, cfg), nil
}

// RemoveCATrust removes the local Root CA from OS and Chromium NSS trust stores.
func RemoveCATrust(ctx context.Context, caDir string, cfg v1.ProxyConfig) (v1.CAStatus, error) {
	pair, err := LoadCA(caDir)
	if err != nil {
		return InspectCA(ctx, caDir, cfg), err
	}
	if err := platformRemoveSystemTrust(ctx, pair); err != nil {
		return InspectCA(ctx, caDir, cfg), err
	}
	_ = platformRemoveNSSTrust(ctx, pair, cfg)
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

// RotateCA removes existing OS/NSS trust for any current CA, archives/replaces the CA keypair
// with a fresh 10-year ECDSA P-256 Root CA under the CA file lock, and optionally re-installs trust.
func RotateCA(ctx context.Context, caDir string, cfg v1.ProxyConfig, reinstallTrust bool) (v1.CAStatus, error) {
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("create CA dir: %w", err)
	}
	if existing, err := LoadCA(caDir); err == nil {
		_ = platformRemoveSystemTrust(ctx, existing)
		_ = platformRemoveNSSTrust(ctx, existing, cfg)
	}
	lockCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lh, err := lock.Acquire(lockCtx, filepath.Join(caDir, "ca.nh.lock"), lock.DefaultOptions())
	if err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("acquire CA lock: %w", err)
	}
	defer lh.Release()

	certPath, keyPath := CAPaths(caDir)
	_ = os.Remove(certPath)
	_ = os.Remove(keyPath)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return InspectCA(ctx, caDir, cfg), err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("marshal CA public key: %w", err)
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
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("sign CA certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("marshal CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := atomic.WritePrivateFile(keyPath, keyPEM); err != nil {
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("write CA key: %w", err)
	}
	if err := atomic.WriteFile(certPath, certPEM, 0o644); err != nil {
		_ = os.Remove(keyPath)
		return InspectCA(ctx, caDir, cfg), fmt.Errorf("write CA cert: %w", err)
	}
	if reinstallTrust {
		pair, lerr := LoadCA(caDir)
		if lerr != nil {
			return InspectCA(ctx, caDir, cfg), lerr
		}
		if err := platformInstallSystemTrust(ctx, pair); err != nil {
			return InspectCA(ctx, caDir, cfg), err
		}
		_ = platformInstallNSSTrust(ctx, pair, cfg)
	}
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
	c.mu.Unlock()

	leaf, expires, err := c.signLeaf(host)

	c.mu.Lock()
	delete(c.inflight, host)
	if err == nil {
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

func (c *LeafCertCache) signLeaf(host string) (*tls.Certificate, time.Time, error) {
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
	if !c.ca.Cert.NotAfter.IsZero() && exp.After(c.ca.Cert.NotAfter) {
		exp = c.ca.Cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"NetworkHelper Local Proxy"},
		},
		NotBefore:   now.Add(-10 * time.Minute),
		NotAfter:    exp,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.ca.Cert, &priv.PublicKey, c.ca.Key)
	if err != nil {
		return nil, time.Time{}, err
	}
	parsedLeaf, _ := x509.ParseCertificate(der)
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, c.ca.Cert.Raw},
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
