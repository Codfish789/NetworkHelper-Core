//go:build windows

package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/pem"
	"unsafe"

	"golang.org/x/sys/windows"
)

func platformSystemRootCertsPEM() ([]byte, error) {
	seen := make(map[[32]byte]bool)
	var out bytes.Buffer

	exportStore := func(locationFlag uint32) {
		store, err := openWinCertStore("Root", locationFlag|certStoreReadOnlyFlag|certStoreOpenExistingFlag)
		if err != nil {
			return
		}
		defer func() { _ = windows.CertCloseStore(store, 0) }()

		var prev *windows.CertContext
		for {
			cur, enumErr := windows.CertEnumCertificatesInStore(store, prev)
			if enumErr != nil || cur == nil {
				return
			}
			if cur.EncodedCert != nil && cur.Length > 0 && cur.Length <= 65536 {
				der := append([]byte(nil), unsafe.Slice(cur.EncodedCert, cur.Length)...)
				sum := sha256.Sum256(der)
				if !seen[sum] {
					seen[sum] = true
					_ = pem.Encode(&out, &pem.Block{
						Type:  "CERTIFICATE",
						Bytes: der,
					})
				}
			}
			prev = cur
		}
	}

	exportStore(certSystemStoreLocalMachine)
	exportStore(certSystemStoreCurrentUser)
	return out.Bytes(), nil
}
