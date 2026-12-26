//go:build linux

package proxy

import "os"

func platformSystemRootCertsPEM() ([]byte, error) {
	for _, p := range linuxCABundlePaths {
		raw, err := os.ReadFile(p)
		if err == nil && len(raw) > 0 {
			return raw, nil
		}
	}
	return nil, nil
}
