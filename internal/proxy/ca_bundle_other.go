//go:build !windows && !darwin && !linux

package proxy

func platformSystemRootCertsPEM() ([]byte, error) {
	return nil, nil
}
