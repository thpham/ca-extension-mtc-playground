package ejbca

import (
	"crypto/tls"
	"strings"
)

// loadClientCert loads a TLS client certificate from PEM cert + key files.
// If path ends in .crt or .pem, the key is expected at the same path with .key extension.
// If path ends in .key, the cert is expected at the same path with .crt extension.
func loadClientCert(path, _ string) (tls.Certificate, error) {
	certPath := path
	keyPath := path

	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".crt"):
		keyPath = strings.TrimSuffix(path, ".crt") + ".key"
	case strings.HasSuffix(lower, ".pem"):
		keyPath = strings.TrimSuffix(path, ".pem") + ".key"
	case strings.HasSuffix(lower, ".key"):
		certPath = strings.TrimSuffix(path, ".key") + ".crt"
	}

	return tls.LoadX509KeyPair(certPath, keyPath)
}
