package ejbca

import (
	"crypto/tls"
	"fmt"
	"os"
	"strings"

	"software.sslmate.com/src/go-pkcs12"
)

// loadClientCert loads a TLS client certificate from a P12 or PEM file.
func loadClientCert(path, password string) (tls.Certificate, error) {
	if strings.HasSuffix(strings.ToLower(path), ".p12") || strings.HasSuffix(strings.ToLower(path), ".pfx") {
		return loadP12(path, password)
	}
	// Assume PEM key pair: cert file + key file (same path with .key extension)
	keyPath := strings.TrimSuffix(path, ".pem") + ".key"
	return tls.LoadX509KeyPair(path, keyPath)
}

func loadP12(path, password string) (tls.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read P12 file: %w", err)
	}

	privateKey, cert, caCerts, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("decode P12: %w", err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{cert.Raw},
		PrivateKey:  privateKey,
	}
	for _, ca := range caCerts {
		tlsCert.Certificate = append(tlsCert.Certificate, ca.Raw)
	}

	return tlsCert, nil
}
