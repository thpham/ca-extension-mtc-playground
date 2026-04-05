package ejbca

import "time"

// Config holds EJBCA REST API connection settings.
type Config struct {
	// BaseURL is the EJBCA REST API base (e.g., https://ejbca:8443/ejbca/ejbca-rest-api).
	BaseURL string `yaml:"base_url"`

	// ClientCertFile is the path to the admin P12 or PEM client certificate for mTLS.
	ClientCertFile string `yaml:"client_cert_file"`

	// ClientCertPassword is the password for the P12 client certificate.
	ClientCertPassword string `yaml:"client_cert_password"`

	// CAName filters certificates to those issued by this CA (e.g., "Hybrid-RootCA").
	// If empty, all CAs are included.
	CAName string `yaml:"ca_name"`

	// InsecureSkipVerify disables TLS certificate verification (for self-signed EJBCA).
	InsecureSkipVerify bool `yaml:"insecure_skip_verify"`

	// Timeout for individual REST API calls.
	Timeout time.Duration `yaml:"timeout"`
}

func (c *Config) defaults() {
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
}
