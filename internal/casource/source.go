// Package casource defines the interface for certificate sources used by the
// MTC bridge watcher. This abstraction allows swapping the CA backend
// (e.g., DigiCert MariaDB → EJBCA REST API) without modifying upstream code.
package casource

import (
	"context"
	"time"

	"github.com/briantrzupek/ca-extension-merkle/internal/cadb"
)

// CASource abstracts certificate retrieval from any CA backend.
// All methods return upstream cadb types so the issuance log and
// revocation manager work without conversion.
type CASource interface {
	// FetchNewCertificates returns certificates created after the given cursor.
	FetchNewCertificates(ctx context.Context, afterDate time.Time, afterID string, limit int) ([]*cadb.Certificate, error)

	// FetchAllRevocations returns all revoked certificates.
	FetchAllRevocations(ctx context.Context) ([]*cadb.RevocationEvent, error)

	// GetCAs returns all active CAs known to this source.
	GetCAs() []*cadb.CAInfo

	// GetCA returns a single CA by ID.
	GetCA(id string) (*cadb.CAInfo, bool)

	// CertificateCount returns the total number of certificates.
	CertificateCount(ctx context.Context) (int64, error)

	// RevokedCount returns the total number of revoked certificates.
	RevokedCount(ctx context.Context) (int64, error)

	// Close releases any resources held by the source.
	Close() error
}
