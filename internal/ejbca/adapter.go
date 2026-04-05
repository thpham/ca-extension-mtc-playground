// Package ejbca implements a CASource adapter that reads certificates
// from an EJBCA CE instance via its REST API (mTLS authenticated).
package ejbca

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/briantrzupek/ca-extension-merkle/internal/cadb"
)

// Adapter implements casource.CASource for EJBCA CE via REST API.
type Adapter struct {
	client  *http.Client
	baseURL string
	caName  string
	cas     []*cadb.CAInfo
	caMap   map[string]*cadb.CAInfo
	logger  *slog.Logger
}

// New creates an EJBCA REST API adapter with mTLS client authentication.
func New(ctx context.Context, cfg Config, logger *slog.Logger) (*Adapter, error) {
	cfg.defaults()

	tlsCert, err := loadClientCert(cfg.ClientCertFile, cfg.ClientCertPassword)
	if err != nil {
		return nil, fmt.Errorf("ejbca: load client cert: %w", err)
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates:       []tls.Certificate{tlsCert},
			InsecureSkipVerify: cfg.InsecureSkipVerify,
		},
	}

	a := &Adapter{
		client: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout,
		},
		baseURL: strings.TrimRight(cfg.BaseURL, "/"),
		caName:  cfg.CAName,
		logger:  logger,
	}

	// Cache CAs at startup
	if err := a.refreshCAs(ctx); err != nil {
		return nil, fmt.Errorf("ejbca: refresh CAs: %w", err)
	}

	logger.Info("ejbca adapter initialized",
		"base_url", a.baseURL,
		"ca_filter", a.caName,
		"ca_count", len(a.cas))

	return a, nil
}

// FetchNewCertificates polls EJBCA for certificates issued after the given cursor.
func (a *Adapter) FetchNewCertificates(ctx context.Context, afterDate time.Time, afterID string, limit int) ([]*cadb.Certificate, error) {
	criteria := []searchCriterion{
		{Property: "STATUS", Value: "CERT_ACTIVE", Operation: "EQUAL"},
	}
	// Only add date filter if we have a real cursor (not epoch zero / first run)
	if !afterDate.IsZero() {
		criteria = append(criteria, searchCriterion{
			Property: "ISSUED_DATE",
			Value:    afterDate.UTC().Format("2006-01-02T15:04:05Z"),
			Operation: "AFTER",
		})
	}
	if a.caName != "" {
		criteria = append(criteria, searchCriterion{
			Property: "CA", Value: a.caName, Operation: "EQUAL",
		})
	}

	body := searchRequest{
		Criteria:           criteria,
		MaxNumberOfResults: limit,
	}

	resp, err := a.doJSON(ctx, "POST", "/v1/certificate/search", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result searchResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("ejbca: decode search response: %w", err)
	}

	certs := make([]*cadb.Certificate, 0, len(result.Certificates))
	for _, c := range result.Certificates {
		cert, err := a.toCertificate(c)
		if err != nil {
			a.logger.Warn("skip certificate", "serial", c.SerialNumber, "error", err)
			continue
		}
		// Skip certificates at or before the cursor
		if cert.ID <= afterID && !cert.CreatedDate.After(afterDate) {
			continue
		}
		certs = append(certs, cert)
	}

	return certs, nil
}

// FetchAllRevocations returns all revoked certificates from EJBCA.
func (a *Adapter) FetchAllRevocations(ctx context.Context) ([]*cadb.RevocationEvent, error) {
	criteria := []searchCriterion{
		{Property: "STATUS", Value: "CERT_REVOKED", Operation: "EQUAL"},
	}
	if a.caName != "" {
		criteria = append(criteria, searchCriterion{
			Property: "CA", Value: a.caName, Operation: "EQUAL",
		})
	}

	body := searchRequest{
		Criteria:           criteria,
		MaxNumberOfResults: 500,
	}

	resp, err := a.doJSON(ctx, "POST", "/v1/certificate/search", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result searchResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("ejbca: decode revocation response: %w", err)
	}

	events := make([]*cadb.RevocationEvent, 0, len(result.Certificates))
	for _, c := range result.Certificates {
		if c.RevocationDate == "" {
			continue
		}
		revokedAt, _ := time.Parse("2006-01-02T15:04:05Z", c.RevocationDate)
		events = append(events, &cadb.RevocationEvent{
			CertID:        c.SerialNumber,
			SerialNumber:  c.SerialNumber,
			RevokedDate:   revokedAt,
			RevokedReason: c.RevocationReason,
		})
	}

	return events, nil
}

// GetCAs returns cached CA list.
func (a *Adapter) GetCAs() []*cadb.CAInfo {
	return a.cas
}

// GetCA returns a single CA by ID.
func (a *Adapter) GetCA(id string) (*cadb.CAInfo, bool) {
	ca, ok := a.caMap[id]
	return ca, ok
}

// CertificateCount returns total active certificate count.
func (a *Adapter) CertificateCount(ctx context.Context) (int64, error) {
	// EJBCA CE doesn't have a direct count endpoint; use search with limit 0
	// and check pagination. For now, return -1 as unsupported.
	return -1, nil
}

// RevokedCount returns total revoked certificate count.
func (a *Adapter) RevokedCount(ctx context.Context) (int64, error) {
	return -1, nil
}

// Close releases HTTP client resources.
func (a *Adapter) Close() error {
	a.client.CloseIdleConnections()
	return nil
}

// ─── Private helpers ────────────────────────────────────────────────────────

func (a *Adapter) refreshCAs(ctx context.Context) error {
	resp, err := a.doJSON(ctx, "GET", "/v1/ca", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var result caListResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("decode CA list: %w", err)
	}

	a.cas = make([]*cadb.CAInfo, 0, len(result.CertificateAuthorities))
	a.caMap = make(map[string]*cadb.CAInfo)
	for _, ca := range result.CertificateAuthorities {
		info := &cadb.CAInfo{
			ID:       fmt.Sprintf("%d", ca.ID),
			Name:     ca.Name,
			CertType: "X.509",
			Status:   "active",
		}
		a.cas = append(a.cas, info)
		a.caMap[info.ID] = info
		a.caMap[info.Name] = info
	}

	return nil
}

func (a *Adapter) toCertificate(c certDTO) (*cadb.Certificate, error) {
	// EJBCA returns certificates as base64(PEM) — decode the outer base64
	// to get PEM, then decode the PEM to get DER.
	pemBytes, err := base64.StdEncoding.DecodeString(c.Certificate)
	if err != nil {
		return nil, fmt.Errorf("decode cert outer base64: %w", err)
	}

	var certDER []byte
	block, _ := pem.Decode(pemBytes)
	if block != nil {
		certDER = block.Bytes
	} else {
		certDER = pemBytes
	}

	thumbprint := sha256.Sum256(certDER)

	// Try to parse with Go's x509 for dates; fall back to time.Now()
	// if the cert uses PQC algorithms that Go can't parse.
	var notBefore, notAfter time.Time
	parsed, parseErr := x509.ParseCertificate(certDER)
	if parseErr == nil {
		notBefore = parsed.NotBefore
		notAfter = parsed.NotAfter
	} else {
		notBefore = time.Now()
		notAfter = notBefore.Add(365 * 24 * time.Hour)
	}

	return &cadb.Certificate{
		ID:               c.SerialNumber,
		SerialNumber:     c.SerialNumber,
		CertBlob:         certDER,
		ValidFrom:        notBefore,
		ValidTo:          notAfter,
		CreatedDate:      notBefore,
		IsRevoked:        c.RevocationDate != "",
		IssuerID:         a.caName,
		ThumbprintSHA256: hex.EncodeToString(thumbprint[:]),
	}, nil
}

func (a *Adapter) doJSON(ctx context.Context, method, path string, body interface{}) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = strings.NewReader(string(data))
	}

	url := a.baseURL + path
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ejbca %s %s: %w", method, path, err)
	}
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		msg, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("ejbca %s %s: HTTP %d: %s", method, path, resp.StatusCode, string(msg))
	}

	return resp, nil
}

// ─── EJBCA REST API DTOs ────────────────────────────────────────────────────

type searchRequest struct {
	Criteria           []searchCriterion `json:"criteria"`
	MaxNumberOfResults int               `json:"max_number_of_results"`
}

type searchCriterion struct {
	Property  string `json:"property"`
	Value     string `json:"value"`
	Operation string `json:"operation"`
}

type searchResponse struct {
	Certificates []certDTO `json:"certificates"`
}

type certDTO struct {
	SerialNumber    string `json:"serial_number"`
	Certificate     string `json:"certificate"` // base64 DER
	RevocationDate  string `json:"revocation_date,omitempty"`
	RevocationReason int   `json:"revocation_reason,omitempty"`
}

type caListResponse struct {
	CertificateAuthorities []caDTO `json:"certificate_authorities"`
}

type caDTO struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}
