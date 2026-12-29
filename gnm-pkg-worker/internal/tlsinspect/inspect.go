package tlsinspect

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	dialTimeout     = 5 * time.Second
	requestTimeout  = 20 * time.Second
	maxResponseSize = 10 << 20 // 10 MiB
)

type InspectRequest struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type PeerCertificateInfo struct {
	Host              string     `json:"host"`
	Port              int        `json:"port"`
	Sha256Fingerprint string     `json:"sha256Fingerprint"`
	SubjectDn         string     `json:"subjectDn"`
	IssuerDn          string     `json:"issuerDn"`
	Sans              string     `json:"sans"`
	NotBefore         *time.Time `json:"notBefore,omitempty"`
	NotAfter          *time.Time `json:"notAfter,omitempty"`
	PemCertificate    string     `json:"pemCertificate"`
	TrustedBySystemCa bool       `json:"trustedBySystemCa"`
}

type ProxyGetRequest struct {
	URL                    string            `json:"url"`
	Headers                map[string]string `json:"headers,omitempty"`
	PinnedSha256Fingerprints []string        `json:"pinnedSha256Fingerprints,omitempty"`
}

type ProxyGetResponse struct {
	StatusCode           int                  `json:"statusCode"`
	Body                 string               `json:"body,omitempty"`
	UntrustedCertificate *PeerCertificateInfo `json:"untrustedCertificate,omitempty"`
	Error                string               `json:"error,omitempty"`
}

type errUntrustedCert struct {
	info *PeerCertificateInfo
}

func (e *errUntrustedCert) Error() string {
	return fmt.Sprintf("untrusted TLS certificate (%s)", e.info.Sha256Fingerprint)
}

// InspectPeerCertificate performs a credential-free TLS handshake to capture the peer leaf
// certificate, including certificates with empty Issuer/Subject DNs (such as Portainer's default
// Go-generated self-signed cert that Java 21 rejects during X.509 parsing).
func InspectPeerCertificate(ctx context.Context, host string, port int) (*PeerCertificateInfo, error) {
	normalizedHost := strings.ToLower(strings.TrimSpace(host))
	if normalizedHost == "" {
		return nil, fmt.Errorf("host is required")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port: %d", port)
	}

	var captured *PeerCertificateInfo
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // Handshake-only inspection; aborted immediately below.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("peer presented no certificates")
			}
			info, err := buildPeerInfo(normalizedHost, port, rawCerts)
			if err != nil {
				return err
			}
			captured = info
			// Always abort handshake after capturing the leaf certificate so no application data can flow.
			return &errUntrustedCert{info: info}
		},
	}
	if net.ParseIP(normalizedHost) == nil {
		tlsCfg.ServerName = normalizedHost
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: dialTimeout},
		Config:    tlsCfg,
	}
	addr := net.JoinHostPort(normalizedHost, fmt.Sprintf("%d", port))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if conn != nil {
		_ = conn.Close()
	}
	if captured != nil {
		return captured, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to inspect TLS certificate for %s:%d: %w", normalizedHost, port, err)
	}
	return nil, fmt.Errorf("peer did not present a TLS certificate for %s:%d", normalizedHost, port)
}

// ProxyGet executes an HTTP/HTTPS GET request with fail-closed TLS verification:
// accepts system-CA-trusted chains OR certificates whose exact leaf SHA-256 fingerprint is in
// PinnedSha256Fingerprints (and within validity window). Never sends headers if TLS verification fails.
func ProxyGet(ctx context.Context, req ProxyGetRequest) ProxyGetResponse {
	parsedURL, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || parsedURL.Host == "" || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		return ProxyGetResponse{Error: "valid http or https url is required"}
	}

	host := strings.ToLower(parsedURL.Hostname())
	port := 443
	if parsedURL.Scheme == "http" {
		port = 80
	}
	if p := parsedURL.Port(); p != "" {
		_, _ = fmt.Sscanf(p, "%d", &port)
	}

	pinSet := make(map[string]struct{}, len(req.PinnedSha256Fingerprints))
	for _, fp := range req.PinnedSha256Fingerprints {
		norm := strings.ToUpper(strings.TrimSpace(fp))
		if norm != "" {
			pinSet[norm] = struct{}{}
		}
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // Custom fail-closed verification enforced in VerifyPeerCertificate.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("empty server certificate chain")
			}
			info, err := buildPeerInfo(host, port, rawCerts)
			if err != nil {
				return err
			}
			if info.TrustedBySystemCa {
				return nil
			}
			if _, ok := pinSet[info.Sha256Fingerprint]; ok {
				now := time.Now()
				if info.NotBefore != nil && now.Before(*info.NotBefore) {
					return fmt.Errorf("pinned certificate is not yet valid")
				}
				if info.NotAfter != nil && now.After(*info.NotAfter) {
					return fmt.Errorf("pinned certificate has expired")
				}
				return nil
			}
			return &errUntrustedCert{info: info}
		},
	}
	if net.ParseIP(host) == nil {
		tlsCfg.ServerName = host
	}

	client := &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         (&net.Dialer{Timeout: dialTimeout}).DialContext,
			TLSHandshakeTimeout: dialTimeout,
			TLSClientConfig:     tlsCfg,
		},
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return ProxyGetResponse{Error: err.Error()}
	}
	for k, v := range req.Headers {
		if strings.TrimSpace(k) != "" {
			httpReq.Header.Set(k, v)
		}
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		var untrusted *errUntrustedCert
		if errors.As(err, &untrusted) {
			return ProxyGetResponse{
				UntrustedCertificate: untrusted.info,
				Error:                untrusted.Error(),
			}
		}
		return ProxyGetResponse{Error: err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return ProxyGetResponse{StatusCode: resp.StatusCode, Error: err.Error()}
	}
	return ProxyGetResponse{
		StatusCode: resp.StatusCode,
		Body:       string(bodyBytes),
	}
}

func buildPeerInfo(host string, port int, rawCerts [][]byte) (*PeerCertificateInfo, error) {
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return nil, fmt.Errorf("failed to parse peer certificate: %w", err)
	}

	sum := sha256.Sum256(leaf.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	fp := strings.Join(parts, ":")

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})

	var sans []string
	sans = append(sans, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}

	intermediates := x509.NewCertPool()
	for _, raw := range rawCerts[1:] {
		if c, perr := x509.ParseCertificate(raw); perr == nil {
			intermediates.AddCert(c)
		}
	}
	trustedBySystem := false
	if _, verr := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Intermediates: intermediates,
	}); verr == nil {
		trustedBySystem = true
	}

	nb := leaf.NotBefore.UTC()
	na := leaf.NotAfter.UTC()
	subject := leaf.Subject.String()
	if subject == "" {
		subject = "(empty)"
	}
	issuer := leaf.Issuer.String()
	if issuer == "" {
		issuer = "(empty)"
	}

	return &PeerCertificateInfo{
		Host:              host,
		Port:              port,
		Sha256Fingerprint: fp,
		SubjectDn:         subject,
		IssuerDn:          issuer,
		Sans:              strings.Join(sans, ", "),
		NotBefore:         &nb,
		NotAfter:          &na,
		PemCertificate:    string(pemBytes),
		TrustedBySystemCa: trustedBySystem,
	}, nil
}
