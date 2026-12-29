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
	"strconv"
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

type PortainerQueryRequest struct {
	Scheme         string   `json:"scheme"`
	Host           string   `json:"host"`
	Port           int      `json:"port"`
	Operation      string   `json:"operation"` // STATUS | ENDPOINTS | CONTAINERS
	EndpointId     string   `json:"endpointId,omitempty"`
	IncludeStopped bool     `json:"includeStopped,omitempty"`
	ApiKey         string   `json:"apiKey,omitempty"`
	TrustedCaPems  []string `json:"trustedCaPems,omitempty"`
}

type PortainerQueryResponse struct {
	StatusCode           int                  `json:"statusCode"`
	Body                 string               `json:"body,omitempty"`
	UntrustedCertificate *PeerCertificateInfo `json:"untrustedCertificate,omitempty"`
	Error                string               `json:"error,omitempty"`
}

// InspectPeerCertificate performs a standard, verified TLS handshake (without InsecureSkipVerify).
// When the peer presents a self-signed or untrusted certificate (including Portainer's default
// Go-generated cert with an empty Issuer/Subject DN), Go aborts the handshake and exposes the leaf
// *x509.Certificate on the typed x509 error so administrators can review its SHA-256 fingerprint.
func InspectPeerCertificate(ctx context.Context, host string, port int) (*PeerCertificateInfo, error) {
	normalizedHost := strings.ToLower(strings.TrimSpace(host))
	if err := validateHostPort(normalizedHost, port); err != nil {
		return nil, err
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if net.ParseIP(normalizedHost) == nil {
		tlsCfg.ServerName = normalizedHost
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: dialTimeout},
		Config:    tlsCfg,
	}
	addr := net.JoinHostPort(normalizedHost, strconv.Itoa(port))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err == nil {
		defer func() { _ = conn.Close() }()
		if tlsConn, ok := conn.(*tls.Conn); ok {
			certs := tlsConn.ConnectionState().PeerCertificates
			if len(certs) > 0 {
				return certToPeerInfo(normalizedHost, port, certs[0], true), nil
			}
		}
		return nil, fmt.Errorf("peer did not present a TLS certificate for %s:%d", normalizedHost, port)
	}

	if leaf := extractCertFromVerifyError(err); leaf != nil {
		return certToPeerInfo(normalizedHost, port, leaf, false), nil
	}
	return nil, fmt.Errorf("failed to inspect TLS certificate for %s:%d: %w", normalizedHost, port, err)
}

// QueryPortainer executes a strictly allowlisted Portainer API GET request using standard TLS
// verification (SystemCertPool + optional admin-trusted certificate PEMs). Never uses
// InsecureSkipVerify and never transmits ApiKey over an untrusted TLS connection.
func QueryPortainer(ctx context.Context, req PortainerQueryRequest) PortainerQueryResponse {
	var fixedScheme string
	switch strings.ToLower(strings.TrimSpace(req.Scheme)) {
	case "http":
		fixedScheme = "http"
	case "https":
		fixedScheme = "https"
	default:
		return PortainerQueryResponse{Error: "scheme must be http or https"}
	}
	host := strings.ToLower(strings.TrimSpace(req.Host))
	if err := validateHostPort(host, req.Port); err != nil {
		return PortainerQueryResponse{Error: err.Error()}
	}

	apiPath, err := resolveAllowlistedPortainerPath(req.Operation, req.EndpointId, req.IncludeStopped)
	if err != nil {
		return PortainerQueryResponse{Error: err.Error()}
	}

	resolvedIP, err := resolveSafeTargetIP(ctx, host)
	if err != nil {
		return PortainerQueryResponse{Error: err.Error()}
	}
	portNum := req.Port
	dialAddr := net.JoinHostPort(resolvedIP, strconv.Itoa(portNum))

	rootCAs, err := x509.SystemCertPool()
	if err != nil || rootCAs == nil {
		rootCAs = x509.NewCertPool()
	}
	pinnedFingerprints := make(map[string]struct{})
	verifyServerName := host
	for _, pemData := range req.TrustedCaPems {
		if strings.TrimSpace(pemData) == "" {
			continue
		}
		rootCAs.AppendCertsFromPEM([]byte(pemData))
		if block, _ := pem.Decode([]byte(pemData)); block != nil {
			if cert, cerr := x509.ParseCertificate(block.Bytes); cerr == nil {
				pinnedFingerprints[sha256Fingerprint(cert.Raw)] = struct{}{}
				// Portainer's default self-signed cert has SANs "localhost, 0.0.0.0" instead of the LAN IP.
				// When an admin explicitly pinned this cert for (host, port), match Go's standard TLS
				// hostname check against the pinned cert's SAN while enforcing exact leaf SHA-256 pin below.
				if cert.VerifyHostname(host) != nil {
					if len(cert.DNSNames) > 0 {
						verifyServerName = cert.DNSNames[0]
					} else if len(cert.IPAddresses) > 0 {
						verifyServerName = cert.IPAddresses[0].String()
					}
				}
			}
		}
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    rootCAs,
		ServerName: verifyServerName,
	}
	if len(pinnedFingerprints) > 0 {
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("empty peer certificate chain")
			}
			fp := sha256Fingerprint(rawCerts[0])
			if _, ok := pinnedFingerprints[fp]; !ok {
				return fmt.Errorf("peer certificate fingerprint %s does not match admin-pinned certificate", fp)
			}
			return nil
		}
	}

	netDialer := &net.Dialer{Timeout: dialTimeout}
	client := &http.Client{
		Timeout: requestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				return netDialer.DialContext(dialCtx, network, dialAddr)
			},
			TLSHandshakeTimeout: dialTimeout,
			TLSClientConfig:     tlsCfg,
		},
	}

	// Use fixed internal authority on the request URL; DialContext connects to the validated
	// resolvedIP and Host/SNI carry the validated Portainer host.
	fixedAuthority := "portainer.internal"
	targetURL := fixedScheme + "://" + fixedAuthority + apiPath
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return PortainerQueryResponse{Error: err.Error()}
	}
	httpReq.Host = net.JoinHostPort(host, strconv.Itoa(portNum))
	httpReq.Header.Set("Accept", "application/json")
	if strings.TrimSpace(req.ApiKey) != "" {
		httpReq.Header.Set("X-API-Key", req.ApiKey)
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		if leaf := extractCertFromVerifyError(err); leaf != nil {
			info := certToPeerInfo(host, req.Port, leaf, false)
			return PortainerQueryResponse{
				UntrustedCertificate: info,
				Error:                fmt.Sprintf("untrusted TLS certificate (%s)", info.Sha256Fingerprint),
			}
		}
		return PortainerQueryResponse{Error: err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return PortainerQueryResponse{StatusCode: resp.StatusCode, Error: err.Error()}
	}
	return PortainerQueryResponse{
		StatusCode: resp.StatusCode,
		Body:       string(bodyBytes),
	}
}

func resolveAllowlistedPortainerPath(operation, endpointId string, includeStopped bool) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(operation)) {
	case "STATUS":
		return "/api/status", nil
	case "ENDPOINTS":
		return "/api/endpoints", nil
	case "CONTAINERS":
		parsedId, err := strconv.Atoi(strings.TrimSpace(endpointId))
		if err != nil || parsedId <= 0 {
			return "", fmt.Errorf("invalid endpointId")
		}
		return "/api/endpoints/" + strconv.Itoa(parsedId) + "/docker/containers/json?all=" + strconv.FormatBool(includeStopped), nil
	default:
		return "", fmt.Errorf("unsupported Portainer operation: %s", operation)
	}
}

func validateHostPort(host string, port int) error {
	if host == "" || strings.ContainsAny(host, "/\\@?#: \t\r\n") && net.ParseIP(host) == nil {
		return fmt.Errorf("invalid host: %q", host)
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port: %d", port)
	}
	return nil
}

// resolveSafeTargetIP resolves host to an IP address and rejects link-local / cloud metadata
// (169.254.0.0/16, fe80::/10), unspecified (0.0.0.0, ::), and multicast addresses to prevent SSRF.
func resolveSafeTargetIP(ctx context.Context, host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if err := checkSafeIP(ip); err != nil {
			return "", err
		}
		return ip.String(), nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("failed to resolve host %q", host)
	}
	for _, ip := range ips {
		if err := checkSafeIP(ip); err != nil {
			return "", err
		}
	}
	return ips[0].String(), nil
}

func checkSafeIP(ip net.IP) error {
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("blocked target IP address: %s", ip.String())
	}
	return nil
}

func extractCertFromVerifyError(err error) *x509.Certificate {
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) && unknownAuth.Cert != nil {
		return unknownAuth.Cert
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) && hostErr.Certificate != nil {
		return hostErr.Certificate
	}
	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &invalidErr) && invalidErr.Cert != nil {
		return invalidErr.Cert
	}
	return nil
}

func sha256Fingerprint(raw []byte) string {
	sum := sha256.Sum256(raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func certToPeerInfo(host string, port int, leaf *x509.Certificate, trustedBySystem bool) *PeerCertificateInfo {
	fp := sha256Fingerprint(leaf.Raw)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})

	var sans []string
	sans = append(sans, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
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
	}
}
