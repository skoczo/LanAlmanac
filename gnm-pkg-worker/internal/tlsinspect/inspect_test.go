package tlsinspect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

// TestEmptyIssuerPortainerStyleCert verifies that Go's standard TLS verification (without
// InsecureSkipVerify) inspects Portainer's default self-signed cert (empty Issuer/Subject DN),
// blocks unpinned requests before X-API-Key is sent, and trusts the cert once its PEM is pinned.
func TestEmptyIssuerPortainerStyleCert(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		// Exact Portainer default SANs ("localhost, 0.0.0.0") — does NOT include 127.0.0.1!
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("0.0.0.0")},
		// Intentionally empty Subject & Issuer (exact Portainer self-signed cert pattern)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to create cert: %v", err)
	}

	var receivedApiKey string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedApiKey = r.Header.Get("X-API-Key")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"Id":1,"Name":"local"}]`))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	srv.StartTLS()
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	// 1. Inspect captures fingerprint even with empty Issuer/Subject DN and zero InsecureSkipVerify
	info, err := InspectPeerCertificate(context.Background(), "127.0.0.1", port)
	if err != nil {
		t.Fatalf("InspectPeerCertificate failed: %v", err)
	}
	if info.Sha256Fingerprint == "" || info.PemCertificate == "" {
		t.Fatalf("expected non-empty SHA-256 fingerprint and PEM")
	}
	if info.TrustedBySystemCa {
		t.Fatalf("expected self-signed cert not to be trusted by system CA")
	}

	// 2. QueryPortainer without trusted PEM MUST block before sending X-API-Key
	blocked := QueryPortainer(context.Background(), PortainerQueryRequest{
		Scheme:    "https",
		Host:      "127.0.0.1",
		Port:      port,
		Operation: "ENDPOINTS",
		ApiKey:    "secret-token",
	})
	if blocked.UntrustedCertificate == nil {
		t.Fatalf("expected UntrustedCertificate when untrusted, got %+v", blocked)
	}
	if receivedApiKey != "" {
		t.Fatalf("API key must NOT be sent over untrusted TLS connection, got %q", receivedApiKey)
	}

	// 3. QueryPortainer with admin-trusted PEM in RootCAs succeeds with standard TLS verification
	okResp := QueryPortainer(context.Background(), PortainerQueryRequest{
		Scheme:        "https",
		Host:          "127.0.0.1",
		Port:          port,
		Operation:     "ENDPOINTS",
		ApiKey:        "secret-token",
		TrustedCaPems: []string{info.PemCertificate},
	})
	if okResp.StatusCode != 200 || okResp.Error != "" {
		t.Fatalf("expected 200 OK when PEM is trusted, got %+v", okResp)
	}
	if receivedApiKey != "secret-token" {
		t.Fatalf("expected X-API-Key header to be sent when trusted, got %q", receivedApiKey)
	}

	// 4. Link-local / cloud metadata IP MUST be blocked (SSRF protection)
	metaBlocked := QueryPortainer(context.Background(), PortainerQueryRequest{
		Scheme:    "http",
		Host:      "169.254.169.254",
		Port:      80,
		Operation: "STATUS",
	})
	if metaBlocked.Error == "" {
		t.Fatalf("expected cloud metadata IP to be blocked")
	}
}
