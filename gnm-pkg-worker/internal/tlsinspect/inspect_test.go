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

// TestEmptyIssuerPortainerStyleCert verifies that Go's tlsinspect handles Portainer's default
// self-signed certificate (empty Issuer/Subject DN) that Java 21's X509CertImpl rejects.
func TestEmptyIssuerPortainerStyleCert(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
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

	// 1. Inspect captures fingerprint even with empty Issuer/Subject DN
	info, err := InspectPeerCertificate(context.Background(), "127.0.0.1", port)
	if err != nil {
		t.Fatalf("InspectPeerCertificate failed: %v", err)
	}
	if info.Sha256Fingerprint == "" {
		t.Fatalf("expected non-empty SHA-256 fingerprint")
	}
	if info.TrustedBySystemCa {
		t.Fatalf("expected self-signed cert not to be trusted by system CA")
	}

	// 2. ProxyGet without pinned fingerprint MUST block before sending X-API-Key
	blocked := ProxyGet(context.Background(), ProxyGetRequest{
		URL:     srv.URL + "/api/endpoints",
		Headers: map[string]string{"X-API-Key": "secret-token"},
	})
	if blocked.UntrustedCertificate == nil {
		t.Fatalf("expected UntrustedCertificate when unpinned, got %+v", blocked)
	}
	if receivedApiKey != "" {
		t.Fatalf("API key must NOT be sent over untrusted TLS connection, got %q", receivedApiKey)
	}

	// 3. ProxyGet with exact pinned SHA-256 fingerprint succeeds
	okResp := ProxyGet(context.Background(), ProxyGetRequest{
		URL:                      srv.URL + "/api/endpoints",
		Headers:                  map[string]string{"X-API-Key": "secret-token"},
		PinnedSha256Fingerprints: []string{info.Sha256Fingerprint},
	})
	if okResp.StatusCode != 200 || okResp.Error != "" {
		t.Fatalf("expected 200 OK when pinned, got %+v", okResp)
	}
	if receivedApiKey != "secret-token" {
		t.Fatalf("expected X-API-Key header to be sent when pinned, got %q", receivedApiKey)
	}
}
