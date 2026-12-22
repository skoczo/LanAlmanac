package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"time"
)

// LoadOrGenerateTLSConfig loads an existing certificate/key pair if certPath and keyPath
// are non-empty, or generates an in-memory ephemeral ECDSA P-256 self-signed TLS 1.3 cert.
// Returns the configured tls.Config and the lowercase hex SHA-256 fingerprint of the leaf cert.
func LoadOrGenerateTLSConfig(certPath, keyPath string) (*tls.Config, string, error) {
	var cert tls.Certificate
	if certPath != "" && keyPath != "" {
		loaded, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, "", err
		}
		cert = loaded
	} else {
		generated, err := generateSelfSignedCert()
		if err != nil {
			return nil, "", err
		}
		cert = generated
	}

	if len(cert.Certificate) == 0 {
		return nil, "", os.ErrInvalid
	}
	sum := sha256.Sum256(cert.Certificate[0])
	fpHex := hex.EncodeToString(sum[:])

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, fpHex, nil
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "gnm-pkg-worker",
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "pkg-worker", "pkg_worker", "gnm-pkg-worker", "lanalmanac_pkg_worker"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes})
	return tls.X509KeyPair(certPEM, keyPEM)
}

