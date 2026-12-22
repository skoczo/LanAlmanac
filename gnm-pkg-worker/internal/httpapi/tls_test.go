package httpapi

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"testing"
)

func TestLoadOrGenerateTLSConfig_GeneratesTLS13WithDeterministicSHA256(t *testing.T) {
	cfg, fpHex, err := LoadOrGenerateTLSConfig("", "")
	if err != nil {
		t.Fatalf("unexpected error generating TLS config: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %v, want TLS 1.3 (%v)", cfg.MinVersion, tls.VersionTLS13)
	}
	if len(cfg.Certificates) != 1 || len(cfg.Certificates[0].Certificate) == 0 {
		t.Fatalf("expected 1 generated certificate")
	}
	sum := sha256.Sum256(cfg.Certificates[0].Certificate[0])
	want := hex.EncodeToString(sum[:])
	if fpHex != want {
		t.Fatalf("fingerprint mismatch: got %q, want %q", fpHex, want)
	}
}

