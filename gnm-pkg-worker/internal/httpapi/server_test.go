package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/skoczo/LanAlmanac/gnm-pkg-worker/internal/auth"
)

func TestHealthCertProofSurvivesCallerSecretZeroization(t *testing.T) {
	originalSecret := []byte("0123456789abcdef0123456789abcdef")
	callerSecret := make([]byte, len(originalSecret))
	copy(callerSecret, originalSecret)

	const certSHA256 = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	const challenge = "test-challenge-nonce"
	now := time.Unix(1700000000, 0).UTC()

	handler, err := NewHandler(Config{
		AuthSecret:       callerSecret,
		WorkerVersion:    "test",
		TLSCertSHA256Hex: certSHA256,
		NowFn:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}

	// Simulate cmd/worker/main.go clearing its secret buffer after NewHandler returns.
	clear(callerSecret)

	ts := strconv.FormatInt(now.Unix(), 10)
	nonce := "nonce-1"
	sig := auth.ComputeSignatureWithNonce(originalSecret, http.MethodGet, "/v1/health", ts, nonce, nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set(auth.HeaderTimestamp, ts)
	req.Header.Set(auth.HeaderNonce, nonce)
	req.Header.Set(auth.HeaderSignature, sig)
	req.Header.Set(auth.HeaderChallenge, challenge)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	expectedProof := auth.ComputeCertProof(originalSecret, certSHA256, challenge)
	if got := rec.Header().Get(auth.HeaderCertProof); got != expectedProof {
		t.Fatalf("expected %s=%q, got %q", auth.HeaderCertProof, expectedProof, got)
	}
}
