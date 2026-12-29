package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/skoczo/LanAlmanac/gnm-pkg-worker/internal/auth"
)

const testWorkerSecret = "0123456789abcdef0123456789abcdef"

func TestHealthEndpoint_RequiresAuth(t *testing.T) {
	fixedNow := time.Unix(1700000000, 0).UTC()
	handler, err := NewHandler(Config{
		AuthSecret:    []byte(testWorkerSecret),
		WorkerVersion: "0.1.0-test",
		NowFn:         func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("unexpected error building handler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /v1/health, got %d", rec.Code)
	}
}

func TestHealthEndpoint_ReturnsContractMetadata(t *testing.T) {
	fixedNow := time.Unix(1700000000, 0).UTC()
	handler, err := NewHandler(Config{
		AuthSecret:    []byte(testWorkerSecret),
		WorkerVersion: "0.1.0-test",
		NowFn:         func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("unexpected error building handler: %v", err)
	}

	ts := strconv.FormatInt(fixedNow.Unix(), 10)
	nonce := "health-metadata-nonce-1"
	sig := auth.ComputeSignatureWithNonce([]byte(testWorkerSecret), http.MethodGet, "/v1/health", ts, nonce, nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set(auth.HeaderTimestamp, ts)
	req.Header.Set(auth.HeaderNonce, nonce)
	req.Header.Set(auth.HeaderSignature, sig)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (body: %s)", rec.Code, rec.Body.String())
	}

	var resp HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode HealthResponse: %v", err)
	}

	if resp.Status != "OK" {
		t.Errorf("status = %q, want OK", resp.Status)
	}
	if resp.ContractVersion != "1.0" {
		t.Errorf("contractVersion = %q, want 1.0", resp.ContractVersion)
	}
	if resp.WorkerVersion != "0.1.0-test" {
		t.Errorf("workerVersion = %q, want 0.1.0-test", resp.WorkerVersion)
	}
	if resp.Implementation != "go" {
		t.Errorf("implementation = %q, want go", resp.Implementation)
	}
	if len(resp.SupportedTransports) != 2 || resp.SupportedTransports[0] != "SSH" || resp.SupportedTransports[1] != "OCI_REGISTRY" {
		t.Errorf("supportedTransports = %v, want [SSH OCI_REGISTRY]", resp.SupportedTransports)
	}
	if len(resp.SupportedParsers) != 4 {
		t.Errorf("supportedParsers = %v, want 4 parsers", resp.SupportedParsers)
	}
	if len(resp.SupportedElevationModes) != 5 ||
		resp.SupportedElevationModes[0] != "NONE" ||
		resp.SupportedElevationModes[1] != "SUDO" {
		t.Errorf("supportedElevationModes = %v, want [NONE SUDO CUSTOM SUDO_NOPASSWD SUDO_PASSWORD]", resp.SupportedElevationModes)
	}
}

func TestHealthEndpoint_ReturnsCertProofOnChallenge(t *testing.T) {
	fixedNow := time.Unix(1700000000, 0).UTC()
	certFP := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	handler, err := NewHandler(Config{
		AuthSecret:       []byte(testWorkerSecret),
		WorkerVersion:    "0.1.0-test",
		TLSCertSHA256Hex: certFP,
		NowFn:            func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ts := strconv.FormatInt(fixedNow.Unix(), 10)
	nonce := "health-challenge-nonce-1"
	challenge := "challenge-abcdef1234567890"
	sig := auth.ComputeSignatureWithNonce([]byte(testWorkerSecret), http.MethodGet, "/v1/health", ts, nonce, nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set(auth.HeaderTimestamp, ts)
	req.Header.Set(auth.HeaderNonce, nonce)
	req.Header.Set(auth.HeaderSignature, sig)
	req.Header.Set(auth.HeaderChallenge, challenge)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	wantProof := auth.ComputeCertProof([]byte(testWorkerSecret), certFP, challenge)
	if got := rec.Header().Get(auth.HeaderCertProof); got != wantProof {
		t.Fatalf("X-GNM-Cert-Proof = %q, want %q", got, wantProof)
	}
}

