package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/skoczo/LanAlmanac/gnm-pkg-worker/internal/auth"
)

const ContractVersion = "1.0"

type Config struct {
	AuthSecret       []byte
	WorkerVersion    string
	TLSCertSHA256Hex string
	NowFn            func() time.Time
}

type ApiError struct {
	ErrorCode         string  `json:"errorCode"`
	Message           string  `json:"message"`
	ActualFingerprint *string `json:"actualFingerprint,omitempty"`
	ExitCode          *int    `json:"exitCode,omitempty"`
	Details           *string `json:"details,omitempty"`
}

type HealthResponse struct {
	Status                  string   `json:"status"`
	ContractVersion         string   `json:"contractVersion"`
	WorkerVersion           string   `json:"workerVersion"`
	Implementation          string   `json:"implementation"`
	SupportedTransports     []string `json:"supportedTransports"`
	SupportedParsers        []string `json:"supportedParsers"`
	SupportedElevationModes []string `json:"supportedElevationModes"`
}

// NewHandler constructs the authenticated HTTP handler implementing contract v1.
func NewHandler(cfg Config) (http.Handler, error) {
	authMW, err := auth.NewMiddleware(cfg.AuthSecret, cfg.NowFn)
	if err != nil {
		return nil, err
	}

	certProofSecret := make([]byte, len(cfg.AuthSecret))
	copy(certProofSecret, cfg.AuthSecret)

	version := cfg.WorkerVersion
	if version == "" {
		version = "0.1.0-dev"
	}

	reg := newExecutionRegistry()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		if challenge := strings.TrimSpace(r.Header.Get(auth.HeaderChallenge)); challenge != "" && cfg.TLSCertSHA256Hex != "" {
			w.Header().Set(auth.HeaderCertProof, auth.ComputeCertProof(certProofSecret, cfg.TLSCertSHA256Hex, challenge))
		}
		writeJSON(w, http.StatusOK, HealthResponse{
			Status:              "OK",
			ContractVersion:     ContractVersion,
			WorkerVersion:       version,
			Implementation:      "go",
			SupportedTransports: []string{"SSH", "OCI_REGISTRY"},
			SupportedParsers: []string{
				"DELIMITED",
				"KEY_VALUE_BLOCKS",
				"JSON_MAPPING",
				"REGEX_LINE",
			},
			SupportedElevationModes: []string{
				"NONE",
				"SUDO",
				"CUSTOM",
				"SUDO_NOPASSWD",
				"SUDO_PASSWORD",
			},
		})
	})
	mux.HandleFunc("POST /v1/ssh/fingerprint", handleSshFingerprint)
	mux.HandleFunc("POST /v1/probe", handleProbe)
	mux.HandleFunc("POST /v1/inventory", handleInventory)
	mux.HandleFunc("POST /v1/updates/check", handleUpdatesCheck)
	mux.HandleFunc("POST /v1/patch/execute", reg.handlePatchExecute)
	mux.HandleFunc("POST /v1/executions/{executionId}/cancel", reg.handleCancelExecution)
	mux.HandleFunc("POST /v1/oci/check-updates", handleOciCheckUpdates)
	mux.HandleFunc("POST /v1/tls/inspect", handleTlsInspect)
	mux.HandleFunc("POST /v1/portainer/query", handlePortainerQuery)

	return authMW(mux), nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeApiError(w http.ResponseWriter, status int, code, message string, actualFP *string, exitCode *int) {
	writeJSON(w, status, ApiError{
		ErrorCode:         code,
		Message:           message,
		ActualFingerprint: actualFP,
		ExitCode:          exitCode,
	})
}
