package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	HeaderSignature = "X-GNM-Signature"
	HeaderTimestamp = "X-GNM-Timestamp"
	HeaderNonce     = "X-GNM-Nonce"
	HeaderChallenge = "X-GNM-Challenge"
	HeaderCertProof = "X-GNM-Cert-Proof"
	MaxClockSkew    = 30 * time.Second
	MaxAuthBodySize = 2 << 20 // 2 MiB upper bound on control payloads
	maxSeenNonces   = 10000
)

var (
	ErrMissingSecret = errors.New("gnm-pkg-worker: GNM_PKG_WORKER_AUTH_SECRET must be at least 32 bytes")
)

type apiErrorBody struct {
	ErrorCode string `json:"errorCode"`
	Message   string `json:"message"`
}

// ComputeSignature computes the legacy 5-part lowercase hex HMAC-SHA256.
func ComputeSignature(secret []byte, method, path, timestamp string, body []byte) string {
	return ComputeSignatureWithNonce(secret, method, path, timestamp, "", body)
}

// ComputeSignatureWithNonce computes the lowercase hex HMAC-SHA256 over the canonical request:
// METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + LOWERCASE_HEX(SHA256(body))
func ComputeSignatureWithNonce(secret []byte, method, path, timestamp, nonce string, body []byte) string {
	bodySum := sha256.Sum256(body)
	canonical := strings.ToUpper(method) + "\n" + path + "\n" + timestamp + "\n" + nonce + "\n" + hex.EncodeToString(bodySum[:])

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// ComputeCertProof proves possession of both the TLS leaf certificate and the shared secret:
// HMAC-SHA256(secret, lowercase(certSha256Hex) + "\n" + challenge).
func ComputeCertProof(secret []byte, certSha256Hex, challenge string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(certSha256Hex)) + "\n" + challenge))
	return hex.EncodeToString(mac.Sum(nil))
}

type nonceCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

func newNonceCache() *nonceCache {
	return &nonceCache{entries: make(map[string]time.Time)}
}

func (c *nonceCache) checkAndStore(nonce string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	for k, expiresAt := range c.entries {
		if !now.Before(expiresAt) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) >= maxSeenNonces {
		// Evict arbitrary oldest entries when bounded capacity is reached
		for k := range c.entries {
			delete(c.entries, k)
			if len(c.entries) < maxSeenNonces/2 {
				break
			}
		}
	}
	if _, seen := c.entries[nonce]; seen {
		return false
	}
	c.entries[nonce] = now.Add(MaxClockSkew + 5*time.Second)
	return true
}

// NewMiddleware validates HMAC-SHA256 signatures, +/-30s timestamps, and single-use X-GNM-Nonce values.
func NewMiddleware(secret []byte, nowFn func() time.Time) (func(http.Handler) http.Handler, error) {
	if len(secret) < 32 {
		return nil, ErrMissingSecret
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	keyCopy := make([]byte, len(secret))
	copy(keyCopy, secret)
	nonces := newNonceCache()

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tsHeader := strings.TrimSpace(r.Header.Get(HeaderTimestamp))
			sigHeader := strings.TrimSpace(strings.ToLower(r.Header.Get(HeaderSignature)))
			nonceHeader := strings.TrimSpace(r.Header.Get(HeaderNonce))

			if tsHeader == "" || sigHeader == "" || nonceHeader == "" || len(nonceHeader) > 128 {
				writeUnauthorized(w, "Missing or malformed authentication headers")
				return
			}

			tsSec, err := strconv.ParseInt(tsHeader, 10, 64)
			if err != nil {
				writeUnauthorized(w, "Invalid timestamp header")
				return
			}

			now := nowFn().UTC()
			reqTime := time.Unix(tsSec, 0).UTC()
			skew := now.Sub(reqTime)
			if skew < 0 {
				skew = -skew
			}
			if skew > MaxClockSkew {
				writeUnauthorized(w, "Request timestamp outside allowed clock skew window")
				return
			}

			r.Body = http.MaxBytesReader(w, r.Body, MaxAuthBodySize)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				writeUnauthorized(w, "Failed to read request body")
				return
			}
			r.Body = io.NopCloser(strings.NewReader(string(body)))

			expectedHex := ComputeSignatureWithNonce(keyCopy, r.Method, r.URL.Path, tsHeader, nonceHeader, body)
			providedBytes, err := hex.DecodeString(sigHeader)
			if err != nil {
				writeUnauthorized(w, "Invalid signature encoding")
				return
			}
			expectedBytes, _ := hex.DecodeString(expectedHex)

			if subtle.ConstantTimeCompare(providedBytes, expectedBytes) != 1 {
				writeUnauthorized(w, "Signature verification failed")
				return
			}
			if !nonces.checkAndStore(nonceHeader, now) {
				writeUnauthorized(w, "Nonce already used")
				return
			}

			next.ServeHTTP(w, r)
		})
	}, nil
}

func writeUnauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(apiErrorBody{
		ErrorCode: "AUTH_FAILED",
		Message:   msg,
	})
}
