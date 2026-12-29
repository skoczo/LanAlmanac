package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/skoczo/LanAlmanac/gnm-pkg-worker/internal/tlsinspect"
)

func handleTlsInspect(w http.ResponseWriter, r *http.Request) {
	var req tlsinspect.InspectRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeApiError(w, http.StatusBadRequest, "INVALID_REQUEST", "Invalid JSON payload: "+err.Error(), nil, nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	info, err := tlsinspect.InspectPeerCertificate(ctx, req.Host, req.Port)
	if err != nil {
		writeApiError(w, http.StatusBadGateway, "TLS_INSPECT_FAILED", err.Error(), nil, nil)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func handleHttpProxyGet(w http.ResponseWriter, r *http.Request) {
	var req tlsinspect.ProxyGetRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeApiError(w, http.StatusBadRequest, "INVALID_REQUEST", "Invalid JSON payload: "+err.Error(), nil, nil)
		return
	}
	defer func() {
		for k := range req.Headers {
			req.Headers[k] = ""
		}
	}()

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	resp := tlsinspect.ProxyGet(ctx, req)
	writeJSON(w, http.StatusOK, resp)
}
