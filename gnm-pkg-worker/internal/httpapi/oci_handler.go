package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/skoczo/LanAlmanac/gnm-pkg-worker/internal/oci"
)

func handleOciCheckUpdates(w http.ResponseWriter, r *http.Request) {
	var req oci.CheckUpdatesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeApiError(w, http.StatusBadRequest, "INVALID_REQUEST", "Invalid JSON payload: "+err.Error(), nil, nil)
		return
	}
	defer func() {
		if req.Auth != nil {
			req.Auth.Password = ""
			req.Auth.Username = ""
		}
	}()

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	resp := oci.CheckUpdates(ctx, req)
	writeJSON(w, http.StatusOK, resp)
}
