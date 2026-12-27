package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Frostnovaxd/SAL-log/internal/auth"
	"github.com/Frostnovaxd/SAL-log/internal/ledger"
	"github.com/Frostnovaxd/SAL-log/internal/manifest"
	"github.com/transparency-dev/tessera"
)

// Appender is the minimal ledger interface required by the HTTP API.
type Appender interface {
	Append(ctx context.Context, canonicalBytes []byte) (ledger.AppendResult, error)
}

// SubmitRequest is the JSON envelope accepted by POST /v1/submit.
type SubmitRequest struct {
	Manifest  json.RawMessage `json:"manifest"`
	Signature string          `json:"signature"`
}

// SubmitResponse is returned on successful submission or deduplication.
type SubmitResponse struct {
	LeafIndex     uint64 `json:"leaf_index"`
	ReceivedAtUTC string `json:"received_at_utc"`
	CheckpointURL string `json:"checkpoint_url"`
	Deduplicated  bool   `json:"deduplicated,omitempty"`
}

// Handler wires SAL-log HTTP endpoints.
type Handler struct {
	validator    *manifest.Validator
	appender     Appender
	maxBodyBytes int64
	now          func() time.Time
}

// NewHandler constructs a new API handler.
func NewHandler(validator *manifest.Validator, appender Appender, maxBodyBytes int64) *Handler {
	if maxBodyBytes <= 0 {
		maxBodyBytes = 256 * 1024
	}
	return &Handler{
		validator:    validator,
		appender:     appender,
		maxBodyBytes: maxBodyBytes,
		now:          func() time.Time { return time.Now().UTC() },
	}
}

// Routes returns an http.Handler with Go 1.22+ method/path routing.
func (h *Handler) Routes(authenticator auth.Authenticator, limiter *auth.RateLimiter) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.Handle("POST /v1/submit", auth.Middleware(authenticator, limiter, http.HandlerFunc(h.handleSubmit)))
	return mux
}

func (h *Handler) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
	})
}

func (h *Handler) handleSubmit(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	limitedBody := http.MaxBytesReader(w, r.Body, h.maxBodyBytes)
	rawBody, err := io.ReadAll(limitedBody)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds maximum allowed size")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "failed to read request body")
		return
	}

	var req SubmitRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	if len(req.Manifest) == 0 {
		writeError(w, http.StatusBadRequest, "missing_manifest", "envelope field 'manifest' is required")
		return
	}
	if req.Signature == "" {
		writeError(w, http.StatusBadRequest, "missing_signature", "envelope field 'signature' is required")
		return
	}

	// Step 1 & 2: Validate manifest against manifest-v0.1.schema.json and canonicalize via RFC 8785 (JCS).
	canonicalBytes, pubKeyStr, err := h.validator.ValidateAndCanonicalize(req.Manifest)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_manifest", err.Error())
		return
	}

	// Step 3: Verify submitter Ed25519 signature over the exact canonicalized bytes.
	if err := manifest.VerifySignature(pubKeyStr, canonicalBytes, req.Signature); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_signature", err.Error())
		return
	}

	// Step 4: Append canonicalized bytes to Tessera.
	res, err := h.appender.Append(r.Context(), canonicalBytes)
	if err != nil {
		if errors.Is(err, tessera.ErrPushback) {
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusServiceUnavailable, "log_busy", "log is experiencing pushback; retry shortly")
			return
		}
		writeError(w, http.StatusInternalServerError, "append_failed", "failed to sequence entry in transparency log")
		return
	}

	status := http.StatusCreated
	if res.Deduplicated {
		status = http.StatusOK
	}
	writeJSON(w, status, SubmitResponse{
		LeafIndex:     res.LeafIndex,
		ReceivedAtUTC: h.now().Format(time.RFC3339),
		CheckpointURL: "/checkpoint",
		Deduplicated:  res.Deduplicated,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{
		"error":   code,
		"message": message,
	})
}
