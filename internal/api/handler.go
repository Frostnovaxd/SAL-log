package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"github.com/Frostnovaxd/SAL-log/internal/alerts"
	"github.com/Frostnovaxd/SAL-log/internal/auth"
	"github.com/Frostnovaxd/SAL-log/internal/dedup"
	"github.com/Frostnovaxd/SAL-log/internal/ledger"
	"github.com/Frostnovaxd/SAL-log/internal/manifest"
	"github.com/transparency-dev/tessera"
)

const (
	defaultMaxBodyBytes   = 64 << 10 // 64 KiB
	repeated5xxThreshold  = 3
	repeated5xxWindow     = 5 * time.Minute
)

// Appender is the minimal ledger interface required by the HTTP API.
type Appender interface {
	Append(ctx context.Context, canonicalBytes []byte) (ledger.AppendResult, error)
}

// SubmitRequest is the JSON envelope accepted by POST /v1/submit.
// Clients may provide the signed event payload under "manifest" (standard) or "event".
type SubmitRequest struct {
	Manifest  json.RawMessage `json:"manifest"`
	Event     json.RawMessage `json:"event,omitempty"`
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
	dedup        *dedup.Store
	notifier     alerts.Notifier
	maxBodyBytes int64
	now          func() time.Time

	errMu        sync.Mutex
	recent5xx    []time.Time
}

// NewHandler constructs a new API handler.
func NewHandler(validator *manifest.Validator, appender Appender, maxBodyBytes int64) *Handler {
	if maxBodyBytes <= 0 {
		maxBodyBytes = defaultMaxBodyBytes
	}
	return &Handler{
		validator:    validator,
		appender:     appender,
		maxBodyBytes: maxBodyBytes,
		now:          func() time.Time { return time.Now().UTC() },
	}
}

// WithNotifier attaches an optional alert notifier for recovered panics and repeated 5xx errors.
func (h *Handler) WithNotifier(notifier alerts.Notifier) *Handler {
	h.notifier = notifier
	return h
}

// WithDedupStore attaches the persistent three-layer deduplication index.
func (h *Handler) WithDedupStore(store *dedup.Store) *Handler {
	h.dedup = store
	return h
}

// Routes returns an http.Handler with Go 1.22+ method/path routing wrapped in
// panic recovery and 5xx error monitoring middleware.
func (h *Handler) Routes(authenticator auth.Authenticator, limiter *auth.RateLimiter) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.Handle("POST /v1/submit", auth.Middleware(authenticator, limiter, http.HandlerFunc(h.handleSubmit)))
	return h.recoverAndMonitor(mux)
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if !sr.wroteHeader {
		sr.status = code
		sr.wroteHeader = true
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if !sr.wroteHeader {
		sr.status = http.StatusOK
		sr.wroteHeader = true
	}
	return sr.ResponseWriter.Write(p)
}

func (h *Handler) recoverAndMonitor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if p := recover(); p != nil {
				stack := string(debug.Stack())
				slog.Error("recovered http panic",
					"method", r.Method,
					"path", r.URL.Path,
					"panic", fmt.Sprint(p),
					"stack", stack,
				)
				if !rec.wroteHeader {
					writeError(rec, http.StatusInternalServerError, "internal_error", "internal server error")
				}
				if h.notifier != nil && h.notifier.Enabled() {
					h.notifier.NotifyAsync(
						"http_panic",
						"[SAL-log] Recovered HTTP panic",
						fmt.Sprintf("Recovered panic on %s %s:\n%v\n\n%s", r.Method, r.URL.Path, p, stack),
					)
				}
			}
		}()

		next.ServeHTTP(rec, r)

		if rec.status >= http.StatusInternalServerError {
			h.record5xx(r.Method, r.URL.Path, rec.status)
		}
	})
}

func (h *Handler) record5xx(method, path string, status int) {
	if h.notifier == nil || !h.notifier.Enabled() {
		return
	}
	now := h.now()
	cutoff := now.Add(-repeated5xxWindow)

	h.errMu.Lock()
	kept := h.recent5xx[:0]
	for _, ts := range h.recent5xx {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	h.recent5xx = kept
	count := len(h.recent5xx)
	h.errMu.Unlock()

	if count >= repeated5xxThreshold {
		h.notifier.NotifyAsync(
			"http_5xx",
			"[SAL-log] Repeated 5xx HTTP errors",
			fmt.Sprintf("Observed %d 5xx responses within %s (latest: HTTP %d on %s %s).", count, repeated5xxWindow, status, method, path),
		)
	}
}

func (h *Handler) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
	})
}

func (h *Handler) handleSubmit(w http.ResponseWriter, r *http.Request) {
	// Wrap body with MaxBytesReader and read sequentially before writing any response headers.
	r.Body = http.MaxBytesReader(w, r.Body, h.maxBodyBytes)
	defer r.Body.Close()

	rawBody, err := io.ReadAll(r.Body)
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
	if len(req.Manifest) > 0 && len(req.Event) > 0 {
		writeError(w, http.StatusBadRequest, "ambiguous_payload", "provide either 'manifest' or 'event', not both")
		return
	}
	payload := req.Manifest
	if len(payload) == 0 {
		payload = req.Event
	}
	if len(payload) == 0 {
		writeError(w, http.StatusBadRequest, "missing_manifest", "envelope field 'manifest' (or 'event') is required")
		return
	}
	if req.Signature == "" {
		writeError(w, http.StatusBadRequest, "missing_signature", "envelope field 'signature' is required")
		return
	}

	// Step 1 & 2: Dispatch schema validation by event_type and canonicalize via RFC 8785 (JCS).
	validated, err := h.validator.ValidateEventAndCanonicalize(payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_manifest", err.Error())
		return
	}

	// Restrict VERDICT submissions to authorized judge or bootstrap tokens.
	if validated.EventType == manifest.EventTypeVerdict && !auth.IsJudgeOrBootstrap(r.Context()) {
		writeError(w, http.StatusForbidden, "forbidden_event_type", "VERDICT events require an authorized judge or bootstrap token")
		return
	}

	// Step 3: Verify submitter Ed25519 signature over the exact canonicalized bytes.
	if err := manifest.VerifySignature(validated.SignerPubKey, validated.Canonical, req.Signature); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_signature", err.Error())
		return
	}

	// Step 4: Enforce 3-layer deduplication and append canonicalized bytes to Tessera.
	receivedAt := h.now().Format(time.RFC3339)

	var (
		leafIndex    uint64
		deduplicated bool
	)

	if h.dedup != nil {
		idx, origTS, isDup, dedupErr := h.dedup.CheckAndAppend(
			dedup.EntryInput{
				EventType:      validated.EventType,
				CanonicalBytes: validated.Canonical,
				SignerPubKey:   validated.SignerPubKey,
				Signature:      req.Signature,
			},
			receivedAt,
			func() (uint64, bool, error) {
				res, appendErr := h.appender.Append(r.Context(), validated.Canonical)
				if appendErr != nil {
					return 0, false, appendErr
				}
				return res.LeafIndex, res.Deduplicated, nil
			},
		)
		if dedupErr != nil {
			var conflictErr *dedup.ConflictError
			if errors.As(dedupErr, &conflictErr) {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error":               string(conflictErr.Kind),
					"message":             conflictErr.Error(),
					"existing_leaf_index": conflictErr.ExistingLeafIndex,
				})
				return
			}
			if errors.Is(dedupErr, tessera.ErrPushback) {
				w.Header().Set("Retry-After", "5")
				writeError(w, http.StatusServiceUnavailable, "log_busy", "log is experiencing pushback; retry shortly")
				return
			}
			writeError(w, http.StatusInternalServerError, "append_failed", "failed to sequence entry in transparency log")
			return
		}
		leafIndex = idx
		receivedAt = origTS
		deduplicated = isDup
	} else {
		res, appendErr := h.appender.Append(r.Context(), validated.Canonical)
		if appendErr != nil {
			if errors.Is(appendErr, tessera.ErrPushback) {
				w.Header().Set("Retry-After", "5")
				writeError(w, http.StatusServiceUnavailable, "log_busy", "log is experiencing pushback; retry shortly")
				return
			}
			writeError(w, http.StatusInternalServerError, "append_failed", "failed to sequence entry in transparency log")
			return
		}
		leafIndex = res.LeafIndex
		deduplicated = res.Deduplicated
	}

	status := http.StatusCreated
	if deduplicated {
		status = http.StatusOK
	}
	writeJSON(w, status, SubmitResponse{
		LeafIndex:     leafIndex,
		ReceivedAtUTC: receivedAt,
		CheckpointURL: "/checkpoint",
		Deduplicated:  deduplicated,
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
