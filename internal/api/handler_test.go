package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Frostnovaxd/SAL-log/internal/auth"
	"github.com/Frostnovaxd/SAL-log/internal/ledger"
	"github.com/Frostnovaxd/SAL-log/internal/manifest"
)

type fakeAppender struct {
	mu      sync.Mutex
	entries map[string]uint64
	nextIdx uint64
}

func newFakeAppender() *fakeAppender {
	return &fakeAppender{entries: make(map[string]uint64)}
}

func (f *fakeAppender) Append(_ context.Context, canonicalBytes []byte) (ledger.AppendResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := string(canonicalBytes)
	if idx, ok := f.entries[key]; ok {
		return ledger.AppendResult{LeafIndex: idx, Deduplicated: true}, nil
	}
	idx := f.nextIdx
	f.nextIdx++
	f.entries[key] = idx
	return ledger.AppendResult{LeafIndex: idx, Deduplicated: false}, nil
}

func makeSignedEnvelope(t *testing.T) []byte {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}

	doc := map[string]any{
		"spec_version": "0.1",
		"event_type":   "SUBMISSION",
		"project": map[string]any{
			"name":    "Test Project",
			"license": "Apache-2.0",
		},
		"signer": map[string]any{
			"key_algorithm": "ed25519",
			"public_key":    "ed25519:" + base64.StdEncoding.EncodeToString(spkiDER),
		},
		"taxonomy": map[string]any{
			"domain": "devtools",
			"tags":   []string{"cli"},
		},
		"claims": map[string]any{
			"target_user":       "Developers automating release provenance.",
			"problem_statement": "Maintaining verifiable manifests across distributed build pipelines is error-prone.",
			"functional_claims": []string{
				"Validates software manifests against a Draft 2020-12 JSON Schema.",
				"Canonicalizes manifest payloads deterministically per RFC 8785.",
				"Signs canonical payloads locally using Ed25519 keys.",
			},
		},
		"technical": map[string]any{
			"languages":  []string{"Go"},
			"platforms":  []string{"linux"},
			"interfaces": []string{"cli"},
			"artifact_proof": map[string]any{
				"type": "git_commit",
				"hash": "8437a7a2b6b47ea74fcf8ec53502ae3ec294db91",
			},
		},
		"domain_profile": map[string]any{
			"profile_type":      "general_software",
			"deployment_model":  "local_binary",
			"primary_workflows": []string{"Generate and sign a manifest from a repository."},
		},
	}

	raw, _ := json.Marshal(doc)
	canonical, err := manifest.Canonicalize(raw)
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	sig := ed25519.Sign(priv, canonical)
	env, _ := json.Marshal(SubmitRequest{
		Manifest:  json.RawMessage(raw),
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
	return env
}

func TestSubmitFlowAndErrors(t *testing.T) {
	schemaPath := filepath.Join("..", "..", "schemas", "manifest-v0.1.schema.json")
	validator, err := manifest.NewValidatorFromFile(schemaPath)
	if err != nil {
		t.Fatalf("NewValidatorFromFile: %v", err)
	}
	authenticator, err := auth.NewBootstrapAuthenticator("test-token")
	if err != nil {
		t.Fatalf("NewBootstrapAuthenticator: %v", err)
	}
	limiter := auth.NewRateLimiter(10, 10)
	h := NewHandler(validator, newFakeAppender(), 256*1024)
	router := h.Routes(authenticator, limiter)

	// 1. Healthz
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", rec.Code)
	}

	// 2. Unauthorized
	env := makeSignedEnvelope(t)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(env)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated submit status = %d, want 401", rec.Code)
	}

	// 3. First valid submission -> 201 Created, leaf_index = 0
	req := httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(env))
	req.Header.Set("Authorization", "Bearer test-token")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("first submit status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp SubmitResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.LeafIndex != 0 || resp.CheckpointURL != "/checkpoint" || resp.ReceivedAtUTC == "" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	// 4. Duplicate submission -> 200 OK, leaf_index = 0, deduplicated = true
	req2 := httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(env))
	req2.Header.Set("Authorization", "Bearer test-token")
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("duplicate submit status = %d, want 200", rec2.Code)
	}

	// 5. Invalid signature -> 401 Unauthorized
	var badSigEnv SubmitRequest
	_ = json.Unmarshal(env, &badSigEnv)
	badSigEnv.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	badSigBytes, _ := json.Marshal(badSigEnv)
	req3 := httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(badSigBytes))
	req3.Header.Set("Authorization", "Bearer test-token")
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d, want 401", rec3.Code)
	}
}

type chunkedReader struct {
	r io.Reader
}

func (c chunkedReader) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func TestOversizedPayload413(t *testing.T) {
	schemaPath := filepath.Join("..", "..", "schemas", "manifest-v0.1.schema.json")
	validator, err := manifest.NewValidatorFromFile(schemaPath)
	if err != nil {
		t.Fatalf("NewValidatorFromFile: %v", err)
	}
	authenticator, err := auth.NewBootstrapAuthenticator("test-token")
	if err != nil {
		t.Fatalf("NewBootstrapAuthenticator: %v", err)
	}
	limiter := auth.NewRateLimiter(100, 100)
	h := NewHandler(validator, newFakeAppender(), 64<<10) // 64 KiB

	srv := httptest.NewServer(h.Routes(authenticator, limiter))
	defer srv.Close()

	// Construct a >64 KiB JSON payload.
	oversized := `{"manifest":{"padding":"` + strings.Repeat("a", 70*1024) + `"},"signature":"AAAA"}`

	t.Run("Content-Length", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/submit", strings.NewReader(oversized))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer test-token")
		req.Header.Set("Content-Type", "application/json")

		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("Content-Length oversized status = %d, want 413 (body=%s)", resp.StatusCode, string(body))
		}
	})

	t.Run("Chunked", func(t *testing.T) {
		// Wrapping in a plain io.Reader forces net/http client to send Transfer-Encoding: chunked.
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/submit", chunkedReader{r: strings.NewReader(oversized)})
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.ContentLength = -1
		req.Header.Set("Authorization", "Bearer test-token")
		req.Header.Set("Content-Type", "application/json")

		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("Chunked oversized status = %d, want 413 (body=%s)", resp.StatusCode, string(body))
		}
	})
}

type fakeNotifier struct {
	mu     sync.Mutex
	events []string
}

func (f *fakeNotifier) Enabled() bool { return true }
func (f *fakeNotifier) Notify(_ context.Context, eventKey, _, _ string) (bool, error) {
	f.mu.Lock()
	f.events = append(f.events, eventKey)
	f.mu.Unlock()
	return true, nil
}
func (f *fakeNotifier) NotifyAsync(eventKey, _, _ string) {
	f.mu.Lock()
	f.events = append(f.events, eventKey)
	f.mu.Unlock()
}

func TestPanicRecoveryMiddleware(t *testing.T) {
	notifier := &fakeNotifier{}
	h := NewHandler(nil, nil, 64<<10).WithNotifier(notifier)

	panicking := h.recoverAndMonitor(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))

	rec := httptest.NewRecorder()
	panicking.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want 500", rec.Code)
	}
	notifier.mu.Lock()
	defer notifier.mu.Unlock()
	if len(notifier.events) != 1 || notifier.events[0] != "http_panic" {
		t.Fatalf("expected http_panic alert, got %v", notifier.events)
	}
}

type staticUserAuth struct {
	userID string
}

func (s staticUserAuth) Authenticate(_ context.Context, _ *http.Request) (string, error) {
	return s.userID, nil
}

func signPayloadEnvelope(t *testing.T, priv ed25519.PrivateKey, doc map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal doc: %v", err)
	}
	canonical, err := manifest.Canonicalize(raw)
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	sig := ed25519.Sign(priv, canonical)
	env, err := json.Marshal(SubmitRequest{
		Manifest:  json.RawMessage(raw),
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return env
}

func TestMetadataUpdateAndVerdictAuthorization(t *testing.T) {
	validator, err := manifest.NewEmbeddedValidator()
	if err != nil {
		t.Fatalf("NewEmbeddedValidator: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubStr := "ed25519:" + base64.RawURLEncoding.EncodeToString(pub)

	validUpdate := map[string]any{
		"spec_version":      "0.1.2",
		"event_type":        "METADATA_UPDATE",
		"target_leaf_index": 0,
		"updated_project": map[string]any{
			"version":      "0.2.0",
			"homepage_url": "https://sal.example.org",
		},
		"signer": map[string]any{
			"key_algorithm": "ed25519",
			"public_key":    pubStr,
		},
	}

	// Regular GitHub user can submit METADATA_UPDATE.
	userRouter := NewHandler(validator, newFakeAppender(), 64<<10).Routes(staticUserAuth{userID: "github:1234"}, auth.NewRateLimiter(100, 100))

	// 1. Valid signed METADATA_UPDATE -> 201 Created
	env := signPayloadEnvelope(t, priv, validUpdate)
	rec := httptest.NewRecorder()
	userRouter.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(env)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid METADATA_UPDATE status = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}

	// 2. Duplicate METADATA_UPDATE -> 200 OK
	recDup := httptest.NewRecorder()
	userRouter.ServeHTTP(recDup, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(env)))
	if recDup.Code != http.StatusOK {
		t.Fatalf("duplicate METADATA_UPDATE status = %d, want 200", recDup.Code)
	}

	// 3. Invalid signature on METADATA_UPDATE -> 401 Unauthorized
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	badSigEnv := signPayloadEnvelope(t, wrongPriv, validUpdate)
	recBadSig := httptest.NewRecorder()
	userRouter.ServeHTTP(recBadSig, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(badSigEnv)))
	if recBadSig.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature METADATA_UPDATE status = %d, want 401", recBadSig.Code)
	}

	// 4. Forbidden fields (claims / artifact_proof) in METADATA_UPDATE -> 400 Bad Request
	for _, field := range []string{"claims", "artifact_proof"} {
		badDoc := map[string]any{
			"spec_version":      "0.1.2",
			"event_type":        "METADATA_UPDATE",
			"target_leaf_index": 0,
			"updated_project":   map[string]any{"version": "0.2.1"},
			field:               map[string]any{"tampered": true},
			"signer": map[string]any{
				"key_algorithm": "ed25519",
				"public_key":    pubStr,
			},
		}
		badEnv := signPayloadEnvelope(t, priv, badDoc)
		recBad := httptest.NewRecorder()
		userRouter.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(badEnv)))
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("METADATA_UPDATE with forbidden %q status = %d, want 400 (body=%s)", field, recBad.Code, recBad.Body.String())
		}
	}

	// 5. VERDICT event rejected for regular GitHub user (403 Forbidden), accepted for bootstrap:admin (201 Created).
	verdictDoc := map[string]any{
		"spec_version":          "0.1",
		"event_type":            "VERDICT",
		"submission_leaf_index": 0,
		"classification":        "ROOT",
		"parent_leaf_index":     nil,
		"confidence":            0.98,
		"rubric_version":        "rubric-v0.1",
		"embedding_model":       "BAAI/bge-m3",
		"judge_model":           "gemini-2.5-pro",
		"matched_candidates":    []any{},
		"rationale":             "No prior submissions exist before leaf index 0; classified as ROOT.",
		"signer": map[string]any{
			"key_algorithm": "ed25519",
			"public_key":    pubStr,
			"signature":     base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
		},
	}
	verdictEnv := signPayloadEnvelope(t, priv, verdictDoc)

	recForbidden := httptest.NewRecorder()
	userRouter.ServeHTTP(recForbidden, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(verdictEnv)))
	if recForbidden.Code != http.StatusForbidden {
		t.Fatalf("VERDICT as github user status = %d, want 403 (body=%s)", recForbidden.Code, recForbidden.Body.String())
	}

	adminRouter := NewHandler(validator, newFakeAppender(), 64<<10).Routes(staticUserAuth{userID: "bootstrap:admin"}, auth.NewRateLimiter(100, 100))
	recAllowed := httptest.NewRecorder()
	adminRouter.ServeHTTP(recAllowed, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(verdictEnv)))
	if recAllowed.Code != http.StatusCreated {
		t.Fatalf("VERDICT as bootstrap:admin status = %d, want 201 (body=%s)", recAllowed.Code, recAllowed.Body.String())
	}
}
