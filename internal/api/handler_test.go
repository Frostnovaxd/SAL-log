package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
