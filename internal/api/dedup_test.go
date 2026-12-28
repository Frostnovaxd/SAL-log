package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Frostnovaxd/SAL-log/internal/auth"
	"github.com/Frostnovaxd/SAL-log/internal/dedup"
	"github.com/Frostnovaxd/SAL-log/internal/ledger"
	"github.com/Frostnovaxd/SAL-log/internal/manifest"
	"golang.org/x/mod/sumdb/note"
)

func buildSubmissionDoc(pubKeyStr, repoURL, commitHash string, tags []string) map[string]any {
	project := map[string]any{
		"name":    "Dedup Test Project",
		"license": "Apache-2.0",
	}
	if repoURL != "" {
		project["repository_url"] = repoURL
	}
	return map[string]any{
		"spec_version": "0.1.2",
		"event_type":   "SUBMISSION",
		"project":      project,
		"signer": map[string]any{
			"key_algorithm": "ed25519",
			"public_key":    pubKeyStr,
		},
		"taxonomy": map[string]any{
			"domain": "devtools",
			"tags":   tags,
		},
		"claims": map[string]any{
			"target_user":       "Developers automating software provenance manifests.",
			"problem_statement": "Preventing duplicate entries and preserving idempotent retries in an append-only transparency log.",
			"functional_claims": []string{
				"Validates software manifests against JSON Schema Draft 2020-12.",
				"Canonicalizes payloads per RFC 8785 and verifies Ed25519 signatures.",
				"Appends verified entries to a C2SP tlog-tiles transparency log.",
			},
		},
		"technical": map[string]any{
			"languages":  []string{"Go"},
			"platforms":  []string{"linux"},
			"interfaces": []string{"cli"},
			"artifact_proof": map[string]any{
				"type": "git_commit",
				"hash": commitHash,
			},
		},
		"domain_profile": map[string]any{
			"profile_type":      "general_software",
			"deployment_model":  "local_binary",
			"primary_workflows": []string{"Sign and submit a manifest to the transparency log."},
		},
	}
}

func waitForTreeSize(t *testing.T, l *ledger.TesseraLedger, want uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		sz, err := l.LogReader().IntegratedSize(context.Background())
		if err == nil && sz >= want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	sz, _ := l.LogReader().IntegratedSize(context.Background())
	t.Fatalf("timed out waiting for integrated tree size >= %d (got %d)", want, sz)
}

func TestThreeLayerDeduplicationAndBackfill(t *testing.T) {
	const origin = "dedup-test.example.org/sal/v1"
	skey, _, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		t.Fatalf("note.GenerateKey: %v", err)
	}

	tmpDir := t.TempDir()
	logDir := filepath.Join(tmpDir, "log")
	dedupPath := filepath.Join(logDir, ".dedup", "index.jsonl")

	validator, err := manifest.NewEmbeddedValidator()
	if err != nil {
		t.Fatalf("NewEmbeddedValidator: %v", err)
	}

	openStack := func(antispamSubdir string, clock *time.Time) (*ledger.TesseraLedger, *dedup.Store, http.Handler, func()) {
		ctx, cancel := context.WithCancel(context.Background())
		l, err := ledger.NewTesseraLedger(ctx, ledger.Options{
			LogDir:               logDir,
			AntispamDir:          filepath.Join(tmpDir, antispamSubdir),
			Origin:               origin,
			SigningKey:           skey,
			CheckpointInterval:   200 * time.Millisecond,
			AntispamInMemEntries: 1024,
		})
		if err != nil {
			cancel()
			t.Fatalf("NewTesseraLedger: %v", err)
		}

		store, err := dedup.Open(dedupPath)
		if err != nil {
			cancel()
			t.Fatalf("dedup.Open: %v", err)
		}
		if _, err := store.BackfillFromLog(ctx, l.LogReader()); err != nil {
			cancel()
			t.Fatalf("BackfillFromLog: %v", err)
		}

		h := NewHandler(validator, l, 64<<10).WithDedupStore(store)
		h.now = func() time.Time { return *clock }
		router := h.Routes(staticUserAuth{userID: "github:1001"}, auth.NewRateLimiter(100, 100))

		cleanup := func() {
			_ = store.Close()
			shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shCancel()
			_ = l.Shutdown(shCtx)
			cancel()
		}
		return l, store, router, cleanup
	}

	clock := time.Date(2026, 12, 28, 22, 0, 0, 0, time.UTC)
	l, _, router, cleanup := openStack("antispam-1", &clock)

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubAStr := "ed25519:" + base64.RawURLEncoding.EncodeToString(pubA)

	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	pubBStr := "ed25519:" + base64.RawURLEncoding.EncodeToString(pubB)

	const (
		commit1 = "1111111111111111111111111111111111111111"
		commit2 = "2222222222222222222222222222222222222222"
		commit3 = "3333333333333333333333333333333333333333"
	)

	// 1. Initial submission -> 201 Created, leaf_index = 0.
	doc1 := buildSubmissionDoc(pubAStr, "https://github.com/org/repo", commit1, []string{"cli"})
	env1 := signPayloadEnvelope(t, privA, doc1)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(env1)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("initial submit status = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}
	var resp1 SubmitResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp1)
	if resp1.LeafIndex != 0 || resp1.Deduplicated {
		t.Fatalf("unexpected initial response: %+v", resp1)
	}
	waitForTreeSize(t, l, 1)

	// 2. Exact same signed manifest submitted later (different clock / received_at_utc) -> 200 OK, deduplicated: true, original received_at_utc.
	clock = clock.Add(5 * time.Minute)
	recRetry := httptest.NewRecorder()
	router.ServeHTTP(recRetry, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(env1)))
	if recRetry.Code != http.StatusOK {
		t.Fatalf("retry submit status = %d, want 200 (body=%s)", recRetry.Code, recRetry.Body.String())
	}
	var respRetry SubmitResponse
	_ = json.Unmarshal(recRetry.Body.Bytes(), &respRetry)
	if !respRetry.Deduplicated || respRetry.LeafIndex != 0 || respRetry.ReceivedAtUTC != resp1.ReceivedAtUTC {
		t.Fatalf("unexpected retry response: %+v (want leaf=0, orig_ts=%s, dup=true)", respRetry, resp1.ReceivedAtUTC)
	}
	if sz, _ := l.LogReader().IntegratedSize(context.Background()); sz != 1 {
		t.Fatalf("tree_size after Layer 1 dedup = %d, want 1", sz)
	}

	// 3. Layer 2: Same artifact_proof (different case + modified tags) -> 409 Conflict (duplicate_artifact_proof).
	docSameProof := buildSubmissionDoc(pubBStr, "https://github.com/other/fork", "1111111111111111111111111111111111111111", []string{"cli", "git-tool"})
	envSameProof := signPayloadEnvelope(t, privB, docSameProof)

	recProof := httptest.NewRecorder()
	router.ServeHTTP(recProof, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(envSameProof)))
	if recProof.Code != http.StatusConflict {
		t.Fatalf("duplicate artifact_proof status = %d, want 409 (body=%s)", recProof.Code, recProof.Body.String())
	}
	var conflictProof struct {
		Error             string `json:"error"`
		Message           string `json:"message"`
		ExistingLeafIndex uint64 `json:"existing_leaf_index"`
	}
	_ = json.Unmarshal(recProof.Body.Bytes(), &conflictProof)
	if conflictProof.Error != "duplicate_artifact_proof" || conflictProof.ExistingLeafIndex != 0 {
		t.Fatalf("unexpected Layer 2 conflict body: %+v", conflictProof)
	}
	if sz, _ := l.LogReader().IntegratedSize(context.Background()); sz != 1 {
		t.Fatalf("tree_size after Layer 2 conflict = %d, want 1", sz)
	}

	// 4. Layer 3: Same signer + same repository_url (with normalization: uppercase host/path, .git/, http, query/fragment) + different artifact_proof -> 409 Conflict (duplicate_project).
	docSameRepo := buildSubmissionDoc(pubAStr, "http://GitHub.com/Org/Repo.git/?ref=main#readme", commit2, []string{"cli"})
	envSameRepo := signPayloadEnvelope(t, privA, docSameRepo)

	recRepo := httptest.NewRecorder()
	router.ServeHTTP(recRepo, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(envSameRepo)))
	if recRepo.Code != http.StatusConflict {
		t.Fatalf("duplicate project status = %d, want 409 (body=%s)", recRepo.Code, recRepo.Body.String())
	}
	var conflictRepo struct {
		Error             string `json:"error"`
		ExistingLeafIndex uint64 `json:"existing_leaf_index"`
	}
	_ = json.Unmarshal(recRepo.Body.Bytes(), &conflictRepo)
	if conflictRepo.Error != "duplicate_project" || conflictRepo.ExistingLeafIndex != 0 {
		t.Fatalf("unexpected Layer 3 conflict body: %+v", conflictRepo)
	}
	if sz, _ := l.LogReader().IntegratedSize(context.Background()); sz != 1 {
		t.Fatalf("tree_size after Layer 3 conflict = %d, want 1", sz)
	}

	// 5. Different signer + same repository_url + different artifact_proof -> allowed (201 Created, leaf_index = 1).
	docOtherSigner := buildSubmissionDoc(pubBStr, "https://github.com/org/repo", commit2, []string{"cli"})
	envOtherSigner := signPayloadEnvelope(t, privB, docOtherSigner)

	recOther := httptest.NewRecorder()
	router.ServeHTTP(recOther, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(envOtherSigner)))
	if recOther.Code != http.StatusCreated {
		t.Fatalf("different signer same repo status = %d, want 201 (body=%s)", recOther.Code, recOther.Body.String())
	}
	waitForTreeSize(t, l, 2)

	// 6. METADATA_UPDATE targeting leaf 0 still succeeds (201 Created, leaf_index = 2) and bypasses Layers 2 & 3.
	metaUpdate := map[string]any{
		"spec_version":      "0.1.2",
		"event_type":        "METADATA_UPDATE",
		"target_leaf_index": 0,
		"updated_project": map[string]any{
			"version":        "1.0.1",
			"repository_url": "https://github.com/org/repo",
		},
		"signer": map[string]any{
			"key_algorithm": "ed25519",
			"public_key":    pubAStr,
		},
	}
	envMeta := signPayloadEnvelope(t, privA, metaUpdate)

	recMeta := httptest.NewRecorder()
	router.ServeHTTP(recMeta, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(envMeta)))
	if recMeta.Code != http.StatusCreated {
		t.Fatalf("METADATA_UPDATE status = %d, want 201 (body=%s)", recMeta.Code, recMeta.Body.String())
	}
	waitForTreeSize(t, l, 3)

	// Shut down, DELETE the dedup index file completely, and restart to verify tile backfill preserves all 3 layers!
	cleanup()
	if err := os.Remove(dedupPath); err != nil {
		t.Fatalf("remove dedup index file: %v", err)
	}

	clock = clock.Add(10 * time.Minute)
	l2, store2, router2, cleanup2 := openStack("antispam-2", &clock)
	defer cleanup2()

	if got := store2.IndexedCount(); got != 3 {
		t.Fatalf("backfilled IndexedCount = %d, want 3", got)
	}

	// Layer 1 after backfill: exact same signed manifest -> 200 OK, deduplicated: true, leaf_index = 0.
	recAfter1 := httptest.NewRecorder()
	router2.ServeHTTP(recAfter1, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(env1)))
	if recAfter1.Code != http.StatusOK {
		t.Fatalf("post-backfill Layer 1 status = %d, want 200 (body=%s)", recAfter1.Code, recAfter1.Body.String())
	}
	var respAfter1 SubmitResponse
	_ = json.Unmarshal(recAfter1.Body.Bytes(), &respAfter1)
	if !respAfter1.Deduplicated || respAfter1.LeafIndex != 0 {
		t.Fatalf("unexpected post-backfill Layer 1 response: %+v", respAfter1)
	}

	// Layer 2 after backfill: duplicate artifact_proof -> 409 Conflict (duplicate_artifact_proof).
	recAfter2 := httptest.NewRecorder()
	router2.ServeHTTP(recAfter2, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(envSameProof)))
	if recAfter2.Code != http.StatusConflict {
		t.Fatalf("post-backfill Layer 2 status = %d, want 409 (body=%s)", recAfter2.Code, recAfter2.Body.String())
	}

	// Layer 3 after backfill: same signer + normalized repo URL + new commit -> 409 Conflict (duplicate_project).
	docAfter3 := buildSubmissionDoc(pubAStr, "https://GITHUB.COM/ORG/REPO.git/", commit3, []string{"cli"})
	envAfter3 := signPayloadEnvelope(t, privA, docAfter3)
	recAfter3 := httptest.NewRecorder()
	router2.ServeHTTP(recAfter3, httptest.NewRequest(http.MethodPost, "/v1/submit", bytes.NewReader(envAfter3)))
	if recAfter3.Code != http.StatusConflict {
		t.Fatalf("post-backfill Layer 3 status = %d, want 409 (body=%s)", recAfter3.Code, recAfter3.Body.String())
	}

	if sz, _ := l2.LogReader().IntegratedSize(context.Background()); sz != 3 {
		t.Fatalf("final tree_size after backfill checks = %d, want 3", sz)
	}
}
