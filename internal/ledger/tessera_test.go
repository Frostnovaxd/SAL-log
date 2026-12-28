package ledger

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Frostnovaxd/SAL-log/internal/config"
	"golang.org/x/mod/sumdb/note"
)

func TestCustomOriginCheckpointAndSignature(t *testing.T) {
	const customOrigin = "custom.example.org/sal/v9"

	skey, vkey, err := note.GenerateKey(rand.Reader, customOrigin)
	if err != nil {
		t.Fatalf("note.GenerateKey: %v", err)
	}

	logDir := filepath.Join(t.TempDir(), "log")
	antispamDir := filepath.Join(t.TempDir(), "antispam")

	t.Setenv("SAL_LOG_ORIGIN", customOrigin)
	t.Setenv("SAL_LOG_SIGNING_KEY", skey)
	t.Setenv("SAL_LOG_DIR", logDir)
	t.Setenv("SAL_ANTISPAM_DIR", antispamDir)
	t.Setenv("SAL_CHECKPOINT_INTERVAL", "200ms")
	t.Setenv("SAL_AUTH_MODE", "bootstrap")
	t.Setenv("SAL_BOOTSTRAP_TOKEN", "test-bootstrap-token")

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if cfg.LogOrigin != customOrigin {
		t.Fatalf("cfg.LogOrigin = %q, want %q", cfg.LogOrigin, customOrigin)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	l, err := NewTesseraLedger(ctx, Options{
		LogDir:               cfg.LogDir,
		AntispamDir:          cfg.AntispamDir,
		Origin:               cfg.LogOrigin,
		SigningKey:           cfg.LogSigningKey,
		CheckpointInterval:   cfg.CheckpointInterval,
		AntispamInMemEntries: 1024,
	})
	if err != nil {
		t.Fatalf("NewTesseraLedger: %v", err)
	}

	res, err := l.Append(ctx, []byte(`{"event_type":"SUBMISSION","spec_version":"0.1"}`))
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if res.LeafIndex != 0 {
		t.Fatalf("LeafIndex = %d, want 0", res.LeafIndex)
	}

	// Wait for Tessera to publish the signed checkpoint file.
	checkpointPath := filepath.Join(logDir, "checkpoint")
	var checkpointBytes []byte
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b, readErr := os.ReadFile(checkpointPath)
		if readErr == nil && len(b) > 0 {
			lines := strings.Split(string(b), "\n")
			if len(lines) >= 2 && lines[1] == "1" {
				checkpointBytes = b
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := l.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	if len(checkpointBytes) == 0 {
		t.Fatalf("timed out waiting for checkpoint with tree size 1 at %s", checkpointPath)
	}

	// Verify the first line of /checkpoint matches the configured custom origin.
	lines := strings.Split(string(checkpointBytes), "\n")
	if lines[0] != customOrigin {
		t.Fatalf("checkpoint line 1 = %q, want %q\nfull checkpoint:\n%s", lines[0], customOrigin, string(checkpointBytes))
	}

	// Verify the Ed25519 C2SP note signature covers the checkpoint body (including the origin).
	verifier, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatalf("note.NewVerifier: %v", err)
	}
	opened, err := note.Open(checkpointBytes, note.VerifierList(verifier))
	if err != nil {
		t.Fatalf("note.Open failed to verify checkpoint signature: %v", err)
	}
	if len(opened.Sigs) != 1 || opened.Sigs[0].Name != customOrigin {
		t.Fatalf("unexpected verified signatures: %+v", opened.Sigs)
	}
	if !strings.HasPrefix(opened.Text, customOrigin+"\n1\n") {
		t.Fatalf("verified checkpoint text does not start with custom origin and tree size 1: %q", opened.Text)
	}

	// Tampering with the origin line must invalidate the Ed25519 checkpoint signature.
	tampered := strings.Replace(string(checkpointBytes), customOrigin, "evil.example.org/sal/v9", 1)
	if _, err := note.Open([]byte(tampered), note.VerifierList(verifier)); err == nil {
		t.Fatal("expected note.Open to reject checkpoint with tampered origin")
	}
}

func TestOriginMismatchRejected(t *testing.T) {
	skey, _, err := note.GenerateKey(rand.Reader, "arflabs.dev/sal/v1")
	if err != nil {
		t.Fatalf("note.GenerateKey: %v", err)
	}

	_, err = NewTesseraLedger(context.Background(), Options{
		LogDir:             filepath.Join(t.TempDir(), "log"),
		AntispamDir:        filepath.Join(t.TempDir(), "antispam"),
		Origin:             "arflabs.dev/sal/v2",
		SigningKey:         skey,
		CheckpointInterval: time.Second,
	})
	if err == nil {
		t.Fatal("expected error when SAL_LOG_ORIGIN does not match signing key origin")
	}
}
