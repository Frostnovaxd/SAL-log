package manifest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
)

func sampleManifest(pubKey string) map[string]any {
	return map[string]any{
		"spec_version": "0.1",
		"event_type":   "SUBMISSION",
		"project": map[string]any{
			"name":           "SAL (Software Authenticity Ledger)",
			"version":        "0.1.0",
			"homepage_url":   "https://github.com/Frostnovaxd/SAL-spec",
			"repository_url": "https://github.com/Frostnovaxd/SAL-spec",
			"license":        "AGPL-3.0-or-later",
		},
		"signer": map[string]any{
			"key_algorithm": "ed25519",
			"public_key":    pubKey,
		},
		"taxonomy": map[string]any{
			"domain":   "security_crypto",
			"cpc_code": "G06F21/00",
			"tags":     []string{"transparency-log", "provenance"},
		},
		"claims": map[string]any{
			"target_user":       "Software creators and AI coding agents seeking verifiable provenance.",
			"problem_statement": "AI-assisted development enables rapid cloning and porting of software without preserving attribution links.",
			"functional_claims": []string{
				"Records signed RFC 8785 canonical JSON manifests in an append-only C2SP tlog-tiles transparency log.",
				"Publishes signed Merkle checkpoints at fixed intervals for offline inclusion verification.",
				"Deduplicates identical canonical submissions using persistent antispam storage.",
			},
		},
		"technical": map[string]any{
			"languages":  []string{"Go"},
			"platforms":  []string{"linux"},
			"interfaces": []string{"rest-api", "tlog-tiles"},
			"artifact_proof": map[string]any{
				"type": "git_commit",
				"hash": "8437a7a2b6b47ea74fcf8ec53502ae3ec294db91",
			},
		},
		"domain_profile": map[string]any{
			"profile_type":     "general_software",
			"deployment_model": "self_hosted_service",
			"data_persistence": "append_only_log",
			"primary_workflows": []string{
				"Submit signed manifest over HTTP and verify Merkle checkpoint inclusion.",
			},
		},
	}
}

func TestCanonicalizeDeterminism(t *testing.T) {
	a := []byte(`{"b": 2, "a": 1, "nested": {"z": true, "m": [3, 2, 1]}}`)
	b := []byte(`{
		"nested": {
			"m": [3,2,1],
			"z": true
		},
		"a": 1,
		"b": 2
	}`)

	ca, err := Canonicalize(a)
	if err != nil {
		t.Fatalf("Canonicalize(a) error: %v", err)
	}
	cb, err := Canonicalize(b)
	if err != nil {
		t.Fatalf("Canonicalize(b) error: %v", err)
	}
	if string(ca) != string(cb) {
		t.Fatalf("canonical outputs differ:\na=%s\nb=%s", ca, cb)
	}
	want := `{"a":1,"b":2,"nested":{"m":[3,2,1],"z":true}}`
	if string(ca) != want {
		t.Fatalf("got %s, want %s", ca, want)
	}
}

func TestSchemaValidation(t *testing.T) {
	schemaPath := filepath.Join("..", "..", "schemas", "manifest-v0.1.schema.json")
	v, err := NewValidatorFromFile(schemaPath)
	if err != nil {
		t.Fatalf("NewValidatorFromFile: %v", err)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubStr := "ed25519:" + base64.RawURLEncoding.EncodeToString(pub)

	validBytes, err := json.Marshal(sampleManifest(pubStr))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, gotPub, err := v.ValidateAndCanonicalize(validBytes); err != nil {
		t.Fatalf("expected valid manifest, got error: %v", err)
	} else if gotPub != pubStr {
		t.Fatalf("extracted pubkey = %q, want %q", gotPub, pubStr)
	}

	// Reject forbidden novelty_claim field (ADR-004: additionalProperties: false on claims).
	invalidDoc := sampleManifest(pubStr)
	invalidDoc["claims"].(map[string]any)["novelty_claim"] = "First ever!"
	invalidBytes, _ := json.Marshal(invalidDoc)
	if err := v.Validate(invalidBytes); err == nil {
		t.Fatal("expected schema validation error for forbidden novelty_claim field, got nil")
	}

	// Reject fewer than 3 functional_claims.
	shortClaims := sampleManifest(pubStr)
	shortClaims["claims"].(map[string]any)["functional_claims"] = []string{"Only one concrete functional claim here."}
	shortBytes, _ := json.Marshal(shortClaims)
	if err := v.Validate(shortBytes); err == nil {
		t.Fatal("expected schema validation error for <3 functional_claims, got nil")
	}
}

func TestVerifySignatureFormats(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}

	payload := []byte(`{"event_type":"SUBMISSION","spec_version":"0.1"}`)
	sig := ed25519.Sign(priv, payload)

	cases := []struct {
		name   string
		pubKey string
		sigStr string
	}{
		{
			name:   "SPKI standard base64 with prefix (OpenSSL/genesis format)",
			pubKey: "ed25519:" + base64.StdEncoding.EncodeToString(spkiDER),
			sigStr: base64.StdEncoding.EncodeToString(sig),
		},
		{
			name:   "Raw 32-byte base64url with prefix",
			pubKey: "ed25519:" + base64.RawURLEncoding.EncodeToString(pub),
			sigStr: base64.RawURLEncoding.EncodeToString(sig),
		},
		{
			name:   "Raw 32-byte hex without prefix",
			pubKey: hex.EncodeToString(pub),
			sigStr: hex.EncodeToString(sig),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifySignature(tc.pubKey, payload, tc.sigStr); err != nil {
				t.Fatalf("VerifySignature failed: %v", err)
			}
		})
	}

	// Tampered payload must fail.
	tampered := []byte(`{"event_type":"SUBMISSION","spec_version":"0.2"}`)
	if err := VerifySignature("ed25519:"+base64.StdEncoding.EncodeToString(spkiDER), tampered, base64.StdEncoding.EncodeToString(sig)); err == nil {
		t.Fatal("expected signature verification to fail on tampered payload")
	}

	// Wrong public key must fail.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifySignature("ed25519:"+base64.RawURLEncoding.EncodeToString(otherPub), payload, base64.StdEncoding.EncodeToString(sig)); err == nil {
		t.Fatal("expected signature verification to fail with wrong public key")
	}
}
