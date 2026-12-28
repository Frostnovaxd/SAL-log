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

func sampleMetadataUpdate(pubKey string) map[string]any {
	return map[string]any{
		"spec_version":      "0.1.2",
		"event_type":        "METADATA_UPDATE",
		"target_leaf_index": 0,
		"updated_project": map[string]any{
			"version":        "0.2.0",
			"homepage_url":   "https://sal.example.org",
			"repository_url": "https://github.com/Frostnovaxd/SAL-spec",
			"canonical_urls": []string{"https://sal.example.org", "https://github.com/Frostnovaxd/SAL-spec"},
			"license":        "AGPL-3.0-or-later",
		},
		"updated_identity_proofs": []map[string]any{
			{
				"type":  "well_known_dns",
				"value": "https://sal.example.org/.well-known/sal.txt",
			},
		},
		"signer": map[string]any{
			"key_algorithm": "ed25519",
			"public_key":    pubKey,
		},
	}
}

func TestMetadataUpdateSchemaValidation(t *testing.T) {
	v, err := NewEmbeddedValidator()
	if err != nil {
		t.Fatalf("NewEmbeddedValidator: %v", err)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubStr := "ed25519:" + base64.RawURLEncoding.EncodeToString(pub)

	// Valid METADATA_UPDATE with updated_project + updated_identity_proofs.
	validBytes, _ := json.Marshal(sampleMetadataUpdate(pubStr))
	res, err := v.ValidateEventAndCanonicalize(validBytes)
	if err != nil {
		t.Fatalf("expected valid METADATA_UPDATE, got error: %v", err)
	}
	if res.EventType != EventTypeMetadataUpdate {
		t.Fatalf("EventType = %q, want %q", res.EventType, EventTypeMetadataUpdate)
	}
	if res.SignerPubKey != pubStr {
		t.Fatalf("SignerPubKey = %q, want %q", res.SignerPubKey, pubStr)
	}

	// Valid METADATA_UPDATE with only updated_identity_proofs.
	onlyProofs := sampleMetadataUpdate(pubStr)
	delete(onlyProofs, "updated_project")
	onlyProofsBytes, _ := json.Marshal(onlyProofs)
	if err := v.Validate(onlyProofsBytes); err != nil {
		t.Fatalf("expected valid identity-proofs-only METADATA_UPDATE, got: %v", err)
	}

	// Reject forbidden top-level fields (claims, artifact_proof, taxonomy, technical, domain_profile).
	forbiddenCases := []struct {
		name  string
		field string
		value any
	}{
		{"forbidden claims", "claims", map[string]any{"problem_statement": "mutated claim"}},
		{"forbidden artifact_proof", "artifact_proof", map[string]any{"type": "git_commit", "hash": "8437a7a2b6b47ea74fcf8ec53502ae3ec294db91"}},
		{"forbidden taxonomy", "taxonomy", map[string]any{"domain": "devtools", "tags": []string{"cli"}}},
		{"forbidden technical", "technical", map[string]any{"languages": []string{"Go"}}},
		{"forbidden domain_profile", "domain_profile", map[string]any{"profile_type": "general_software"}},
	}
	for _, tc := range forbiddenCases {
		t.Run(tc.name, func(t *testing.T) {
			doc := sampleMetadataUpdate(pubStr)
			doc[tc.field] = tc.value
			raw, _ := json.Marshal(doc)
			if err := v.Validate(raw); err == nil {
				t.Fatalf("expected schema validation failure when %q is present", tc.field)
			}
		})
	}

	// Reject forbidden artifact_proof nested inside updated_project.
	nestedForbidden := sampleMetadataUpdate(pubStr)
	nestedForbidden["updated_project"].(map[string]any)["artifact_proof"] = map[string]any{
		"type": "git_commit",
		"hash": "8437a7a2b6b47ea74fcf8ec53502ae3ec294db91",
	}
	nestedBytes, _ := json.Marshal(nestedForbidden)
	if err := v.Validate(nestedBytes); err == nil {
		t.Fatal("expected schema validation failure when artifact_proof is inside updated_project")
	}

	// Reject METADATA_UPDATE with neither updated_project nor updated_identity_proofs.
	emptyUpdate := sampleMetadataUpdate(pubStr)
	delete(emptyUpdate, "updated_project")
	delete(emptyUpdate, "updated_identity_proofs")
	emptyBytes, _ := json.Marshal(emptyUpdate)
	if err := v.Validate(emptyBytes); err == nil {
		t.Fatal("expected schema validation failure when both updated_project and updated_identity_proofs are omitted")
	}

	// Reject unknown event_type.
	unknown := sampleMetadataUpdate(pubStr)
	unknown["event_type"] = "UNKNOWN_EVENT"
	unknownBytes, _ := json.Marshal(unknown)
	if err := v.Validate(unknownBytes); err == nil {
		t.Fatal("expected failure for unknown event_type")
	}
}
