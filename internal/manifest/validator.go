package manifest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/gowebpki/jcs"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Validator validates SAL Functional Manifests against the JSON Schema (Draft 2020-12)
// and canonicalizes them according to RFC 8785 (JCS).
type Validator struct {
	schema *jsonschema.Schema
}

// NewValidatorFromFile compiles a JSON Schema from a local file path.
func NewValidatorFromFile(schemaPath string) (*Validator, error) {
	data, err := os.ReadFile(schemaPath)
	if err != nil {
		return nil, fmt.Errorf("read schema %s: %w", schemaPath, err)
	}
	return NewValidatorFromBytes(schemaPath, data)
}

// NewValidatorFromBytes compiles a JSON Schema from raw JSON bytes.
func NewValidatorFromBytes(resourceURL string, schemaJSON []byte) (*Validator, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaJSON))
	if err != nil {
		return nil, fmt.Errorf("unmarshal schema JSON: %w", err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(resourceURL, doc); err != nil {
		return nil, fmt.Errorf("add schema resource: %w", err)
	}
	s, err := c.Compile(resourceURL)
	if err != nil {
		return nil, fmt.Errorf("compile schema: %w", err)
	}
	return &Validator{schema: s}, nil
}

// Validate checks raw manifest JSON bytes against the compiled SAL manifest schema.
func (v *Validator) Validate(manifestJSON []byte) error {
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(manifestJSON))
	if err != nil {
		return fmt.Errorf("invalid manifest JSON: %w", err)
	}
	if err := v.schema.Validate(inst); err != nil {
		return fmt.Errorf("manifest schema validation failed: %w", err)
	}
	return nil
}

// Canonicalize transforms valid UTF-8 JSON bytes into RFC 8785 (JCS) canonical form.
func Canonicalize(manifestJSON []byte) ([]byte, error) {
	canonical, err := jcs.Transform(manifestJSON)
	if err != nil {
		return nil, fmt.Errorf("RFC 8785 canonicalization failed: %w", err)
	}
	return canonical, nil
}

// ValidateAndCanonicalize validates the manifest against the schema, canonicalizes it
// per RFC 8785, and returns the canonical bytes along with the extracted signer public key string.
func (v *Validator) ValidateAndCanonicalize(manifestJSON []byte) (canonical []byte, signerPubKey string, err error) {
	if err := v.Validate(manifestJSON); err != nil {
		return nil, "", err
	}
	canonical, err = Canonicalize(manifestJSON)
	if err != nil {
		return nil, "", err
	}

	var meta struct {
		Signer struct {
			KeyAlgorithm string `json:"key_algorithm"`
			PublicKey    string `json:"public_key"`
		} `json:"signer"`
	}
	if err := json.Unmarshal(canonical, &meta); err != nil {
		return nil, "", fmt.Errorf("extract signer metadata: %w", err)
	}
	if meta.Signer.KeyAlgorithm != "ed25519" {
		return nil, "", fmt.Errorf("unsupported signer key_algorithm %q", meta.Signer.KeyAlgorithm)
	}
	if meta.Signer.PublicKey == "" {
		return nil, "", fmt.Errorf("missing signer.public_key")
	}
	return canonical, meta.Signer.PublicKey, nil
}
