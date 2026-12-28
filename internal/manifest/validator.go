package manifest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/Frostnovaxd/SAL-log/schemas"
	"github.com/gowebpki/jcs"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	EventTypeSubmission        = "SUBMISSION"
	EventTypeMetadataUpdate    = "METADATA_UPDATE"
	EventTypeVerdict           = "VERDICT"
	EventTypeDispute           = "DISPUTE"
	EventTypeDisputeResolution = "DISPUTE_RESOLUTION"

	manifestSchemaID = "https://raw.githubusercontent.com/Frostnovaxd/SAL-spec/main/schemas/manifest-v0.1.schema.json"
	eventsSchemaID   = "https://raw.githubusercontent.com/Frostnovaxd/SAL-spec/main/schemas/events-v0.1.schema.json"
)

// ValidationResult holds the validated event metadata and RFC 8785 canonical bytes.
type ValidationResult struct {
	EventType    string
	Canonical    []byte
	SignerPubKey string
}

// Validator validates SAL log events against embedded (or file-loaded) Draft 2020-12
// JSON Schemas and canonicalizes them according to RFC 8785 (JCS).
type Validator struct {
	manifestSchema       *jsonschema.Schema
	eventsSchema         *jsonschema.Schema
	metadataUpdateSchema *jsonschema.Schema
}

// NewEmbeddedValidator compiles the embedded manifest-v0.1.schema.json and events-v0.1.schema.json.
func NewEmbeddedValidator() (*Validator, error) {
	return newValidator(schemas.ManifestV01, schemas.EventsV01)
}

// NewValidatorFromFile compiles a manifest schema from a local file path alongside
// the embedded events-v0.1.schema.json.
func NewValidatorFromFile(schemaPath string) (*Validator, error) {
	data, err := os.ReadFile(schemaPath)
	if err != nil {
		return nil, fmt.Errorf("read schema %s: %w", schemaPath, err)
	}
	return newValidator(data, schemas.EventsV01)
}

// NewValidatorFromBytes compiles a manifest JSON Schema from raw bytes alongside
// the embedded events-v0.1.schema.json.
func NewValidatorFromBytes(_ string, manifestSchemaJSON []byte) (*Validator, error) {
	return newValidator(manifestSchemaJSON, schemas.EventsV01)
}

func newValidator(manifestSchemaJSON, eventsSchemaJSON []byte) (*Validator, error) {
	manifestDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(manifestSchemaJSON))
	if err != nil {
		return nil, fmt.Errorf("unmarshal manifest schema JSON: %w", err)
	}
	eventsDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(eventsSchemaJSON))
	if err != nil {
		return nil, fmt.Errorf("unmarshal events schema JSON: %w", err)
	}

	c := jsonschema.NewCompiler()
	if err := c.AddResource(manifestSchemaID, manifestDoc); err != nil {
		return nil, fmt.Errorf("add manifest schema resource: %w", err)
	}
	if err := c.AddResource(eventsSchemaID, eventsDoc); err != nil {
		return nil, fmt.Errorf("add events schema resource: %w", err)
	}

	manifestSchema, err := c.Compile(manifestSchemaID)
	if err != nil {
		return nil, fmt.Errorf("compile manifest schema: %w", err)
	}
	eventsSchema, err := c.Compile(eventsSchemaID)
	if err != nil {
		return nil, fmt.Errorf("compile events schema: %w", err)
	}
	metadataUpdateSchema, err := c.Compile(eventsSchemaID + "#/$defs/metadata_update_event")
	if err != nil {
		return nil, fmt.Errorf("compile metadata_update_event schema: %w", err)
	}

	return &Validator{
		manifestSchema:       manifestSchema,
		eventsSchema:         eventsSchema,
		metadataUpdateSchema: metadataUpdateSchema,
	}, nil
}

// Validate checks raw event JSON bytes against the appropriate SAL schema based on event_type.
func (v *Validator) Validate(payloadJSON []byte) error {
	_, err := v.validateByEventType(payloadJSON)
	return err
}

func (v *Validator) validateByEventType(payloadJSON []byte) (string, error) {
	var header struct {
		EventType string `json:"event_type"`
	}
	if err := json.Unmarshal(payloadJSON, &header); err != nil {
		return "", fmt.Errorf("invalid payload JSON: %w", err)
	}

	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(payloadJSON))
	if err != nil {
		return "", fmt.Errorf("invalid payload JSON: %w", err)
	}

	switch header.EventType {
	case EventTypeSubmission:
		if err := v.manifestSchema.Validate(inst); err != nil {
			return "", fmt.Errorf("SUBMISSION schema validation failed: %w", err)
		}
	case EventTypeMetadataUpdate:
		if err := v.metadataUpdateSchema.Validate(inst); err != nil {
			return "", fmt.Errorf("METADATA_UPDATE schema validation failed: %w", err)
		}
	case EventTypeVerdict, EventTypeDispute, EventTypeDisputeResolution:
		if err := v.eventsSchema.Validate(inst); err != nil {
			return "", fmt.Errorf("%s schema validation failed: %w", header.EventType, err)
		}
	default:
		return "", fmt.Errorf("unsupported or missing event_type %q", header.EventType)
	}

	return header.EventType, nil
}

// Canonicalize transforms valid UTF-8 JSON bytes into RFC 8785 (JCS) canonical form.
func Canonicalize(payloadJSON []byte) ([]byte, error) {
	canonical, err := jcs.Transform(payloadJSON)
	if err != nil {
		return nil, fmt.Errorf("RFC 8785 canonicalization failed: %w", err)
	}
	return canonical, nil
}

// ValidateEventAndCanonicalize dispatches schema validation by event_type, canonicalizes the
// payload per RFC 8785 (JCS), and extracts the signer's Ed25519 public key.
func (v *Validator) ValidateEventAndCanonicalize(payloadJSON []byte) (ValidationResult, error) {
	eventType, err := v.validateByEventType(payloadJSON)
	if err != nil {
		return ValidationResult{}, err
	}
	canonical, err := Canonicalize(payloadJSON)
	if err != nil {
		return ValidationResult{}, err
	}

	var meta struct {
		Signer struct {
			KeyAlgorithm string `json:"key_algorithm"`
			PublicKey    string `json:"public_key"`
		} `json:"signer"`
	}
	if err := json.Unmarshal(canonical, &meta); err != nil {
		return ValidationResult{}, fmt.Errorf("extract signer metadata: %w", err)
	}
	if meta.Signer.KeyAlgorithm != "ed25519" {
		return ValidationResult{}, fmt.Errorf("unsupported signer key_algorithm %q", meta.Signer.KeyAlgorithm)
	}
	if meta.Signer.PublicKey == "" {
		return ValidationResult{}, fmt.Errorf("missing signer.public_key")
	}

	return ValidationResult{
		EventType:    eventType,
		Canonical:    canonical,
		SignerPubKey: meta.Signer.PublicKey,
	}, nil
}

// ValidateAndCanonicalize validates a payload, canonicalizes it per RFC 8785, and returns
// the canonical bytes along with the extracted signer public key string.
func (v *Validator) ValidateAndCanonicalize(payloadJSON []byte) (canonical []byte, signerPubKey string, err error) {
	res, err := v.ValidateEventAndCanonicalize(payloadJSON)
	if err != nil {
		return nil, "", err
	}
	return res.Canonical, res.SignerPubKey, nil
}
