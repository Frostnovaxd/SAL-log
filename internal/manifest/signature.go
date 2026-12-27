package manifest

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ParseEd25519PublicKey parses a SAL signer.public_key string into an ed25519.PublicKey.
// It accepts an optional "ed25519:" prefix and decodes raw 32-byte keys or ASN.1 SPKI DER
// keys encoded in standard base64, base64url, or hex.
func ParseEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "ed25519:")
	if s == "" {
		return nil, errors.New("empty public key")
	}

	decoded, err := decodeFlexible(s)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}

	if len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), nil
	}

	// Fallback: ASN.1 SubjectPublicKeyInfo (SPKI DER), e.g., OpenSSL pubout format.
	pub, err := x509.ParsePKIXPublicKey(decoded)
	if err != nil {
		return nil, fmt.Errorf("unsupported ed25519 public key format (got %d bytes): %w", len(decoded), err)
	}
	edPub, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is %T, expected ed25519.PublicKey", pub)
	}
	return edPub, nil
}

// VerifySignature verifies an encoded Ed25519 signature over canonicalBytes using the
// provided SAL signer.public_key string.
func VerifySignature(pubKeyStr string, canonicalBytes []byte, signatureStr string) error {
	pubKey, err := ParseEd25519PublicKey(pubKeyStr)
	if err != nil {
		return err
	}

	sigBytes, err := decodeFlexible(strings.TrimSpace(signatureStr))
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("invalid ed25519 signature length: got %d, want %d", len(sigBytes), ed25519.SignatureSize)
	}

	if !ed25519.Verify(pubKey, canonicalBytes, sigBytes) {
		return errors.New("ed25519 signature verification failed")
	}
	return nil
}

// decodeFlexible tries standard base64, raw standard base64, base64url, raw base64url, and hex.
func decodeFlexible(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty encoded string")
	}
	// Try hex first if it is strictly even-length hex digits of expected key/sig sizes.
	if len(s)%2 == 0 && (len(s) == 64 || len(s) == 88 || len(s) == 128) {
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	// Final fallback: arbitrary-length hex.
	if b, err := hex.DecodeString(s); err == nil && len(b) > 0 {
		return b, nil
	}
	return nil, errors.New("value is neither valid base64, base64url, nor hex")
}
