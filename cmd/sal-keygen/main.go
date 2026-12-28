package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"

	"github.com/Frostnovaxd/SAL-log/internal/manifest"
	"golang.org/x/mod/sumdb/note"
)

func main() {
	mode := flag.String("mode", "log", "Operation mode: 'log' (C2SP note keypair), 'submitter' (Ed25519 keypair), or 'sign' (canonicalize & sign manifest envelope)")
	origin := flag.String("origin", "arflabs.dev/sal/v1", "Logical C2SP log origin string (used with -mode=log)")
	outPriv := flag.String("out-priv", "", "Optional path to write submitter private key PEM (used with -mode=submitter)")
	keyPath := flag.String("key", "", "Path to Ed25519 PKCS#8 PEM private key (used with -mode=sign)")
	manifestPath := flag.String("manifest", "", "Path to manifest JSON file (used with -mode=sign)")
	flag.Parse()

	switch *mode {
	case "log":
		if err := generateLogKey(*origin); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "submitter":
		if err := generateSubmitterKey(*outPriv); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "sign":
		if err := signManifest(*keyPath, *manifestPath); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unsupported -mode %q (expected 'log', 'submitter', or 'sign')\n", *mode)
		os.Exit(2)
	}
}

func generateLogKey(origin string) error {
	if origin == "" {
		return fmt.Errorf("-origin must not be empty")
	}
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		return fmt.Errorf("generate C2SP note key: %w", err)
	}
	fmt.Printf("SAL_LOG_ORIGIN=%s\n", origin)
	fmt.Printf("SAL_LOG_SIGNING_KEY=%s\n", skey)
	fmt.Printf("# Public Verifier Key (share publicly with verifiers/mirrors):\n")
	fmt.Printf("# %s\n", vkey)
	return nil
}

func generateSubmitterKey(outPrivPath string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ed25519 keypair: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privDER,
	})

	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("marshal public key: %w", err)
	}
	spkiPub := "ed25519:" + base64.StdEncoding.EncodeToString(pubDER)
	rawPub := "ed25519:" + base64.RawURLEncoding.EncodeToString(pub)

	if outPrivPath != "" {
		if err := os.WriteFile(outPrivPath, privPEM, 0o600); err != nil {
			return fmt.Errorf("write private key %s: %w", outPrivPath, err)
		}
		fmt.Printf("Private key written to %s (mode 0600)\n", outPrivPath)
	} else {
		fmt.Printf("# Submitter Ed25519 Private Key (keep secret!):\n%s\n", string(privPEM))
	}

	fmt.Printf("SAL_SUBMITTER_PUBKEY_SPKI=%s\n", spkiPub)
	fmt.Printf("SAL_SUBMITTER_PUBKEY_RAW=%s\n", rawPub)
	return nil
}

func signManifest(keyPath, manifestPath string) error {
	if keyPath == "" || manifestPath == "" {
		return fmt.Errorf("-key and -manifest are required in -mode=sign")
	}

	pemBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read private key %s: %w", keyPath, err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return fmt.Errorf("no PEM block found in %s", keyPath)
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	edPriv, ok := parsedKey.(ed25519.PrivateKey)
	if !ok {
		return fmt.Errorf("private key is %T, expected ed25519.PrivateKey", parsedKey)
	}

	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest %s: %w", manifestPath, err)
	}
	canonical, err := manifest.Canonicalize(rawManifest)
	if err != nil {
		return err
	}

	sig := ed25519.Sign(edPriv, canonical)
	envelope := struct {
		Manifest  json.RawMessage `json:"manifest"`
		Signature string          `json:"signature"`
	}{
		Manifest:  json.RawMessage(canonical),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}

	out, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("marshal signed envelope: %w", err)
	}
	_, err = os.Stdout.Write(append(out, '\n'))
	return err
}
