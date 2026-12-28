package dedup

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Frostnovaxd/SAL-log/internal/manifest"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/api/layout"
)

// ConflictKind identifies why a SUBMISSION was rejected as a 409 Conflict.
type ConflictKind string

const (
	ConflictArtifactProof ConflictKind = "duplicate_artifact_proof"
	ConflictProject       ConflictKind = "duplicate_project"
)

// ConflictError is returned when Layer 2 or Layer 3 detects a duplicate submission.
type ConflictError struct {
	Kind              ConflictKind
	ExistingLeafIndex uint64
}

func (e *ConflictError) Error() string {
	switch e.Kind {
	case ConflictArtifactProof:
		return "A submission with this artifact_proof is already catalogued. Use `sal update <leaf_index>` to update mutable metadata."
	case ConflictProject:
		return "You have already submitted a project for this repository_url. Use `sal update <leaf_index>` to update mutable metadata."
	default:
		return "duplicate submission"
	}
}

// LookupHit describes an existing leaf found by Layer 1 (exact payload idempotency).
type LookupHit struct {
	LeafIndex     uint64
	ReceivedAtUTC string
}

// EntryInput holds the validated fields for an incoming event checked against the dedup store.
type EntryInput struct {
	EventType      string
	CanonicalBytes []byte
	SignerPubKey   string
	Signature      string
}

type journalRecord struct {
	LeafIndex      uint64 `json:"leaf_index"`
	EventType      string `json:"event_type"`
	PayloadHash    string `json:"payload_hash,omitempty"`
	CanonicalHash  string `json:"canonical_hash"`
	ArtifactProof  string `json:"artifact_proof,omitempty"`
	SignerRepoKey  string `json:"signer_repo_key,omitempty"`
	ReceivedAtUTC  string `json:"received_at_utc"`
}

// Store is a concurrency-safe, persistent deduplication index backed by an append-only
// JSONL journal on disk and O(1) in-memory maps. It supports automatic startup backfill
// from Tessera POSIX entry bundles.
type Store struct {
	path string

	mu                sync.Mutex
	file              *os.File
	indexedLeaves     map[uint64]struct{}
	byPayloadHash     map[string]LookupHit
	byCanonicalHash   map[string]LookupHit
	byArtifactProof   map[string]uint64
	bySignerRepo      map[string]uint64
}

// Open loads (or creates) the persistent dedup index at path.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create dedup dir: %w", err)
	}

	s := &Store{
		path:            path,
		indexedLeaves:   make(map[uint64]struct{}),
		byPayloadHash:   make(map[string]LookupHit),
		byCanonicalHash: make(map[string]LookupHit),
		byArtifactProof: make(map[string]uint64),
		bySignerRepo:    make(map[string]uint64),
	}

	if err := s.loadJournal(); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open dedup journal %s: %w", path, err)
	}
	s.file = f
	return s, nil
}

// Close flushes and closes the underlying journal file.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

// IndexedCount returns the number of distinct leaf indices currently tracked in the index.
func (s *Store) IndexedCount() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint64(len(s.indexedLeaves))
}

func (s *Store) loadJournal() error {
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read dedup journal %s: %w", s.path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec journalRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			// Ignore a truncated trailing line from an unclean crash; startup backfill will heal it.
			continue
		}
		s.applyLocked(rec)
	}
	return scanner.Err()
}

func (s *Store) applyLocked(rec journalRecord) {
	s.indexedLeaves[rec.LeafIndex] = struct{}{}
	hit := LookupHit{
		LeafIndex:     rec.LeafIndex,
		ReceivedAtUTC: rec.ReceivedAtUTC,
	}
	if rec.PayloadHash != "" {
		if _, exists := s.byPayloadHash[rec.PayloadHash]; !exists {
			s.byPayloadHash[rec.PayloadHash] = hit
		}
	}
	if rec.CanonicalHash != "" {
		if _, exists := s.byCanonicalHash[rec.CanonicalHash]; !exists {
			s.byCanonicalHash[rec.CanonicalHash] = hit
		}
	}
	if rec.EventType == manifest.EventTypeSubmission {
		if rec.ArtifactProof != "" {
			if _, exists := s.byArtifactProof[rec.ArtifactProof]; !exists {
				s.byArtifactProof[rec.ArtifactProof] = rec.LeafIndex
			}
		}
		if rec.SignerRepoKey != "" {
			if _, exists := s.bySignerRepo[rec.SignerRepoKey]; !exists {
				s.bySignerRepo[rec.SignerRepoKey] = rec.LeafIndex
			}
		}
	}
}

func (s *Store) persistLocked(rec journalRecord) error {
	if s.file == nil {
		return errors.New("dedup journal is closed")
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal dedup record: %w", err)
	}
	line = append(line, '\n')
	if _, err := s.file.Write(line); err != nil {
		return fmt.Errorf("write dedup record: %w", err)
	}
	if err := s.file.Sync(); err != nil {
		return fmt.Errorf("sync dedup journal: %w", err)
	}
	return nil
}

// CheckAndAppend atomically enforces Layers 1, 2, and 3, invokes appendFn if the entry is new,
// and persists the resulting leaf metadata into the dedup journal before releasing the lock.
func (s *Store) CheckAndAppend(
	in EntryInput,
	receivedAtUTC string,
	appendFn func() (leafIndex uint64, deduplicated bool, err error),
) (leafIndex uint64, origReceivedAt string, deduplicated bool, err error) {
	payloadHash := ComputePayloadHash(in.CanonicalBytes, in.SignerPubKey, in.Signature)
	canonicalHash := ComputeCanonicalHash(in.CanonicalBytes)

	var artifactKey, signerRepoKey string
	if in.EventType == manifest.EventTypeSubmission {
		artifactKey, signerRepoKey = extractSubmissionKeys(in.CanonicalBytes, in.SignerPubKey)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Layer 1: Exact payload idempotency (all event types).
	if hit, ok := s.byPayloadHash[payloadHash]; ok {
		return hit.LeafIndex, hit.ReceivedAtUTC, true, nil
	}
	if hit, ok := s.byCanonicalHash[canonicalHash]; ok {
		// Backfilled leaves don't have the detached envelope signature stored in tiles;
		// once verified by Ed25519, matching canonicalHash proves exact idempotency.
		s.byPayloadHash[payloadHash] = hit
		return hit.LeafIndex, hit.ReceivedAtUTC, true, nil
	}

	// Layers 2 & 3 apply strictly to SUBMISSION events.
	if in.EventType == manifest.EventTypeSubmission {
		if artifactKey != "" {
			if existingIdx, ok := s.byArtifactProof[artifactKey]; ok {
				return 0, "", false, &ConflictError{
					Kind:              ConflictArtifactProof,
					ExistingLeafIndex: existingIdx,
				}
			}
		}
		if signerRepoKey != "" {
			if existingIdx, ok := s.bySignerRepo[signerRepoKey]; ok {
				return 0, "", false, &ConflictError{
					Kind:              ConflictProject,
					ExistingLeafIndex: existingIdx,
				}
			}
		}
	}

	idx, tesseraDup, err := appendFn()
	if err != nil {
		return 0, "", false, err
	}

	rec := journalRecord{
		LeafIndex:     idx,
		EventType:     in.EventType,
		PayloadHash:   payloadHash,
		CanonicalHash: canonicalHash,
		ArtifactProof: artifactKey,
		SignerRepoKey: signerRepoKey,
		ReceivedAtUTC: receivedAtUTC,
	}
	if err := s.persistLocked(rec); err != nil {
		return idx, receivedAtUTC, tesseraDup, fmt.Errorf("persist dedup index: %w", err)
	}
	s.applyLocked(rec)
	return idx, receivedAtUTC, tesseraDup, nil
}

// BackfillFromLog scans Tessera entry bundles on startup whenever the dedup index has fewer
// indexed leaves than the integrated Tessera tree size, populating canonical_hash,
// artifact_proof, and (signer_public_key, normalized_repository_url) for all existing leaves.
func (s *Store) BackfillFromLog(ctx context.Context, reader tessera.LogReader) (int, error) {
	if reader == nil {
		return 0, nil
	}
	treeSize, err := reader.IntegratedSize(ctx)
	if err != nil {
		return 0, fmt.Errorf("read integrated tree size: %w", err)
	}
	if treeSize == 0 {
		return 0, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if uint64(len(s.indexedLeaves)) >= treeSize {
		return 0, nil
	}

	backfilled := 0
	fallbackTS := time.Now().UTC().Format(time.RFC3339)

	const entryBundleWidth = uint64(1 << layout.TileHeight)
	for bundleIdx := uint64(0); bundleIdx*entryBundleWidth < treeSize; bundleIdx++ {
		p := layout.PartialTileSize(0, bundleIdx, treeSize)
		rawBundle, err := reader.ReadEntryBundle(ctx, bundleIdx, p)
		if err != nil {
			return backfilled, fmt.Errorf("read entry bundle %d (p=%d): %w", bundleIdx, p, err)
		}
		entries, err := parseEntryBundle(rawBundle)
		if err != nil {
			return backfilled, fmt.Errorf("parse entry bundle %d: %w", bundleIdx, err)
		}

		baseLeaf := bundleIdx * entryBundleWidth
		for i, entryBytes := range entries {
			leafIdx := baseLeaf + uint64(i)
			if leafIdx >= treeSize {
				break
			}
			if _, exists := s.indexedLeaves[leafIdx]; exists {
				continue
			}
			rec := recordFromTileLeaf(leafIdx, entryBytes, fallbackTS)
			if err := s.persistLocked(rec); err != nil {
				return backfilled, err
			}
			s.applyLocked(rec)
			backfilled++
		}
	}

	return backfilled, nil
}

// ComputePayloadHash computes a deterministic SHA-256 over the canonical JCS event bytes,
// normalized signer public key, and signature (excluding server-generated fields).
func ComputePayloadHash(canonicalBytes []byte, signerPubKey, signature string) string {
	h := sha256.New()
	h.Write([]byte("sal-payload-v1\x00"))
	h.Write(canonicalBytes)
	h.Write([]byte{0})
	h.Write([]byte(NormalizeSignerKey(signerPubKey)))
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(signature)))
	return hex.EncodeToString(h.Sum(nil))
}

// ComputeCanonicalHash computes a deterministic SHA-256 over the canonical JCS event bytes.
func ComputeCanonicalHash(canonicalBytes []byte) string {
	h := sha256.New()
	h.Write([]byte("sal-jcs-v1\x00"))
	h.Write(canonicalBytes)
	return hex.EncodeToString(h.Sum(nil))
}

// NormalizeArtifactProof returns "<type>:<normalized_hash>" or "" if missing.
func NormalizeArtifactProof(proofType, proofHash string) string {
	t := strings.ToLower(strings.TrimSpace(proofType))
	h := strings.ToLower(strings.TrimSpace(proofHash))
	if t == "" || h == "" {
		return ""
	}
	return t + ":" + h
}

// NormalizeRepositoryURL canonicalizes a project.repository_url for per-signer uniqueness checks:
// lowercase scheme/host/path, collapse http -> https, drop query/fragment, strip trailing slashes and .git.
func NormalizeRepositoryURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return strings.ToLower(strings.TrimRight(s, "/"))
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme == "" || scheme == "http" {
		scheme = "https"
	}
	host := strings.ToLower(u.Host)
	path := strings.TrimRight(u.Path, "/")
	if strings.HasSuffix(strings.ToLower(path), ".git") {
		path = path[:len(path)-4]
		path = strings.TrimRight(path, "/")
	}
	path = strings.ToLower(path)

	return scheme + "://" + host + path
}

// NormalizeSignerKey converts any supported Ed25519 public key encoding into its
// canonical lowercase hex representation of the raw 32-byte key.
func NormalizeSignerKey(pubKeyStr string) string {
	if pub, err := manifest.ParseEd25519PublicKey(pubKeyStr); err == nil {
		return hex.EncodeToString(pub)
	}
	return strings.TrimSpace(pubKeyStr)
}

func extractSubmissionKeys(canonicalBytes []byte, signerPubKey string) (artifactKey, signerRepoKey string) {
	var parsed struct {
		Project struct {
			RepositoryURL string `json:"repository_url"`
		} `json:"project"`
		Technical struct {
			ArtifactProof struct {
				Type string `json:"type"`
				Hash string `json:"hash"`
			} `json:"artifact_proof"`
		} `json:"technical"`
	}
	if err := json.Unmarshal(canonicalBytes, &parsed); err != nil {
		return "", ""
	}

	artifactKey = NormalizeArtifactProof(parsed.Technical.ArtifactProof.Type, parsed.Technical.ArtifactProof.Hash)
	if normRepo := NormalizeRepositoryURL(parsed.Project.RepositoryURL); normRepo != "" {
		signerRepoKey = NormalizeSignerKey(signerPubKey) + "\x00" + normRepo
	}
	return artifactKey, signerRepoKey
}

func recordFromTileLeaf(leafIdx uint64, entryBytes []byte, fallbackTS string) journalRecord {
	canonicalBytes := entryBytes
	if c, err := manifest.Canonicalize(entryBytes); err == nil {
		canonicalBytes = c
	}

	var meta struct {
		EventType string `json:"event_type"`
		Signer    struct {
			PublicKey string `json:"public_key"`
			Signature string `json:"signature"`
		} `json:"signer"`
	}
	_ = json.Unmarshal(canonicalBytes, &meta)

	rec := journalRecord{
		LeafIndex:     leafIdx,
		EventType:     meta.EventType,
		CanonicalHash: ComputeCanonicalHash(canonicalBytes),
		ReceivedAtUTC: fallbackTS,
	}
	if meta.Signer.Signature != "" {
		rec.PayloadHash = ComputePayloadHash(canonicalBytes, meta.Signer.PublicKey, meta.Signer.Signature)
	}
	if meta.EventType == manifest.EventTypeSubmission {
		rec.ArtifactProof, rec.SignerRepoKey = extractSubmissionKeys(canonicalBytes, meta.Signer.PublicKey)
	}
	return rec
}

// parseEntryBundle decodes a C2SP tlog-tiles entry bundle (2-byte big-endian length-prefixed entries).
func parseEntryBundle(raw []byte) ([][]byte, error) {
	var entries [][]byte
	off := 0
	for off < len(raw) {
		if off+2 > len(raw) {
			return nil, fmt.Errorf("truncated entry length prefix at offset %d", off)
		}
		n := int(binary.BigEndian.Uint16(raw[off : off+2]))
		off += 2
		if off+n > len(raw) {
			return nil, fmt.Errorf("truncated entry body at offset %d (need %d, have %d)", off, n, len(raw)-off)
		}
		entry := make([]byte, n)
		copy(entry, raw[off:off+n])
		entries = append(entries, entry)
		off += n
	}
	return entries, nil
}
