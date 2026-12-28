package ledger

import (
	"context"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/storage/posix"
	antispam "github.com/transparency-dev/tessera/storage/posix/antispam"
	"golang.org/x/mod/sumdb/note"
)

// AppendResult captures the assigned leaf index and whether the entry was deduplicated.
type AppendResult struct {
	LeafIndex   uint64
	Deduplicated bool
}

// Options configures the Tessera POSIX ledger.
type Options struct {
	LogDir               string
	AntispamDir          string
	Origin               string
	SigningKey           string
	CheckpointInterval   time.Duration
	AntispamInMemEntries uint
}

// TesseraLedger wraps a Tessera v1 POSIX transparency log appender with persistent antispam.
type TesseraLedger struct {
	appender *tessera.Appender
	reader   tessera.LogReader
	shutdown func(ctx context.Context) error
	origin   string
}

// NewTesseraLedger initializes the POSIX storage driver, persistent Badger antispam storage,
// C2SP note checkpoint signer, and Tessera Appender.
func NewTesseraLedger(ctx context.Context, opts Options) (*TesseraLedger, error) {
	// Ensure newly created directories (0755) and tile/checkpoint files (0644) are
	// world-readable so the read-only nginx sidecar can serve them without UID conflicts.
	syscall.Umask(0o022)

	if err := os.MkdirAll(opts.LogDir, 0o755); err != nil {
		return nil, fmt.Errorf("create log dir %s: %w", opts.LogDir, err)
	}
	if err := os.Chmod(opts.LogDir, 0o755); err != nil {
		return nil, fmt.Errorf("chmod log dir %s: %w", opts.LogDir, err)
	}
	if err := os.MkdirAll(opts.AntispamDir, 0o750); err != nil {
		return nil, fmt.Errorf("create antispam dir %s: %w", opts.AntispamDir, err)
	}

	signer, err := note.NewSigner(opts.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("parse SAL_LOG_SIGNING_KEY (C2SP note format): %w", err)
	}
	if opts.Origin != "" && signer.Name() != opts.Origin {
		return nil, fmt.Errorf("SAL_LOG_ORIGIN %q does not match signing key origin %q", opts.Origin, signer.Name())
	}

	driver, err := posix.New(ctx, posix.Config{
		Path: opts.LogDir,
	})
	if err != nil {
		return nil, fmt.Errorf("init tessera posix driver: %w", err)
	}

	asStorage, err := antispam.NewAntispam(ctx, opts.AntispamDir, antispam.AntispamOpts{})
	if err != nil {
		return nil, fmt.Errorf("init tessera posix antispam: %w", err)
	}

	appendOpts := tessera.NewAppendOptions().
		WithCheckpointSigner(signer).
		WithCheckpointInterval(opts.CheckpointInterval).
		WithAntispam(opts.AntispamInMemEntries, asStorage)

	appender, shutdown, reader, err := tessera.NewAppender(ctx, driver, appendOpts)
	if err != nil {
		return nil, fmt.Errorf("init tessera appender: %w", err)
	}

	return &TesseraLedger{
		appender: appender,
		reader:   reader,
		shutdown: shutdown,
		origin:   signer.Name(),
	}, nil
}

// LogReader returns Tessera's read-only LogReader for startup backfill and inspection.
func (l *TesseraLedger) LogReader() tessera.LogReader {
	return l.reader
}

// Origin returns the C2SP note origin string for this log.
func (l *TesseraLedger) Origin() string {
	return l.origin
}

// Append submits canonicalized manifest bytes to Tessera and waits until a leaf index is assigned.
// Duplicate entries return the original leaf index with Deduplicated=true.
func (l *TesseraLedger) Append(ctx context.Context, canonicalBytes []byte) (AppendResult, error) {
	future := l.appender.Add(ctx, tessera.NewEntry(canonicalBytes))
	idx, err := future()
	if err != nil {
		return AppendResult{}, fmt.Errorf("tessera append: %w", err)
	}
	return AppendResult{
		LeafIndex:    idx.Index,
		Deduplicated: idx.IsDup,
	}, nil
}

// Shutdown gracefully flushes pending entries and stops the Tessera sequencer.
func (l *TesseraLedger) Shutdown(ctx context.Context) error {
	if l.shutdown == nil {
		return nil
	}
	return l.shutdown(ctx)
}
