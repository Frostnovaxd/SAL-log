package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// AuthMode selects how POST /v1/submit requests are authenticated.
type AuthMode string

const (
	AuthModeBootstrap   AuthMode = "bootstrap"
	AuthModeGitHubOAuth AuthMode = "github_oauth"
)

// Config holds all runtime configuration for the sal-log server.
type Config struct {
	ListenAddr           string
	LogDir               string
	AntispamDir          string
	DedupPath            string
	SchemaPath           string
	LogOrigin            string
	LogSigningKey        string
	CheckpointInterval   time.Duration
	AntispamInMemEntries uint
	AuthMode             AuthMode
	BootstrapToken       string
	GitHubAPIBaseURL     string
	GitHubCacheTTL       time.Duration
	RateLimitPerMin      int
	RateLimitBurst       int
	MaxBodyBytes         int64
	ResendAPIKey         string
	AlertFrom            string
	AlertTo              string
	AlertCooldown        time.Duration
}

// Load reads configuration from environment variables and validates required fields.
func Load() (Config, error) {
	cfg := Config{
		ListenAddr:           envOrDefault("SAL_LISTEN_ADDR", ":8081"),
		LogDir:               envOrDefault("SAL_LOG_DIR", "/data/log"),
		AntispamDir:          strings.TrimSpace(os.Getenv("SAL_ANTISPAM_DIR")),
		DedupPath:            strings.TrimSpace(os.Getenv("SAL_DEDUP_PATH")),
		SchemaPath:           envOrDefault("SAL_SCHEMA_PATH", "schemas/manifest-v0.1.schema.json"),
		LogOrigin:            envOrDefault("SAL_LOG_ORIGIN", "arflabs.dev/sal/v1"),
		LogSigningKey:        strings.TrimSpace(os.Getenv("SAL_LOG_SIGNING_KEY")),
		CheckpointInterval:   5 * time.Second,
		AntispamInMemEntries: 256000,
		AuthMode:             AuthMode(envOrDefault("SAL_AUTH_MODE", string(AuthModeBootstrap))),
		BootstrapToken:       strings.TrimSpace(os.Getenv("SAL_BOOTSTRAP_TOKEN")),
		GitHubAPIBaseURL:     envOrDefault("SAL_GITHUB_API_BASE_URL", "https://api.github.com"),
		GitHubCacheTTL:       5 * time.Minute,
		RateLimitPerMin:      10,
		RateLimitBurst:       10,
		MaxBodyBytes:         64 << 10, // 64 KiB
		ResendAPIKey:         strings.TrimSpace(os.Getenv("RESEND_API_KEY")),
		AlertFrom:            strings.TrimSpace(os.Getenv("SAL_ALERT_FROM")),
		AlertTo:              strings.TrimSpace(os.Getenv("SAL_ALERT_TO")),
		AlertCooldown:        30 * time.Minute,
	}

	if cfg.AntispamDir == "" {
		cfg.AntispamDir = filepath.Join(cfg.LogDir, ".antispam")
	}
	if cfg.DedupPath == "" {
		cfg.DedupPath = filepath.Join(cfg.LogDir, ".dedup", "index.jsonl")
	}

	if v := strings.TrimSpace(os.Getenv("SAL_CHECKPOINT_INTERVAL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SAL_CHECKPOINT_INTERVAL %q: %w", v, err)
		}
		cfg.CheckpointInterval = d
	}

	if v := strings.TrimSpace(os.Getenv("SAL_ANTISPAM_INMEM_ENTRIES")); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SAL_ANTISPAM_INMEM_ENTRIES %q: %w", v, err)
		}
		cfg.AntispamInMemEntries = uint(n)
	}

	if v := strings.TrimSpace(os.Getenv("SAL_GITHUB_CACHE_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SAL_GITHUB_CACHE_TTL %q: %w", v, err)
		}
		cfg.GitHubCacheTTL = d
	}

	if v := strings.TrimSpace(os.Getenv("SAL_RATE_LIMIT_PER_MIN")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SAL_RATE_LIMIT_PER_MIN %q: %w", v, err)
		}
		cfg.RateLimitPerMin = n
	}

	if v := strings.TrimSpace(os.Getenv("SAL_RATE_LIMIT_BURST")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SAL_RATE_LIMIT_BURST %q: %w", v, err)
		}
		cfg.RateLimitBurst = n
	} else {
		cfg.RateLimitBurst = cfg.RateLimitPerMin
	}

	if v := strings.TrimSpace(os.Getenv("SAL_MAX_BODY_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SAL_MAX_BODY_BYTES %q: %w", v, err)
		}
		cfg.MaxBodyBytes = n
	}

	if v := strings.TrimSpace(os.Getenv("SAL_ALERT_COOLDOWN")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SAL_ALERT_COOLDOWN %q: %w", v, err)
		}
		cfg.AlertCooldown = d
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks that all required configuration values are present and sensible.
func (c Config) Validate() error {
	var errs []error
	if c.ListenAddr == "" {
		errs = append(errs, errors.New("SAL_LISTEN_ADDR must not be empty"))
	}
	if c.LogDir == "" {
		errs = append(errs, errors.New("SAL_LOG_DIR must not be empty"))
	}
	if c.SchemaPath == "" {
		errs = append(errs, errors.New("SAL_SCHEMA_PATH must not be empty"))
	}
	if c.LogOrigin == "" {
		errs = append(errs, errors.New("SAL_LOG_ORIGIN is required (e.g. arflabs.dev/sal/v1)"))
	}
	if c.LogSigningKey == "" {
		errs = append(errs, errors.New("SAL_LOG_SIGNING_KEY is required (C2SP note private key)"))
	}
	if c.CheckpointInterval <= 0 {
		errs = append(errs, errors.New("SAL_CHECKPOINT_INTERVAL must be > 0"))
	}
	switch c.AuthMode {
	case AuthModeBootstrap:
		if c.BootstrapToken == "" {
			errs = append(errs, errors.New("SAL_BOOTSTRAP_TOKEN is required when SAL_AUTH_MODE=bootstrap"))
		}
	case AuthModeGitHubOAuth:
		if c.GitHubAPIBaseURL == "" {
			errs = append(errs, errors.New("SAL_GITHUB_API_BASE_URL must not be empty"))
		}
	default:
		errs = append(errs, fmt.Errorf("unsupported SAL_AUTH_MODE %q (expected %q or %q)", c.AuthMode, AuthModeBootstrap, AuthModeGitHubOAuth))
	}
	if c.RateLimitPerMin <= 0 {
		errs = append(errs, errors.New("SAL_RATE_LIMIT_PER_MIN must be > 0"))
	}
	if c.RateLimitBurst <= 0 {
		errs = append(errs, errors.New("SAL_RATE_LIMIT_BURST must be > 0"))
	}
	if c.MaxBodyBytes <= 0 {
		errs = append(errs, errors.New("SAL_MAX_BODY_BYTES must be > 0"))
	}
	return errors.Join(errs...)
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
