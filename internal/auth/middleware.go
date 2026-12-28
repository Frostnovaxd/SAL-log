package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

type contextKey int

const userIDContextKey contextKey = 1

// UserIDFromContext returns the authenticated user identifier attached by Middleware.
func UserIDFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(userIDContextKey).(string)
	return id, ok && id != ""
}

// IsJudgeOrBootstrap reports whether the authenticated caller holds a bootstrap
// or judge identity permitted to submit restricted event types such as VERDICT.
func IsJudgeOrBootstrap(ctx context.Context) bool {
	id, ok := UserIDFromContext(ctx)
	if !ok {
		return false
	}
	return id == "bootstrap:admin" || strings.HasPrefix(id, "judge:")
}

// Authenticator validates an incoming HTTP request and returns a stable user ID for rate limiting.
type Authenticator interface {
	Authenticate(ctx context.Context, r *http.Request) (userID string, err error)
}

// ErrUnauthorized is returned when credentials are missing or invalid.
var ErrUnauthorized = errors.New("unauthorized")

// Middleware wraps an http.Handler with authentication and optional per-user rate limiting.
func Middleware(authenticator Authenticator, limiter *RateLimiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID, err := authenticator.Authenticate(r.Context(), r)
		if err != nil {
			writeAuthError(w, http.StatusUnauthorized, "unauthorized", err.Error())
			return
		}
		if limiter != nil && !limiter.Allow(userID) {
			w.Header().Set("Retry-After", "60")
			writeAuthError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "per-user submission rate limit exceeded")
			return
		}
		ctx := context.WithValue(r.Context(), userIDContextKey, userID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func extractBearerToken(r *http.Request) (string, error) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if hdr == "" {
		return "", fmt.Errorf("%w: missing Authorization header", ErrUnauthorized)
	}
	parts := strings.SplitN(hdr, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", fmt.Errorf("%w: expected Authorization: Bearer <token>", ErrUnauthorized)
	}
	return strings.TrimSpace(parts[1]), nil
}

// BootstrapAuthenticator validates a static bearer token (SAL_BOOTSTRAP_TOKEN).
type BootstrapAuthenticator struct {
	token []byte
}

// NewBootstrapAuthenticator creates a Mode 1 (bootstrap) authenticator.
func NewBootstrapAuthenticator(token string) (*BootstrapAuthenticator, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("bootstrap token must not be empty")
	}
	return &BootstrapAuthenticator{token: []byte(token)}, nil
}

// Authenticate verifies the bearer token in constant time and returns a fixed bootstrap user ID.
func (b *BootstrapAuthenticator) Authenticate(_ context.Context, r *http.Request) (string, error) {
	tok, err := extractBearerToken(r)
	if err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare([]byte(tok), b.token) != 1 {
		return "", fmt.Errorf("%w: invalid bearer token", ErrUnauthorized)
	}
	return "bootstrap:admin", nil
}

type githubCacheEntry struct {
	userID    string
	expiresAt time.Time
}

// GitHubOAuthAuthenticator validates GitHub OAuth access tokens via GitHub's /user endpoint
// with short-lived in-memory caching.
type GitHubOAuthAuthenticator struct {
	baseURL    string
	httpClient *http.Client
	cacheTTL   time.Duration

	mu    sync.RWMutex
	cache map[string]githubCacheEntry
}

// NewGitHubOAuthAuthenticator creates a Mode 2 (github_oauth) authenticator.
func NewGitHubOAuthAuthenticator(baseURL string, cacheTTL time.Duration, httpClient *http.Client) *GitHubOAuthAuthenticator {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	if cacheTTL <= 0 {
		cacheTTL = 5 * time.Minute
	}
	return &GitHubOAuthAuthenticator{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: httpClient,
		cacheTTL:   cacheTTL,
		cache:      make(map[string]githubCacheEntry),
	}
}

// Authenticate checks the token cache or queries GitHub's /user API to resolve a stable user ID.
func (g *GitHubOAuthAuthenticator) Authenticate(ctx context.Context, r *http.Request) (string, error) {
	tok, err := extractBearerToken(r)
	if err != nil {
		return "", err
	}

	tokenHash := hashToken(tok)
	now := time.Now()

	g.mu.RLock()
	entry, ok := g.cache[tokenHash]
	g.mu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		return entry.userID, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.baseURL+"/user", nil)
	if err != nil {
		return "", fmt.Errorf("build github auth request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "SAL-log/0.1")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("github auth request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: github token rejected (status %d)", ErrUnauthorized, resp.StatusCode)
	}

	var ghUser struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ghUser); err != nil {
		return "", fmt.Errorf("decode github /user response: %w", err)
	}
	if ghUser.ID == 0 {
		return "", fmt.Errorf("%w: github /user response missing id", ErrUnauthorized)
	}

	userID := fmt.Sprintf("github:%d", ghUser.ID)
	g.mu.Lock()
	g.cache[tokenHash] = githubCacheEntry{
		userID:    userID,
		expiresAt: now.Add(g.cacheTTL),
	}
	g.mu.Unlock()

	return userID, nil
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func writeAuthError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}
