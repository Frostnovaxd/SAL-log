package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultResendBaseURL = "https://api.resend.com"
	defaultUserAgent     = "SAL-log/0.1"
	defaultCooldown      = 30 * time.Minute
)

// ResendConfig configures the optional Resend plain-text email alert hook.
// If APIKey, From, or To is empty, the notifier is cleanly disabled.
type ResendConfig struct {
	APIKey     string
	From       string
	To         string // Single address or comma-separated list.
	BaseURL    string
	UserAgent  string
	Cooldown   time.Duration
	HTTPClient *http.Client
	Now        func() time.Time
}

// Notifier sends throttled alerts on fatal crashes or repeated 5xx errors.
type Notifier interface {
	Enabled() bool
	Notify(ctx context.Context, eventKey, subject, body string) (sent bool, err error)
	NotifyAsync(eventKey, subject, body string)
}

// ResendNotifier sends plain-text alerts via POST https://api.resend.com/emails
// with per-event cooldown throttling and idempotency keys.
type ResendNotifier struct {
	enabled    bool
	apiKey     string
	from       string
	to         []string
	baseURL    string
	userAgent  string
	cooldown   time.Duration
	httpClient *http.Client
	now        func() time.Time

	mu       sync.Mutex
	lastSent map[string]time.Time
}

// NewResendNotifier creates a ResendNotifier. When any of APIKey, From, or To is
// unset, it returns a disabled no-op notifier.
func NewResendNotifier(cfg ResendConfig) *ResendNotifier {
	apiKey := strings.TrimSpace(cfg.APIKey)
	from := strings.TrimSpace(cfg.From)
	recipients := parseRecipients(cfg.To)

	if apiKey == "" || from == "" || len(recipients) == 0 {
		return &ResendNotifier{enabled: false}
	}

	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultResendBaseURL
	}
	userAgent := strings.TrimSpace(cfg.UserAgent)
	if userAgent == "" {
		userAgent = defaultUserAgent
	}
	cooldown := cfg.Cooldown
	if cooldown <= 0 {
		cooldown = defaultCooldown
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &ResendNotifier{
		enabled:    true,
		apiKey:     apiKey,
		from:       from,
		to:         recipients,
		baseURL:    baseURL,
		userAgent:  userAgent,
		cooldown:   cooldown,
		httpClient: httpClient,
		now:        nowFn,
		lastSent:   make(map[string]time.Time),
	}
}

// Enabled reports whether Resend alerting is active.
func (r *ResendNotifier) Enabled() bool {
	return r != nil && r.enabled
}

// Notify sends a plain-text alert if eventKey is not currently within its cooldown window.
// Returns sent=true if an email request was dispatched and accepted by Resend.
func (r *ResendNotifier) Notify(ctx context.Context, eventKey, subject, body string) (bool, error) {
	if !r.Enabled() {
		return false, nil
	}

	now := r.now()
	r.mu.Lock()
	if last, ok := r.lastSent[eventKey]; ok && now.Sub(last) < r.cooldown {
		r.mu.Unlock()
		return false, nil
	}
	r.lastSent[eventKey] = now
	r.mu.Unlock()

	payload := struct {
		From    string   `json:"from"`
		To      []string `json:"to"`
		Subject string   `json:"subject"`
		Text    string   `json:"text"`
	}{
		From:    r.from,
		To:      r.to,
		Subject: subject,
		Text:    body,
	}

	rawBody, err := json.Marshal(payload)
	if err != nil {
		return false, fmt.Errorf("marshal resend payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+"/emails", bytes.NewReader(rawBody))
	if err != nil {
		return false, fmt.Errorf("build resend request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+r.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", r.userAgent)
	req.Header.Set("Idempotency-Key", idempotencyKey(eventKey, now, r.cooldown))

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("send resend alert: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("resend API returned status %d", resp.StatusCode)
	}
	return true, nil
}

// NotifyAsync dispatches a throttled alert in a background goroutine with a bounded timeout.
func (r *ResendNotifier) NotifyAsync(eventKey, subject, body string) {
	if !r.Enabled() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := r.Notify(ctx, eventKey, subject, body); err != nil {
			slog.Warn("failed to send resend alert", "event_key", eventKey, "err", err)
		}
	}()
}

func parseRecipients(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func idempotencyKey(eventKey string, now time.Time, cooldown time.Duration) string {
	windowSec := int64(cooldown.Seconds())
	if windowSec <= 0 {
		windowSec = int64(defaultCooldown.Seconds())
	}
	bucket := now.Unix() / windowSec
	clean := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, eventKey)
	if clean == "" {
		clean = "event"
	}
	return fmt.Sprintf("sal-log-%s-%d", clean, bucket)
}
