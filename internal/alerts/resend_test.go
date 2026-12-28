package alerts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestResendNotifierDisabledWhenUnset(t *testing.T) {
	cases := []ResendConfig{
		{},
		{APIKey: "re_test", From: "alerts@example.com"},
		{APIKey: "re_test", To: "ops@example.com"},
		{From: "alerts@example.com", To: "ops@example.com"},
	}
	for i, cfg := range cases {
		n := NewResendNotifier(cfg)
		if n.Enabled() {
			t.Fatalf("case %d: expected disabled notifier", i)
		}
		sent, err := n.Notify(context.Background(), "fatal", "subj", "body")
		if err != nil || sent {
			t.Fatalf("case %d: got sent=%v err=%v, want false, nil", i, sent, err)
		}
	}
}

func TestResendNotifierThrottlingAndHeaders(t *testing.T) {
	type capturedReq struct {
		Auth           string
		UserAgent      string
		IdempotencyKey string
		From           string
		To             []string
		Subject        string
		Text           string
	}

	var (
		mu       sync.Mutex
		captured []capturedReq
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/emails" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			From    string   `json:"from"`
			To      []string `json:"to"`
			Subject string   `json:"subject"`
			Text    string   `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		captured = append(captured, capturedReq{
			Auth:           r.Header.Get("Authorization"),
			UserAgent:      r.Header.Get("User-Agent"),
			IdempotencyKey: r.Header.Get("Idempotency-Key"),
			From:           body.From,
			To:             body.To,
			Subject:        body.Subject,
			Text:           body.Text,
		})
		mu.Unlock()

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"email_123"}`))
	}))
	defer srv.Close()

	currentTime := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	n := NewResendNotifier(ResendConfig{
		APIKey:     "re_test_key",
		From:       "alerts@example.org",
		To:         "ops@example.org, oncall@example.org",
		BaseURL:    srv.URL,
		Cooldown:   30 * time.Minute,
		HTTPClient: srv.Client(),
		Now:        func() time.Time { return currentTime },
	})

	if !n.Enabled() {
		t.Fatal("expected notifier to be enabled")
	}

	// 1. First alert for "http_5xx" should send.
	sent, err := n.Notify(context.Background(), "http_5xx", "5xx burst", "details 1")
	if err != nil || !sent {
		t.Fatalf("first Notify: got sent=%v err=%v, want true, nil", sent, err)
	}

	// 2. Second alert for "http_5xx" 10 minutes later must be throttled.
	currentTime = currentTime.Add(10 * time.Minute)
	sent, err = n.Notify(context.Background(), "http_5xx", "5xx burst", "details 2")
	if err != nil || sent {
		t.Fatalf("throttled Notify: got sent=%v err=%v, want false, nil", sent, err)
	}

	// 3. Different event key ("fatal_exit") is tracked independently and should send.
	sent, err = n.Notify(context.Background(), "fatal_exit", "crash", "fatal details")
	if err != nil || !sent {
		t.Fatalf("distinct key Notify: got sent=%v err=%v, want true, nil", sent, err)
	}

	// 4. Advance past 30-minute cooldown for "http_5xx" -> should send again with a new Idempotency-Key.
	currentTime = currentTime.Add(21 * time.Minute) // T+31m
	sent, err = n.Notify(context.Background(), "http_5xx", "5xx burst again", "details 3")
	if err != nil || !sent {
		t.Fatalf("post-cooldown Notify: got sent=%v err=%v, want true, nil", sent, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 3 {
		t.Fatalf("expected 3 HTTP calls to Resend, got %d", len(captured))
	}

	first := captured[0]
	if first.Auth != "Bearer re_test_key" {
		t.Fatalf("Authorization = %q, want Bearer re_test_key", first.Auth)
	}
	if first.UserAgent == "" {
		t.Fatal("expected non-empty User-Agent header")
	}
	if first.IdempotencyKey == "" {
		t.Fatal("expected non-empty Idempotency-Key header")
	}
	if len(first.To) != 2 || first.To[0] != "ops@example.org" || first.To[1] != "oncall@example.org" {
		t.Fatalf("unexpected recipients: %#v", first.To)
	}

	third := captured[2]
	if third.IdempotencyKey == first.IdempotencyKey {
		t.Fatalf("expected distinct Idempotency-Key after cooldown window, both were %q", first.IdempotencyKey)
	}
}
