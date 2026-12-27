package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestBootstrapAuthenticator(t *testing.T) {
	a, err := NewBootstrapAuthenticator("super-secret-token")
	if err != nil {
		t.Fatalf("NewBootstrapAuthenticator: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/submit", nil)
	req.Header.Set("Authorization", "Bearer super-secret-token")
	uid, err := a.Authenticate(context.Background(), req)
	if err != nil {
		t.Fatalf("expected valid bootstrap token, got err: %v", err)
	}
	if uid != "bootstrap:admin" {
		t.Fatalf("uid = %q, want bootstrap:admin", uid)
	}

	badReq := httptest.NewRequest(http.MethodPost, "/v1/submit", nil)
	badReq.Header.Set("Authorization", "Bearer wrong-token")
	if _, err := a.Authenticate(context.Background(), badReq); err == nil {
		t.Fatal("expected error for wrong bearer token")
	}

	missingReq := httptest.NewRequest(http.MethodPost, "/v1/submit", nil)
	if _, err := a.Authenticate(context.Background(), missingReq); err == nil {
		t.Fatal("expected error for missing Authorization header")
	}
}

func TestGitHubOAuthAuthenticatorCaching(t *testing.T) {
	var hits atomic.Int32
	ghServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/user" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer gho_valid" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id": 4242, "login": "frostnovaxd"}`))
	}))
	defer ghServer.Close()

	a := NewGitHubOAuthAuthenticator(ghServer.URL, time.Minute, ghServer.Client())

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/submit", nil)
		req.Header.Set("Authorization", "Bearer gho_valid")
		uid, err := a.Authenticate(context.Background(), req)
		if err != nil {
			t.Fatalf("call %d failed: %v", i, err)
		}
		if uid != "github:4242" {
			t.Fatalf("uid = %q, want github:4242", uid)
		}
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 GitHub API call due to caching, got %d", got)
	}

	badReq := httptest.NewRequest(http.MethodPost, "/v1/submit", nil)
	badReq.Header.Set("Authorization", "Bearer gho_invalid")
	if _, err := a.Authenticate(context.Background(), badReq); err == nil {
		t.Fatal("expected error for rejected GitHub token")
	}
}

func TestRateLimiterPerUser(t *testing.T) {
	rl := NewRateLimiter(2, 2)

	if !rl.Allow("user-a") {
		t.Fatal("user-a request 1 should be allowed")
	}
	if !rl.Allow("user-a") {
		t.Fatal("user-a request 2 should be allowed")
	}
	if rl.Allow("user-a") {
		t.Fatal("user-a request 3 should be rate limited")
	}

	// Independent bucket for user-b.
	if !rl.Allow("user-b") {
		t.Fatal("user-b request 1 should be allowed independently of user-a")
	}
}
