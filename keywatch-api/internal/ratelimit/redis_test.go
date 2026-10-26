package ratelimit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestInMemoryRateLimitAndSSETicket(t *testing.T) {
	l := New("", "")
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		ok, err := l.Allow(ctx, "auth:1.2.3.4", 3, time.Minute)
		if err != nil || !ok {
			t.Fatalf("expected call %d to be allowed", i+1)
		}
	}
	ok, _ := l.Allow(ctx, "auth:1.2.3.4", 3, time.Minute)
	if ok {
		t.Fatal("expected 4th call to be rate limited")
	}

	ticket, err := l.IssueSSETicket(ctx, "org-123")
	if err != nil || ticket == "" {
		t.Fatalf("issue ticket failed: %v", err)
	}
	orgID, valid := l.RedeemSSETicket(ctx, ticket)
	if !valid || orgID != "org-123" {
		t.Fatalf("expected valid ticket for org-123, got %q (%v)", orgID, valid)
	}
	// Single-use: second redemption must fail.
	if _, valid := l.RedeemSSETicket(ctx, ticket); valid {
		t.Fatal("expected ticket to be single-use")
	}
}

func TestLoginLockoutAndTokenRevocation(t *testing.T) {
	l := New("", "")
	ctx := context.Background()

	for i := 0; i < 4; i++ {
		l.RecordLoginFailure(ctx, "user", "Alice@Example.com", time.Minute)
	}
	if l.IsLoginLocked(ctx, "user", "alice@example.com", 5) {
		t.Fatal("should not be locked before threshold")
	}
	l.RecordLoginFailure(ctx, "user", "alice@example.com", time.Minute)
	if !l.IsLoginLocked(ctx, "user", "alice@example.com", 5) {
		t.Fatal("expected account to be locked at threshold")
	}
	l.ClearLoginFailures(ctx, "user", "alice@example.com")
	if l.IsLoginLocked(ctx, "user", "alice@example.com", 5) {
		t.Fatal("expected lock cleared after ClearLoginFailures")
	}

	past := time.Now().Add(-10 * time.Second)
	future := time.Now().Add(10 * time.Second)
	l.RevokeBefore(ctx, "user", "u-1", time.Minute)
	if !l.IsRevoked(ctx, "user", "u-1", past) {
		t.Fatal("expected token issued before RevokeBefore to be revoked")
	}
	if l.IsRevoked(ctx, "user", "u-1", future) {
		t.Fatal("expected token issued after RevokeBefore to remain valid")
	}
}

func TestUpstashRESTClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer upstash-secret-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var cmd []any
		if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch cmd[0] {
		case "EVAL":
			_, _ = w.Write([]byte(`{"result":1}`))
		case "SET":
			_, _ = w.Write([]byte(`{"result":"OK"}`))
		case "GETDEL":
			_, _ = w.Write([]byte(`{"result":"org-123"}`))
		default:
			_, _ = w.Write([]byte(`{"result":null}`))
		}
	}))
	defer srv.Close()

	l := NewFromConfig("", "", srv.URL, "upstash-secret-token")
	ctx := context.Background()

	ok, err := l.Allow(ctx, "auth:1.2.3.4", 5, time.Minute)
	if err != nil || !ok {
		t.Fatalf("expected Allow via Upstash REST to succeed, got ok=%v err=%v", ok, err)
	}

	ticket, err := l.IssueSSETicket(ctx, "org-123")
	if err != nil || ticket == "" {
		t.Fatalf("IssueSSETicket via Upstash failed: %v", err)
	}
	orgID, valid := l.RedeemSSETicket(ctx, ticket)
	if !valid || orgID != "org-123" {
		t.Fatalf("RedeemSSETicket via Upstash failed: org=%q valid=%v", orgID, valid)
	}
}
