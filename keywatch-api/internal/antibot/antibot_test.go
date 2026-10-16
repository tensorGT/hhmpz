package antibot

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestAntibotHoneypotQuarantineAndUnban(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	guard := NewGuard(nil, nil, logger, 0)

	handler := guard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Legitimate browser passes.
	reqOK := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	reqOK.RemoteAddr = "203.0.113.10:12345"
	reqOK.Header.Set("User-Agent", "Mozilla/5.0")
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for legitimate request, got %d", recOK.Code)
	}

	// 2. Honeypot trap triggers scary JSON + quarantine.
	reqTrap := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqTrap.RemoteAddr = "203.0.113.99:54321"
	reqTrap.Header.Set("User-Agent", "Mozilla/5.0")
	recTrap := httptest.NewRecorder()
	handler.ServeHTTP(recTrap, reqTrap)
	if recTrap.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on honeypot, got %d", recTrap.Code)
	}

	var body map[string]any
	if err := json.Unmarshal(recTrap.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode warning json: %v", err)
	}
	if body["status"] != "INTERCEPTED" || body["classification"] != "HONEYPOT_TRAP_TRIGGERED" {
		t.Fatalf("unexpected warning payload: %#v", body)
	}

	// 3. Subsequent normal request from quarantined IP is still blocked.
	reqBlocked := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	reqBlocked.RemoteAddr = "203.0.113.99:54322"
	reqBlocked.Header.Set("User-Agent", "Mozilla/5.0")
	recBlocked := httptest.NewRecorder()
	handler.ServeHTTP(recBlocked, reqBlocked)
	if recBlocked.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for quarantined IP, got %d", recBlocked.Code)
	}

	// 4. Unban restores access.
	_ = guard.UnbanIP(context.Background(), "203.0.113.99")
	recUnbanned := httptest.NewRecorder()
	handler.ServeHTTP(recUnbanned, reqBlocked)
	if recUnbanned.Code != http.StatusOK {
		t.Fatalf("expected 200 after unban, got %d", recUnbanned.Code)
	}
}

func TestAntibotBlocksAIScannerAndInjection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	guard := NewGuard(nil, nil, logger, 0)
	handler := guard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// AI scraper User-Agent
	reqAI := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	reqAI.RemoteAddr = "198.51.100.5:1111"
	reqAI.Header.Set("User-Agent", "GPTBot/1.0")
	recAI := httptest.NewRecorder()
	handler.ServeHTTP(recAI, reqAI)
	if recAI.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for GPTBot, got %d", recAI.Code)
	}

	// Path traversal injection
	reqInj := httptest.NewRequest(http.MethodGet, "/api/v1/rules?q=../../etc/passwd", nil)
	reqInj.RemoteAddr = "198.51.100.6:2222"
	reqInj.Header.Set("User-Agent", "Mozilla/5.0")
	recInj := httptest.NewRecorder()
	handler.ServeHTTP(recInj, reqInj)
	if recInj.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for path traversal, got %d", recInj.Code)
	}

	// Empty User-Agent should NOT be banned
	reqNoUA := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	reqNoUA.RemoteAddr = "198.51.100.7:3333"
	recNoUA := httptest.NewRecorder()
	handler.ServeHTTP(recNoUA, reqNoUA)
	if recNoUA.Code != http.StatusOK {
		t.Fatalf("expected 200 for empty User-Agent, got %d", recNoUA.Code)
	}
}
