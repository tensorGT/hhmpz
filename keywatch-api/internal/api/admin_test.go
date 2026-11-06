package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/keywatch/keywatch-api/internal/alerter"
	"github.com/keywatch/keywatch-api/internal/antibot"
	"github.com/keywatch/keywatch-api/internal/config"
	"github.com/keywatch/keywatch-api/internal/crypto"
	"github.com/keywatch/keywatch-api/internal/ratelimit"
	"github.com/keywatch/keywatch-api/internal/scanner"
)

func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	cfg := &config.Config{
		AppEnv:            "test",
		JWTSecret:         []byte("user-jwt-secret-at-least-32-chars-long"),
		AdminJWTSecret:    []byte("admin-jwt-secret-at-least-32-chars-long"),
		EncryptionKey:     make([]byte, 32),
		KeyHashSalt:       []byte("test-salt"),
		AdminEmail:        "super@example.com",
		AdminPasswordHash: mustHash(t, "super-admin-pass-123"),
		PublicOrigins:     []string{"http://localhost:3000"},
		AdminOrigins:      []string{"http://localhost:3001"},
	}

	rl := ratelimit.New("", "")
	ab := antibot.NewGuard(nil, nil, logger, 0)
	sc := scanner.NewService(nil, cfg.KeyHashSalt, make(chan scanner.VerifyJob, 8), logger)
	al := alerter.NewService(nil, cfg.EncryptionKey, logger)
	srv := NewServer(cfg, nil, al, sc, rl, ab, logger)

	res, err := srv.admin.Login(t.Context(), cfg.AdminEmail, "super-admin-pass-123", "", "127.0.0.1")
	if err != nil {
		t.Fatalf("super admin login: %v", err)
	}
	return srv, res.Token
}

func mustHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := crypto.HashPassword(pw)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	return h
}

func TestAdminRBACAndValidation(t *testing.T) {
	srv, superTok := newTestServer(t)
	h := srv.Handler()

	// 1. Impersonation without reason/ticket_id must return 400.
	body, _ := json.Marshal(map[string]string{
		"org_id":  "org-1",
		"user_id": "user-1",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/impersonate", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+superTok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when reason/ticket_id missing on impersonate, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Pipeline health endpoint returns 200 with scanner stats.
	reqHealth := httptest.NewRequest(http.MethodGet, "/api/v1/admin/pipeline/health", nil)
	reqHealth.Header.Set("Authorization", "Bearer "+superTok)
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/admin/pipeline/health, got %d", recHealth.Code)
	}

	// 3. Manual IP ban endpoint validates required fields and bans IP.
	banBody, _ := json.Marshal(map[string]any{
		"ip":               "198.51.100.200",
		"reason":           "MANUAL_ABUSE_BAN",
		"duration_minutes": 10,
	})
	reqBan := httptest.NewRequest(http.MethodPost, "/api/v1/admin/security/blocked-ips", bytes.NewReader(banBody))
	reqBan.Header.Set("Authorization", "Bearer "+superTok)
	reqBan.Header.Set("Content-Type", "application/json")
	recBan := httptest.NewRecorder()
	h.ServeHTTP(recBan, reqBan)
	if recBan.Code != http.StatusCreated {
		t.Fatalf("expected 201 on manual IP ban, got %d (%s)", recBan.Code, recBan.Body.String())
	}

	// Banned IP is now rejected by antibot middleware.
	reqBlocked := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	reqBlocked.RemoteAddr = "198.51.100.200:5555"
	recBlocked := httptest.NewRecorder()
	h.ServeHTTP(recBlocked, reqBlocked)
	if recBlocked.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for manually banned IP, got %d", recBlocked.Code)
	}

	// 4. Member user cannot query another user's audit logs (403) and X-Request-ID is set.
	memberTok, err := srv.auth.IssueImpersonationToken("member-1", "org-1", "m@example.com", "member", "admin-1")
	if err != nil {
		t.Fatalf("issue member token: %v", err)
	}
	reqAudit := httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs?user_id=other-user", nil)
	reqAudit.Header.Set("Authorization", "Bearer "+memberTok)
	recAudit := httptest.NewRecorder()
	h.ServeHTTP(recAudit, reqAudit)
	if recAudit.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when member queries another user's audit logs, got %d", recAudit.Code)
	}
	if recAudit.Header().Get("X-Request-ID") == "" {
		t.Fatal("expected X-Request-ID header on response")
	}
}
