package admin

import (
	"encoding/base32"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/keywatch/keywatch-api/internal/crypto"
)

func TestVerifyTOTP(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	now := time.Unix(1700000000, 0)
	code := generateHOTP([]byte("12345678901234567890"), uint64(now.Unix()/30))

	if !VerifyTOTP(secret, code, now) {
		t.Fatalf("expected TOTP code %s to verify", code)
	}
	if VerifyTOTP(secret, "000000", now) && code != "000000" {
		t.Fatal("expected wrong TOTP code to fail")
	}
}

func TestAdminLoginWithHashAndJWTSeparation(t *testing.T) {
	hash, err := crypto.HashPassword("super-strong-admin-pass")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	totpSecret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	svc := NewService(nil, []byte("admin-secret-at-least-32-bytes-long"), make([]byte, 32), "admin@example.com", "", hash, totpSecret, true, nil)

	code := generateHOTP([]byte("12345678901234567890"), uint64(time.Now().Unix()/30))
	res, err := svc.Login(t.Context(), "admin@example.com", "super-strong-admin-pass", code, "127.0.0.1")
	if err != nil {
		t.Fatalf("expected admin login to succeed, got %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/stats", nil)
	req.Header.Set("Authorization", "Bearer "+res.Token)
	rec := httptest.NewRecorder()
	svc.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from RequireAdmin, got %d", rec.Code)
	}

	// Verify RequireAdminRole enforces role boundaries.
	supportTok, err := svc.issueToken("admin-2", "support@example.com", RoleSupportAgent)
	if err != nil {
		t.Fatalf("issue support token: %v", err)
	}
	reqDenied := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users", nil)
	reqDenied.Header.Set("Authorization", "Bearer "+supportTok)
	recDenied := httptest.NewRecorder()
	svc.RequireAdminRole(RoleSuperAdmin)(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for support_agent on super_admin route, got %d", recDenied.Code)
	}
}
