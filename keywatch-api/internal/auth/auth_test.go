package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/keywatch/keywatch-api/internal/ratelimit"
)

func TestImpersonationTokenEnforcesReadOnly(t *testing.T) {
	svc := NewService(nil, []byte("test-jwt-secret-at-least-32-chars-long"), "")
	tok, err := svc.IssueImpersonationToken("user-1", "org-1", "u@example.com", "owner", "admin-1")
	if err != nil {
		t.Fatalf("issue impersonation token: %v", err)
	}

	handler := svc.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// GET is allowed
	reqGet := httptest.NewRequest(http.MethodGet, "/api/v1/rules", nil)
	reqGet.Header.Set("Authorization", "Bearer "+tok)
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 for GET during read-only impersonation, got %d", recGet.Code)
	}

	// POST is blocked with 403
	reqPost := httptest.NewRequest(http.MethodPost, "/api/v1/rules", nil)
	reqPost.Header.Set("Authorization", "Bearer "+tok)
	recPost := httptest.NewRecorder()
	handler.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for POST during read-only impersonation, got %d", recPost.Code)
	}
}

func TestRequireAuthRejectsRevokedToken(t *testing.T) {
	rl := ratelimit.New("", "")
	svc := NewService(nil, []byte("test-jwt-secret-at-least-32-chars-long"), "")
	svc.SetRevocationChecker(rl)

	tok, err := svc.issueToken("user-1", "org-1", "u@example.com", "owner")
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	rl.RevokeBefore(t.Context(), "user", "user-1", time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/rules", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	svc.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked token, got %d", rec.Code)
	}
}
