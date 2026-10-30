package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/keywatch/keywatch-api/internal/admin"
	"github.com/keywatch/keywatch-api/internal/alerter"
	"github.com/keywatch/keywatch-api/internal/antibot"
	"github.com/keywatch/keywatch-api/internal/audit"
	"github.com/keywatch/keywatch-api/internal/auth"
	"github.com/keywatch/keywatch-api/internal/config"
	"github.com/keywatch/keywatch-api/internal/github"
	"github.com/keywatch/keywatch-api/internal/netsec"
	"github.com/keywatch/keywatch-api/internal/ratelimit"
	"github.com/keywatch/keywatch-api/internal/scanner"
	"github.com/keywatch/keywatch-api/internal/tenant"
	"github.com/keywatch/keywatch-api/internal/verifier"
)

// Server holds the HTTP router and shared module dependencies.
type Server struct {
	cfg     *config.Config
	db      *pgxpool.Pool
	logger  *slog.Logger
	auth    *auth.Service
	admin   *admin.Service
	tenant  *tenant.Service
	alerter *alerter.Service
	scanner *scanner.Service
	audit   *audit.Service
	limiter  *ratelimit.Limiter
	antibot  *antibot.Guard
	poller   *github.Poller
	verifier *verifier.WorkerPool
	mux      *http.ServeMux
}

// NewServer constructs the HTTP server and registers all module routes.
func NewServer(
	cfg *config.Config,
	db *pgxpool.Pool,
	al *alerter.Service,
	sc *scanner.Service,
	rl *ratelimit.Limiter,
	ab *antibot.Guard,
	logger *slog.Logger,
) *Server {
	s := &Server{
		cfg:     cfg,
		db:      db,
		logger:  logger,
		auth:    auth.NewService(db, cfg.JWTSecret, cfg.BetterAuthJWKSURL),
		admin:   admin.NewService(db, cfg.AdminJWTSecret, cfg.EncryptionKey, cfg.AdminEmail, cfg.AdminBootstrapPassword, cfg.AdminPasswordHash, cfg.AdminTOTPSecret, cfg.AppEnv == "production", logger),
		tenant:  tenant.NewService(db, cfg.EncryptionKey),
		alerter: al,
		scanner: sc,
		audit:   audit.NewService(db),
		limiter: rl,
		antibot: ab,
		mux:     http.NewServeMux(),
	}
	s.auth.SetRevocationChecker(rl)
	s.admin.SetRevocationChecker(rl)
	s.registerRoutes()
	return s
}

// BootstrapAdmin seeds the initial super_admin user if configured and empty.
func (s *Server) BootstrapAdmin(ctx context.Context) error {
	return s.admin.Bootstrap(ctx)
}

// SetTelemetry attaches background pipeline components for admin health inspection.
func (s *Server) SetTelemetry(gh *github.Poller, vp *verifier.WorkerPool) {
	s.poller = gh
	s.verifier = vp
}

// Handler returns the root HTTP handler wrapped with security headers, CORS, request correlation, logging, and antibot.
func (s *Server) Handler() http.Handler {
	return s.securityHeadersMiddleware(s.corsMiddleware(s.requestMetaMiddleware(s.loggingMiddleware(s.antibot.Middleware(s.mux)))))
}

func (s *Server) registerRoutes() {
	rlAuth := func(h http.HandlerFunc) http.HandlerFunc {
		return s.limiter.Middleware("auth", 10, time.Minute, h)
	}
	rlTest := func(h http.HandlerFunc) http.HandlerFunc {
		return s.limiter.Middleware("rules_test", 30, time.Minute, h)
	}
	rlAPI := func(h http.HandlerFunc) http.HandlerFunc {
		return s.limiter.Middleware("api", 120, time.Minute, h)
	}
	requireWriter := s.auth.RequireRole("owner", "admin")

	// Health & status
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /api/v1/status", rlAPI(s.handleStatus))
	s.mux.HandleFunc("GET /api/v1/status/announcements", rlAPI(s.auth.RequireAuth(s.handlePublicAnnouncements)))

	// Auth (strictly rate-limited)
	s.mux.HandleFunc("POST /api/v1/auth/register", rlAuth(s.handleRegister))
	s.mux.HandleFunc("POST /api/v1/auth/login", rlAuth(s.handleLogin))
	s.mux.HandleFunc("POST /api/v1/auth/change-password", rlAuth(s.auth.RequireAuth(s.handleChangePassword)))
	s.mux.HandleFunc("GET /api/v1/auth/me", rlAPI(s.auth.RequireAuth(s.handleMe)))
	s.mux.HandleFunc("GET /api/v1/org", rlAPI(s.auth.RequireAuth(s.handleGetOrg)))

	// Key rules (RBAC: owner/admin for mutations)
	s.mux.HandleFunc("GET /api/v1/rules", rlAPI(s.auth.RequireAuth(s.handleListRules)))
	s.mux.HandleFunc("POST /api/v1/rules", rlAPI(requireWriter(s.handleCreateRule)))
	s.mux.HandleFunc("PATCH /api/v1/rules/{id}/toggle", rlAPI(requireWriter(s.handleToggleRule)))
	s.mux.HandleFunc("DELETE /api/v1/rules/{id}", rlAPI(requireWriter(s.handleDeleteRule)))
	s.mux.HandleFunc("POST /api/v1/rules/test", rlTest(s.auth.RequireAuth(s.handleTestRule)))

	// Verifiers & DNS ownership (RBAC: owner/admin for mutations)
	s.mux.HandleFunc("GET /api/v1/verifiers", rlAPI(s.auth.RequireAuth(s.handleListVerifiers)))
	s.mux.HandleFunc("POST /api/v1/verifiers", rlAPI(requireWriter(s.handleCreateVerifier)))
	s.mux.HandleFunc("DELETE /api/v1/verifiers/{id}", rlAPI(requireWriter(s.handleDeleteVerifier)))
	s.mux.HandleFunc("POST /api/v1/verifiers/{id}/verify-dns", rlAPI(requireWriter(s.handleVerifyDNS)))

	// Findings & SSE stream (one-time ticket, no JWT in URL)
	s.mux.HandleFunc("GET /api/v1/findings", rlAPI(s.auth.RequireAuth(s.handleListFindings)))
	s.mux.HandleFunc("POST /api/v1/findings/stream-ticket", rlAPI(s.auth.RequireAuth(s.handleIssueStreamTicket)))
	s.mux.HandleFunc("GET /api/v1/findings/stream", rlAPI(s.handleFindingsStream))

	// Alert channels (RBAC: owner/admin for mutations)
	s.mux.HandleFunc("GET /api/v1/alerts/channels", rlAPI(s.auth.RequireAuth(s.handleListAlertChannels)))
	s.mux.HandleFunc("POST /api/v1/alerts/channels", rlAPI(requireWriter(s.handleCreateAlertChannel)))
	s.mux.HandleFunc("DELETE /api/v1/alerts/channels/{id}", rlAPI(requireWriter(s.handleDeleteAlertChannel)))

	// Audit logs
	s.mux.HandleFunc("GET /api/v1/audit-logs", rlAPI(s.auth.RequireAuth(s.handleListAuditLogs)))

	// Platform Admin Portal (isolated to ADMIN_ORIGINS CORS + TOTP + RBAC)
	requireSuperAdmin := s.admin.RequireAdminRole(admin.RoleSuperAdmin)
	requireSecOps := s.admin.RequireAdminRole(admin.RoleSuperAdmin, admin.RoleSecurityOps)
	requireSupport := s.admin.RequireAdminRole(admin.RoleSuperAdmin, admin.RoleSupportAgent)
	requireOpsOrSupport := s.admin.RequireAdminRole(admin.RoleSuperAdmin, admin.RoleSecurityOps, admin.RoleSupportAgent)

	s.mux.HandleFunc("POST /api/v1/admin/login", rlAuth(s.handleAdminLogin))
	s.mux.HandleFunc("GET /api/v1/admin/me", rlAPI(s.admin.RequireAdmin(s.handleAdminMe)))
	s.mux.HandleFunc("GET /api/v1/admin/stats", rlAPI(s.admin.RequireAdmin(s.handleAdminStats)))
	s.mux.HandleFunc("GET /api/v1/admin/orgs", rlAPI(s.admin.RequireAdmin(s.handleAdminListOrgs)))
	s.mux.HandleFunc("GET /api/v1/admin/orgs/{id}", rlAPI(s.admin.RequireAdmin(s.handleAdminGetOrg)))
	s.mux.HandleFunc("PATCH /api/v1/admin/orgs/{id}/status", rlAPI(requireSecOps(s.handleAdminUpdateOrgStatus)))
	s.mux.HandleFunc("PATCH /api/v1/admin/orgs/{id}/quotas", rlAPI(requireSuperAdmin(s.handleAdminUpdateOrgQuotas)))
	s.mux.HandleFunc("GET /api/v1/admin/orgs/{id}/activity", rlAPI(s.admin.RequireAdmin(s.handleAdminOrgActivity)))
	s.mux.HandleFunc("GET /api/v1/admin/orgs/{id}/outbox", rlAPI(s.admin.RequireAdmin(s.handleAdminOrgOutbox)))
	s.mux.HandleFunc("POST /api/v1/admin/orgs/{id}/findings/requeue-errors", rlAPI(requireOpsOrSupport(s.handleAdminRequeueErrors)))
	s.mux.HandleFunc("POST /api/v1/admin/outbox/{id}/retry", rlAPI(requireOpsOrSupport(s.handleAdminRetryOutbox)))
	s.mux.HandleFunc("GET /api/v1/admin/users/search", rlAPI(s.admin.RequireAdmin(s.handleAdminSearchUsers)))
	s.mux.HandleFunc("GET /api/v1/admin/users/{id}/activity", rlAPI(s.admin.RequireAdmin(s.handleAdminUserActivity)))
	s.mux.HandleFunc("GET /api/v1/admin/security/login-attempts", rlAPI(requireSecOps(s.handleAdminLoginAttempts)))
	s.mux.HandleFunc("POST /api/v1/admin/orgs/{orgId}/users/{userId}/force-password-reset", rlAPI(requireSupport(s.handleAdminForcePasswordReset)))
	s.mux.HandleFunc("POST /api/v1/admin/diagnostics/dns-lookup", rlAPI(s.admin.RequireAdmin(s.handleAdminDiagnoseDNS)))
	s.mux.HandleFunc("POST /api/v1/admin/impersonate", rlAPI(requireSupport(s.handleAdminImpersonate)))
	s.mux.HandleFunc("PATCH /api/v1/admin/verifiers/{id}/toggle", rlAPI(requireSecOps(s.handleAdminToggleVerifier)))
	s.mux.HandleFunc("POST /api/v1/admin/verifiers/{id}/revoke-dns", rlAPI(requireSecOps(s.handleAdminRevokeVerifierDNS)))
	s.mux.HandleFunc("PATCH /api/v1/admin/rules/{id}/toggle", rlAPI(requireSecOps(s.handleAdminToggleRule)))
	s.mux.HandleFunc("GET /api/v1/admin/pipeline/health", rlAPI(s.admin.RequireAdmin(s.handleAdminPipelineHealth)))
	s.mux.HandleFunc("GET /api/v1/admin/unclaimed-findings", rlAPI(requireSecOps(s.handleAdminUnclaimedFindings)))
	s.mux.HandleFunc("GET /api/v1/admin/security/events", rlAPI(requireSecOps(s.handleAdminSecurityEvents)))
	s.mux.HandleFunc("GET /api/v1/admin/security/blocked-ips", rlAPI(requireSecOps(s.handleAdminBlockedIPs)))
	s.mux.HandleFunc("POST /api/v1/admin/security/blocked-ips", rlAPI(requireSecOps(s.handleAdminBanIP)))
	s.mux.HandleFunc("DELETE /api/v1/admin/security/blocked-ips/{ip}", rlAPI(requireSecOps(s.handleAdminUnbanIP)))
	s.mux.HandleFunc("GET /api/v1/admin/security/blocked-domains", rlAPI(s.admin.RequireAdmin(s.handleAdminListBlockedDomains)))
	s.mux.HandleFunc("POST /api/v1/admin/security/blocked-domains", rlAPI(requireSecOps(s.handleAdminAddBlockedDomain)))
	s.mux.HandleFunc("DELETE /api/v1/admin/security/blocked-domains/{domain}", rlAPI(requireSecOps(s.handleAdminDeleteBlockedDomain)))
	s.mux.HandleFunc("GET /api/v1/admin/feature-flags", rlAPI(s.admin.RequireAdmin(s.handleAdminListFeatureFlags)))
	s.mux.HandleFunc("PUT /api/v1/admin/feature-flags", rlAPI(requireSuperAdmin(s.handleAdminUpsertFeatureFlag)))
	s.mux.HandleFunc("GET /api/v1/admin/announcements", rlAPI(s.admin.RequireAdmin(s.handleAdminListAnnouncements)))
	s.mux.HandleFunc("POST /api/v1/admin/announcements", rlAPI(requireSuperAdmin(s.handleAdminCreateAnnouncement)))
	s.mux.HandleFunc("DELETE /api/v1/admin/announcements/{id}", rlAPI(requireSuperAdmin(s.handleAdminDeleteAnnouncement)))
	s.mux.HandleFunc("GET /api/v1/admin/audit-logs", rlAPI(requireSecOps(s.handleAdminListAuditLogs)))
	s.mux.HandleFunc("GET /api/v1/admin/users", rlAPI(requireSuperAdmin(s.handleAdminListUsers)))
	s.mux.HandleFunc("POST /api/v1/admin/users", rlAPI(requireSuperAdmin(s.handleAdminCreateUser)))
	s.mux.HandleFunc("PATCH /api/v1/admin/users/{id}", rlAPI(requireSuperAdmin(s.handleAdminUpdateUser)))
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if err := s.db.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "unhealthy",
			"error":  "database unreachable",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"service":       "keywatch-api",
		"env":           s.cfg.AppEnv,
		"github_tokens": len(s.cfg.GitHubTokens),
	})
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		allowedOrigins := s.cfg.PublicOrigins
		if strings.HasPrefix(r.URL.Path, "/api/v1/admin/") {
			allowedOrigins = s.cfg.AdminOrigins
		}

		if origin != "" && slices.Contains(allowedOrigins, origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requestMetaMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if reqID == "" || len(reqID) > 64 {
			var b [8]byte
			_, _ = rand.Read(b[:])
			reqID = "req_" + hex.EncodeToString(b[:])
		}
		w.Header().Set("X-Request-ID", reqID)
		meta := audit.RequestMeta{
			IP:        netsec.ExtractClientIP(r, s.cfg.TrustedProxies),
			UserAgent: r.Header.Get("User-Agent"),
			RequestID: reqID,
		}
		next.ServeHTTP(w, r.WithContext(audit.WithRequestMeta(r.Context(), meta)))
	})
}

type respStatusWriter struct {
	http.ResponseWriter
	status int
}

func (rw *respStatusWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *respStatusWriter) Flush() {
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &respStatusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		meta := audit.RequestMetaFromContext(r.Context())
		s.logger.Info("http request",
			"request_id", meta.RequestID,
			"method", r.Method,
			"path", r.URL.Path,
			"status", rw.status,
			"latency_ms", time.Since(start).Milliseconds(),
			"ip", meta.IP,
		)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
