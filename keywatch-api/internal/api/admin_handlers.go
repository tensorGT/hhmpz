package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/keywatch/keywatch-api/internal/admin"
	"github.com/keywatch/keywatch-api/internal/netsec"
)

func (s *Server) handleAdminGetOrg(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	detail, err := s.admin.GetOrgDetail(r.Context(), id)
	if err != nil {
		if errors.Is(err, admin.ErrNotFound) {
			writeError(w, http.StatusNotFound, "organization not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load organization")
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleAdminUpdateOrgStatus(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	orgID := r.PathValue("id")
	var req struct {
		Status   string `json:"status"`
		Reason   string `json:"reason"`
		TicketID string `json:"ticket_id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		writeError(w, http.StatusBadRequest, "reason is required")
		return
	}
	if err := s.admin.UpdateOrgStatus(r.Context(), orgID, req.Status, req.Reason); err != nil {
		if errors.Is(err, admin.ErrNotFound) {
			writeError(w, http.StatusNotFound, "organization not found")
			return
		}
		if errors.Is(err, admin.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update organization status")
		return
	}
	if req.Status != "active" {
		s.limiter.RevokeBefore(r.Context(), "org", orgID, 24*time.Hour)
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "org.status_update", "org", orgID, &orgID, req.Reason, req.TicketID, ip, map[string]any{"status": req.Status})
	writeJSON(w, http.StatusOK, map[string]any{"id": orgID, "status": req.Status})
}

func (s *Server) handleAdminUpdateOrgQuotas(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	orgID := r.PathValue("id")
	var req struct {
		Plan     string         `json:"plan"`
		Quotas   map[string]int `json:"quotas"`
		Reason   string         `json:"reason"`
		TicketID string         `json:"ticket_id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		writeError(w, http.StatusBadRequest, "reason is required")
		return
	}
	if err := s.admin.UpdateOrgQuotas(r.Context(), orgID, req.Plan, req.Quotas); err != nil {
		if errors.Is(err, admin.ErrNotFound) {
			writeError(w, http.StatusNotFound, "organization not found")
			return
		}
		if errors.Is(err, admin.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update organization quotas")
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "org.quotas_update", "org", orgID, &orgID, req.Reason, req.TicketID, ip, map[string]any{"plan": req.Plan, "quotas": req.Quotas})
	writeJSON(w, http.StatusOK, map[string]any{"id": orgID, "plan": req.Plan, "quotas": req.Quotas})
}

func (s *Server) handleAdminOrgActivity(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("id")
	q := r.URL.Query()
	from, err := parseOptionalTime(q.Get("from"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid 'from' timestamp (expected RFC3339)")
		return
	}
	to, err := parseOptionalTime(q.Get("to"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid 'to' timestamp (expected RFC3339)")
		return
	}
	act, err := s.admin.GetOrgActivityFiltered(r.Context(), admin.ActivityFilter{
		OrgID:  orgID,
		UserID: strings.TrimSpace(q.Get("user_id")),
		Action: strings.TrimSpace(q.Get("action")),
		From:   from,
		To:     to,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load organization activity")
		return
	}
	writeJSON(w, http.StatusOK, act)
}

func (s *Server) handleAdminUserActivity(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	q := r.URL.Query()
	from, err := parseOptionalTime(q.Get("from"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid 'from' timestamp (expected RFC3339)")
		return
	}
	to, err := parseOptionalTime(q.Get("to"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid 'to' timestamp (expected RFC3339)")
		return
	}
	logs, err := s.admin.GetUserActivity(r.Context(), userID, from, to)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load user activity")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": userID, "audit_logs": logs})
}

func (s *Server) handleAdminLoginAttempts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, err := parseOptionalTime(q.Get("from"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid 'from' timestamp (expected RFC3339)")
		return
	}
	to, err := parseOptionalTime(q.Get("to"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid 'to' timestamp (expected RFC3339)")
		return
	}
	var successPtr *bool
	if sVal := q.Get("success"); sVal == "true" || sVal == "false" {
		b := sVal == "true"
		successPtr = &b
	}
	attempts, err := s.admin.ListLoginAttempts(r.Context(), admin.LoginAttemptFilter{
		Email:       q.Get("email"),
		IPAddress:   q.Get("ip"),
		AccountType: q.Get("account_type"),
		Success:     successPtr,
		From:        from,
		To:          to,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load login attempts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"login_attempts": attempts})
}

func (s *Server) handleAdminOrgOutbox(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("id")
	items, err := s.admin.ListOrgOutbox(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list outbox")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"outbox": items})
}

func (s *Server) handleAdminRetryOutbox(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	outboxID := r.PathValue("id")
	if err := s.admin.RetryOutboxItem(r.Context(), outboxID); err != nil {
		if errors.Is(err, admin.ErrNotFound) {
			writeError(w, http.StatusNotFound, "outbox item not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to retry outbox item")
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "outbox.retry", "alert_outbox", outboxID, nil, r.URL.Query().Get("reason"), r.URL.Query().Get("ticket_id"), ip, nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": outboxID, "status": "pending"})
}

func (s *Server) handleAdminRequeueErrors(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	orgID := r.PathValue("id")
	count, err := s.admin.RequeueErrorFindings(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to requeue findings")
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "findings.requeue_errors", "org", orgID, &orgID, r.URL.Query().Get("reason"), r.URL.Query().Get("ticket_id"), ip, map[string]any{"requeued": count})
	writeJSON(w, http.StatusOK, map[string]any{"org_id": orgID, "requeued": count})
}

func (s *Server) handleAdminSearchUsers(w http.ResponseWriter, r *http.Request) {
	hits, err := s.admin.SearchUsers(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		if errors.Is(err, admin.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to search users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": hits})
}

func (s *Server) handleAdminForcePasswordReset(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	orgID := r.PathValue("orgId")
	userID := r.PathValue("userId")
	var req struct {
		Reason   string `json:"reason"`
		TicketID string `json:"ticket_id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.admin.FlagUserPasswordReset(r.Context(), orgID, userID); err != nil {
		if errors.Is(err, admin.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to flag password reset")
		return
	}
	s.limiter.RevokeBefore(r.Context(), "user", userID, 24*time.Hour)
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "user.force_password_reset", "user", userID, &orgID, req.Reason, req.TicketID, ip, nil)
	s.audit.Log(r.Context(), orgID, &userID, "support.force_password_reset", map[string]any{"admin_email": claims.Email, "ticket_id": req.TicketID})
	writeJSON(w, http.StatusOK, map[string]any{"user_id": userID, "must_reset_password": true})
}

func (s *Server) handleAdminDiagnoseDNS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain        string `json:"domain"`
		ExpectedToken string `json:"expected_token"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Domain) == "" {
		writeError(w, http.StatusBadRequest, "domain is required")
		return
	}
	writeJSON(w, http.StatusOK, s.admin.DiagnoseDNS(r.Context(), req.Domain, req.ExpectedToken))
}

func (s *Server) handleAdminImpersonate(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	var req struct {
		OrgID    string `json:"org_id"`
		UserID   string `json:"user_id"`
		Reason   string `json:"reason"`
		TicketID string `json:"ticket_id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Reason) == "" || strings.TrimSpace(req.TicketID) == "" {
		writeError(w, http.StatusBadRequest, "reason and ticket_id are required for impersonation")
		return
	}

	email, role, err := s.admin.GetImpersonationTarget(r.Context(), req.OrgID, req.UserID)
	if err != nil {
		if errors.Is(err, admin.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user or org not found")
			return
		}
		if errors.Is(err, admin.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to start impersonation")
		return
	}

	tok, err := s.auth.IssueImpersonationToken(req.UserID, req.OrgID, email, role, claims.AdminID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue impersonation token")
		return
	}

	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "support.impersonate", "user", req.UserID, &req.OrgID, req.Reason, req.TicketID, ip, map[string]any{"read_only": true})
	s.audit.Log(r.Context(), req.OrgID, &req.UserID, "support.impersonated_read_only", map[string]any{"admin_email": claims.Email, "ticket_id": req.TicketID})
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      tok,
		"read_only":  true,
		"expires_in": 900,
	})
}

func (s *Server) handleAdminPipelineHealth(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{}
	if s.poller != nil {
		resp["poller"] = s.poller.Stats()
	}
	if s.scanner != nil {
		resp["scanner"] = s.scanner.Stats()
	}
	if s.verifier != nil {
		resp["verifier_circuits"] = s.verifier.CircuitStates()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAdminToggleRule(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	ruleID := r.PathValue("id")
	var req struct {
		IsEnabled bool   `json:"is_enabled"`
		Reason    string `json:"reason"`
		TicketID  string `json:"ticket_id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.admin.SetRuleEnabled(r.Context(), ruleID, req.IsEnabled); err != nil {
		if errors.Is(err, admin.ErrNotFound) {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to toggle rule")
		return
	}
	if s.scanner != nil {
		_ = s.scanner.ReloadRules(r.Context())
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "rule.admin_toggle", "key_rule", ruleID, nil, req.Reason, req.TicketID, ip, map[string]any{"is_enabled": req.IsEnabled})
	writeJSON(w, http.StatusOK, map[string]any{"id": ruleID, "is_enabled": req.IsEnabled})
}

func (s *Server) handleAdminRevokeVerifierDNS(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	verifierID := r.PathValue("id")
	var req struct {
		Reason   string `json:"reason"`
		TicketID string `json:"ticket_id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.admin.RevokeVerifierDNS(r.Context(), verifierID); err != nil {
		if errors.Is(err, admin.ErrNotFound) {
			writeError(w, http.StatusNotFound, "verifier not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to revoke verifier dns")
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "verifier.revoke_dns", "verifier", verifierID, nil, req.Reason, req.TicketID, ip, nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": verifierID, "domain_verified": false, "is_active": false})
}

func (s *Server) handleAdminBanIP(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	var req struct {
		IP              string `json:"ip"`
		Reason          string `json:"reason"`
		TicketID        string `json:"ticket_id"`
		DurationMinutes int    `json:"duration_minutes"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.IP = strings.TrimSpace(req.IP)
	if req.IP == "" || strings.TrimSpace(req.Reason) == "" {
		writeError(w, http.StatusBadRequest, "ip and reason are required")
		return
	}
	dur := time.Duration(req.DurationMinutes) * time.Minute
	incID := s.antibot.ManualBanIP(req.IP, req.Reason, dur)

	clientIP := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "security.ban_ip", "ip", req.IP, nil, req.Reason, req.TicketID, clientIP, map[string]any{"incident_id": incID, "duration_minutes": req.DurationMinutes})
	writeJSON(w, http.StatusCreated, map[string]any{"ip": req.IP, "incident_id": incID})
}

func (s *Server) handleAdminListBlockedDomains(w http.ResponseWriter, r *http.Request) {
	domains, err := s.admin.ListBlockedDomains(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list blocked domains")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blocked_domains": domains})
}

func (s *Server) handleAdminAddBlockedDomain(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	var req struct {
		Domain   string `json:"domain"`
		Reason   string `json:"reason"`
		TicketID string `json:"ticket_id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	d, err := s.admin.AddBlockedDomain(r.Context(), req.Domain, req.Reason, claims.Email)
	if err != nil {
		if errors.Is(err, admin.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to block domain")
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "security.block_domain", "domain", d.Domain, nil, req.Reason, req.TicketID, ip, nil)
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) handleAdminDeleteBlockedDomain(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	domain := r.PathValue("domain")
	if err := s.admin.DeleteBlockedDomain(r.Context(), domain); err != nil {
		if errors.Is(err, admin.ErrNotFound) {
			writeError(w, http.StatusNotFound, "blocked domain not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to unblock domain")
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "security.unblock_domain", "domain", domain, nil, r.URL.Query().Get("reason"), r.URL.Query().Get("ticket_id"), ip, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminListFeatureFlags(w http.ResponseWriter, r *http.Request) {
	flags, err := s.admin.ListFeatureFlags(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list feature flags")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"feature_flags": flags})
}

func (s *Server) handleAdminUpsertFeatureFlag(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	var req struct {
		Key             string          `json:"key"`
		Description     string          `json:"description"`
		EnabledGlobally bool            `json:"enabled_globally"`
		OrgOverrides    map[string]bool `json:"org_overrides"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	f, err := s.admin.UpsertFeatureFlag(r.Context(), req.Key, req.Description, req.EnabledGlobally, req.OrgOverrides)
	if err != nil {
		if errors.Is(err, admin.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to save feature flag")
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "feature_flag.upsert", "feature_flag", f.Key, nil, "", "", ip, map[string]any{"enabled_globally": f.EnabledGlobally})
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleAdminListAnnouncements(w http.ResponseWriter, r *http.Request) {
	list, err := s.admin.ListAnnouncements(r.Context(), false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list announcements")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"announcements": list})
}

func (s *Server) handlePublicAnnouncements(w http.ResponseWriter, r *http.Request) {
	list, err := s.admin.ListAnnouncements(r.Context(), true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load announcements")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"announcements": list})
}

func (s *Server) handleAdminCreateAnnouncement(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	var req struct {
		Level   string     `json:"level"`
		Message string     `json:"message"`
		EndsAt  *time.Time `json:"ends_at"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	a, err := s.admin.CreateAnnouncement(r.Context(), req.Level, req.Message, req.EndsAt)
	if err != nil {
		if errors.Is(err, admin.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create announcement")
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "announcement.create", "announcement", a.ID, nil, "", "", ip, map[string]any{"level": a.Level})
	writeJSON(w, http.StatusCreated, a)
}

func (s *Server) handleAdminDeleteAnnouncement(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	id := r.PathValue("id")
	if err := s.admin.DeleteAnnouncement(r.Context(), id); err != nil {
		if errors.Is(err, admin.ErrNotFound) {
			writeError(w, http.StatusNotFound, "announcement not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete announcement")
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "announcement.delete", "announcement", id, nil, "", "", ip, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminUnclaimedFindings(w http.ResponseWriter, r *http.Request) {
	items, err := s.admin.ListUnclaimedFindings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load unclaimed findings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"unclaimed_findings": items})
}
