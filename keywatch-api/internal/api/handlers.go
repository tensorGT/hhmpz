package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/keywatch/keywatch-api/internal/admin"
	"github.com/keywatch/keywatch-api/internal/alerter"
	"github.com/keywatch/keywatch-api/internal/antibot"
	"github.com/keywatch/keywatch-api/internal/audit"
	"github.com/keywatch/keywatch-api/internal/auth"
	"github.com/keywatch/keywatch-api/internal/netsec"
	"github.com/keywatch/keywatch-api/internal/tenant"
)

const maxRequestBodyBytes = 1 << 20 // 1 MiB

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "empty request body")
			return false
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body exceeds 1MB limit")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid json body")
		return false
	}
	return true
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OrgName  string `json:"org_name"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}

	res, err := s.auth.Register(r.Context(), req.OrgName, req.Email, req.Password)
	if err != nil {
		if errors.Is(err, auth.ErrEmailTaken) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(r.Context(), res.OrgID, &res.UserID, "auth.register", map[string]any{"email": res.Email})
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}

	if s.limiter.IsLoginLocked(r.Context(), "user", req.Email, 10) {
		s.audit.RecordLoginAttempt(r.Context(), "user", req.Email, "account_locked", false)
		writeError(w, http.StatusTooManyRequests, "too many failed login attempts, try again later")
		return
	}

	res, err := s.auth.Login(r.Context(), req.Email, req.Password)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidCreds) {
			s.limiter.RecordLoginFailure(r.Context(), "user", req.Email, 15*time.Minute)
			s.audit.RecordLoginAttempt(r.Context(), "user", req.Email, "invalid_credentials", false)
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		if errors.Is(err, auth.ErrOrgSuspended) {
			s.audit.RecordLoginAttempt(r.Context(), "user", req.Email, "org_suspended", false)
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		s.audit.RecordLoginAttempt(r.Context(), "user", req.Email, "internal_error", false)
		writeError(w, http.StatusInternalServerError, "login failed")
		return
	}
	s.limiter.ClearLoginFailures(r.Context(), "user", req.Email)
	s.audit.RecordLoginAttempt(r.Context(), "user", res.Email, "", true)
	s.audit.Log(r.Context(), res.OrgID, &res.UserID, "auth.login", map[string]any{"email": res.Email})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, claims)
}

func (s *Server) handleGetOrg(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	profile, err := s.tenant.GetOrgProfile(r.Context(), claims.OrgID)
	if err != nil {
		if errors.Is(err, tenant.ErrNotFound) {
			writeError(w, http.StatusNotFound, "organization not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load organization")
		return
	}
	writeJSON(w, http.StatusOK, profile)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.auth.ChangePassword(r.Context(), claims.UserID, req.CurrentPassword, req.NewPassword); err != nil {
		if errors.Is(err, auth.ErrInvalidCreds) {
			writeError(w, http.StatusUnauthorized, "current password is incorrect")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.limiter.RevokeBefore(r.Context(), "user", claims.UserID, 24*time.Hour)
	s.audit.Log(r.Context(), claims.OrgID, &claims.UserID, "auth.change_password", nil)
	writeJSON(w, http.StatusOK, map[string]any{"password_changed": true})
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	var in tenant.CreateRuleInput
	if !decodeJSON(w, r, &in) {
		return
	}

	rule, err := s.tenant.CreateRule(r.Context(), claims.OrgID, in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.scanner != nil {
		_ = s.scanner.ReloadRules(r.Context())
	}
	s.audit.Log(r.Context(), claims.OrgID, &claims.UserID, "rule.create", map[string]any{"rule_id": rule.ID, "name": rule.Name})
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	rules, err := s.tenant.ListRules(r.Context(), claims.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list rules")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleToggleRule(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	ruleID := r.PathValue("id")
	var req struct {
		IsEnabled bool `json:"is_enabled"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	rule, err := s.tenant.SetRuleEnabled(r.Context(), claims.OrgID, ruleID, req.IsEnabled)
	if err != nil {
		if errors.Is(err, tenant.ErrNotFound) {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update rule")
		return
	}
	if s.scanner != nil {
		_ = s.scanner.ReloadRules(r.Context())
	}
	s.audit.Log(r.Context(), claims.OrgID, &claims.UserID, "rule.toggle", map[string]any{"rule_id": rule.ID, "is_enabled": rule.IsEnabled})
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	ruleID := r.PathValue("id")
	if err := s.tenant.DeleteRule(r.Context(), claims.OrgID, ruleID); err != nil {
		if errors.Is(err, tenant.ErrNotFound) {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete rule")
		return
	}
	if s.scanner != nil {
		_ = s.scanner.ReloadRules(r.Context())
	}
	s.audit.Log(r.Context(), claims.OrgID, &claims.UserID, "rule.delete", map[string]any{"rule_id": ruleID})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RegexPattern string `json:"regex_pattern"`
		Prefix       string `json:"prefix"`
		Sample       string `json:"sample"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	matches, err := tenant.TestRegex(req.RegexPattern, req.Prefix, req.Sample)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count":   len(matches),
		"matches": matches,
	})
}

func (s *Server) handleCreateVerifier(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	var in tenant.CreateVerifierInput
	if !decodeJSON(w, r, &in) {
		return
	}
	v, err := s.tenant.CreateVerifier(r.Context(), claims.OrgID, in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(r.Context(), claims.OrgID, &claims.UserID, "verifier.create", map[string]any{"verifier_id": v.ID, "domain": v.Domain})
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handleListVerifiers(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	list, err := s.tenant.ListVerifiers(r.Context(), claims.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list verifiers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"verifiers": list})
}

func (s *Server) handleVerifyDNS(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	verifierID := r.PathValue("id")
	v, err := s.tenant.VerifyDomainDNS(r.Context(), claims.OrgID, verifierID)
	if err != nil {
		if errors.Is(err, tenant.ErrNotFound) {
			writeError(w, http.StatusNotFound, "verifier not found")
			return
		}
		if errors.Is(err, tenant.ErrDNSNotVerified) {
			writeError(w, http.StatusPreconditionFailed, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "dns verification failed")
		return
	}
	s.audit.Log(r.Context(), claims.OrgID, &claims.UserID, "verifier.verify_dns", map[string]any{"verifier_id": v.ID, "domain": v.Domain})
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleDeleteVerifier(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	id := r.PathValue("id")
	if err := s.tenant.DeleteVerifier(r.Context(), claims.OrgID, id); err != nil {
		if errors.Is(err, tenant.ErrNotFound) {
			writeError(w, http.StatusNotFound, "verifier not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete verifier")
		return
	}
	s.audit.Log(r.Context(), claims.OrgID, &claims.UserID, "verifier.delete", map[string]any{"verifier_id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	q := r.URL.Query()
	filterUserID := strings.TrimSpace(q.Get("user_id"))

	// Strict scoping: non-owner/non-admin users can ONLY view their own audit logs.
	if claims.Role != "owner" && claims.Role != "admin" {
		if filterUserID != "" && filterUserID != claims.UserID {
			writeError(w, http.StatusForbidden, "forbidden: cannot view another user's audit logs")
			return
		}
		filterUserID = claims.UserID
	}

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

	logs, err := s.audit.ListFiltered(r.Context(), audit.ListFilter{
		OrgID:  claims.OrgID,
		UserID: filterUserID,
		Action: strings.TrimSpace(q.Get("action")),
		From:   from,
		To:     to,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list audit logs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit_logs": logs})
}

type findingResponse struct {
	ID                string     `json:"id"`
	RuleID            *string    `json:"rule_id,omitempty"`
	RedactedPreview   string     `json:"redacted_preview"`
	Source            string     `json:"source"`
	RepoFullName      string     `json:"repo_full_name"`
	CommitSHA         string     `json:"commit_sha"`
	FilePath          string     `json:"file_path"`
	HTMLURL           string     `json:"html_url"`
	Status            string     `json:"status"`
	AuthorEmail       *string    `json:"author_email,omitempty"`
	AuthorName        *string    `json:"author_name,omitempty"`
	AttributionLocked bool       `json:"attribution_locked,omitempty"`
	VerifiedAt        *time.Time `json:"verified_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	statusFilter := r.URL.Query().Get("status")

	var orgPlan string
	_ = s.db.QueryRow(r.Context(), `SELECT plan FROM orgs WHERE id = $1`, claims.OrgID).Scan(&orgPlan)
	allowAttribution := orgPlan == "pro" || orgPlan == "enterprise" || s.admin.IsFlagEnabled(r.Context(), "committer_attribution", claims.OrgID)

	query := `
		SELECT f.id, f.rule_id, f.redacted_preview, f.source, f.repo_full_name, f.commit_sha, f.file_path, f.html_url, f.status,
		       fa.author_email, fa.author_name, f.verified_at, f.created_at
		FROM findings f
		LEFT JOIN finding_attributions fa ON fa.finding_id = f.id
		WHERE f.org_id = $1
	`
	args := []any{claims.OrgID}
	if statusFilter != "" {
		query += ` AND f.status = $2`
		args = append(args, statusFilter)
	}
	query += ` ORDER BY f.created_at DESC LIMIT 100`

	rows, err := s.db.Query(r.Context(), query, args...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list findings")
		return
	}
	defer rows.Close()

	out := []findingResponse{}
	for rows.Next() {
		var f findingResponse
		var aEmail, aName *string
		if err := rows.Scan(
			&f.ID, &f.RuleID, &f.RedactedPreview, &f.Source, &f.RepoFullName,
			&f.CommitSHA, &f.FilePath, &f.HTMLURL, &f.Status,
			&aEmail, &aName, &f.VerifiedAt, &f.CreatedAt,
		); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to scan finding")
			return
		}
		if allowAttribution {
			f.AuthorEmail = aEmail
			f.AuthorName = aName
		} else if aEmail != nil && *aEmail != "" {
			f.AttributionLocked = true
		}
		out = append(out, f)
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": out})
}

func (s *Server) handleCreateAlertChannel(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	var in alerter.CreateChannelInput
	if !decodeJSON(w, r, &in) {
		return
	}
	ch, err := s.alerter.CreateChannel(r.Context(), claims.OrgID, in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit.Log(r.Context(), claims.OrgID, &claims.UserID, "alert_channel.create", map[string]any{"channel_id": ch.ID, "type": ch.ChannelType})
	writeJSON(w, http.StatusCreated, ch)
}

func (s *Server) handleListAlertChannels(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	channels, err := s.alerter.ListChannels(r.Context(), claims.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list alert channels")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": channels})
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	id := r.PathValue("id")
	if err := s.alerter.DeleteChannel(r.Context(), claims.OrgID, id); err != nil {
		if errors.Is(err, alerter.ErrNotFound) {
			writeError(w, http.StatusNotFound, "alert channel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete alert channel")
		return
	}
	s.audit.Log(r.Context(), claims.OrgID, &claims.UserID, "alert_channel.delete", map[string]any{"channel_id": id})
	w.WriteHeader(http.StatusNoContent)
}

// handleIssueStreamTicket issues a single-use 30-second ticket for SSE EventSource.
func (s *Server) handleIssueStreamTicket(w http.ResponseWriter, r *http.Request) {
	claims, _ := auth.ClaimsFromContext(r.Context())
	ticket, err := s.limiter.IssueSSETicket(r.Context(), claims.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue stream ticket")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket":     ticket,
		"expires_in": 30,
	})
}

// handleFindingsStream streams live verified findings over Server-Sent Events (SSE).
// Accepts either Authorization: Bearer <jwt> or ?ticket=<one-time-ticket>.
func (s *Server) handleFindingsStream(w http.ResponseWriter, r *http.Request) {
	var orgID string
	if hdr := r.Header.Get("Authorization"); len(hdr) > 7 && hdr[:7] == "Bearer " {
		claims, err := s.auth.ParseToken(hdr[7:])
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		orgID = claims.OrgID
	} else if ticket := r.URL.Query().Get("ticket"); ticket != "" {
		redeemedOrg, ok := s.limiter.RedeemSSETicket(r.Context(), ticket)
		if !ok {
			writeError(w, http.StatusUnauthorized, "invalid or expired stream ticket")
			return
		}
		orgID = redeemedOrg
	} else {
		writeError(w, http.StatusUnauthorized, "missing credentials")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	sub := s.alerter.Subscribe(orgID)
	defer s.alerter.Unsubscribe(orgID, sub)

	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case msg, open := <-sub:
			if !open {
				return
			}
			sanitized := strings.NewReplacer("\r", "", "\n", "").Replace(string(msg))
			_, _ = fmt.Fprintf(w, "event: finding\ndata: %s\n\n", sanitized)
			flusher.Flush()
		}
	}
}

func (s *Server) handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if s.limiter.IsLoginLocked(r.Context(), "admin", req.Email, 5) {
		s.audit.RecordLoginAttempt(r.Context(), "admin", req.Email, "account_locked", false)
		writeError(w, http.StatusTooManyRequests, "too many failed login attempts, try again later")
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	res, err := s.admin.Login(r.Context(), req.Email, req.Password, req.TOTPCode, ip)
	if err != nil {
		if errors.Is(err, admin.ErrAdminDisabled) {
			s.audit.RecordLoginAttempt(r.Context(), "admin", req.Email, "admin_disabled", false)
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		s.limiter.RecordLoginFailure(r.Context(), "admin", req.Email, 15*time.Minute)
		s.audit.RecordLoginAttempt(r.Context(), "admin", req.Email, "invalid_credentials", false)
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.limiter.ClearLoginFailures(r.Context(), "admin", req.Email)
	s.audit.RecordLoginAttempt(r.Context(), "admin", res.Email, "", true)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAdminMe(w http.ResponseWriter, r *http.Request) {
	claims, ok := admin.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, claims)
}

func (s *Server) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.admin.Stats(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load stats")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleAdminListOrgs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	orgs, err := s.admin.ListOrgs(r.Context(), admin.OrgFilter{
		Query:  q.Get("q"),
		Status: q.Get("status"),
		Plan:   q.Get("plan"),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list orgs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"orgs": orgs})
}

func (s *Server) handleAdminToggleVerifier(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	id := r.PathValue("id")
	var req struct {
		IsActive bool   `json:"is_active"`
		Reason   string `json:"reason"`
		TicketID string `json:"ticket_id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.admin.SetVerifierActive(r.Context(), id, req.IsActive); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "verifier.toggle", "verifier", id, nil, req.Reason, req.TicketID, ip, map[string]any{"is_active": req.IsActive})
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "is_active": req.IsActive})
}

func (s *Server) handleAdminSecurityEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	minScore, _ := strconv.Atoi(q.Get("min_score"))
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
	events, err := s.antibot.ListEventsFiltered(r.Context(), antibot.EventFilter{
		OnlyBlocked: q.Get("blocked") == "true",
		IP:          q.Get("ip"),
		IncidentID:  q.Get("incident_id"),
		Path:        q.Get("path"),
		MinScore:    minScore,
		From:        from,
		To:          to,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load security events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleAdminBlockedIPs(w http.ResponseWriter, r *http.Request) {
	ips, err := s.antibot.ListBlockedIPs(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load blocked ips")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blocked_ips": ips})
}

func (s *Server) handleAdminUnbanIP(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	ip := r.PathValue("ip")
	if err := s.antibot.UnbanIP(r.Context(), ip); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to unban ip")
		return
	}
	clientIP := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "security.unban_ip", "ip", ip, nil, r.URL.Query().Get("reason"), r.URL.Query().Get("ticket_id"), clientIP, nil)
	writeJSON(w, http.StatusOK, map[string]any{"unbanned": ip})
}

func (s *Server) handleAdminListAuditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	logs, err := s.admin.ListAuditLogs(r.Context(), admin.AuditFilter{
		AdminID: q.Get("admin_id"),
		OrgID:   q.Get("org_id"),
		Action:  q.Get("action"),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list admin audit logs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit_logs": logs})
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.admin.ListAdminUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list admin users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	var in admin.CreateAdminUserInput
	if !decodeJSON(w, r, &in) {
		return
	}
	u, err := s.admin.CreateAdminUser(r.Context(), in)
	if err != nil {
		if errors.Is(err, admin.ErrEmailTaken) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, admin.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create admin user")
		return
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "admin_user.create", "admin_user", u.ID, nil, "", "", ip, map[string]any{"email": u.Email, "role": u.Role})
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	claims, _ := admin.ClaimsFromContext(r.Context())
	id := r.PathValue("id")
	var in admin.UpdateAdminUserInput
	if !decodeJSON(w, r, &in) {
		return
	}
	if id == claims.AdminID && ((in.IsActive != nil && !*in.IsActive) || (in.Role != nil && *in.Role != admin.RoleSuperAdmin)) {
		writeError(w, http.StatusBadRequest, "cannot deactivate or demote your own super_admin account")
		return
	}
	u, err := s.admin.UpdateAdminUser(r.Context(), id, in)
	if err != nil {
		if errors.Is(err, admin.ErrNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		if errors.Is(err, admin.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update admin user")
		return
	}
	if (in.IsActive != nil && !*in.IsActive) || in.Role != nil {
		s.limiter.RevokeBefore(r.Context(), "admin", u.ID, 8*time.Hour)
	}
	ip := netsec.ExtractClientIP(r, s.cfg.TrustedProxies)
	s.admin.LogAction(r.Context(), claims, "admin_user.update", "admin_user", u.ID, nil, "", "", ip, map[string]any{"role": u.Role, "is_active": u.IsActive})
	writeJSON(w, http.StatusOK, u)
}

func parseOptionalTime(raw string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
