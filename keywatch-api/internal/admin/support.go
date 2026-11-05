package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type OrgFilter struct {
	Query  string
	Status string
	Plan   string
}

type OrgSummary struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Status          string         `json:"status"`
	Plan            string         `json:"plan"`
	Quotas          map[string]int `json:"quotas"`
	SuspendedReason string         `json:"suspended_reason,omitempty"`
	RuleCount       int            `json:"rule_count"`
	FindingCount    int            `json:"finding_count"`
	LiveLeakCount   int            `json:"live_leak_count"`
	CreatedAt       time.Time      `json:"created_at"`
}

type OrgMember struct {
	ID                string    `json:"id"`
	Email             string    `json:"email"`
	Role              string    `json:"role"`
	MustResetPassword bool      `json:"must_reset_password"`
	CreatedAt         time.Time `json:"created_at"`
}

type OrgDetail struct {
	OrgSummary
	Members []OrgMember `json:"members"`
}

type OutboxEntry struct {
	ID        string    `json:"id"`
	FindingID string    `json:"finding_id"`
	Status    string    `json:"status"`
	Attempts  int       `json:"attempts"`
	NextRunAt time.Time `json:"next_run_at"`
	LastError *string   `json:"last_error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type OrgAuditItem struct {
	ID        string         `json:"id"`
	OrgID     string         `json:"org_id,omitempty"`
	UserID    *string        `json:"user_id,omitempty"`
	Action    string         `json:"action"`
	IPAddress string         `json:"ip_address,omitempty"`
	UserAgent string         `json:"user_agent,omitempty"`
	RequestID string         `json:"request_id,omitempty"`
	Metadata  map[string]any `json:"metadata"`
	CreatedAt time.Time      `json:"created_at"`
}

type ActivityFilter struct {
	OrgID  string
	UserID string
	Action string
	From   *time.Time
	To     *time.Time
}

type LoginAttempt struct {
	ID            string    `json:"id"`
	AccountType   string    `json:"account_type"`
	Email         string    `json:"email"`
	IPAddress     string    `json:"ip_address"`
	UserAgent     string    `json:"user_agent"`
	Success       bool      `json:"success"`
	FailureReason string    `json:"failure_reason,omitempty"`
	RequestID     string    `json:"request_id,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

type LoginAttemptFilter struct {
	Email       string
	IPAddress   string
	AccountType string
	Success     *bool
	From        *time.Time
	To          *time.Time
}

type OrgActivity struct {
	AuditLogs     []OrgAuditItem `json:"audit_logs"`
	FailedOutbox  []OutboxEntry  `json:"failed_outbox"`
}

type UserSearchHit struct {
	UserID            string    `json:"user_id"`
	Email             string    `json:"email"`
	Role              string    `json:"role"`
	OrgID             string    `json:"org_id"`
	OrgName           string    `json:"org_name"`
	OrgStatus         string    `json:"org_status"`
	MustResetPassword bool      `json:"must_reset_password"`
	CreatedAt         time.Time `json:"created_at"`
}

type DNSDiagnostic struct {
	Domain        string   `json:"domain"`
	ExpectedToken string   `json:"expected_token"`
	FoundRecords  []string `json:"found_records"`
	Matched       bool     `json:"matched"`
	Error         string   `json:"error,omitempty"`
}

func (s *Service) ListOrgs(ctx context.Context, filter OrgFilter) ([]OrgSummary, error) {
	query := `
		SELECT o.id, o.name, o.status, o.plan, o.quotas, o.suspended_reason,
			(SELECT COUNT(*) FROM key_rules kr WHERE kr.org_id = o.id),
			(SELECT COUNT(*) FROM findings f WHERE f.org_id = o.id),
			(SELECT COUNT(*) FROM findings f WHERE f.org_id = o.id AND f.status = 'live'),
			o.created_at
		FROM orgs o
		WHERE 1=1
	`
	args := []any{}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+q+"%")
		query += ` AND (o.name ILIKE $` + strconv.Itoa(len(args)) + ` OR o.id::text = $` + strconv.Itoa(len(args)+1) + `)`
		args = append(args, q)
	}
	if filter.Status != "" {
		args = append(args, filter.Status)
		query += ` AND o.status = $` + strconv.Itoa(len(args))
	}
	if filter.Plan != "" {
		args = append(args, filter.Plan)
		query += ` AND o.plan = $` + strconv.Itoa(len(args))
	}
	query += ` ORDER BY o.created_at DESC LIMIT 200`

	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []OrgSummary{}
	for rows.Next() {
		var o OrgSummary
		var rawQuotas []byte
		if err := rows.Scan(
			&o.ID, &o.Name, &o.Status, &o.Plan, &rawQuotas, &o.SuspendedReason,
			&o.RuleCount, &o.FindingCount, &o.LiveLeakCount, &o.CreatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rawQuotas, &o.Quotas)
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Service) GetOrgDetail(ctx context.Context, orgID string) (*OrgDetail, error) {
	var d OrgDetail
	var rawQuotas []byte
	err := s.db.QueryRow(ctx, `
		SELECT o.id, o.name, o.status, o.plan, o.quotas, o.suspended_reason,
			(SELECT COUNT(*) FROM key_rules kr WHERE kr.org_id = o.id),
			(SELECT COUNT(*) FROM findings f WHERE f.org_id = o.id),
			(SELECT COUNT(*) FROM findings f WHERE f.org_id = o.id AND f.status = 'live'),
			o.created_at
		FROM orgs o
		WHERE o.id = $1
	`, orgID).Scan(
		&d.ID, &d.Name, &d.Status, &d.Plan, &rawQuotas, &d.SuspendedReason,
		&d.RuleCount, &d.FindingCount, &d.LiveLeakCount, &d.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal(rawQuotas, &d.Quotas)

	rows, err := s.db.Query(ctx, `
		SELECT id, email, role, must_reset_password, created_at
		FROM users
		WHERE org_id = $1
		ORDER BY created_at ASC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	d.Members = []OrgMember{}
	for rows.Next() {
		var m OrgMember
		if err := rows.Scan(&m.ID, &m.Email, &m.Role, &m.MustResetPassword, &m.CreatedAt); err != nil {
			return nil, err
		}
		d.Members = append(d.Members, m)
	}
	return &d, rows.Err()
}

func (s *Service) UpdateOrgStatus(ctx context.Context, orgID, status, reason string) error {
	if status != "active" && status != "suspended" && status != "pending_delete" {
		return fmt.Errorf("%w: status must be active, suspended, or pending_delete", ErrInvalidInput)
	}
	tag, err := s.db.Exec(ctx, `
		UPDATE orgs
		SET status = $1,
		    suspended_reason = CASE WHEN $1 = 'active' THEN '' ELSE $2 END,
		    suspended_at = CASE WHEN $1 = 'suspended' THEN NOW() ELSE NULL END,
		    deleted_at = CASE WHEN $1 = 'pending_delete' THEN NOW() ELSE NULL END
		WHERE id = $3
	`, status, reason, orgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) UpdateOrgQuotas(ctx context.Context, orgID, plan string, quotas map[string]int) error {
	if plan != "" && plan != "free" && plan != "pro" && plan != "enterprise" {
		return fmt.Errorf("%w: plan must be free, pro, or enterprise", ErrInvalidInput)
	}
	var rawQuotas []byte
	if quotas != nil {
		rawQuotas, _ = json.Marshal(quotas)
	}

	tag, err := s.db.Exec(ctx, `
		UPDATE orgs
		SET plan = COALESCE(NULLIF($1, ''), plan),
		    quotas = COALESCE($2::jsonb, quotas)
		WHERE id = $3
	`, plan, rawQuotas, orgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) GetOrgActivity(ctx context.Context, orgID string) (*OrgActivity, error) {
	return s.GetOrgActivityFiltered(ctx, ActivityFilter{OrgID: orgID})
}

func (s *Service) GetOrgActivityFiltered(ctx context.Context, f ActivityFilter) (*OrgActivity, error) {
	act := &OrgActivity{
		AuditLogs:    []OrgAuditItem{},
		FailedOutbox: []OutboxEntry{},
	}

	items, err := s.queryAuditLogs(ctx, f)
	if err != nil {
		return nil, err
	}
	act.AuditLogs = items

	obRows, err := s.db.Query(ctx, `
		SELECT id, finding_id, status, attempts, next_run_at, last_error, created_at
		FROM alert_outbox
		WHERE org_id = $1 AND status = 'failed'
		ORDER BY created_at DESC
		LIMIT 25
	`, f.OrgID)
	if err != nil {
		return nil, err
	}
	defer obRows.Close()
	for obRows.Next() {
		var o OutboxEntry
		if err := obRows.Scan(&o.ID, &o.FindingID, &o.Status, &o.Attempts, &o.NextRunAt, &o.LastError, &o.CreatedAt); err != nil {
			return nil, err
		}
		act.FailedOutbox = append(act.FailedOutbox, o)
	}
	return act, obRows.Err()
}

func (s *Service) GetUserActivity(ctx context.Context, userID string, from, to *time.Time) ([]OrgAuditItem, error) {
	return s.queryAuditLogs(ctx, ActivityFilter{UserID: userID, From: from, To: to})
}

func (s *Service) queryAuditLogs(ctx context.Context, f ActivityFilter) ([]OrgAuditItem, error) {
	query := `
		SELECT id, org_id, user_id, action, ip_address, user_agent, request_id, metadata, created_at
		FROM audit_logs
		WHERE 1=1
	`
	args := []any{}
	if f.OrgID != "" {
		args = append(args, f.OrgID)
		query += ` AND org_id = $` + strconv.Itoa(len(args))
	}
	if f.UserID != "" {
		args = append(args, f.UserID)
		query += ` AND user_id = $` + strconv.Itoa(len(args))
	}
	if f.Action != "" {
		args = append(args, f.Action)
		query += ` AND action = $` + strconv.Itoa(len(args))
	}
	if f.From != nil {
		args = append(args, *f.From)
		query += ` AND created_at >= $` + strconv.Itoa(len(args))
	}
	if f.To != nil {
		args = append(args, *f.To)
		query += ` AND created_at <= $` + strconv.Itoa(len(args))
	}
	query += ` ORDER BY created_at DESC LIMIT 200`

	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []OrgAuditItem{}
	for rows.Next() {
		var item OrgAuditItem
		var rawMeta []byte
		if err := rows.Scan(
			&item.ID, &item.OrgID, &item.UserID, &item.Action,
			&item.IPAddress, &item.UserAgent, &item.RequestID, &rawMeta, &item.CreatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rawMeta, &item.Metadata)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) ListLoginAttempts(ctx context.Context, f LoginAttemptFilter) ([]LoginAttempt, error) {
	query := `
		SELECT id, account_type, email, ip_address, user_agent, success, failure_reason, request_id, created_at
		FROM login_attempts
		WHERE 1=1
	`
	args := []any{}
	if f.Email != "" {
		args = append(args, strings.ToLower(strings.TrimSpace(f.Email)))
		query += ` AND email = $` + strconv.Itoa(len(args))
	}
	if f.IPAddress != "" {
		args = append(args, strings.TrimSpace(f.IPAddress))
		query += ` AND ip_address = $` + strconv.Itoa(len(args))
	}
	if f.AccountType != "" {
		args = append(args, f.AccountType)
		query += ` AND account_type = $` + strconv.Itoa(len(args))
	}
	if f.Success != nil {
		args = append(args, *f.Success)
		query += ` AND success = $` + strconv.Itoa(len(args))
	}
	if f.From != nil {
		args = append(args, *f.From)
		query += ` AND created_at >= $` + strconv.Itoa(len(args))
	}
	if f.To != nil {
		args = append(args, *f.To)
		query += ` AND created_at <= $` + strconv.Itoa(len(args))
	}
	query += ` ORDER BY created_at DESC LIMIT 200`

	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []LoginAttempt{}
	for rows.Next() {
		var a LoginAttempt
		if err := rows.Scan(
			&a.ID, &a.AccountType, &a.Email, &a.IPAddress, &a.UserAgent,
			&a.Success, &a.FailureReason, &a.RequestID, &a.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Service) SearchUsers(ctx context.Context, emailQuery string) ([]UserSearchHit, error) {
	emailQuery = strings.TrimSpace(emailQuery)
	if emailQuery == "" {
		return nil, fmt.Errorf("%w: query is required", ErrInvalidInput)
	}
	rows, err := s.db.Query(ctx, `
		SELECT u.id, u.email, u.role, o.id, o.name, o.status, u.must_reset_password, u.created_at
		FROM users u
		JOIN orgs o ON o.id = u.org_id
		WHERE u.email ILIKE $1 OR u.id::text = $2
		ORDER BY u.created_at DESC
		LIMIT 50
	`, "%"+emailQuery+"%", emailQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []UserSearchHit{}
	for rows.Next() {
		var h UserSearchHit
		if err := rows.Scan(&h.UserID, &h.Email, &h.Role, &h.OrgID, &h.OrgName, &h.OrgStatus, &h.MustResetPassword, &h.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Service) FlagUserPasswordReset(ctx context.Context, orgID, userID string) error {
	tag, err := s.db.Exec(ctx, `
		UPDATE users SET must_reset_password = TRUE WHERE id = $1 AND org_id = $2
	`, userID, orgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) DiagnoseDNS(ctx context.Context, domain, expectedToken string) DNSDiagnostic {
	domain = strings.ToLower(strings.TrimSpace(domain))
	res := DNSDiagnostic{
		Domain:        domain,
		ExpectedToken: expectedToken,
		FoundRecords:  []string{},
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	records, err := net.DefaultResolver.LookupTXT(lookupCtx, domain)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.FoundRecords = records
	for _, r := range records {
		if expectedToken != "" && strings.TrimSpace(r) == expectedToken {
			res.Matched = true
			break
		}
	}
	return res
}

func (s *Service) ListOrgOutbox(ctx context.Context, orgID string) ([]OutboxEntry, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id, finding_id, status, attempts, next_run_at, last_error, created_at
		FROM alert_outbox
		WHERE org_id = $1
		ORDER BY created_at DESC
		LIMIT 100
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []OutboxEntry{}
	for rows.Next() {
		var o OutboxEntry
		if err := rows.Scan(&o.ID, &o.FindingID, &o.Status, &o.Attempts, &o.NextRunAt, &o.LastError, &o.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Service) RetryOutboxItem(ctx context.Context, outboxID string) error {
	tag, err := s.db.Exec(ctx, `
		UPDATE alert_outbox
		SET status = 'pending', attempts = 0, next_run_at = NOW(), last_error = NULL
		WHERE id = $1
	`, outboxID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) RequeueErrorFindings(ctx context.Context, orgID string) (int64, error) {
	tag, err := s.db.Exec(ctx, `
		UPDATE findings
		SET status = 'pending', verified_at = NULL
		WHERE org_id = $1 AND status = 'error'
	`, orgID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (s *Service) GetImpersonationTarget(ctx context.Context, orgID, userID string) (email, role string, err error) {
	var orgStatus string
	err = s.db.QueryRow(ctx, `
		SELECT u.email, u.role, o.status
		FROM users u
		JOIN orgs o ON o.id = u.org_id
		WHERE u.id = $1 AND u.org_id = $2
	`, userID, orgID).Scan(&email, &role, &orgStatus)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", "", ErrNotFound
		}
		return "", "", err
	}
	if orgStatus != "active" {
		return "", "", fmt.Errorf("%w: cannot impersonate user in non-active org", ErrInvalidInput)
	}
	return email, role, nil
}

type UnclaimedFinding struct {
	ID              string    `json:"id"`
	Prefix          string    `json:"prefix"`
	RedactedPreview string    `json:"redacted_preview"`
	Entropy         float64   `json:"entropy"`
	RepoFullName    string    `json:"repo_full_name"`
	CommitSHA       string    `json:"commit_sha"`
	FilePath        string    `json:"file_path"`
	HTMLURL         string    `json:"html_url"`
	AuthorEmail     string    `json:"author_email"`
	AuthorName      string    `json:"author_name"`
	CreatedAt       time.Time `json:"created_at"`
}

func (s *Service) ListUnclaimedFindings(ctx context.Context) ([]UnclaimedFinding, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id, prefix, redacted_preview, entropy, repo_full_name, commit_sha, file_path, html_url, author_email, author_name, created_at
		FROM unclaimed_findings
		ORDER BY created_at DESC
		LIMIT 200
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []UnclaimedFinding{}
	for rows.Next() {
		var u UnclaimedFinding
		if err := rows.Scan(
			&u.ID, &u.Prefix, &u.RedactedPreview, &u.Entropy, &u.RepoFullName,
			&u.CommitSHA, &u.FilePath, &u.HTMLURL, &u.AuthorEmail, &u.AuthorName, &u.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
