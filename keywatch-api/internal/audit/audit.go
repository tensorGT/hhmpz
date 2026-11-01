package audit

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type reqMetaKey struct{}

type RequestMeta struct {
	IP        string
	UserAgent string
	RequestID string
}

func WithRequestMeta(ctx context.Context, meta RequestMeta) context.Context {
	return context.WithValue(ctx, reqMetaKey{}, meta)
}

func RequestMetaFromContext(ctx context.Context) RequestMeta {
	m, _ := ctx.Value(reqMetaKey{}).(RequestMeta)
	return m
}

// Entry is the tenant-safe audit log representation (internal IP/UA/request_id are omitted).
type Entry struct {
	ID        string         `json:"id"`
	OrgID     string         `json:"org_id"`
	UserID    *string        `json:"user_id,omitempty"`
	Action    string         `json:"action"`
	Metadata  map[string]any `json:"metadata"`
	CreatedAt time.Time      `json:"created_at"`
}

type ListFilter struct {
	OrgID  string
	UserID string
	Action string
	From   *time.Time
	To     *time.Time
}

type Service struct {
	db *pgxpool.Pool
}

func NewService(db *pgxpool.Pool) *Service {
	return &Service{db: db}
}

// Log records an organization-scoped security/audit event with request metadata from ctx.
func (s *Service) Log(ctx context.Context, orgID string, userID *string, action string, metadata map[string]any) {
	if s.db == nil {
		return
	}
	if metadata == nil {
		metadata = map[string]any{}
	}
	raw, _ := json.Marshal(metadata)
	meta := RequestMetaFromContext(ctx)
	_, _ = s.db.Exec(ctx, `
		INSERT INTO audit_logs (org_id, user_id, action, metadata, ip_address, user_agent, request_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, orgID, userID, action, raw, meta.IP, meta.UserAgent, meta.RequestID)
}

// RecordLoginAttempt persists every user or admin login attempt (success or failure).
func (s *Service) RecordLoginAttempt(ctx context.Context, accountType, email, failureReason string, success bool) {
	if s.db == nil {
		return
	}
	meta := RequestMetaFromContext(ctx)
	_, _ = s.db.Exec(ctx, `
		INSERT INTO login_attempts (account_type, email, ip_address, user_agent, success, failure_reason, request_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, accountType, strings.ToLower(strings.TrimSpace(email)), meta.IP, meta.UserAgent, success, failureReason, meta.RequestID)
}

// List returns the latest 100 audit log entries for an organization.
func (s *Service) List(ctx context.Context, orgID string) ([]Entry, error) {
	return s.ListFiltered(ctx, ListFilter{OrgID: orgID})
}

// ListFiltered returns org-scoped audit logs filtered by user, action, and date range.
func (s *Service) ListFiltered(ctx context.Context, f ListFilter) ([]Entry, error) {
	query := `
		SELECT id, org_id, user_id, action, metadata, created_at
		FROM audit_logs
		WHERE org_id = $1
	`
	args := []any{f.OrgID}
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

	out := []Entry{}
	for rows.Next() {
		var e Entry
		var rawMeta []byte
		if err := rows.Scan(&e.ID, &e.OrgID, &e.UserID, &e.Action, &rawMeta, &e.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rawMeta, &e.Metadata)
		out = append(out, e)
	}
	return out, rows.Err()
}
