package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type BlockedDomain struct {
	Domain    string    `json:"domain"`
	Reason    string    `json:"reason"`
	BlockedBy string    `json:"blocked_by"`
	CreatedAt time.Time `json:"created_at"`
}

type FeatureFlag struct {
	Key             string          `json:"key"`
	Description     string          `json:"description"`
	EnabledGlobally bool            `json:"enabled_globally"`
	OrgOverrides    map[string]bool `json:"org_overrides"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

type Announcement struct {
	ID        string     `json:"id"`
	Level     string     `json:"level"`
	Message   string     `json:"message"`
	IsActive  bool       `json:"is_active"`
	StartsAt  time.Time  `json:"starts_at"`
	EndsAt    *time.Time `json:"ends_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

func (s *Service) SetRuleEnabled(ctx context.Context, ruleID string, enabled bool) error {
	tag, err := s.db.Exec(ctx, `UPDATE key_rules SET is_enabled = $1, updated_at = NOW() WHERE id = $2`, enabled, ruleID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) RevokeVerifierDNS(ctx context.Context, verifierID string) error {
	tag, err := s.db.Exec(ctx, `
		UPDATE verifiers
		SET domain_verified = FALSE, is_active = FALSE, verified_at = NULL, updated_at = NOW()
		WHERE id = $1
	`, verifierID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) ListBlockedDomains(ctx context.Context) ([]BlockedDomain, error) {
	rows, err := s.db.Query(ctx, `
		SELECT domain, reason, blocked_by, created_at
		FROM blocked_domains
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []BlockedDomain{}
	for rows.Next() {
		var d BlockedDomain
		if err := rows.Scan(&d.Domain, &d.Reason, &d.BlockedBy, &d.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Service) AddBlockedDomain(ctx context.Context, domain, reason, blockedBy string) (*BlockedDomain, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return nil, fmt.Errorf("%w: domain is required", ErrInvalidInput)
	}
	var d BlockedDomain
	err := s.db.QueryRow(ctx, `
		INSERT INTO blocked_domains (domain, reason, blocked_by)
		VALUES ($1, $2, $3)
		ON CONFLICT (domain) DO UPDATE SET reason = EXCLUDED.reason, blocked_by = EXCLUDED.blocked_by
		RETURNING domain, reason, blocked_by, created_at
	`, domain, reason, blockedBy).Scan(&d.Domain, &d.Reason, &d.BlockedBy, &d.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func (s *Service) DeleteBlockedDomain(ctx context.Context, domain string) error {
	domain = strings.ToLower(strings.TrimSpace(domain))
	tag, err := s.db.Exec(ctx, `DELETE FROM blocked_domains WHERE domain = $1`, domain)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) ListFeatureFlags(ctx context.Context) ([]FeatureFlag, error) {
	rows, err := s.db.Query(ctx, `
		SELECT key, description, enabled_globally, org_overrides, updated_at
		FROM feature_flags
		ORDER BY key ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []FeatureFlag{}
	for rows.Next() {
		var f FeatureFlag
		var rawOverrides []byte
		if err := rows.Scan(&f.Key, &f.Description, &f.EnabledGlobally, &rawOverrides, &f.UpdatedAt); err != nil {
			return nil, err
		}
		f.OrgOverrides = map[string]bool{}
		_ = json.Unmarshal(rawOverrides, &f.OrgOverrides)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Service) UpsertFeatureFlag(ctx context.Context, key, description string, enabledGlobally bool, overrides map[string]bool) (*FeatureFlag, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, fmt.Errorf("%w: key is required", ErrInvalidInput)
	}
	if overrides == nil {
		overrides = map[string]bool{}
	}
	rawOverrides, _ := json.Marshal(overrides)

	var f FeatureFlag
	var retOverrides []byte
	err := s.db.QueryRow(ctx, `
		INSERT INTO feature_flags (key, description, enabled_globally, org_overrides, updated_at)
		VALUES ($1, $2, $3, $4, NOW())
		ON CONFLICT (key) DO UPDATE
		SET description = EXCLUDED.description,
		    enabled_globally = EXCLUDED.enabled_globally,
		    org_overrides = EXCLUDED.org_overrides,
		    updated_at = NOW()
		RETURNING key, description, enabled_globally, org_overrides, updated_at
	`, key, description, enabledGlobally, rawOverrides).Scan(
		&f.Key, &f.Description, &f.EnabledGlobally, &retOverrides, &f.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	f.OrgOverrides = map[string]bool{}
	_ = json.Unmarshal(retOverrides, &f.OrgOverrides)
	return &f, nil
}

func (s *Service) IsFlagEnabled(ctx context.Context, key, orgID string) bool {
	var enabledGlobally bool
	var rawOverrides []byte
	err := s.db.QueryRow(ctx, `
		SELECT enabled_globally, org_overrides FROM feature_flags WHERE key = $1
	`, key).Scan(&enabledGlobally, &rawOverrides)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false
		}
		return false
	}
	overrides := map[string]bool{}
	_ = json.Unmarshal(rawOverrides, &overrides)
	if v, ok := overrides[orgID]; ok {
		return v
	}
	return enabledGlobally
}

func (s *Service) ListAnnouncements(ctx context.Context, activeOnly bool) ([]Announcement, error) {
	query := `
		SELECT id, level, message, is_active, starts_at, ends_at, created_at
		FROM system_announcements
	`
	if activeOnly {
		query += ` WHERE is_active = TRUE AND starts_at <= NOW() AND (ends_at IS NULL OR ends_at > NOW())`
	}
	query += ` ORDER BY created_at DESC LIMIT 50`

	rows, err := s.db.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Announcement{}
	for rows.Next() {
		var a Announcement
		if err := rows.Scan(&a.ID, &a.Level, &a.Message, &a.IsActive, &a.StartsAt, &a.EndsAt, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Service) CreateAnnouncement(ctx context.Context, level, message string, endsAt *time.Time) (*Announcement, error) {
	level = strings.ToLower(strings.TrimSpace(level))
	if level == "" {
		level = "info"
	}
	if level != "info" && level != "warning" && level != "critical" {
		return nil, fmt.Errorf("%w: level must be info, warning, or critical", ErrInvalidInput)
	}
	message = strings.TrimSpace(message)
	if message == "" {
		return nil, fmt.Errorf("%w: message is required", ErrInvalidInput)
	}

	var a Announcement
	err := s.db.QueryRow(ctx, `
		INSERT INTO system_announcements (level, message, ends_at)
		VALUES ($1, $2, $3)
		RETURNING id, level, message, is_active, starts_at, ends_at, created_at
	`, level, message, endsAt).Scan(
		&a.ID, &a.Level, &a.Message, &a.IsActive, &a.StartsAt, &a.EndsAt, &a.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Service) DeleteAnnouncement(ctx context.Context, id string) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM system_announcements WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
