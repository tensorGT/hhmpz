package tenant

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/keywatch/keywatch-api/internal/crypto"
	"github.com/keywatch/keywatch-api/internal/store"
)

var (
	ErrNotFound         = errors.New("resource not found")
	ErrDNSNotVerified   = errors.New("dns txt record not found yet")
	ErrInvalidRegex     = errors.New("invalid RE2 regex pattern")
	ErrInvalidEndpoint  = errors.New("invalid verifier endpoint url")
)

type KeyRule struct {
	ID             string    `json:"id"`
	OrgID          string    `json:"org_id"`
	VerifierID     *string   `json:"verifier_id,omitempty"`
	Name           string    `json:"name"`
	Prefix         string    `json:"prefix"`
	RegexPattern   string    `json:"regex_pattern"`
	MinEntropy     float64   `json:"min_entropy"`
	IgnorePrefixes []string  `json:"ignore_prefixes"`
	IsEnabled      bool      `json:"is_enabled"`
	CreatedAt      time.Time `json:"created_at"`
}

type Verifier struct {
	ID             string     `json:"id"`
	OrgID          string     `json:"org_id"`
	Name           string     `json:"name"`
	Domain         string     `json:"domain"`
	DNSTXTToken    string     `json:"dns_txt_token"`
	DomainVerified bool       `json:"domain_verified"`
	VerifiedAt     *time.Time `json:"verified_at,omitempty"`
	Strategy       string     `json:"strategy"`
	EndpointURL    string     `json:"endpoint_url"`
	HTTPMethod     string     `json:"http_method"`
	AuthHeaderName *string    `json:"auth_header_name,omitempty"`
	AuthPrefix     *string    `json:"auth_prefix,omitempty"`
	ExpectedStatus int        `json:"expected_status"`
	IsActive       bool       `json:"is_active"`
	CreatedAt      time.Time  `json:"created_at"`
}

type CreateRuleInput struct {
	VerifierID     *string  `json:"verifier_id"`
	Name           string   `json:"name"`
	Prefix         string   `json:"prefix"`
	RegexPattern   string   `json:"regex_pattern"`
	MinEntropy     float64  `json:"min_entropy"`
	IgnorePrefixes []string `json:"ignore_prefixes"`
}

type CreateVerifierInput struct {
	Name           string  `json:"name"`
	Domain         string  `json:"domain"`
	Strategy       string  `json:"strategy"` // partner_webhook | readonly_probe
	EndpointURL    string  `json:"endpoint_url"`
	HTTPMethod     string  `json:"http_method"`
	AuthHeaderName *string `json:"auth_header_name"`
	AuthPrefix     *string `json:"auth_prefix"`
	ExpectedStatus int     `json:"expected_status"`
	Secret         string  `json:"secret"` // optional webhook signing secret or static header
}

type Service struct {
	db            *pgxpool.Pool
	encryptionKey []byte
}

func NewService(db *pgxpool.Pool, encryptionKey []byte) *Service {
	return &Service{db: db, encryptionKey: encryptionKey}
}

type OrgUsage struct {
	Rules     int `json:"rules"`
	Verifiers int `json:"verifiers"`
	Channels  int `json:"channels"`
}

type OrgProfile struct {
	ID     string         `json:"id"`
	Name   string         `json:"name"`
	Status string         `json:"status"`
	Plan   string         `json:"plan"`
	Quotas map[string]int `json:"quotas"`
	Usage  OrgUsage       `json:"usage"`
}

func (s *Service) GetOrgProfile(ctx context.Context, orgID string) (*OrgProfile, error) {
	var p OrgProfile
	var rawQuotas []byte
	err := s.db.QueryRow(ctx, `
		SELECT o.id, o.name, o.status, o.plan, o.quotas,
			(SELECT COUNT(*) FROM key_rules WHERE org_id = o.id),
			(SELECT COUNT(*) FROM verifiers WHERE org_id = o.id),
			(SELECT COUNT(*) FROM alert_channels WHERE org_id = o.id)
		FROM orgs o
		WHERE o.id = $1
	`, orgID).Scan(
		&p.ID, &p.Name, &p.Status, &p.Plan, &rawQuotas,
		&p.Usage.Rules, &p.Usage.Verifiers, &p.Usage.Channels,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	p.Quotas = map[string]int{}
	_ = json.Unmarshal(rawQuotas, &p.Quotas)
	return &p, nil
}

func (s *Service) CreateRule(ctx context.Context, orgID string, in CreateRuleInput) (*KeyRule, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Prefix = strings.TrimSpace(in.Prefix)
	if in.Name == "" || len(in.Prefix) < 3 {
		return nil, fmt.Errorf("name and prefix (min 3 chars) are required")
	}
	if _, err := regexp.Compile(in.RegexPattern); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRegex, err)
	}
	if err := store.CheckOrgQuota(ctx, s.db, orgID, "key_rules", "max_rules", 10); err != nil {
		return nil, err
	}
	if in.VerifierID != nil && strings.TrimSpace(*in.VerifierID) != "" {
		var ownsVerifier bool
		if err := s.db.QueryRow(ctx, `
			SELECT EXISTS(SELECT 1 FROM verifiers WHERE id = $1 AND org_id = $2)
		`, *in.VerifierID, orgID).Scan(&ownsVerifier); err != nil || !ownsVerifier {
			return nil, fmt.Errorf("verifier not found in organization")
		}
	}
	if in.MinEntropy <= 0 {
		in.MinEntropy = 3.0
	}
	if in.IgnorePrefixes == nil {
		in.IgnorePrefixes = []string{}
	}

	var r KeyRule
	err := s.db.QueryRow(ctx, `
		INSERT INTO key_rules (org_id, verifier_id, name, prefix, regex_pattern, min_entropy, ignore_prefixes)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, org_id, verifier_id, name, prefix, regex_pattern, min_entropy, ignore_prefixes, is_enabled, created_at
	`, orgID, in.VerifierID, in.Name, in.Prefix, in.RegexPattern, in.MinEntropy, in.IgnorePrefixes).Scan(
		&r.ID, &r.OrgID, &r.VerifierID, &r.Name, &r.Prefix, &r.RegexPattern, &r.MinEntropy, &r.IgnorePrefixes, &r.IsEnabled, &r.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Service) ListRules(ctx context.Context, orgID string) ([]KeyRule, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id, org_id, verifier_id, name, prefix, regex_pattern, min_entropy, ignore_prefixes, is_enabled, created_at
		FROM key_rules
		WHERE org_id = $1
		ORDER BY created_at DESC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	rules := []KeyRule{}
	for rows.Next() {
		var r KeyRule
		if err := rows.Scan(&r.ID, &r.OrgID, &r.VerifierID, &r.Name, &r.Prefix, &r.RegexPattern, &r.MinEntropy, &r.IgnorePrefixes, &r.IsEnabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

func (s *Service) DeleteRule(ctx context.Context, orgID, ruleID string) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM key_rules WHERE id = $1 AND org_id = $2`, ruleID, orgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) SetRuleEnabled(ctx context.Context, orgID, ruleID string, enabled bool) (*KeyRule, error) {
	var r KeyRule
	err := s.db.QueryRow(ctx, `
		UPDATE key_rules
		SET is_enabled = $1, updated_at = NOW()
		WHERE id = $2 AND org_id = $3
		RETURNING id, org_id, verifier_id, name, prefix, regex_pattern, min_entropy, ignore_prefixes, is_enabled, created_at
	`, enabled, ruleID, orgID).Scan(
		&r.ID, &r.OrgID, &r.VerifierID, &r.Name, &r.Prefix, &r.RegexPattern, &r.MinEntropy, &r.IgnorePrefixes, &r.IsEnabled, &r.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &r, nil
}

// TestRegex runs an RE2 regex against sample text and returns redacted matches.
func TestRegex(pattern, prefix, sample string) ([]string, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRegex, err)
	}
	matches := re.FindAllString(sample, 20)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, crypto.RedactKey(prefix, m))
	}
	return out, nil
}

func (s *Service) CreateVerifier(ctx context.Context, orgID string, in CreateVerifierInput) (*Verifier, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Domain = strings.ToLower(strings.TrimSpace(in.Domain))
	in.EndpointURL = strings.TrimSpace(in.EndpointURL)
	if in.Name == "" || in.Domain == "" {
		return nil, fmt.Errorf("name and domain are required")
	}
	if in.Strategy != "partner_webhook" && in.Strategy != "readonly_probe" {
		return nil, fmt.Errorf("strategy must be partner_webhook or readonly_probe")
	}

	u, err := url.Parse(in.EndpointURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return nil, ErrInvalidEndpoint
	}
	host := strings.ToLower(u.Hostname())
	if host != in.Domain && !strings.HasSuffix(host, "."+in.Domain) {
		return nil, fmt.Errorf("%w: endpoint host %q must belong to domain %q", ErrInvalidEndpoint, host, in.Domain)
	}

	if in.HTTPMethod == "" {
		if in.Strategy == "partner_webhook" {
			in.HTTPMethod = "POST"
		} else {
			in.HTTPMethod = "GET"
		}
	}
	if in.Strategy == "readonly_probe" && in.HTTPMethod != "GET" && in.HTTPMethod != "HEAD" {
		return nil, fmt.Errorf("readonly_probe only allows GET or HEAD")
	}
	if in.ExpectedStatus == 0 {
		in.ExpectedStatus = 200
	}
	var domainBlocked bool
	if err := s.db.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM blocked_domains WHERE $1 = domain OR $1 LIKE '%.' || domain)
	`, in.Domain).Scan(&domainBlocked); err == nil && domainBlocked {
		return nil, fmt.Errorf("%w: domain %q is blocked by platform policy", ErrInvalidEndpoint, in.Domain)
	}
	if err := store.CheckOrgQuota(ctx, s.db, orgID, "verifiers", "max_verifiers", 3); err != nil {
		return nil, err
	}

	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, err
	}
	txtToken := "keywatch-verify=" + hex.EncodeToString(tokenBytes)

	var encSecret []byte
	if in.Secret != "" {
		encSecret, err = crypto.EncryptAESGCM(s.encryptionKey, []byte(in.Secret))
		if err != nil {
			return nil, fmt.Errorf("encrypt secret: %w", err)
		}
	}

	var v Verifier
	err = s.db.QueryRow(ctx, `
		INSERT INTO verifiers (
			org_id, name, domain, dns_txt_token, strategy, endpoint_url,
			http_method, auth_header_name, auth_prefix, expected_status, encrypted_secret
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING id, org_id, name, domain, dns_txt_token, domain_verified, verified_at,
		          strategy, endpoint_url, http_method, auth_header_name, auth_prefix, expected_status, is_active, created_at
	`, orgID, in.Name, in.Domain, txtToken, in.Strategy, in.EndpointURL,
		in.HTTPMethod, in.AuthHeaderName, in.AuthPrefix, in.ExpectedStatus, encSecret,
	).Scan(
		&v.ID, &v.OrgID, &v.Name, &v.Domain, &v.DNSTXTToken, &v.DomainVerified, &v.VerifiedAt,
		&v.Strategy, &v.EndpointURL, &v.HTTPMethod, &v.AuthHeaderName, &v.AuthPrefix, &v.ExpectedStatus, &v.IsActive, &v.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *Service) ListVerifiers(ctx context.Context, orgID string) ([]Verifier, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id, org_id, name, domain, dns_txt_token, domain_verified, verified_at,
		       strategy, endpoint_url, http_method, auth_header_name, auth_prefix, expected_status, is_active, created_at
		FROM verifiers
		WHERE org_id = $1
		ORDER BY created_at DESC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Verifier{}
	for rows.Next() {
		var v Verifier
		if err := rows.Scan(
			&v.ID, &v.OrgID, &v.Name, &v.Domain, &v.DNSTXTToken, &v.DomainVerified, &v.VerifiedAt,
			&v.Strategy, &v.EndpointURL, &v.HTTPMethod, &v.AuthHeaderName, &v.AuthPrefix, &v.ExpectedStatus, &v.IsActive, &v.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// VerifyDomainDNS checks DNS TXT records on the verifier's domain for the expected token.
func (s *Service) VerifyDomainDNS(ctx context.Context, orgID, verifierID string) (*Verifier, error) {
	var domain, expectedToken string
	err := s.db.QueryRow(ctx, `
		SELECT domain, dns_txt_token FROM verifiers WHERE id = $1 AND org_id = $2
	`, verifierID, orgID).Scan(&domain, &expectedToken)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	records, err := net.DefaultResolver.LookupTXT(lookupCtx, domain)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDNSNotVerified, err)
	}

	found := false
	for _, rec := range records {
		if strings.TrimSpace(rec) == expectedToken {
			found = true
			break
		}
	}
	if !found {
		return nil, ErrDNSNotVerified
	}

	var v Verifier
	err = s.db.QueryRow(ctx, `
		UPDATE verifiers
		SET domain_verified = TRUE, is_active = TRUE, verified_at = NOW(), updated_at = NOW()
		WHERE id = $1 AND org_id = $2
		RETURNING id, org_id, name, domain, dns_txt_token, domain_verified, verified_at,
		          strategy, endpoint_url, http_method, auth_header_name, auth_prefix, expected_status, is_active, created_at
	`, verifierID, orgID).Scan(
		&v.ID, &v.OrgID, &v.Name, &v.Domain, &v.DNSTXTToken, &v.DomainVerified, &v.VerifiedAt,
		&v.Strategy, &v.EndpointURL, &v.HTTPMethod, &v.AuthHeaderName, &v.AuthPrefix, &v.ExpectedStatus, &v.IsActive, &v.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *Service) DeleteVerifier(ctx context.Context, orgID, verifierID string) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM verifiers WHERE id = $1 AND org_id = $2`, verifierID, orgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
