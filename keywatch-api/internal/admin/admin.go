package admin

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/keywatch/keywatch-api/internal/crypto"
)

const (
	RoleSuperAdmin   = "super_admin"
	RoleSecurityOps  = "security_ops"
	RoleSupportAgent = "support_agent"
)

var (
	ErrAdminDisabled = errors.New("admin portal is not configured")
	ErrInvalidAdmin  = errors.New("invalid admin credentials or TOTP code")
	ErrNotFound      = errors.New("admin user not found")
	ErrEmailTaken    = errors.New("admin email already exists")
	ErrInvalidInput  = errors.New("invalid admin input")
)

type contextKey string

const adminClaimsContextKey contextKey = "admin_claims"

func IsValidRole(role string) bool {
	return role == RoleSuperAdmin || role == RoleSecurityOps || role == RoleSupportAgent
}

type AdminClaims struct {
	AdminID string `json:"admin_id"`
	Email   string `json:"email"`
	Role    string `json:"role"`
	IsAdmin bool   `json:"is_admin"`
	jwt.RegisteredClaims
}

type LoginResult struct {
	Token   string `json:"token"`
	AdminID string `json:"admin_id"`
	Email   string `json:"email"`
	Role    string `json:"role"`
}

type AdminUser struct {
	ID          string     `json:"id"`
	Email       string     `json:"email"`
	Role        string     `json:"role"`
	IsActive    bool       `json:"is_active"`
	HasTOTP     bool       `json:"has_totp"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type CreateAdminUserInput struct {
	Email      string `json:"email"`
	Password   string `json:"password"`
	Role       string `json:"role"`
	TOTPSecret string `json:"totp_secret"`
}

type UpdateAdminUserInput struct {
	Role     *string `json:"role"`
	IsActive *bool   `json:"is_active"`
}

type AuditLogEntry struct {
	ID         string         `json:"id"`
	AdminID    *string        `json:"admin_id,omitempty"`
	AdminEmail string         `json:"admin_email"`
	Action     string         `json:"action"`
	TargetType string         `json:"target_type"`
	TargetID   string         `json:"target_id"`
	OrgID      *string        `json:"org_id,omitempty"`
	Reason     string         `json:"reason"`
	TicketID   string         `json:"ticket_id"`
	IPAddress  string         `json:"ip_address"`
	Metadata   map[string]any `json:"metadata"`
	CreatedAt  time.Time      `json:"created_at"`
}

type AuditFilter struct {
	AdminID string
	OrgID   string
	Action  string
}

type SystemStats struct {
	TotalOrgs      int `json:"total_orgs"`
	TotalRules     int `json:"total_rules"`
	ActiveVerifier int `json:"active_verifiers"`
	TotalFindings  int `json:"total_findings"`
	LiveLeaks      int `json:"live_leaks"`
	PendingOutbox  int `json:"pending_outbox"`
}

// RevocationChecker checks whether an admin token has been revoked.
type RevocationChecker interface {
	IsRevoked(ctx context.Context, scope, id string, issuedAt time.Time) bool
}

type Service struct {
	db                *pgxpool.Pool
	adminJWTSecret    []byte
	encryptionKey     []byte
	adminEmail        string
	bootstrapPassword string
	passwordHash      string
	totpSecret        string
	requireTOTP       bool
	logger            *slog.Logger
	revoker           RevocationChecker
}

func (s *Service) SetRevocationChecker(rc RevocationChecker) {
	s.revoker = rc
}

func NewService(
	db *pgxpool.Pool,
	adminJWTSecret, encryptionKey []byte,
	adminEmail, bootstrapPassword, passwordHash, totpSecret string,
	requireTOTP bool,
	logger *slog.Logger,
) *Service {
	return &Service{
		db:                db,
		adminJWTSecret:    adminJWTSecret,
		encryptionKey:     encryptionKey,
		adminEmail:        strings.ToLower(strings.TrimSpace(adminEmail)),
		bootstrapPassword: bootstrapPassword,
		passwordHash:      strings.TrimSpace(passwordHash),
		totpSecret:        normalizeTOTP(totpSecret),
		requireTOTP:       requireTOTP,
		logger:            logger,
	}
}

// Bootstrap seeds the initial super_admin row in admin_users if the table is empty
// and bootstrap credentials are configured.
func (s *Service) Bootstrap(ctx context.Context) error {
	if s.db == nil || s.adminEmail == "" || (s.passwordHash == "" && s.bootstrapPassword == "") {
		return nil
	}

	var count int
	if err := s.db.QueryRow(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&count); err != nil {
		return fmt.Errorf("count admin_users: %w", err)
	}
	if count > 0 {
		return nil
	}

	pwHash := s.passwordHash
	if pwHash == "" {
		var err error
		pwHash, err = crypto.HashPassword(s.bootstrapPassword)
		if err != nil {
			return fmt.Errorf("hash bootstrap admin password: %w", err)
		}
	}

	var encTOTP []byte
	if s.totpSecret != "" {
		var err error
		encTOTP, err = crypto.EncryptAESGCM(s.encryptionKey, []byte(s.totpSecret))
		if err != nil {
			return fmt.Errorf("encrypt bootstrap totp: %w", err)
		}
	}

	_, err := s.db.Exec(ctx, `
		INSERT INTO admin_users (email, password_hash, totp_secret_enc, role)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (email) DO NOTHING
	`, s.adminEmail, pwHash, encTOTP, RoleSuperAdmin)
	if err != nil {
		return fmt.Errorf("insert bootstrap admin: %w", err)
	}
	if s.logger != nil {
		s.logger.Info("bootstrapped initial super_admin", "email", s.adminEmail)
	}
	return nil
}

func (s *Service) Login(ctx context.Context, email, password, totpCode, ip string) (*LoginResult, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || password == "" {
		return nil, ErrInvalidAdmin
	}

	if s.db == nil {
		return s.loginEnvOnly(email, password, totpCode)
	}

	var adminID, storedEmail, pwHash, role string
	var encTOTP []byte
	var isActive bool
	err := s.db.QueryRow(ctx, `
		SELECT id, email, password_hash, totp_secret_enc, role, is_active
		FROM admin_users
		WHERE email = $1
	`, email).Scan(&adminID, &storedEmail, &pwHash, &encTOTP, &role, &isActive)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			s.logWarn("admin login failed: unknown email", "email", email, "ip", ip)
			return nil, ErrInvalidAdmin
		}
		return nil, err
	}

	if !isActive || !crypto.VerifyPassword(password, pwHash) {
		s.logWarn("admin login failed: invalid credentials or inactive", "email", email, "ip", ip)
		return nil, ErrInvalidAdmin
	}

	var totpSecret string
	if len(encTOTP) > 0 {
		plain, err := crypto.DecryptAESGCM(s.encryptionKey, encTOTP)
		if err != nil {
			return nil, fmt.Errorf("decrypt totp secret: %w", err)
		}
		totpSecret = string(plain)
	}
	if s.requireTOTP && totpSecret == "" {
		return nil, ErrAdminDisabled
	}
	if totpSecret != "" && !VerifyTOTP(totpSecret, totpCode, time.Now()) {
		s.logWarn("admin login failed: invalid TOTP", "email", storedEmail, "ip", ip)
		return nil, ErrInvalidAdmin
	}

	_, _ = s.db.Exec(ctx, `UPDATE admin_users SET last_login_at = NOW(), updated_at = NOW() WHERE id = $1`, adminID)

	tok, err := s.issueToken(adminID, storedEmail, role)
	if err != nil {
		return nil, err
	}

	claims := &AdminClaims{AdminID: adminID, Email: storedEmail, Role: role, IsAdmin: true}
	s.LogAction(ctx, claims, "admin.login", "admin_user", adminID, nil, "", "", ip, nil)
	return &LoginResult{Token: tok, AdminID: adminID, Email: storedEmail, Role: role}, nil
}

func (s *Service) loginEnvOnly(email, password, totpCode string) (*LoginResult, error) {
	if s.adminEmail == "" || (s.passwordHash == "" && s.bootstrapPassword == "") {
		return nil, ErrAdminDisabled
	}
	if s.requireTOTP && s.totpSecret == "" {
		return nil, ErrAdminDisabled
	}

	emailMatch := subtle.ConstantTimeCompare([]byte(email), []byte(s.adminEmail)) == 1
	var pwMatch bool
	if s.passwordHash != "" {
		pwMatch = crypto.VerifyPassword(password, s.passwordHash)
	} else {
		pwMatch = subtle.ConstantTimeCompare([]byte(password), []byte(s.bootstrapPassword)) == 1
	}
	if !emailMatch || !pwMatch {
		return nil, ErrInvalidAdmin
	}
	if s.totpSecret != "" && !VerifyTOTP(s.totpSecret, totpCode, time.Now()) {
		return nil, ErrInvalidAdmin
	}

	tok, err := s.issueToken("env-admin", s.adminEmail, RoleSuperAdmin)
	if err != nil {
		return nil, err
	}
	return &LoginResult{Token: tok, AdminID: "env-admin", Email: s.adminEmail, Role: RoleSuperAdmin}, nil
}

func (s *Service) issueToken(adminID, email, role string) (string, error) {
	now := time.Now()
	claims := AdminClaims{
		AdminID: adminID,
		Email:   email,
		Role:    role,
		IsAdmin: true,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "keywatch-admin",
			Audience:  jwt.ClaimStrings{"keywatch-admin"},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(8 * time.Hour)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(s.adminJWTSecret)
}

func (s *Service) RequireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(hdr, "Bearer ") {
			http.Error(w, `{"error":"missing admin token"}`, http.StatusUnauthorized)
			return
		}
		tokStr := strings.TrimPrefix(hdr, "Bearer ")
		tok, err := jwt.ParseWithClaims(tokStr, &AdminClaims{}, func(t *jwt.Token) (any, error) {
			return s.adminJWTSecret, nil
		},
			jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
			jwt.WithIssuer("keywatch-admin"),
			jwt.WithAudience("keywatch-admin"),
		)
		if err != nil || !tok.Valid {
			http.Error(w, `{"error":"invalid admin token"}`, http.StatusUnauthorized)
			return
		}
		claims, ok := tok.Claims.(*AdminClaims)
		if !ok || !claims.IsAdmin || !IsValidRole(claims.Role) {
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
			return
		}
		if s.revoker != nil && claims.IssuedAt != nil {
			if s.revoker.IsRevoked(r.Context(), "admin", claims.AdminID, claims.IssuedAt.Time) {
				http.Error(w, `{"error":"admin token has been revoked"}`, http.StatusUnauthorized)
				return
			}
		}
		ctx := context.WithValue(r.Context(), adminClaimsContextKey, claims)
		next(w, r.WithContext(ctx))
	}
}

func (s *Service) RequireAdminRole(roles ...string) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return s.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok || !slices.Contains(roles, claims.Role) {
				http.Error(w, `{"error":"forbidden: insufficient admin role"}`, http.StatusForbidden)
				return
			}
			next(w, r)
		})
	}
}

func ClaimsFromContext(ctx context.Context) (*AdminClaims, bool) {
	c, ok := ctx.Value(adminClaimsContextKey).(*AdminClaims)
	return c, ok
}

func (s *Service) ListAdminUsers(ctx context.Context) ([]AdminUser, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id, email, role, is_active, (totp_secret_enc IS NOT NULL AND octet_length(totp_secret_enc) > 0), last_login_at, created_at
		FROM admin_users
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []AdminUser{}
	for rows.Next() {
		var u AdminUser
		if err := rows.Scan(&u.ID, &u.Email, &u.Role, &u.IsActive, &u.HasTOTP, &u.LastLoginAt, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Service) CreateAdminUser(ctx context.Context, in CreateAdminUserInput) (*AdminUser, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if email == "" || len(in.Password) < 12 || !IsValidRole(in.Role) {
		return nil, fmt.Errorf("%w: valid email, password (min 12 chars), and role (super_admin, security_ops, support_agent) are required", ErrInvalidInput)
	}

	pwHash, err := crypto.HashPassword(in.Password)
	if err != nil {
		return nil, err
	}

	var encTOTP []byte
	if norm := normalizeTOTP(in.TOTPSecret); norm != "" {
		encTOTP, err = crypto.EncryptAESGCM(s.encryptionKey, []byte(norm))
		if err != nil {
			return nil, fmt.Errorf("encrypt totp: %w", err)
		}
	}

	var u AdminUser
	err = s.db.QueryRow(ctx, `
		INSERT INTO admin_users (email, password_hash, totp_secret_enc, role)
		VALUES ($1, $2, $3, $4)
		RETURNING id, email, role, is_active, (totp_secret_enc IS NOT NULL AND octet_length(totp_secret_enc) > 0), last_login_at, created_at
	`, email, pwHash, encTOTP, in.Role).Scan(
		&u.ID, &u.Email, &u.Role, &u.IsActive, &u.HasTOTP, &u.LastLoginAt, &u.CreatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrEmailTaken
		}
		return nil, err
	}
	return &u, nil
}

func (s *Service) UpdateAdminUser(ctx context.Context, id string, in UpdateAdminUserInput) (*AdminUser, error) {
	if in.Role == nil && in.IsActive == nil {
		return nil, fmt.Errorf("%w: role or is_active is required", ErrInvalidInput)
	}
	if in.Role != nil && !IsValidRole(*in.Role) {
		return nil, fmt.Errorf("%w: invalid role", ErrInvalidInput)
	}

	var u AdminUser
	err := s.db.QueryRow(ctx, `
		UPDATE admin_users
		SET role = COALESCE($1, role),
		    is_active = COALESCE($2, is_active),
		    updated_at = NOW()
		WHERE id = $3
		RETURNING id, email, role, is_active, (totp_secret_enc IS NOT NULL AND octet_length(totp_secret_enc) > 0), last_login_at, created_at
	`, in.Role, in.IsActive, id).Scan(
		&u.ID, &u.Email, &u.Role, &u.IsActive, &u.HasTOTP, &u.LastLoginAt, &u.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &u, nil
}

func (s *Service) LogAction(
	ctx context.Context,
	claims *AdminClaims,
	action, targetType, targetID string,
	orgID *string,
	reason, ticketID, ip string,
	metadata map[string]any,
) {
	if s.db == nil || claims == nil {
		return
	}
	if metadata == nil {
		metadata = map[string]any{}
	}
	raw, _ := json.Marshal(metadata)

	var adminIDPtr *string
	if claims.AdminID != "" && claims.AdminID != "env-admin" {
		adminIDPtr = &claims.AdminID
	}

	if _, err := s.db.Exec(ctx, `
		INSERT INTO admin_audit_logs (admin_id, admin_email, action, target_type, target_id, org_id, reason, ticket_id, ip_address, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, adminIDPtr, claims.Email, action, targetType, targetID, orgID, reason, ticketID, ip, raw); err != nil {
		s.logWarn("failed to write admin audit log", "action", action, "error", err)
	}
}

func (s *Service) ListAuditLogs(ctx context.Context, filter AuditFilter) ([]AuditLogEntry, error) {
	query := `
		SELECT id, admin_id, admin_email, action, target_type, target_id, org_id, reason, ticket_id, ip_address, metadata, created_at
		FROM admin_audit_logs
		WHERE 1=1
	`
	args := []any{}
	addCond := func(col, val string) {
		if val == "" {
			return
		}
		args = append(args, val)
		query += ` AND ` + col + ` = $` + strconv.Itoa(len(args))
	}
	addCond("admin_id", filter.AdminID)
	addCond("org_id", filter.OrgID)
	addCond("action", filter.Action)
	query += ` ORDER BY created_at DESC LIMIT 200`

	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []AuditLogEntry{}
	for rows.Next() {
		var e AuditLogEntry
		var rawMeta []byte
		if err := rows.Scan(
			&e.ID, &e.AdminID, &e.AdminEmail, &e.Action, &e.TargetType, &e.TargetID,
			&e.OrgID, &e.Reason, &e.TicketID, &e.IPAddress, &rawMeta, &e.CreatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rawMeta, &e.Metadata)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Service) Stats(ctx context.Context) (*SystemStats, error) {
	var st SystemStats
	err := s.db.QueryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM orgs),
			(SELECT COUNT(*) FROM key_rules),
			(SELECT COUNT(*) FROM verifiers WHERE is_active = TRUE),
			(SELECT COUNT(*) FROM findings),
			(SELECT COUNT(*) FROM findings WHERE status = 'live'),
			(SELECT COUNT(*) FROM alert_outbox WHERE status = 'pending')
	`).Scan(&st.TotalOrgs, &st.TotalRules, &st.ActiveVerifier, &st.TotalFindings, &st.LiveLeaks, &st.PendingOutbox)
	if err != nil {
		return nil, err
	}
	return &st, nil
}

func (s *Service) SetVerifierActive(ctx context.Context, verifierID string, active bool) error {
	tag, err := s.db.Exec(ctx, `UPDATE verifiers SET is_active = $1, updated_at = NOW() WHERE id = $2`, active, verifierID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("verifier not found")
	}
	return nil
}

func (s *Service) logWarn(msg string, args ...any) {
	if s.logger != nil {
		s.logger.Warn(msg, args...)
	}
}

func normalizeTOTP(secret string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
}

// VerifyTOTP validates a 6-digit RFC 6238 TOTP code with +/- 1 time-step (30s) skew.
func VerifyTOTP(base32Secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(base32Secret, "="))
	if err != nil || len(secret) == 0 {
		return false
	}
	step := now.Unix() / 30
	for _, offset := range []int64{-1, 0, 1} {
		expected := generateHOTP(secret, uint64(step+offset))
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

func generateHOTP(secret []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, secret)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", bin%1_000_000)
}
