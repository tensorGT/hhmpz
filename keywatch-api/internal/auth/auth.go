package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/keywatch/keywatch-api/internal/crypto"
)

var (
	ErrEmailTaken   = errors.New("email already registered")
	ErrInvalidCreds = errors.New("invalid email or password")
	ErrInvalidToken = errors.New("invalid or expired token")
	ErrOrgSuspended = errors.New("organization is suspended or inactive")
)

type contextKey string

const claimsContextKey contextKey = "auth_claims"

// Claims holds the authenticated user's identity and tenant scope.
// Supports both native KeyWatch JWTs and BetterAuth JWTs.
type Claims struct {
	UserID               string `json:"user_id"`
	OrgID                string `json:"org_id"`
	ActiveOrganizationID string `json:"activeOrganizationId,omitempty"`
	Email                string `json:"email"`
	Role                 string `json:"role"`
	ReadOnly             bool   `json:"read_only,omitempty"`
	ImpersonatedBy       string `json:"impersonated_by,omitempty"`
	jwt.RegisteredClaims
}

// AuthResult is returned on successful registration or login.
type AuthResult struct {
	Token             string `json:"token"`
	UserID            string `json:"user_id"`
	OrgID             string `json:"org_id"`
	Email             string `json:"email"`
	Role              string `json:"role"`
	MustResetPassword bool   `json:"must_reset_password,omitempty"`
}

// RevocationChecker checks whether a user or org token has been revoked.
type RevocationChecker interface {
	IsRevoked(ctx context.Context, scope, id string, issuedAt time.Time) bool
}

// Service handles user/org registration, login, and JWT verification.
type Service struct {
	db        *pgxpool.Pool
	jwtSecret []byte
	jwks      *JWKSProvider
	revoker   RevocationChecker
}

func (s *Service) SetRevocationChecker(rc RevocationChecker) {
	s.revoker = rc
}

func NewService(db *pgxpool.Pool, jwtSecret []byte, betterAuthJWKSURL string) *Service {
	var jwks *JWKSProvider
	if strings.TrimSpace(betterAuthJWKSURL) != "" {
		jwks = NewJWKSProvider(betterAuthJWKSURL)
	}
	return &Service{db: db, jwtSecret: jwtSecret, jwks: jwks}
}

func (s *Service) Register(ctx context.Context, orgName, email, password string) (*AuthResult, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	orgName = strings.TrimSpace(orgName)
	if orgName == "" || email == "" || len(password) < 8 {
		return nil, fmt.Errorf("org_name, valid email, and password (min 8 chars) are required")
	}

	pwHash, err := crypto.HashPassword(password)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var orgID string
	if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ($1) RETURNING id`, orgName).Scan(&orgID); err != nil {
		return nil, fmt.Errorf("create org: %w", err)
	}

	var userID, role string
	err = tx.QueryRow(ctx,
		`INSERT INTO users (org_id, email, password_hash, role) VALUES ($1, $2, $3, 'owner') RETURNING id, role`,
		orgID, email, pwHash,
	).Scan(&userID, &role)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrEmailTaken
		}
		return nil, fmt.Errorf("create user: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	token, err := s.issueToken(userID, orgID, email, role)
	if err != nil {
		return nil, err
	}
	return &AuthResult{
		Token:  token,
		UserID: userID,
		OrgID:  orgID,
		Email:  email,
		Role:   role,
	}, nil
}

func (s *Service) Login(ctx context.Context, email, password string) (*AuthResult, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	var userID, orgID, pwHash, role, orgStatus string
	var mustReset bool
	err := s.db.QueryRow(ctx, `
		SELECT u.id, u.org_id, u.password_hash, u.role, u.must_reset_password, o.status
		FROM users u
		JOIN orgs o ON o.id = u.org_id
		WHERE u.email = $1
	`, email).Scan(&userID, &orgID, &pwHash, &role, &mustReset, &orgStatus)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrInvalidCreds
		}
		return nil, err
	}

	if !crypto.VerifyPassword(password, pwHash) {
		return nil, ErrInvalidCreds
	}
	if orgStatus != "active" {
		return nil, ErrOrgSuspended
	}

	token, err := s.issueToken(userID, orgID, email, role)
	if err != nil {
		return nil, err
	}
	return &AuthResult{
		Token:             token,
		UserID:            userID,
		OrgID:             orgID,
		Email:             email,
		Role:              role,
		MustResetPassword: mustReset,
	}, nil
}

func (s *Service) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	if len(newPassword) < 8 {
		return fmt.Errorf("new password must be at least 8 characters")
	}
	var pwHash string
	err := s.db.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&pwHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidCreds
		}
		return err
	}
	if !crypto.VerifyPassword(currentPassword, pwHash) {
		return ErrInvalidCreds
	}
	newHash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `
		UPDATE users SET password_hash = $1, must_reset_password = FALSE WHERE id = $2
	`, newHash, userID)
	return err
}

func (s *Service) issueToken(userID, orgID, email, role string) (string, error) {
	return s.signClaims(userID, orgID, email, role, false, "", 24*time.Hour)
}

// IssueImpersonationToken mints a short-lived (15m) read-only tenant JWT for support impersonation.
func (s *Service) IssueImpersonationToken(userID, orgID, email, role, adminID string) (string, error) {
	return s.signClaims(userID, orgID, email, role, true, adminID, 15*time.Minute)
}

func (s *Service) signClaims(userID, orgID, email, role string, readOnly bool, impersonatedBy string, ttl time.Duration) (string, error) {
	now := time.Now()
	claims := Claims{
		UserID:         userID,
		OrgID:          orgID,
		Email:          email,
		Role:           role,
		ReadOnly:       readOnly,
		ImpersonatedBy: impersonatedBy,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "keywatch-api",
			Audience:  jwt.ClaimStrings{"keywatch-api"},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(s.jwtSecret)
}

func (s *Service) ParseToken(tokenStr string) (*Claims, error) {
	validMethods := []string{"HS256"}
	if s.jwks != nil {
		validMethods = append(validMethods, "EdDSA", "RS256", "ES256", "ES384")
	}

	tok, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() == jwt.SigningMethodHS256.Alg() {
			return s.jwtSecret, nil
		}
		if s.jwks != nil {
			kid, _ := t.Header["kid"].(string)
			return s.jwks.GetKey(kid)
		}
		return nil, ErrInvalidToken
	}, jwt.WithValidMethods(validMethods))
	if err != nil || !tok.Valid {
		return nil, ErrInvalidToken
	}
	claims, ok := tok.Claims.(*Claims)
	if !ok {
		return nil, ErrInvalidToken
	}
	if tok.Method.Alg() == jwt.SigningMethodHS256.Alg() {
		if claims.Issuer != "keywatch-api" || !slices.Contains(claims.Audience, "keywatch-api") {
			return nil, ErrInvalidToken
		}
	}
	// Normalize BetterAuth JWT fields if present.
	if claims.UserID == "" && claims.Subject != "" {
		claims.UserID = claims.Subject
	}
	if claims.OrgID == "" && claims.ActiveOrganizationID != "" {
		claims.OrgID = claims.ActiveOrganizationID
	}
	if claims.OrgID == "" || !slices.Contains([]string{"owner", "admin", "member", "viewer"}, claims.Role) {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

// RequireRole enforces that the authenticated user holds one of the allowed roles.
func (s *Service) RequireRole(roles ...string) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return s.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok || !slices.Contains(roles, claims.Role) {
				http.Error(w, `{"error":"forbidden: insufficient role"}`, http.StatusForbidden)
				return
			}
			next(w, r)
		})
	}
}

// RequireAuth enforces a valid Bearer JWT and attaches Claims to request context.
func (s *Service) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(hdr, "Bearer ") {
			http.Error(w, `{"error":"missing bearer token"}`, http.StatusUnauthorized)
			return
		}
		claims, err := s.ParseToken(strings.TrimPrefix(hdr, "Bearer "))
		if err != nil {
			http.Error(w, `{"error":"invalid or expired token"}`, http.StatusUnauthorized)
			return
		}
		if claims.ReadOnly && r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, `{"error":"forbidden: read-only support impersonation"}`, http.StatusForbidden)
			return
		}
		if s.revoker != nil && claims.IssuedAt != nil {
			iat := claims.IssuedAt.Time
			if s.revoker.IsRevoked(r.Context(), "org", claims.OrgID, iat) || s.revoker.IsRevoked(r.Context(), "user", claims.UserID, iat) {
				http.Error(w, `{"error":"token has been revoked"}`, http.StatusUnauthorized)
				return
			}
		}
		ctx := context.WithValue(r.Context(), claimsContextKey, claims)
		next(w, r.WithContext(ctx))
	}
}

// ClaimsFromContext retrieves authenticated Claims from request context.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(claimsContextKey).(*Claims)
	return c, ok
}
