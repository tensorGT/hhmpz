package config

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/joho/godotenv"
	"github.com/keywatch/keywatch-api/internal/netsec"
)

// Config holds all runtime configuration for the KeyWatch modular monolith.
type Config struct {
	AppEnv                 string
	Port                   string
	DatabaseURL            string
	RedisAddr              string
	RedisPassword          string
	UpstashRESTURL         string
	UpstashRESTToken       string
	JWTSecret              []byte
	AdminJWTSecret         []byte
	BetterAuthJWKSURL      string
	KeyHashSalt            []byte
	EncryptionKey          []byte
	PublicOrigins          []string
	AdminOrigins           []string
	TrustedProxies         []netip.Prefix
	AdminEmail             string
	AdminBootstrapPassword string
	AdminPasswordHash      string
	AdminTOTPSecret        string
	FrontendURL            string
	GitHubTokens           []string
}

// Load reads configuration from environment variables (and .env in non-production).
func Load() (*Config, error) {
	if os.Getenv("APP_ENV") != "production" {
		for _, p := range []string{".env", "../.env"} {
			if _, err := os.Stat(p); err == nil {
				_ = godotenv.Load(p)
			}
		}
	}

	cfg := &Config{
		AppEnv:                 getEnvOrDefault("APP_ENV", "development"),
		Port:                   getEnvOrDefault("PORT", "8080"),
		DatabaseURL:            strings.TrimSpace(os.Getenv("DATABASE_URL")),
		RedisAddr:              strings.TrimSpace(os.Getenv("REDIS_ADDR")),
		RedisPassword:          os.Getenv("REDIS_PASSWORD"),
		UpstashRESTURL:         strings.TrimRight(strings.TrimSpace(os.Getenv("UPSTASH_REDIS_REST_URL")), "/"),
		UpstashRESTToken:       strings.TrimSpace(os.Getenv("UPSTASH_REDIS_REST_TOKEN")),
		BetterAuthJWKSURL:      strings.TrimSpace(os.Getenv("BETTERAUTH_JWKS_URL")),
		AdminEmail:             strings.ToLower(strings.TrimSpace(os.Getenv("ADMIN_EMAIL"))),
		AdminBootstrapPassword: os.Getenv("ADMIN_BOOTSTRAP_PASSWORD"),
		AdminPasswordHash:      strings.TrimSpace(os.Getenv("ADMIN_PASSWORD_HASH")),
		AdminTOTPSecret:        strings.TrimSpace(os.Getenv("ADMIN_TOTP_SECRET")),
		FrontendURL:            getEnvOrDefault("FRONTEND_URL", "http://localhost:3000"),
	}

	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("DATABASE_URL is required")
	}

	jwtSecret := strings.TrimSpace(os.Getenv("JWT_SECRET"))
	if len(jwtSecret) < 32 {
		return nil, fmt.Errorf("JWT_SECRET must be at least 32 characters")
	}
	cfg.JWTSecret = []byte(jwtSecret)

	adminJWTSecret := strings.TrimSpace(os.Getenv("ADMIN_JWT_SECRET"))
	if adminJWTSecret == "" {
		if cfg.AppEnv == "production" {
			return nil, fmt.Errorf("ADMIN_JWT_SECRET (at least 32 characters) is required in production")
		}
		adminJWTSecret = "dev-admin-only-" + jwtSecret
	} else if len(adminJWTSecret) < 32 {
		return nil, fmt.Errorf("ADMIN_JWT_SECRET must be at least 32 characters")
	}
	cfg.AdminJWTSecret = []byte(adminJWTSecret)

	if cfg.AppEnv != "production" {
		if cfg.AdminEmail == "" {
			cfg.AdminEmail = "admin@hhmpz.local"
		}
		if cfg.AdminBootstrapPassword == "" && cfg.AdminPasswordHash == "" {
			cfg.AdminBootstrapPassword = "AdminPass123!"
		}
	}
	if cfg.AppEnv == "production" && cfg.AdminEmail != "" {
		if cfg.AdminPasswordHash == "" {
			return nil, fmt.Errorf("ADMIN_PASSWORD_HASH is required in production when ADMIN_EMAIL is set")
		}
		if cfg.AdminTOTPSecret == "" {
			return nil, fmt.Errorf("ADMIN_TOTP_SECRET is required in production when ADMIN_EMAIL is set")
		}
	}

	hashSalt := strings.TrimSpace(os.Getenv("KEY_HASH_SALT"))
	if hashSalt == "" {
		if cfg.AppEnv == "production" {
			return nil, fmt.Errorf("KEY_HASH_SALT is required in production")
		}
		hashSalt = "dev-only-key-hash-salt-change-me"
	}
	cfg.KeyHashSalt = []byte(hashSalt)

	encKeyHex := strings.TrimSpace(os.Getenv("ENCRYPTION_KEY"))
	if encKeyHex == "" {
		if cfg.AppEnv == "production" {
			return nil, fmt.Errorf("ENCRYPTION_KEY (64 hex chars) is required in production")
		}
		// 32-byte zeroed dev fallback; never used in production.
		cfg.EncryptionKey = make([]byte, 32)
	} else {
		encKey, err := hex.DecodeString(encKeyHex)
		if err != nil || len(encKey) != 32 {
			return nil, fmt.Errorf("ENCRYPTION_KEY must be 64 hex characters (32 bytes)")
		}
		cfg.EncryptionKey = encKey
	}

	cfg.PublicOrigins = splitCSV(getEnvOrDefault("PUBLIC_ORIGINS", "http://localhost:3000"))
	cfg.AdminOrigins = splitCSV(getEnvOrDefault("ADMIN_ORIGINS", "http://localhost:3001"))
	trustedProxies, err := netsec.ParseTrustedProxies(splitCSV(os.Getenv("TRUSTED_PROXIES")))
	if err != nil {
		return nil, err
	}
	cfg.TrustedProxies = trustedProxies
	cfg.GitHubTokens = splitCSV(os.Getenv("GITHUB_TOKENS"))

	return cfg, nil
}

func getEnvOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
