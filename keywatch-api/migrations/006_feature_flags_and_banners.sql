-- Phase 5: Feature flags and system announcements

CREATE TABLE IF NOT EXISTS feature_flags (
    key              TEXT PRIMARY KEY,
    description      TEXT NOT NULL DEFAULT '',
    enabled_globally BOOLEAN NOT NULL DEFAULT FALSE,
    org_overrides    JSONB NOT NULL DEFAULT '{}',
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS system_announcements (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    level      TEXT NOT NULL DEFAULT 'info' CHECK (level IN ('info', 'warning', 'critical')),
    message    TEXT NOT NULL,
    is_active  BOOLEAN NOT NULL DEFAULT TRUE,
    starts_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ends_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_announcements_active ON system_announcements(is_active, starts_at, ends_at);
