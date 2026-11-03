-- Phase 2 & 3: Organization lifecycle, quotas, and support flags

ALTER TABLE orgs
    ADD COLUMN IF NOT EXISTS status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'pending_delete')),
    ADD COLUMN IF NOT EXISTS suspended_reason TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS suspended_at     TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS plan             TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'pro', 'enterprise')),
    ADD COLUMN IF NOT EXISTS quotas           JSONB NOT NULL DEFAULT '{"max_rules":10,"max_verifiers":3,"max_channels":3}',
    ADD COLUMN IF NOT EXISTS deleted_at       TIMESTAMPTZ;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS must_reset_password BOOLEAN NOT NULL DEFAULT FALSE;
