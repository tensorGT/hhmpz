-- KeyWatch initial PostgreSQL schema

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS orgs (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'owner',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Verified domains & liveness verification endpoints per org.
CREATE TABLE IF NOT EXISTS verifiers (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id             UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    domain             TEXT NOT NULL,
    dns_txt_token      TEXT NOT NULL,
    domain_verified    BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at        TIMESTAMPTZ,
    strategy           TEXT NOT NULL CHECK (strategy IN ('partner_webhook', 'readonly_probe')),
    endpoint_url       TEXT NOT NULL,
    http_method        TEXT NOT NULL DEFAULT 'GET',
    auth_header_name   TEXT,
    auth_prefix        TEXT,
    expected_status    INT NOT NULL DEFAULT 200,
    encrypted_secret   BYTEA, -- AES-256-GCM encrypted webhook signing secret or static probe header
    is_active          BOOLEAN NOT NULL DEFAULT FALSE,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_verifiers_org_id ON verifiers(org_id);

-- Key format patterns (RE2-validated) owned by an org.
CREATE TABLE IF NOT EXISTS key_rules (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    verifier_id     UUID REFERENCES verifiers(id) ON DELETE SET NULL,
    name            TEXT NOT NULL,
    prefix          TEXT NOT NULL,
    regex_pattern   TEXT NOT NULL,
    min_entropy     DOUBLE PRECISION NOT NULL DEFAULT 3.0,
    ignore_prefixes TEXT[] NOT NULL DEFAULT '{}',
    is_enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_key_rules_enabled ON key_rules(is_enabled) WHERE is_enabled = TRUE;

-- Deduplicated leak findings. Raw keys are NEVER stored.
CREATE TABLE IF NOT EXISTS findings (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    rule_id          UUID REFERENCES key_rules(id) ON DELETE SET NULL,
    key_hash         TEXT NOT NULL, -- HMAC-SHA256 hex digest for deduplication
    redacted_preview TEXT NOT NULL, -- e.g. acme_live_••••8f2a
    source           TEXT NOT NULL DEFAULT 'github',
    repo_full_name   TEXT NOT NULL,
    commit_sha       TEXT NOT NULL,
    file_path        TEXT NOT NULL,
    html_url         TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'live', 'revoked', 'invalid', 'error')),
    verified_at      TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, key_hash)
);

CREATE INDEX IF NOT EXISTS idx_findings_org_created ON findings(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status) WHERE status = 'pending';

-- Alert destinations (Slack, Webhook, Email) per org.
CREATE TABLE IF NOT EXISTS alert_channels (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    channel_type     TEXT NOT NULL CHECK (channel_type IN ('webhook', 'slack', 'email')),
    target           TEXT NOT NULL, -- URL or email address
    encrypted_secret BYTEA,
    is_enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Transactional outbox for reliable alert delivery without an external broker.
CREATE TABLE IF NOT EXISTS alert_outbox (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    finding_id   UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    payload      JSONB NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    attempts     INT NOT NULL DEFAULT 0,
    next_run_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error   TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alert_outbox_pending ON alert_outbox(next_run_at) WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS audit_logs (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id    UUID REFERENCES users(id) ON DELETE SET NULL,
    action     TEXT NOT NULL,
    metadata   JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
