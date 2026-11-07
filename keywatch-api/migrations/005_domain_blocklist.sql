-- Phase 4: Platform-wide domain blocklist for verifiers

CREATE TABLE IF NOT EXISTS blocked_domains (
    domain     TEXT PRIMARY KEY,
    reason     TEXT NOT NULL DEFAULT '',
    blocked_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
