-- IP activity audit trail & automated antibot bans

CREATE TABLE IF NOT EXISTS ip_activity_logs (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ip_address   TEXT NOT NULL,
    method       TEXT NOT NULL,
    path         TEXT NOT NULL,
    user_agent   TEXT NOT NULL DEFAULT '',
    status_code  INT NOT NULL,
    threat_score INT NOT NULL DEFAULT 0,
    is_blocked   BOOLEAN NOT NULL DEFAULT FALSE,
    reason       TEXT NOT NULL DEFAULT '',
    incident_id  TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ip_activity_ip_created ON ip_activity_logs(ip_address, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ip_activity_blocked ON ip_activity_logs(is_blocked, created_at DESC) WHERE is_blocked = TRUE;

CREATE TABLE IF NOT EXISTS blocked_ips (
    ip_address   TEXT PRIMARY KEY,
    reason       TEXT NOT NULL,
    incident_id  TEXT NOT NULL,
    threat_score INT NOT NULL DEFAULT 100,
    blocked_until TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_blocked_ips_until ON blocked_ips(blocked_until);
