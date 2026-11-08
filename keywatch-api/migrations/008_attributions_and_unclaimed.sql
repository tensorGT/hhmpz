-- Premium committer attribution & unclaimed high-entropy live_ findings

CREATE TABLE IF NOT EXISTS finding_attributions (
    finding_id   UUID PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    author_email TEXT NOT NULL DEFAULT '',
    author_name  TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS unclaimed_findings (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    key_hash         TEXT NOT NULL UNIQUE,
    prefix           TEXT NOT NULL,
    redacted_preview TEXT NOT NULL,
    entropy          DOUBLE PRECISION NOT NULL,
    repo_full_name   TEXT NOT NULL,
    commit_sha       TEXT NOT NULL,
    file_path        TEXT NOT NULL,
    html_url         TEXT NOT NULL,
    author_email     TEXT NOT NULL DEFAULT '',
    author_name      TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_unclaimed_created ON unclaimed_findings(created_at DESC);
