import { useEffect, useState } from "react";
import { ExternalLink, Radio, RefreshCw } from "lucide-react";
import { adminApi, ApiError, PipelineHealth, unclaimedApi, UnclaimedFinding } from "../lib/adminApi";

export function PollerPage() {
  const [health, setHealth] = useState<PipelineHealth | null>(null);
  const [unclaimed, setUnclaimed] = useState<UnclaimedFinding[]>([]);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [error, setError] = useState("");

  async function load() {
    try {
      const [h, u] = await Promise.all([adminApi.pipelineHealth(), unclaimedApi.list()]);
      setHealth(h);
      setUnclaimed(u.unclaimed_findings ?? []);
      setError("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load poller telemetry");
    }
  }

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = window.setInterval(load, 3000);
    return () => window.clearInterval(id);
  }, [autoRefresh]);

  const p = health?.poller;
  const s = health?.scanner;
  const limit = p?.rate_limit_limit || 5000;
  const remaining = p?.rate_limit_remaining ?? 0;
  const pct = Math.max(0, Math.min(100, Math.round((remaining / limit) * 100)));

  return (
    <div style={{ display: "grid", gap: "1.25rem" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
        <div>
          <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem", display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <Radio size={20} color="#10b981" /> GitHub Poller &amp; Analytics
          </h1>
          <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.85rem" }}>
            Live firehose ingestion metrics, ETag cache efficiency, GitHub rate-limit budget, and recently scanned commits.
          </p>
        </div>
        <div style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
          <label style={{ fontSize: "0.8rem", display: "inline-flex", alignItems: "center", gap: "0.35rem", color: "var(--muted)" }}>
            <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} /> Auto-refresh (3s)
          </label>
          <button className="btn btn-secondary" onClick={load}>
            <RefreshCw size={14} /> Refresh
          </button>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="card" style={{ display: "grid", gap: "0.6rem" }}>
        <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.85rem" }}>
          <strong>GitHub API Rate-Limit Budget ({p?.token_count ?? 0} token)</strong>
          <span className="mono">
            {remaining} / {limit} remaining ({pct}%)
            {p?.rate_limit_reset_at ? ` • resets ${new Date(p.rate_limit_reset_at).toLocaleTimeString()}` : ""}
          </span>
        </div>
        <div style={{ height: 10, borderRadius: 999, background: "var(--bg)", border: "1px solid var(--border)", overflow: "hidden" }}>
          <div
            style={{
              width: `${pct}%`,
              height: "100%",
              background: pct > 25 ? "#10b981" : pct > 10 ? "#f59e0b" : "#ef4444",
              transition: "width 0.3s",
            }}
          />
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(165px, 1fr))", gap: "0.875rem" }}>
        {[
          { label: "Poll Interval", val: `${p?.poll_interval_secs ?? 5}s` },
          { label: "Commit Pace", val: p?.current_pace_ms ? `${p.current_pace_ms}ms (${Math.round(60000 / p.current_pace_ms)}/m)` : "auto" },
          { label: "Events Polls", val: p?.events_polls ?? 0 },
          { label: "304 ETag Hits (Free)", val: p?.events_304_hits ?? 0 },
          { label: "PushEvents Seen", val: p?.push_events_seen ?? 0 },
          { label: "Commits Fetched", val: p?.commits_fetched ?? 0 },
          { label: "Commit Queue", val: `${p?.task_queue_len ?? 0}/${p?.task_queue_cap ?? 512}` },
          { label: "Dropped / Errors", val: `${p?.commits_dropped ?? 0} / ${p?.commit_errors ?? 0}` },
          { label: "Gists Scanned", val: `${p?.gists_fetched ?? 0} (${p?.gist_polls ?? 0} polls)` },
          { label: "Code Search", val: `${p?.code_search_hits ?? 0} hits (${p?.code_search_polls ?? 0} polls)` },
          { label: "Patches Scanned", val: s?.patches_scanned ?? 0 },
          { label: "Org Matches", val: s?.matches_found ?? 0 },
          { label: "Unclaimed live_", val: s?.unclaimed_found ?? 0 },
        ].map((card) => (
          <div key={card.label} className="card">
            <div style={{ fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>{card.label}</div>
            <div className="mono" style={{ fontSize: "1.25rem", fontWeight: 700 }}>
              {card.val}
            </div>
          </div>
        ))}
      </div>

      <div className="card" style={{ padding: 0, overflowX: "auto" }}>
        <div style={{ padding: "1rem 1.25rem", borderBottom: "1px solid var(--border)" }}>
          <h3 style={{ margin: 0 }}>Unclaimed High-Entropy live_ Findings ({unclaimed.length})</h3>
        </div>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.85rem" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
              <th style={{ padding: "0.65rem 1rem" }}>Redacted Key</th>
              <th style={{ padding: "0.65rem 1rem" }}>Entropy</th>
              <th style={{ padding: "0.65rem 1rem" }}>Repository / File</th>
              <th style={{ padding: "0.65rem 1rem" }}>Author Email</th>
              <th style={{ padding: "0.65rem 1rem" }}>Detected</th>
              <th style={{ padding: "0.65rem 1rem" }}>Source</th>
            </tr>
          </thead>
          <tbody>
            {unclaimed.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ padding: "1.5rem", textAlign: "center", color: "var(--muted)" }}>
                  No unclaimed live_ keys detected yet.
                </td>
              </tr>
            ) : (
              unclaimed.map((u) => (
                <tr key={u.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td className="mono" style={{ padding: "0.6rem 1rem", fontWeight: 600 }}>{u.redacted_preview}</td>
                  <td className="mono" style={{ padding: "0.6rem 1rem" }}>{u.entropy.toFixed(2)}</td>
                  <td className="mono" style={{ padding: "0.6rem 1rem" }}>
                    <div>{u.repo_full_name}</div>
                    <div style={{ fontSize: "0.75rem", color: "var(--muted)" }}>{u.file_path}</div>
                  </td>
                  <td className="mono" style={{ padding: "0.6rem 1rem", color: "var(--muted)" }}>
                    {u.author_email || "—"}
                  </td>
                  <td style={{ padding: "0.6rem 1rem", color: "var(--muted)" }}>{new Date(u.created_at).toLocaleTimeString()}</td>
                  <td style={{ padding: "0.6rem 1rem" }}>
                    {u.html_url ? (
                      <a href={u.html_url} target="_blank" rel="noopener noreferrer" style={{ color: "#a5b4fc", display: "inline-flex", alignItems: "center", gap: "0.25rem" }}>
                        View <ExternalLink size={12} />
                      </a>
                    ) : "—"}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="card" style={{ padding: 0, overflowX: "auto" }}>
        <div style={{ padding: "1rem 1.25rem", borderBottom: "1px solid var(--border)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <h3 style={{ margin: 0 }}>Recently Scanned Commits (Last 25)</h3>
          <span className="mono" style={{ fontSize: "0.75rem", color: "var(--muted)" }}>
            Last poll: {p?.last_poll_at ? new Date(p.last_poll_at).toLocaleTimeString() : "never"} (HTTP {p?.last_poll_status ?? 0})
          </span>
        </div>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.85rem" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
              <th style={{ padding: "0.65rem 1rem" }}>Time</th>
              <th style={{ padding: "0.65rem 1rem" }}>Repository</th>
              <th style={{ padding: "0.65rem 1rem" }}>Commit SHA</th>
              <th style={{ padding: "0.65rem 1rem" }}>Files</th>
              <th style={{ padding: "0.65rem 1rem" }}>Link</th>
            </tr>
          </thead>
          <tbody>
            {!p?.recent_commits?.length ? (
              <tr>
                <td colSpan={5} style={{ padding: "1.5rem", textAlign: "center", color: "var(--muted)" }}>
                  Waiting for next commit batch...
                </td>
              </tr>
            ) : (
              p.recent_commits.map((c, idx) => (
                <tr key={`${c.repo}-${c.sha}-${idx}`} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td style={{ padding: "0.6rem 1rem", color: "var(--muted)" }}>{new Date(c.scanned_at).toLocaleTimeString()}</td>
                  <td className="mono" style={{ padding: "0.6rem 1rem", fontWeight: 600 }}>{c.repo}</td>
                  <td className="mono" style={{ padding: "0.6rem 1rem", color: "var(--muted)" }}>{c.sha}</td>
                  <td className="mono" style={{ padding: "0.6rem 1rem" }}>{c.files}</td>
                  <td style={{ padding: "0.6rem 1rem" }}>
                    <a
                      href={`https://github.com/${c.repo}/commit/${c.sha}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      style={{ color: "#a5b4fc", display: "inline-flex", alignItems: "center", gap: "0.25rem" }}
                    >
                      View <ExternalLink size={12} />
                    </a>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
