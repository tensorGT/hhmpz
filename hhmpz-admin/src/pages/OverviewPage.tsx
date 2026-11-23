import { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { adminApi, ApiError, PipelineHealth, SystemStats } from "../lib/adminApi";

export function OverviewPage() {
  const [stats, setStats] = useState<SystemStats | null>(null);
  const [health, setHealth] = useState<PipelineHealth | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  async function load() {
    setLoading(true);
    setError("");
    try {
      const [s, h] = await Promise.all([adminApi.stats(), adminApi.pipelineHealth()]);
      setStats(s);
      setHealth(h);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load overview");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  return (
    <div style={{ display: "grid", gap: "1.25rem" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div>
          <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Overview &amp; Pipeline Health</h1>
          <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.85rem" }}>
            Platform-wide metrics, GitHub poller status, scanner queue, and verifier circuit breakers.
          </p>
        </div>
        <button className="btn btn-secondary" onClick={load} disabled={loading}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))", gap: "0.875rem" }}>
        {[
          { label: "Total Orgs", val: stats?.total_orgs },
          { label: "Key Rules", val: stats?.total_rules },
          { label: "Active Verifiers", val: stats?.active_verifiers },
          { label: "Total Findings", val: stats?.total_findings },
          { label: "Live Leaks", val: stats?.live_leaks },
          { label: "Pending Outbox", val: stats?.pending_outbox },
        ].map((item) => (
          <div key={item.label} className="card">
            <div style={{ fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>{item.label}</div>
            <div className="mono" style={{ fontSize: "1.5rem", fontWeight: 700 }}>
              {loading ? "—" : (item.val ?? 0)}
            </div>
          </div>
        ))}
      </div>

      <div className="grid-2">
        <div className="card">
          <h3 style={{ margin: "0 0 0.75rem" }}>GitHub Poller</h3>
          <div style={{ display: "grid", gap: "0.4rem", fontSize: "0.85rem" }}>
            <div>Tokens configured: <span className="mono">{health?.poller?.token_count ?? 0}</span></div>
            <div>Commit queue: <span className="mono">{health?.poller?.task_queue_len ?? 0} / {health?.poller?.task_queue_cap ?? 0}</span></div>
            <div>Last poll status: <span className="mono">{health?.poller?.last_poll_status ?? 0}</span></div>
            <div>Last poll at: <span className="mono">{health?.poller?.last_poll_at ? new Date(health.poller.last_poll_at).toLocaleString() : "never"}</span></div>
          </div>
        </div>

        <div className="card">
          <h3 style={{ margin: "0 0 0.75rem" }}>RE2 Scanner</h3>
          <div style={{ display: "grid", gap: "0.4rem", fontSize: "0.85rem" }}>
            <div>Compiled active rules: <span className="mono">{health?.scanner?.active_rules ?? 0}</span></div>
            <div>Verify queue: <span className="mono">{health?.scanner?.verify_queue_len ?? 0} / {health?.scanner?.verify_queue_cap ?? 0}</span></div>
          </div>
        </div>
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 0.75rem" }}>Verifier Circuit Breakers</h3>
        {!health?.verifier_circuits?.length ? (
          <div style={{ color: "var(--muted)", fontSize: "0.85rem" }}>No verifier circuit states recorded yet.</div>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.85rem" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
                <th style={{ padding: "0.5rem" }}>Verifier ID</th>
                <th style={{ padding: "0.5rem" }}>State</th>
                <th style={{ padding: "0.5rem" }}>Failures</th>
                <th style={{ padding: "0.5rem" }}>Open Until</th>
              </tr>
            </thead>
            <tbody>
              {health.verifier_circuits.map((c) => (
                <tr key={c.verifier_id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td className="mono" style={{ padding: "0.5rem" }}>{c.verifier_id}</td>
                  <td className="mono" style={{ padding: "0.5rem", color: c.is_open ? "#fca5a5" : "#6ee7b7" }}>
                    {c.is_open ? "OPEN" : "CLOSED"}
                  </td>
                  <td className="mono" style={{ padding: "0.5rem" }}>{c.failures}</td>
                  <td className="mono" style={{ padding: "0.5rem", color: "var(--muted)" }}>
                    {c.open_until ? new Date(c.open_until).toLocaleString() : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
