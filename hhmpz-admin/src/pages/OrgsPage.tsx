import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Search } from "lucide-react";
import { adminApi, ApiError, OrgSummary } from "../lib/adminApi";

export function OrgsPage() {
  const [orgs, setOrgs] = useState<OrgSummary[]>([]);
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const [plan, setPlan] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function load() {
    setLoading(true);
    setError("");
    try {
      const res = await adminApi.listOrgs({ q: q.trim() || undefined, status: status || undefined, plan: plan || undefined });
      setOrgs(res.orgs ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load organizations");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  function onSearch(e: React.FormEvent) {
    e.preventDefault();
    load();
  }

  return (
    <div>
      <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Organizations</h1>
      <p style={{ margin: "0 0 1.25rem", color: "var(--muted)", fontSize: "0.85rem" }}>
        Inspect tenant workspaces, quotas, lifecycle status, and activity trails.
      </p>

      <form className="card" onSubmit={onSearch} style={{ display: "flex", gap: "0.75rem", flexWrap: "wrap", alignItems: "end", marginBottom: "1.25rem" }}>
        <div style={{ flex: 1, minWidth: 220 }}>
          <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
            Search Name or Org UUID
          </label>
          <div style={{ position: "relative" }}>
            <Search size={14} style={{ position: "absolute", left: 10, top: "50%", transform: "translateY(-50%)", color: "var(--muted)" }} />
            <input className="input" style={{ paddingLeft: "2rem" }} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Acme or UUID..." />
          </div>
        </div>
        <div style={{ minWidth: 140 }}>
          <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
            Status
          </label>
          <select className="input" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All</option>
            <option value="active">active</option>
            <option value="suspended">suspended</option>
            <option value="pending_delete">pending_delete</option>
          </select>
        </div>
        <div style={{ minWidth: 140 }}>
          <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
            Plan
          </label>
          <select className="input" value={plan} onChange={(e) => setPlan(e.target.value)}>
            <option value="">All</option>
            <option value="free">free</option>
            <option value="pro">pro</option>
            <option value="enterprise">enterprise</option>
          </select>
        </div>
        <button className="btn btn-primary" type="submit">
          Filter
        </button>
      </form>

      {error && <div className="alert alert-error" style={{ marginBottom: "1rem" }}>{error}</div>}

      <div className="card" style={{ padding: 0, overflowX: "auto" }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.85rem" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
              <th style={{ padding: "0.75rem 1rem" }}>Organization</th>
              <th style={{ padding: "0.75rem 1rem" }}>Status</th>
              <th style={{ padding: "0.75rem 1rem" }}>Plan</th>
              <th style={{ padding: "0.75rem 1rem" }}>Rules</th>
              <th style={{ padding: "0.75rem 1rem" }}>Findings (Live)</th>
              <th style={{ padding: "0.75rem 1rem" }}>Created</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={6} style={{ padding: "2rem", textAlign: "center", color: "var(--muted)" }}>
                  Loading organizations...
                </td>
              </tr>
            ) : orgs.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ padding: "2rem", textAlign: "center", color: "var(--muted)" }}>
                  No organizations found.
                </td>
              </tr>
            ) : (
              orgs.map((o) => (
                <tr key={o.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td style={{ padding: "0.75rem 1rem" }}>
                    <Link to={`/orgs/${o.id}`} style={{ color: "#a5b4fc", fontWeight: 600 }}>
                      {o.name}
                    </Link>
                    <div className="mono" style={{ fontSize: "0.72rem", color: "var(--muted)" }}>{o.id}</div>
                  </td>
                  <td className="mono" style={{ padding: "0.75rem 1rem", color: o.status === "active" ? "#6ee7b7" : "#fca5a5" }}>
                    {o.status}
                  </td>
                  <td className="mono" style={{ padding: "0.75rem 1rem" }}>{o.plan}</td>
                  <td className="mono" style={{ padding: "0.75rem 1rem" }}>{o.rule_count}</td>
                  <td className="mono" style={{ padding: "0.75rem 1rem" }}>
                    {o.finding_count} ({o.live_leak_count})
                  </td>
                  <td style={{ padding: "0.75rem 1rem", color: "var(--muted)" }}>
                    {new Date(o.created_at).toLocaleDateString()}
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
