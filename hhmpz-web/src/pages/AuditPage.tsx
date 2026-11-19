import React, { useEffect, useState } from "react";
import { ApiError, AuditEntry, phase4Api } from "../lib/api";
import { useAuth } from "../lib/auth";

export function AuditPage() {
  const { claims } = useAuth();
  const isOrgAdmin = claims?.role === "owner" || claims?.role === "admin";

  const [logs, setLogs] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [actionFilter, setActionFilter] = useState("");
  const [userIdFilter, setUserIdFilter] = useState("");
  const [fromDate, setFromDate] = useState("");
  const [toDate, setToDate] = useState("");

  async function load() {
    setLoading(true);
    setError("");
    try {
      const res = await phase4Api.listAuditLogs({
        action: actionFilter.trim() || undefined,
        user_id: isOrgAdmin ? userIdFilter.trim() || undefined : undefined,
        from: fromDate ? new Date(fromDate).toISOString() : undefined,
        to: toDate ? new Date(toDate).toISOString() : undefined,
      });
      setLogs(res.audit_logs ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load audit logs");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  function onFilterSubmit(e: React.FormEvent) {
    e.preventDefault();
    load();
  }

  return (
    <div>
      <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Audit Logs</h1>
      <p style={{ margin: "0 0 1.5rem", color: "var(--muted)", fontSize: "0.875rem" }}>
        {isOrgAdmin ? "Organization-wide activity trail." : "Your personal account activity trail."}
      </p>

      <form className="card" onSubmit={onFilterSubmit} style={{ display: "flex", gap: "0.75rem", flexWrap: "wrap", alignItems: "end", marginBottom: "1.25rem" }}>
        <div style={{ minWidth: 160 }}>
          <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
            Action
          </label>
          <input className="input mono" value={actionFilter} onChange={(e) => setActionFilter(e.target.value)} placeholder="rule.create" />
        </div>
        {isOrgAdmin && (
          <div style={{ minWidth: 200 }}>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              User ID (optional)
            </label>
            <input className="input mono" value={userIdFilter} onChange={(e) => setUserIdFilter(e.target.value)} placeholder="UUID" />
          </div>
        )}
        <div>
          <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
            From
          </label>
          <input className="input" type="datetime-local" value={fromDate} onChange={(e) => setFromDate(e.target.value)} />
        </div>
        <div>
          <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
            To
          </label>
          <input className="input" type="datetime-local" value={toDate} onChange={(e) => setToDate(e.target.value)} />
        </div>
        <button className="btn btn-primary" type="submit">
          Apply Filters
        </button>
      </form>

      {error && (
        <div className="alert alert-error" style={{ marginBottom: "1rem" }}>
          {error}
        </div>
      )}

      <div className="card" style={{ padding: 0, overflowX: "auto" }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.875rem" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
              <th style={{ padding: "0.875rem 1rem" }}>Time</th>
              <th style={{ padding: "0.875rem 1rem" }}>Action</th>
              <th style={{ padding: "0.875rem 1rem" }}>User ID</th>
              <th style={{ padding: "0.875rem 1rem" }}>Metadata</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={4} style={{ padding: "2rem", textAlign: "center", color: "var(--muted)" }}>
                  Loading audit logs...
                </td>
              </tr>
            ) : logs.length === 0 ? (
              <tr>
                <td colSpan={4} style={{ padding: "2rem", textAlign: "center", color: "var(--muted)" }}>
                  No audit events found.
                </td>
              </tr>
            ) : (
              logs.map((entry) => (
                <tr key={entry.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td style={{ padding: "0.875rem 1rem", color: "var(--muted)", whiteSpace: "nowrap" }}>
                    {new Date(entry.created_at).toLocaleString()}
                  </td>
                  <td className="mono" style={{ padding: "0.875rem 1rem", fontWeight: 600 }}>
                    {entry.action}
                  </td>
                  <td className="mono" style={{ padding: "0.875rem 1rem", color: "var(--muted)" }}>
                    {entry.user_id ?? "system"}
                  </td>
                  <td className="mono" style={{ padding: "0.875rem 1rem", fontSize: "0.75rem", color: "var(--muted)" }}>
                    {JSON.stringify(entry.metadata ?? {})}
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
