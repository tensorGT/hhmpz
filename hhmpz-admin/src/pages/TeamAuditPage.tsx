import React, { useEffect, useState } from "react";
import { AdminAuditEntry, adminMoreApi, AdminRole, AdminUser, ApiError } from "../lib/adminApi";
import { useAdminAuth } from "../lib/adminAuth";

export function TeamAuditPage() {
  const { claims } = useAdminAuth();
  const isSuper = claims?.role === "super_admin";

  const [users, setUsers] = useState<AdminUser[]>([]);
  const [logs, setLogs] = useState<AdminAuditEntry[]>([]);
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");

  // Create admin form
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<AdminRole>("support_agent");
  const [totpSecret, setTotpSecret] = useState("");

  // Audit filters
  const [filterAction, setFilterAction] = useState("");
  const [filterOrg, setFilterOrg] = useState("");

  async function load() {
    setError("");
    try {
      const logsRes = await adminMoreApi.listAdminAuditLogs({
        action: filterAction.trim() || undefined,
        org_id: filterOrg.trim() || undefined,
      });
      setLogs(logsRes.audit_logs ?? []);
      if (isSuper) {
        const uRes = await adminMoreApi.listAdminUsers();
        setUsers(uRes.users ?? []);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load team/audit");
    }
  }

  useEffect(() => {
    load();
  }, [isSuper]);

  async function handleCreateAdmin(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setInfo("");
    if (password.length < 12) {
      setError("Admin password must be at least 12 characters.");
      return;
    }
    try {
      await adminMoreApi.createAdminUser(email.trim(), password, role, totpSecret.trim());
      setEmail("");
      setPassword("");
      setTotpSecret("");
      setInfo("Internal admin account created.");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create admin user");
    }
  }

  async function toggleActive(u: AdminUser) {
    try {
      await adminMoreApi.updateAdminUser(u.id, { is_active: !u.is_active });
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update admin user");
    }
  }

  return (
    <div style={{ display: "grid", gap: "1.25rem" }}>
      <div>
        <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Admin Team &amp; Audit Log</h1>
        <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.85rem" }}>
          Manage internal platform operators and inspect the immutable admin audit trail.
        </p>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {info && <div className="alert alert-info">{info}</div>}

      {isSuper && (
        <div className="grid-1-15">
          <form className="card" onSubmit={handleCreateAdmin} style={{ display: "grid", gap: "0.75rem", alignContent: "start" }}>
            <h3 style={{ margin: 0 }}>Add Internal Admin</h3>
            <input className="input" type="email" placeholder="operator@hhmpz.io" value={email} onChange={(e) => setEmail(e.target.value)} required />
            <input className="input" type="password" minLength={12} placeholder="Password (min 12 chars)" value={password} onChange={(e) => setPassword(e.target.value)} required />
            <select className="input" value={role} onChange={(e) => setRole(e.target.value as AdminRole)}>
              <option value="support_agent">support_agent</option>
              <option value="security_ops">security_ops</option>
              <option value="super_admin">super_admin</option>
            </select>
            <input className="input mono" placeholder="Optional Base32 TOTP Secret" value={totpSecret} onChange={(e) => setTotpSecret(e.target.value)} />
            <button className="btn btn-primary" type="submit">Create Admin</button>
          </form>

          <div className="card">
            <h3 style={{ margin: "0 0 0.75rem" }}>Internal Operators ({users.length})</h3>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8rem" }}>
              <thead>
                <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
                  <th style={{ padding: "0.45rem" }}>Email</th>
                  <th style={{ padding: "0.45rem" }}>Role</th>
                  <th style={{ padding: "0.45rem" }}>TOTP</th>
                  <th style={{ padding: "0.45rem" }}>Status</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id} style={{ borderBottom: "1px solid var(--border)" }}>
                    <td style={{ padding: "0.45rem" }}>{u.email}</td>
                    <td className="mono" style={{ padding: "0.45rem" }}>{u.role}</td>
                    <td className="mono" style={{ padding: "0.45rem" }}>{u.has_totp ? "yes" : "no"}</td>
                    <td style={{ padding: "0.45rem" }}>
                      <button
                        className={`btn ${u.is_active ? "btn-primary" : "btn-secondary"}`}
                        style={{ padding: "0.2rem 0.5rem", fontSize: "0.75rem" }}
                        disabled={u.id === claims?.admin_id}
                        onClick={() => toggleActive(u)}
                      >
                        {u.is_active ? "Active" : "Disabled"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card" style={{ display: "grid", gap: "0.75rem" }}>
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
          <h3 style={{ margin: 0, marginRight: "auto" }}>Platform Audit Log</h3>
          <input className="input mono" style={{ maxWidth: 180 }} placeholder="Action (e.g. admin.login)" value={filterAction} onChange={(e) => setFilterAction(e.target.value)} />
          <input className="input mono" style={{ maxWidth: 200 }} placeholder="Org UUID" value={filterOrg} onChange={(e) => setFilterOrg(e.target.value)} />
          <button className="btn btn-secondary" onClick={load}>Filter</button>
        </div>

        <div style={{ overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8rem" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
                <th style={{ padding: "0.45rem" }}>Time</th>
                <th style={{ padding: "0.45rem" }}>Admin</th>
                <th style={{ padding: "0.45rem" }}>Action</th>
                <th style={{ padding: "0.45rem" }}>Target</th>
                <th style={{ padding: "0.45rem" }}>Reason / Ticket</th>
                <th style={{ padding: "0.45rem" }}>IP</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((l) => (
                <tr key={l.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td style={{ padding: "0.45rem", color: "var(--muted)", whiteSpace: "nowrap" }}>{new Date(l.created_at).toLocaleString()}</td>
                  <td style={{ padding: "0.45rem" }}>{l.admin_email}</td>
                  <td className="mono" style={{ padding: "0.45rem", fontWeight: 600 }}>{l.action}</td>
                  <td className="mono" style={{ padding: "0.45rem", color: "var(--muted)" }}>{l.target_type}:{l.target_id}</td>
                  <td style={{ padding: "0.45rem" }}>{l.reason || "—"} {l.ticket_id ? `(${l.ticket_id})` : ""}</td>
                  <td className="mono" style={{ padding: "0.45rem", color: "var(--muted)" }}>{l.ip_address || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
