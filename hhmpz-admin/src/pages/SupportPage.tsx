import React, { useState } from "react";
import { Copy, Globe, KeyRound, Search, UserCheck } from "lucide-react";
import { adminMoreApi, ApiError, DNSDiagnostic, OrgActivity, UserSearchHit } from "../lib/adminApi";
import { ReasonModal } from "../components/ReasonModal";

export function SupportPage() {
  const [query, setQuery] = useState("");
  const [users, setUsers] = useState<UserSearchHit[]>([]);
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");

  // Selected user activity
  const [selectedUser, setSelectedUser] = useState<UserSearchHit | null>(null);
  const [fromDate, setFromDate] = useState("");
  const [toDate, setToDate] = useState("");
  const [userLogs, setUserLogs] = useState<OrgActivity["audit_logs"]>([]);

  // Impersonation token result
  const [impToken, setImpToken] = useState<string | null>(null);

  // DNS diagnostic
  const [dnsDomain, setDnsDomain] = useState("");
  const [dnsExpected, setDnsExpected] = useState("");
  const [dnsResult, setDnsResult] = useState<DNSDiagnostic | null>(null);

  // Reason modal
  const [modal, setModal] = useState<{
    open: boolean;
    title: string;
    requireTicket: boolean;
    onConfirm: (reason: string, ticketId: string) => Promise<void>;
  }>({ open: false, title: "", requireTicket: true, onConfirm: async () => {} });

  async function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const res = await adminMoreApi.searchUsers(query.trim());
      setUsers(res.users ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "User search failed");
    }
  }

  async function loadUserActivity(u: UserSearchHit) {
    setSelectedUser(u);
    setError("");
    try {
      const res = await adminMoreApi.userActivity(
        u.user_id,
        fromDate ? new Date(fromDate).toISOString() : undefined,
        toDate ? new Date(toDate).toISOString() : undefined,
      );
      setUserLogs(res.audit_logs ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load user activity");
    }
  }

  function triggerReset(u: UserSearchHit) {
    setModal({
      open: true,
      title: `Force password reset for ${u.email}`,
      requireTicket: false,
      onConfirm: async (reason, ticketId) => {
        await adminMoreApi.forcePasswordReset(u.org_id, u.user_id, reason, ticketId);
        setInfo(`Password reset flagged and active sessions revoked for ${u.email}.`);
      },
    });
  }

  function triggerImpersonate(u: UserSearchHit) {
    setModal({
      open: true,
      title: `Start 15-min Read-Only Impersonation as ${u.email}`,
      requireTicket: true,
      onConfirm: async (reason, ticketId) => {
        const res = await adminMoreApi.impersonate(u.org_id, u.user_id, reason, ticketId);
        setImpToken(res.token);
        setInfo(`Read-only impersonation token issued for ${u.email} (expires in ${res.expires_in}s).`);
      },
    });
  }

  async function handleDNSCheck(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const res = await adminMoreApi.diagnoseDNS(dnsDomain.trim(), dnsExpected.trim());
      setDnsResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "DNS diagnostic failed");
    }
  }

  return (
    <div style={{ display: "grid", gap: "1.25rem" }}>
      <div>
        <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Customer Support &amp; Diagnostics</h1>
        <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.85rem" }}>
          Search users across organizations, inspect user timelines, run DNS TXT diagnostics, and start audited read-only impersonation.
        </p>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {info && <div className="alert alert-info">{info}</div>}

      {impToken && (
        <div className="card" style={{ borderColor: "rgba(245, 158, 11, 0.5)" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "1rem", flexWrap: "wrap" }}>
            <div style={{ fontSize: "0.85rem" }}>
              <strong>Read-Only Impersonation JWT (15m):</strong>{" "}
              <code className="mono" style={{ fontSize: "0.75rem", color: "#fcd34d" }}>
                {impToken.slice(0, 48)}...
              </code>
            </div>
            <button className="btn btn-secondary" onClick={() => navigator.clipboard.writeText(impToken)}>
              <Copy size={13} /> Copy Token
            </button>
          </div>
        </div>
      )}

      <div className="grid-14-1">
        <div className="card table-wrap" style={{ display: "grid", gap: "0.875rem", alignContent: "start" }}>
          <h3 style={{ margin: 0 }}>User Search</h3>
          <form onSubmit={handleSearch} style={{ display: "flex", gap: "0.5rem" }}>
            <div style={{ position: "relative", flex: 1 }}>
              <Search size={14} style={{ position: "absolute", left: 10, top: "50%", transform: "translateY(-50%)", color: "var(--muted)" }} />
              <input className="input" style={{ paddingLeft: "2rem" }} value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Email or user UUID..." required />
            </div>
            <button className="btn btn-primary" type="submit">
              Search
            </button>
          </form>

          {users.length > 0 && (
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8rem" }}>
              <thead>
                <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
                  <th style={{ padding: "0.45rem" }}>User</th>
                  <th style={{ padding: "0.45rem" }}>Org</th>
                  <th style={{ padding: "0.45rem" }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.user_id} style={{ borderBottom: "1px solid var(--border)" }}>
                    <td style={{ padding: "0.45rem" }}>
                      <div style={{ fontWeight: 600 }}>{u.email}</div>
                      <div className="mono" style={{ fontSize: "0.7rem", color: "var(--muted)" }}>{u.role}</div>
                    </td>
                    <td style={{ padding: "0.45rem" }}>
                      <div>{u.org_name}</div>
                      <div className="mono" style={{ fontSize: "0.7rem", color: u.org_status === "active" ? "#6ee7b7" : "#fca5a5" }}>
                        {u.org_status}
                      </div>
                    </td>
                    <td style={{ padding: "0.45rem", display: "flex", gap: "0.35rem", flexWrap: "wrap" }}>
                      <button className="btn btn-secondary" style={{ padding: "0.25rem 0.5rem", fontSize: "0.75rem" }} onClick={() => loadUserActivity(u)}>
                        Activity
                      </button>
                      <button className="btn btn-secondary" style={{ padding: "0.25rem 0.5rem", fontSize: "0.75rem" }} onClick={() => triggerReset(u)}>
                        <KeyRound size={12} /> Reset PW
                      </button>
                      <button className="btn btn-primary" style={{ padding: "0.25rem 0.5rem", fontSize: "0.75rem" }} onClick={() => triggerImpersonate(u)}>
                        <UserCheck size={12} /> Impersonate
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <form className="card" onSubmit={handleDNSCheck} style={{ display: "grid", gap: "0.75rem", alignContent: "start" }}>
          <h3 style={{ margin: 0, display: "flex", alignItems: "center", gap: "0.4rem" }}>
            <Globe size={17} color="#6366f1" /> Live DNS TXT Diagnostic
          </h3>
          <input className="input mono" value={dnsDomain} onChange={(e) => setDnsDomain(e.target.value)} placeholder="acme.com" required />
          <input className="input mono" value={dnsExpected} onChange={(e) => setDnsExpected(e.target.value)} placeholder="keywatch-verify=..." />
          <button className="btn btn-secondary" type="submit">
            Run TXT Lookup
          </button>
          {dnsResult && (
            <div className={`alert ${dnsResult.matched ? "alert-info" : "alert-error"}`} style={{ fontSize: "0.8rem" }}>
              <div><strong>Matched:</strong> {String(dnsResult.matched)}</div>
              {dnsResult.error && <div><strong>Error:</strong> {dnsResult.error}</div>}
              <div><strong>Found TXT:</strong> <span className="mono">{dnsResult.found_records.join(" | ") || "none"}</span></div>
            </div>
          )}
        </form>
      </div>

      {selectedUser && (
        <div className="card table-wrap" style={{ display: "grid", gap: "0.75rem" }}>
          <h3 style={{ margin: 0 }}>User Activity Timeline: {selectedUser.email}</h3>
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "end" }}>
            <input className="input" style={{ maxWidth: 210 }} type="datetime-local" value={fromDate} onChange={(e) => setFromDate(e.target.value)} />
            <input className="input" style={{ maxWidth: 210 }} type="datetime-local" value={toDate} onChange={(e) => setToDate(e.target.value)} />
            <button className="btn btn-secondary" onClick={() => loadUserActivity(selectedUser)}>
              Filter Dates
            </button>
          </div>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8rem" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
                <th style={{ padding: "0.45rem" }}>Time</th>
                <th style={{ padding: "0.45rem" }}>Action</th>
                <th style={{ padding: "0.45rem" }}>IP / Request ID</th>
                <th style={{ padding: "0.45rem" }}>Metadata</th>
              </tr>
            </thead>
            <tbody>
              {userLogs.map((l) => (
                <tr key={l.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td style={{ padding: "0.45rem", color: "var(--muted)" }}>{new Date(l.created_at).toLocaleString()}</td>
                  <td className="mono" style={{ padding: "0.45rem", fontWeight: 600 }}>{l.action}</td>
                  <td className="mono" style={{ padding: "0.45rem", color: "var(--muted)" }}>{l.ip_address || "—"} {l.request_id}</td>
                  <td className="mono" style={{ padding: "0.45rem", color: "var(--muted)" }}>{JSON.stringify(l.metadata ?? {})}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <ReasonModal
        open={modal.open}
        title={modal.title}
        requireTicket={modal.requireTicket}
        onClose={() => setModal((m) => ({ ...m, open: false }))}
        onConfirm={modal.onConfirm}
      />
    </div>
  );
}
