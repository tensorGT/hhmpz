import React, { useEffect, useState } from "react";
import { Trash2 } from "lucide-react";
import { adminMoreApi, ApiError, BlockedDomain, BlockedIP, LoginAttempt, SecurityEvent } from "../lib/adminApi";
import { ReasonModal } from "../components/ReasonModal";

type Tab = "logins" | "events" | "domains" | "governance";

export function SecurityPage() {
  const [tab, setTab] = useState<Tab>("logins");
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");

  // Login attempts
  const [attempts, setAttempts] = useState<LoginAttempt[]>([]);
  const [laEmail, setLaEmail] = useState("");
  const [laIP, setLaIP] = useState("");
  const [laType, setLaType] = useState("");
  const [laSuccess, setLaSuccess] = useState("");

  // IP events & bans
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [blockedIPs, setBlockedIPs] = useState<BlockedIP[]>([]);
  const [evIP, setEvIP] = useState("");
  const [evIncident, setEvIncident] = useState("");
  const [evBlocked, setEvBlocked] = useState(false);
  const [banIPInput, setBanIPInput] = useState("");
  const [banMinutes, setBanMinutes] = useState("60");

  // Blocked domains
  const [domains, setDomains] = useState<BlockedDomain[]>([]);
  const [newDomain, setNewDomain] = useState("");

  // Governance
  const [govRuleId, setGovRuleId] = useState("");
  const [govRuleEnabled, setGovRuleEnabled] = useState(false);
  const [govVerifierId, setGovVerifierId] = useState("");

  const [modal, setModal] = useState<{
    open: boolean;
    title: string;
    onConfirm: (reason: string, ticketId: string) => Promise<void>;
  }>({ open: false, title: "", onConfirm: async () => {} });

  async function loadLogins() {
    setError("");
    try {
      const res = await adminMoreApi.listLoginAttempts({
        email: laEmail.trim() || undefined,
        ip: laIP.trim() || undefined,
        account_type: laType || undefined,
        success: laSuccess || undefined,
      });
      setAttempts(res.login_attempts ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load login attempts");
    }
  }

  async function loadEventsAndBans() {
    setError("");
    try {
      const [evRes, bRes] = await Promise.all([
        adminMoreApi.listSecurityEvents({
          blocked: evBlocked,
          ip: evIP.trim() || undefined,
          incident_id: evIncident.trim() || undefined,
        }),
        adminMoreApi.listBlockedIPs(),
      ]);
      setEvents(evRes.events ?? []);
      setBlockedIPs(bRes.blocked_ips ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load security events");
    }
  }

  async function loadDomains() {
    setError("");
    try {
      const res = await adminMoreApi.listBlockedDomains();
      setDomains(res.blocked_domains ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load blocked domains");
    }
  }

  useEffect(() => {
    if (tab === "logins") loadLogins();
    if (tab === "events") loadEventsAndBans();
    if (tab === "domains") loadDomains();
  }, [tab]);

  function onBanSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!banIPInput.trim()) return;
    setModal({
      open: true,
      title: `Ban IP ${banIPInput.trim()} for ${banMinutes}m`,
      onConfirm: async (reason, ticketId) => {
        await adminMoreApi.banIP(banIPInput.trim(), reason, ticketId, Number(banMinutes) || 60);
        setBanIPInput("");
        setInfo("IP banned.");
        await loadEventsAndBans();
      },
    });
  }

  function onAddDomain(e: React.FormEvent) {
    e.preventDefault();
    if (!newDomain.trim()) return;
    setModal({
      open: true,
      title: `Block domain ${newDomain.trim()}`,
      onConfirm: async (reason, ticketId) => {
        await adminMoreApi.addBlockedDomain(newDomain.trim(), reason, ticketId);
        setNewDomain("");
        setInfo("Domain blocked.");
        await loadDomains();
      },
    });
  }

  return (
    <div style={{ display: "grid", gap: "1.25rem" }}>
      <div>
        <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Security Ops &amp; Forensics</h1>
        <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.85rem" }}>
          Inspect login attempts, IP activity, active bans, blocked domains, and emergency rule/verifier controls.
        </p>
      </div>

      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
        {[
          { id: "logins", label: "Login Attempts" },
          { id: "events", label: "IP Activity & Bans" },
          { id: "domains", label: "Blocked Domains" },
          { id: "governance", label: "Rule & Verifier Governance" },
        ].map((t) => (
          <button key={t.id} className={`btn ${tab === t.id ? "btn-primary" : "btn-secondary"}`} onClick={() => setTab(t.id as Tab)}>
            {t.label}
          </button>
        ))}
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {info && <div className="alert alert-info">{info}</div>}

      {tab === "logins" && (
        <div className="card" style={{ display: "grid", gap: "0.875rem" }}>
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
            <input className="input" style={{ maxWidth: 200 }} placeholder="Email" value={laEmail} onChange={(e) => setLaEmail(e.target.value)} />
            <input className="input mono" style={{ maxWidth: 160 }} placeholder="IP Address" value={laIP} onChange={(e) => setLaIP(e.target.value)} />
            <select className="input" style={{ maxWidth: 130 }} value={laType} onChange={(e) => setLaType(e.target.value)}>
              <option value="">All types</option>
              <option value="user">user</option>
              <option value="admin">admin</option>
            </select>
            <select className="input" style={{ maxWidth: 130 }} value={laSuccess} onChange={(e) => setLaSuccess(e.target.value)}>
              <option value="">All results</option>
              <option value="true">success</option>
              <option value="false">failed</option>
            </select>
            <button className="btn btn-primary" onClick={loadLogins}>Filter</button>
          </div>
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8rem" }}>
              <thead>
                <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
                  <th style={{ padding: "0.5rem" }}>Time</th>
                  <th style={{ padding: "0.5rem" }}>Type</th>
                  <th style={{ padding: "0.5rem" }}>Email</th>
                  <th style={{ padding: "0.5rem" }}>IP</th>
                  <th style={{ padding: "0.5rem" }}>Result</th>
                  <th style={{ padding: "0.5rem" }}>Reason</th>
                </tr>
              </thead>
              <tbody>
                {attempts.map((a) => (
                  <tr key={a.id} style={{ borderBottom: "1px solid var(--border)" }}>
                    <td style={{ padding: "0.5rem", color: "var(--muted)" }}>{new Date(a.created_at).toLocaleString()}</td>
                    <td className="mono" style={{ padding: "0.5rem" }}>{a.account_type}</td>
                    <td className="mono" style={{ padding: "0.5rem" }}>{a.email}</td>
                    <td className="mono" style={{ padding: "0.5rem" }}>{a.ip_address}</td>
                    <td className="mono" style={{ padding: "0.5rem", color: a.success ? "#6ee7b7" : "#fca5a5" }}>
                      {a.success ? "OK" : "FAIL"}
                    </td>
                    <td className="mono" style={{ padding: "0.5rem", color: "var(--muted)" }}>{a.failure_reason || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "events" && (
        <div style={{ display: "grid", gap: "1rem" }}>
          <form className="card" onSubmit={onBanSubmit} style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
            <strong style={{ fontSize: "0.85rem" }}>Manual IP Ban:</strong>
            <input className="input mono" style={{ maxWidth: 180 }} placeholder="203.0.113.50" value={banIPInput} onChange={(e) => setBanIPInput(e.target.value)} required />
            <input className="input mono" style={{ maxWidth: 110 }} type="number" min={1} max={43200} value={banMinutes} onChange={(e) => setBanMinutes(e.target.value)} />
            <span style={{ fontSize: "0.8rem", color: "var(--muted)" }}>min</span>
            <button className="btn btn-danger" type="submit">Ban IP</button>
          </form>

          {blockedIPs.length > 0 && (
            <div className="card">
              <h3 style={{ margin: "0 0 0.75rem" }}>Active Quarantined IPs ({blockedIPs.length})</h3>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8rem" }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
                    <th style={{ padding: "0.45rem" }}>IP</th>
                    <th style={{ padding: "0.45rem" }}>Reason</th>
                    <th style={{ padding: "0.45rem" }}>Until</th>
                    <th style={{ padding: "0.45rem" }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {blockedIPs.map((b) => (
                    <tr key={b.ip_address} style={{ borderBottom: "1px solid var(--border)" }}>
                      <td className="mono" style={{ padding: "0.45rem" }}>{b.ip_address}</td>
                      <td className="mono" style={{ padding: "0.45rem", color: "#fca5a5" }}>{b.reason}</td>
                      <td style={{ padding: "0.45rem", color: "var(--muted)" }}>{new Date(b.blocked_until).toLocaleString()}</td>
                      <td style={{ padding: "0.45rem" }}>
                        <button className="btn btn-secondary" style={{ padding: "0.25rem 0.6rem", fontSize: "0.75rem" }} onClick={() => adminMoreApi.unbanIP(b.ip_address).then(loadEventsAndBans)}>
                          Unban
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="card" style={{ display: "grid", gap: "0.75rem" }}>
            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
              <input className="input mono" style={{ maxWidth: 160 }} placeholder="IP" value={evIP} onChange={(e) => setEvIP(e.target.value)} />
              <input className="input mono" style={{ maxWidth: 160 }} placeholder="Incident ID" value={evIncident} onChange={(e) => setEvIncident(e.target.value)} />
              <label style={{ fontSize: "0.8rem", display: "inline-flex", alignItems: "center", gap: "0.3rem" }}>
                <input type="checkbox" checked={evBlocked} onChange={(e) => setEvBlocked(e.target.checked)} /> Blocked only
              </label>
              <button className="btn btn-primary" onClick={loadEventsAndBans}>Search Events</button>
            </div>
            <div style={{ overflowX: "auto" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8rem" }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
                    <th style={{ padding: "0.45rem" }}>Time</th>
                    <th style={{ padding: "0.45rem" }}>IP</th>
                    <th style={{ padding: "0.45rem" }}>Request</th>
                    <th style={{ padding: "0.45rem" }}>Status</th>
                    <th style={{ padding: "0.45rem" }}>Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev) => (
                    <tr key={ev.id} style={{ borderBottom: "1px solid var(--border)" }}>
                      <td style={{ padding: "0.45rem", color: "var(--muted)" }}>{new Date(ev.created_at).toLocaleString()}</td>
                      <td className="mono" style={{ padding: "0.45rem" }}>{ev.ip_address}</td>
                      <td className="mono" style={{ padding: "0.45rem" }}>{ev.method} {ev.path}</td>
                      <td className="mono" style={{ padding: "0.45rem" }}>{ev.status_code}</td>
                      <td className="mono" style={{ padding: "0.45rem", color: ev.is_blocked ? "#fca5a5" : "var(--muted)" }}>{ev.reason || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === "domains" && (
        <div className="card" style={{ display: "grid", gap: "0.875rem", maxWidth: 680 }}>
          <form onSubmit={onAddDomain} style={{ display: "flex", gap: "0.5rem" }}>
            <input className="input mono" placeholder="evil-webhook.com" value={newDomain} onChange={(e) => setNewDomain(e.target.value)} required />
            <button className="btn btn-danger" type="submit">Block Domain</button>
          </form>
          {domains.map((d) => (
            <div key={d.domain} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "0.5rem 0", borderBottom: "1px solid var(--border)" }}>
              <div>
                <div className="mono" style={{ fontWeight: 600 }}>{d.domain}</div>
                <div style={{ fontSize: "0.75rem", color: "var(--muted)" }}>{d.reason} (by {d.blocked_by})</div>
              </div>
              <button className="btn btn-secondary" style={{ padding: "0.3rem 0.5rem" }} onClick={() => adminMoreApi.deleteBlockedDomain(d.domain).then(loadDomains)}>
                <Trash2 size={14} color="#ef4444" />
              </button>
            </div>
          ))}
        </div>
      )}

      {tab === "governance" && (
        <div className="grid-2">
          <div className="card" style={{ display: "grid", gap: "0.75rem", alignContent: "start" }}>
            <h3 style={{ margin: 0 }}>Emergency Rule Toggle</h3>
            <input className="input mono" placeholder="Rule UUID" value={govRuleId} onChange={(e) => setGovRuleId(e.target.value)} />
            <label style={{ fontSize: "0.8rem", display: "flex", alignItems: "center", gap: "0.4rem" }}>
              <input type="checkbox" checked={govRuleEnabled} onChange={(e) => setGovRuleEnabled(e.target.checked)} /> Enable rule (unchecked = disable)
            </label>
            <button
              className="btn btn-danger"
              disabled={!govRuleId.trim()}
              onClick={() =>
                setModal({
                  open: true,
                  title: `${govRuleEnabled ? "Enable" : "Disable"} rule ${govRuleId.trim()}`,
                  onConfirm: async (reason, ticketId) => {
                    await adminMoreApi.toggleRule(govRuleId.trim(), govRuleEnabled, reason, ticketId);
                    setInfo("Rule updated & scanner reloaded.");
                  },
                })
              }
            >
              Apply Rule State
            </button>
          </div>

          <div className="card" style={{ display: "grid", gap: "0.75rem", alignContent: "start" }}>
            <h3 style={{ margin: 0 }}>Revoke Verifier DNS</h3>
            <input className="input mono" placeholder="Verifier UUID" value={govVerifierId} onChange={(e) => setGovVerifierId(e.target.value)} />
            <button
              className="btn btn-danger"
              disabled={!govVerifierId.trim()}
              onClick={() =>
                setModal({
                  open: true,
                  title: `Revoke DNS verification for verifier ${govVerifierId.trim()}`,
                  onConfirm: async (reason, ticketId) => {
                    await adminMoreApi.revokeVerifierDNS(govVerifierId.trim(), reason, ticketId);
                    setInfo("Verifier DNS revoked and deactivated.");
                  },
                })
              }
            >
              Revoke DNS
            </button>
          </div>
        </div>
      )}

      <ReasonModal
        open={modal.open}
        title={modal.title}
        onClose={() => setModal((m) => ({ ...m, open: false }))}
        onConfirm={modal.onConfirm}
      />
    </div>
  );
}
