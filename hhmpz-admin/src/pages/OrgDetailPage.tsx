import React, { useEffect, useState } from "react";
import { useParams, Link } from "react-router-dom";
import { ArrowLeft, RefreshCw } from "lucide-react";
import { adminApi, ApiError, OrgActivity, OrgDetail } from "../lib/adminApi";
import { useAdminAuth } from "../lib/adminAuth";
import { ReasonModal } from "../components/ReasonModal";

export function OrgDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { claims } = useAdminAuth();
  const canEditStatus = claims?.role === "super_admin" || claims?.role === "security_ops";
  const isSuper = claims?.role === "super_admin";

  const [org, setOrg] = useState<OrgDetail | null>(null);
  const [activity, setActivity] = useState<OrgActivity | null>(null);
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");

  // Quota form state
  const [plan, setPlan] = useState("free");
  const [maxRules, setMaxRules] = useState("10");
  const [maxVerifiers, setMaxVerifiers] = useState("3");
  const [maxChannels, setMaxChannels] = useState("3");

  // Activity filters
  const [actUser, setActUser] = useState("");
  const [actAction, setActAction] = useState("");
  const [actFrom, setActFrom] = useState("");
  const [actTo, setActTo] = useState("");

  // Reason modal state
  const [modal, setModal] = useState<{
    open: boolean;
    title: string;
    onConfirm: (reason: string, ticketId: string) => Promise<void>;
  }>({ open: false, title: "", onConfirm: async () => {} });

  async function load() {
    if (!id) return;
    setError("");
    try {
      const [d, a] = await Promise.all([
        adminApi.getOrg(id),
        adminApi.orgActivity(id, {
          user_id: actUser.trim() || undefined,
          action: actAction.trim() || undefined,
          from: actFrom ? new Date(actFrom).toISOString() : undefined,
          to: actTo ? new Date(actTo).toISOString() : undefined,
        }),
      ]);
      setOrg(d);
      setPlan(d.plan);
      setMaxRules(String(d.quotas?.max_rules ?? 10));
      setMaxVerifiers(String(d.quotas?.max_verifiers ?? 3));
      setMaxChannels(String(d.quotas?.max_channels ?? 3));
      setActivity(a);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load org");
    }
  }

  useEffect(() => {
    load();
  }, [id]);

  function openStatusModal(nextStatus: string) {
    if (!id) return;
    setModal({
      open: true,
      title: `Set organization status to "${nextStatus}"`,
      onConfirm: async (reason, ticketId) => {
        await adminApi.updateOrgStatus(id, nextStatus, reason, ticketId);
        setInfo(`Organization status updated to ${nextStatus}.`);
        await load();
      },
    });
  }

  function onQuotasSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!id) return;
    const quotas = {
      max_rules: Number(maxRules) || 10,
      max_verifiers: Number(maxVerifiers) || 3,
      max_channels: Number(maxChannels) || 3,
    };
    setModal({
      open: true,
      title: "Update organization plan & quotas",
      onConfirm: async (reason, ticketId) => {
        await adminApi.updateOrgQuotas(id, plan, quotas, reason, ticketId);
        setInfo("Plan & quotas updated.");
        await load();
      },
    });
  }

  async function handleRetryOutbox(outboxId: string) {
    try {
      await adminApi.retryOutbox(outboxId);
      setInfo(`Outbox item ${outboxId} requeued.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to retry outbox");
    }
  }

  async function handleRequeueFindings() {
    if (!id) return;
    try {
      const res = await adminApi.requeueErrorFindings(id);
      setInfo(`Requeued ${res.requeued} error finding(s) to pending.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to requeue findings");
    }
  }

  return (
    <div style={{ display: "grid", gap: "1.25rem" }}>
      <Link to="/orgs" style={{ display: "inline-flex", alignItems: "center", gap: "0.4rem", color: "#a5b4fc", fontSize: "0.85rem" }}>
        <ArrowLeft size={14} /> Back to Organizations
      </Link>

      {error && <div className="alert alert-error">{error}</div>}
      {info && <div className="alert alert-info">{info}</div>}

      {org && (
        <>
          <div className="card" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "1rem" }}>
            <div>
              <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.4rem" }}>{org.name}</h1>
              <div className="mono" style={{ fontSize: "0.8rem", color: "var(--muted)" }}>
                {org.id} • Status: <strong style={{ color: org.status === "active" ? "#6ee7b7" : "#fca5a5" }}>{org.status}</strong> • Plan: {org.plan}
              </div>
              {org.suspended_reason && (
                <div style={{ fontSize: "0.8rem", color: "#fca5a5", marginTop: "0.25rem" }}>
                  Reason: {org.suspended_reason}
                </div>
              )}
            </div>
            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
              {canEditStatus && org.status !== "suspended" && (
                <button className="btn btn-danger" onClick={() => openStatusModal("suspended")}>
                  Suspend Org
                </button>
              )}
              {canEditStatus && org.status !== "active" && (
                <button className="btn btn-primary" onClick={() => openStatusModal("active")}>
                  Activate Org
                </button>
              )}
              <button className="btn btn-secondary" onClick={handleRequeueFindings}>
                <RefreshCw size={14} /> Requeue Error Findings
              </button>
            </div>
          </div>

          <div className="grid-2">
            <div className="card table-wrap">
              <h3 style={{ margin: "0 0 0.75rem" }}>Members ({org.members.length})</h3>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8rem" }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
                    <th style={{ padding: "0.4rem" }}>Email</th>
                    <th style={{ padding: "0.4rem" }}>Role</th>
                    <th style={{ padding: "0.4rem" }}>Reset Flag</th>
                  </tr>
                </thead>
                <tbody>
                  {org.members.map((m) => (
                    <tr key={m.id} style={{ borderBottom: "1px solid var(--border)" }}>
                      <td style={{ padding: "0.4rem" }}>
                        <div>{m.email}</div>
                        <div className="mono" style={{ fontSize: "0.7rem", color: "var(--muted)" }}>{m.id}</div>
                      </td>
                      <td className="mono" style={{ padding: "0.4rem" }}>{m.role}</td>
                      <td className="mono" style={{ padding: "0.4rem" }}>{m.must_reset_password ? "YES" : "no"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <form className="card" onSubmit={onQuotasSubmit} style={{ display: "grid", gap: "0.75rem", alignContent: "start" }}>
              <h3 style={{ margin: 0 }}>Plan &amp; Quotas {isSuper ? "" : "(super_admin only)"}</h3>
              <div className="grid-2" style={{ gap: "0.75rem" }}>
                <div>
                  <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)" }}>Plan</label>
                  <select className="input" value={plan} onChange={(e) => setPlan(e.target.value)} disabled={!isSuper}>
                    <option value="free">free</option>
                    <option value="pro">pro</option>
                    <option value="enterprise">enterprise</option>
                  </select>
                </div>
                <div>
                  <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)" }}>Max Rules</label>
                  <input className="input mono" type="number" min={1} max={10000} value={maxRules} onChange={(e) => setMaxRules(e.target.value)} disabled={!isSuper} />
                </div>
                <div>
                  <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)" }}>Max Verifiers</label>
                  <input className="input mono" type="number" min={1} max={500} value={maxVerifiers} onChange={(e) => setMaxVerifiers(e.target.value)} disabled={!isSuper} />
                </div>
                <div>
                  <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)" }}>Max Channels</label>
                  <input className="input mono" type="number" min={1} max={100} value={maxChannels} onChange={(e) => setMaxChannels(e.target.value)} disabled={!isSuper} />
                </div>
              </div>
              <button className="btn btn-primary" type="submit" disabled={!isSuper}>
                Save Quotas
              </button>
            </form>
          </div>

          {!!activity?.failed_outbox.length && (
            <div className="card">
              <h3 style={{ margin: "0 0 0.75rem" }}>Failed Outbox Deliveries</h3>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8rem" }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
                    <th style={{ padding: "0.5rem" }}>Finding ID</th>
                    <th style={{ padding: "0.5rem" }}>Attempts</th>
                    <th style={{ padding: "0.5rem" }}>Last Error</th>
                    <th style={{ padding: "0.5rem" }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {activity.failed_outbox.map((ob) => (
                    <tr key={ob.id} style={{ borderBottom: "1px solid var(--border)" }}>
                      <td className="mono" style={{ padding: "0.5rem" }}>{ob.finding_id}</td>
                      <td className="mono" style={{ padding: "0.5rem" }}>{ob.attempts}</td>
                      <td className="mono" style={{ padding: "0.5rem", color: "#fca5a5" }}>{ob.last_error}</td>
                      <td style={{ padding: "0.5rem" }}>
                        <button className="btn btn-secondary" style={{ padding: "0.25rem 0.6rem", fontSize: "0.75rem" }} onClick={() => handleRetryOutbox(ob.id)}>
                          Retry
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="card" style={{ display: "grid", gap: "0.75rem" }}>
            <h3 style={{ margin: 0 }}>Org Audit Trail (Forensics)</h3>
            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "end" }}>
              <input className="input mono" style={{ maxWidth: 200 }} placeholder="User UUID" value={actUser} onChange={(e) => setActUser(e.target.value)} />
              <input className="input mono" style={{ maxWidth: 160 }} placeholder="Action" value={actAction} onChange={(e) => setActAction(e.target.value)} />
              <input className="input" style={{ maxWidth: 200 }} type="datetime-local" value={actFrom} onChange={(e) => setActFrom(e.target.value)} />
              <input className="input" style={{ maxWidth: 200 }} type="datetime-local" value={actTo} onChange={(e) => setActTo(e.target.value)} />
              <button className="btn btn-secondary" type="button" onClick={load}>
                Filter Activity
              </button>
            </div>
            <div style={{ overflowX: "auto" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.8rem" }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
                    <th style={{ padding: "0.5rem" }}>Time</th>
                    <th style={{ padding: "0.5rem" }}>Action</th>
                    <th style={{ padding: "0.5rem" }}>User</th>
                    <th style={{ padding: "0.5rem" }}>IP / Request ID</th>
                    <th style={{ padding: "0.5rem" }}>Metadata</th>
                  </tr>
                </thead>
                <tbody>
                  {(activity?.audit_logs ?? []).map((l) => (
                    <tr key={l.id} style={{ borderBottom: "1px solid var(--border)" }}>
                      <td style={{ padding: "0.5rem", whiteSpace: "nowrap", color: "var(--muted)" }}>
                        {new Date(l.created_at).toLocaleString()}
                      </td>
                      <td className="mono" style={{ padding: "0.5rem", fontWeight: 600 }}>{l.action}</td>
                      <td className="mono" style={{ padding: "0.5rem", color: "var(--muted)" }}>{l.user_id ?? "system"}</td>
                      <td className="mono" style={{ padding: "0.5rem", color: "var(--muted)" }}>
                        {l.ip_address || "—"} {l.request_id ? `(${l.request_id})` : ""}
                      </td>
                      <td className="mono" style={{ padding: "0.5rem", color: "var(--muted)" }}>
                        {JSON.stringify(l.metadata ?? {})}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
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
