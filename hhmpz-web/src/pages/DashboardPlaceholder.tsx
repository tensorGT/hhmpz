import { useEffect, useState } from "react";
import { ShieldCheck, LogOut, AlertTriangle } from "lucide-react";
import { Announcement, api } from "../lib/api";
import { useAuth } from "../lib/auth";

export function DashboardPlaceholder() {
  const { claims, org, logout } = useAuth();
  const [announcements, setAnnouncements] = useState<Announcement[]>([]);

  useEffect(() => {
    api
      .getAnnouncements()
      .then((res) => setAnnouncements(res.announcements ?? []))
      .catch(() => {});
  }, []);

  return (
    <div style={{ minHeight: "100vh", padding: "2rem", maxWidth: 1080, margin: "0 auto" }}>
      {announcements.map((a) => (
        <div
          key={a.id}
          className={`alert ${a.level === "critical" ? "alert-error" : a.level === "warning" ? "alert-warning" : "alert-info"}`}
          style={{ marginBottom: "1rem" }}
        >
          <strong>[{a.level.toUpperCase()}]</strong> {a.message}
        </div>
      ))}

      {claims?.read_only && (
        <div className="alert alert-warning" style={{ marginBottom: "1rem", display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <AlertTriangle size={16} />
          <span>Support Read-Only Impersonation active — all mutations are disabled.</span>
        </div>
      )}

      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "2rem" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "0.625rem" }}>
          <ShieldCheck size={24} color="#3b82f6" />
          <div>
            <div className="mono" style={{ fontWeight: 700 }}>
              HHMPZ — {org?.name}
            </div>
            <div style={{ fontSize: "0.8rem", color: "var(--muted)" }}>
              {claims?.email} ({claims?.role}) • Plan: {org?.plan}
            </div>
          </div>
        </div>
        <button className="btn btn-secondary" onClick={logout}>
          <LogOut size={16} /> Sign Out
        </button>
      </div>

      <div className="card">
        <h3 style={{ marginTop: 0 }}>Workspace Quotas</h3>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: "1rem" }}>
          <div>
            <div style={{ color: "var(--muted)", fontSize: "0.8rem" }}>Key Rules</div>
            <div className="mono" style={{ fontSize: "1.25rem", fontWeight: 700 }}>
              {org?.usage.rules ?? 0} / {org?.quotas.max_rules ?? 10}
            </div>
          </div>
          <div>
            <div style={{ color: "var(--muted)", fontSize: "0.8rem" }}>Verifiers</div>
            <div className="mono" style={{ fontSize: "1.25rem", fontWeight: 700 }}>
              {org?.usage.verifiers ?? 0} / {org?.quotas.max_verifiers ?? 3}
            </div>
          </div>
          <div>
            <div style={{ color: "var(--muted)", fontSize: "0.8rem" }}>Alert Channels</div>
            <div className="mono" style={{ fontSize: "1.25rem", fontWeight: 700 }}>
              {org?.usage.channels ?? 0} / {org?.quotas.max_channels ?? 3}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
