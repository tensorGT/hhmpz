import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  ShieldCheck,
  Radio,
  KeyRound,
  Globe,
  Bell,
  FileText,
  Settings,
  LogOut,
  AlertTriangle,
  Menu,
  X,
} from "lucide-react";
import { Announcement, api } from "../lib/api";
import { useAuth } from "../lib/auth";

const navItems = [
  { to: "/app/findings", label: "Live Findings", icon: Radio },
  { to: "/app/rules", label: "Key Rules", icon: KeyRound },
  { to: "/app/verifiers", label: "Verifiers", icon: Globe },
  { to: "/app/alerts", label: "Webhooks & Alerts", icon: Bell },
  { to: "/app/audit", label: "Audit Logs", icon: FileText },
  { to: "/app/settings", label: "Settings", icon: Settings },
];

export function DashboardLayout() {
  const { claims, org, logout } = useAuth();
  const [announcements, setAnnouncements] = useState<Announcement[]>([]);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    api
      .getAnnouncements()
      .then((res) => setAnnouncements(res.announcements ?? []))
      .catch(() => {});
  }, []);

  return (
    <div className="shell">
      <div className="mobile-topbar">
        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <ShieldCheck size={20} color="var(--accent)" />
          <span className="mono" style={{ fontWeight: 700 }}>
            HHMPZ
          </span>
        </div>
        <button className="btn btn-secondary" style={{ padding: "0.4rem 0.6rem" }} onClick={() => setMenuOpen((v) => !v)} aria-label="Toggle menu">
          {menuOpen ? <X size={18} /> : <Menu size={18} />}
        </button>
      </div>

      <div className={`sidebar-backdrop ${menuOpen ? "open" : ""}`} onClick={() => setMenuOpen(false)} />

      <aside className={`sidebar ${menuOpen ? "open" : ""}`}>
        <div style={{ display: "flex", alignItems: "center", gap: "0.625rem", padding: "0 0.5rem 1.25rem" }}>
          <ShieldCheck size={22} color="var(--accent)" />
          <div>
            <div className="mono" style={{ fontWeight: 700, fontSize: "1rem" }}>
              HHMPZ
            </div>
            <div style={{ fontSize: "0.75rem", color: "var(--muted)" }}>
              {org?.name ?? "Workspace"} • {org?.plan ?? "free"}
            </div>
          </div>
        </div>

        <nav style={{ display: "grid", gap: "0.25rem", flex: 1, alignContent: "start" }}>
          {navItems.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              onClick={() => setMenuOpen(false)}
              style={({ isActive }) => ({
                display: "flex",
                alignItems: "center",
                gap: "0.625rem",
                padding: "0.6rem 0.75rem",
                borderRadius: "0.5rem",
                fontSize: "0.875rem",
                fontWeight: isActive ? 600 : 500,
                background: isActive ? "var(--accent-soft)" : "transparent",
                color: isActive ? "var(--accent-text)" : "var(--muted)",
              })}
            >
              <Icon size={17} />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div
          style={{
            borderTop: "1px solid var(--border)",
            paddingTop: "1rem",
            marginTop: "1rem",
            display: "grid",
            gap: "0.5rem",
            fontSize: "0.75rem",
            color: "var(--muted)",
          }}
        >
          <div style={{ fontWeight: 600, color: "var(--text)" }}>Quotas</div>
          <div style={{ display: "flex", justifyContent: "space-between" }}>
            <span>Rules</span>
            <span className="mono">
              {org?.usage.rules ?? 0}/{org?.quotas.max_rules ?? 10}
            </span>
          </div>
          <div style={{ display: "flex", justifyContent: "space-between" }}>
            <span>Verifiers</span>
            <span className="mono">
              {org?.usage.verifiers ?? 0}/{org?.quotas.max_verifiers ?? 3}
            </span>
          </div>
          <div style={{ display: "flex", justifyContent: "space-between" }}>
            <span>Channels</span>
            <span className="mono">
              {org?.usage.channels ?? 0}/{org?.quotas.max_channels ?? 3}
            </span>
          </div>

          <div style={{ marginTop: "0.5rem", paddingTop: "0.75rem", borderTop: "1px solid var(--border)" }}>
            <div style={{ color: "var(--text)", fontWeight: 500, marginBottom: "0.25rem", overflow: "hidden", textOverflow: "ellipsis" }}>
              {claims?.email}
            </div>
            <div style={{ marginBottom: "0.625rem" }}>Role: {claims?.role}</div>
            <button className="btn btn-secondary" style={{ width: "100%" }} onClick={logout}>
              <LogOut size={15} /> Sign Out
            </button>
          </div>
        </div>
      </aside>

      <main className="shell-main">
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
          <div
            className="alert alert-warning"
            style={{ marginBottom: "1rem", display: "flex", alignItems: "center", gap: "0.5rem" }}
          >
            <AlertTriangle size={16} />
            <span>Support Read-Only Impersonation active — all mutations are disabled.</span>
          </div>
        )}

        <Outlet />
      </main>
    </div>
  );
}
