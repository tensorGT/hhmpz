import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  Building2,
  Headphones,
  Radio,
  ShieldAlert,
  Sliders,
  Users,
  LogOut,
  Menu,
  X,
} from "lucide-react";
import { AdminRole } from "../lib/adminApi";
import { useAdminAuth } from "../lib/adminAuth";

interface NavItem {
  to: string;
  label: string;
  icon: typeof Activity;
  roles: AdminRole[];
}

const navItems: NavItem[] = [
  { to: "/", label: "Overview & Pipeline", icon: Activity, roles: ["super_admin", "security_ops", "support_agent"] },
  { to: "/poller", label: "GitHub Poller", icon: Radio, roles: ["super_admin", "security_ops", "support_agent"] },
  { to: "/orgs", label: "Organizations", icon: Building2, roles: ["super_admin", "security_ops", "support_agent"] },
  { to: "/support", label: "Customer Support", icon: Headphones, roles: ["super_admin", "support_agent"] },
  { to: "/security", label: "Security Ops", icon: ShieldAlert, roles: ["super_admin", "security_ops"] },
  { to: "/platform", label: "Platform Config", icon: Sliders, roles: ["super_admin", "security_ops", "support_agent"] },
  { to: "/team", label: "Admin Team & Audit", icon: Users, roles: ["super_admin", "security_ops"] },
];

export function AdminLayout() {
  const { claims, logout } = useAdminAuth();
  const [menuOpen, setMenuOpen] = useState(false);

  return (
    <div className="shell">
      <div className="mobile-topbar">
        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <ShieldAlert size={20} color="var(--accent)" />
          <span className="mono" style={{ fontWeight: 700 }}>
            HHMPZ ADMIN
          </span>
        </div>
        <button className="btn btn-secondary" style={{ padding: "0.4rem 0.6rem" }} onClick={() => setMenuOpen((v) => !v)} aria-label="Toggle menu">
          {menuOpen ? <X size={18} /> : <Menu size={18} />}
        </button>
      </div>

      <div className={`sidebar-backdrop ${menuOpen ? "open" : ""}`} onClick={() => setMenuOpen(false)} />

      <aside className={`sidebar ${menuOpen ? "open" : ""}`}>
        <div style={{ display: "flex", alignItems: "center", gap: "0.625rem", padding: "0 0.5rem 1.25rem" }}>
          <ShieldAlert size={22} color="var(--accent)" />
          <div>
            <div className="mono" style={{ fontWeight: 700 }}>
              HHMPZ ADMIN
            </div>
            <div className="mono" style={{ fontSize: "0.7rem", color: "var(--accent-text)" }}>
              {claims?.role}
            </div>
          </div>
        </div>

        <nav style={{ display: "grid", gap: "0.25rem", flex: 1, alignContent: "start" }}>
          {navItems
            .filter((item) => claims && item.roles.includes(claims.role))
            .map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                end={to === "/"}
                onClick={() => setMenuOpen(false)}
                style={({ isActive }) => ({
                  display: "flex",
                  alignItems: "center",
                  gap: "0.625rem",
                  padding: "0.6rem 0.75rem",
                  borderRadius: "0.5rem",
                  fontSize: "0.85rem",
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

        <div style={{ borderTop: "1px solid var(--border)", paddingTop: "0.875rem", fontSize: "0.75rem" }}>
          <div style={{ color: "var(--text)", fontWeight: 500, marginBottom: "0.5rem", overflow: "hidden", textOverflow: "ellipsis" }}>
            {claims?.email}
          </div>
          <button className="btn btn-secondary" style={{ width: "100%" }} onClick={logout}>
            <LogOut size={14} /> Sign Out
          </button>
        </div>
      </aside>

      <main className="shell-main">
        <Outlet />
      </main>
    </div>
  );
}
