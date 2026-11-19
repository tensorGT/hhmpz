import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";

export function SettingsPage() {
  const navigate = useNavigate();
  const { claims, org, logout } = useAuth();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  async function handlePasswordUpdate(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    if (newPassword.length < 8) {
      setError("New password must be at least 8 characters.");
      return;
    }
    if (newPassword !== confirm) {
      setError("New passwords do not match.");
      return;
    }
    setSaving(true);
    try {
      await api.changePassword(currentPassword, newPassword);
      logout();
      navigate("/login", { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update password");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div style={{ display: "grid", gap: "1.25rem", maxWidth: 720 }}>
      <div>
        <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Workspace Settings</h1>
        <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.875rem" }}>
          Organization profile, quotas, and account security.
        </p>
      </div>

      <div className="card" style={{ display: "grid", gap: "0.75rem" }}>
        <h3 style={{ margin: 0 }}>Organization &amp; Account</h3>
        <div className="grid-2" style={{ gap: "0.75rem", fontSize: "0.875rem" }}>
          <div>
            <div style={{ color: "var(--muted)", fontSize: "0.75rem" }}>Organization</div>
            <div style={{ fontWeight: 600 }}>{org?.name}</div>
          </div>
          <div>
            <div style={{ color: "var(--muted)", fontSize: "0.75rem" }}>Plan / Status</div>
            <div className="mono">
              {org?.plan} / {org?.status}
            </div>
          </div>
          <div>
            <div style={{ color: "var(--muted)", fontSize: "0.75rem" }}>Email</div>
            <div className="mono">{claims?.email}</div>
          </div>
          <div>
            <div style={{ color: "var(--muted)", fontSize: "0.75rem" }}>Role</div>
            <div className="mono">{claims?.role}</div>
          </div>
        </div>
      </div>

      <form className="card" onSubmit={handlePasswordUpdate} style={{ display: "grid", gap: "0.875rem" }}>
        <h3 style={{ margin: 0 }}>Change Password</h3>
        {error && <div className="alert alert-error">{error}</div>}
        <div>
          <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
            Current Password
          </label>
          <input className="input" type="password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} required />
        </div>
        <div>
          <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
            New Password (min 8 chars)
          </label>
          <input className="input" type="password" minLength={8} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required />
        </div>
        <div>
          <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
            Confirm New Password
          </label>
          <input className="input" type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required />
        </div>
        <div>
          <button className="btn btn-primary" type="submit" disabled={claims?.read_only || saving}>
            {saving ? "Updating..." : "Update Password"}
          </button>
        </div>
      </form>
    </div>
  );
}
