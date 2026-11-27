import React, { useEffect, useState } from "react";
import { Trash2 } from "lucide-react";
import { adminMoreApi, Announcement, ApiError, FeatureFlag } from "../lib/adminApi";
import { useAdminAuth } from "../lib/adminAuth";

export function PlatformPage() {
  const { claims } = useAdminAuth();
  const isSuper = claims?.role === "super_admin";

  const [flags, setFlags] = useState<FeatureFlag[]>([]);
  const [announcements, setAnnouncements] = useState<Announcement[]>([]);
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");

  // Flag form
  const [flagKey, setFlagKey] = useState("");
  const [flagDesc, setFlagDesc] = useState("");
  const [flagGlobal, setFlagGlobal] = useState(false);
  const [flagOverrides, setFlagOverrides] = useState("{}");

  // Announcement form
  const [annLevel, setAnnLevel] = useState<"info" | "warning" | "critical">("info");
  const [annMessage, setAnnMessage] = useState("");
  const [annEndsAt, setAnnEndsAt] = useState("");

  async function load() {
    setError("");
    try {
      const [fRes, aRes] = await Promise.all([adminMoreApi.listFeatureFlags(), adminMoreApi.listAnnouncements()]);
      setFlags(fRes.feature_flags ?? []);
      setAnnouncements(aRes.announcements ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load platform config");
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function handleSaveFlag(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setInfo("");
    let parsedOverrides: Record<string, boolean> = {};
    try {
      parsedOverrides = JSON.parse(flagOverrides || "{}");
    } catch {
      setError("Org overrides must be valid JSON (e.g. {\"org-uuid\": true}).");
      return;
    }
    try {
      await adminMoreApi.upsertFeatureFlag(flagKey.trim(), flagDesc.trim(), flagGlobal, parsedOverrides);
      setFlagKey("");
      setFlagDesc("");
      setFlagOverrides("{}");
      setInfo("Feature flag saved.");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to save feature flag");
    }
  }

  async function handleCreateAnnouncement(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setInfo("");
    try {
      await adminMoreApi.createAnnouncement(
        annLevel,
        annMessage.trim(),
        annEndsAt ? new Date(annEndsAt).toISOString() : undefined,
      );
      setAnnMessage("");
      setAnnEndsAt("");
      setInfo("Announcement published.");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to publish announcement");
    }
  }

  return (
    <div style={{ display: "grid", gap: "1.25rem" }}>
      <div>
        <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Platform Config</h1>
        <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.85rem" }}>
          Manage global/per-org feature flags and system-wide dashboard announcement banners.
        </p>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {info && <div className="alert alert-info">{info}</div>}

      <div className="grid-2">
        <form className="card" onSubmit={handleSaveFlag} style={{ display: "grid", gap: "0.75rem", alignContent: "start" }}>
          <h3 style={{ margin: 0 }}>Upsert Feature Flag {isSuper ? "" : "(super_admin only)"}</h3>
          <input className="input mono" placeholder="gist_scanning" value={flagKey} onChange={(e) => setFlagKey(e.target.value)} disabled={!isSuper} required />
          <input className="input" placeholder="Description" value={flagDesc} onChange={(e) => setFlagDesc(e.target.value)} disabled={!isSuper} />
          <label style={{ fontSize: "0.8rem", display: "flex", alignItems: "center", gap: "0.4rem" }}>
            <input type="checkbox" checked={flagGlobal} onChange={(e) => setFlagGlobal(e.target.checked)} disabled={!isSuper} /> Enabled globally
          </label>
          <textarea className="input mono" rows={3} value={flagOverrides} onChange={(e) => setFlagOverrides(e.target.value)} disabled={!isSuper} placeholder='{"org-uuid": true}' />
          <button className="btn btn-primary" type="submit" disabled={!isSuper}>Save Flag</button>
        </form>

        <form className="card" onSubmit={handleCreateAnnouncement} style={{ display: "grid", gap: "0.75rem", alignContent: "start" }}>
          <h3 style={{ margin: 0 }}>Publish Announcement {isSuper ? "" : "(super_admin only)"}</h3>
          <select className="input" value={annLevel} onChange={(e) => setAnnLevel(e.target.value as "info" | "warning" | "critical")} disabled={!isSuper}>
            <option value="info">info</option>
            <option value="warning">warning</option>
            <option value="critical">critical</option>
          </select>
          <textarea className="input" rows={3} maxLength={500} placeholder="Scheduled maintenance notice..." value={annMessage} onChange={(e) => setAnnMessage(e.target.value)} disabled={!isSuper} required />
          <input className="input" type="datetime-local" value={annEndsAt} onChange={(e) => setAnnEndsAt(e.target.value)} disabled={!isSuper} />
          <button className="btn btn-primary" type="submit" disabled={!isSuper}>Publish Banner</button>
        </form>
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 0.75rem" }}>Feature Flags ({flags.length})</h3>
        {flags.map((f) => (
          <div key={f.key} style={{ display: "flex", justifyContent: "space-between", padding: "0.5rem 0", borderBottom: "1px solid var(--border)", fontSize: "0.85rem" }}>
            <div>
              <span className="mono" style={{ fontWeight: 600 }}>{f.key}</span>{" "}
              <span style={{ color: "var(--muted)" }}>— {f.description || "no description"}</span>
            </div>
            <div className="mono" style={{ color: f.enabled_globally ? "#6ee7b7" : "var(--muted)" }}>
              global={String(f.enabled_globally)} • overrides={Object.keys(f.org_overrides ?? {}).length}
            </div>
          </div>
        ))}
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 0.75rem" }}>Announcements ({announcements.length})</h3>
        {announcements.map((a) => (
          <div key={a.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "0.5rem 0", borderBottom: "1px solid var(--border)", fontSize: "0.85rem" }}>
            <div>
              <span className="mono" style={{ fontWeight: 700 }}>[{a.level.toUpperCase()}]</span> {a.message}
            </div>
            {isSuper && (
              <button className="btn btn-secondary" style={{ padding: "0.25rem 0.5rem" }} onClick={() => adminMoreApi.deleteAnnouncement(a.id).then(load)}>
                <Trash2 size={14} color="#ef4444" />
              </button>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
