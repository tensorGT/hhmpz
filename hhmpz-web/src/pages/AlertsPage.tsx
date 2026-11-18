import React, { useEffect, useState } from "react";
import { Bell, Plus, Trash2 } from "lucide-react";
import { AlertChannel, ApiError, phase4Api } from "../lib/api";
import { useAuth } from "../lib/auth";

export function AlertsPage() {
  const { claims, org, refreshOrg } = useAuth();
  const canWrite = !claims?.read_only && (claims?.role === "owner" || claims?.role === "admin");
  const atQuota = (org?.usage.channels ?? 0) >= (org?.quotas.max_channels ?? 3);

  const [channels, setChannels] = useState<AlertChannel[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [channelType, setChannelType] = useState<"webhook" | "slack">("slack");
  const [target, setTarget] = useState("");
  const [secret, setSecret] = useState("");
  const [creating, setCreating] = useState(false);

  async function load() {
    setLoading(true);
    try {
      const res = await phase4Api.listAlertChannels();
      setChannels(res.channels ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load alert channels");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      new URL(target.trim());
    } catch {
      setError("Target must be a valid https:// URL.");
      return;
    }
    setCreating(true);
    try {
      const ch = await phase4Api.createAlertChannel(channelType, target.trim(), channelType === "webhook" ? secret : undefined);
      setChannels((prev) => [ch, ...prev]);
      setTarget("");
      setSecret("");
      await refreshOrg();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create alert channel");
    } finally {
      setCreating(false);
    }
  }

  async function handleDelete(id: string) {
    try {
      await phase4Api.deleteAlertChannel(id);
      setChannels((prev) => prev.filter((c) => c.id !== id));
      await refreshOrg();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to delete alert channel");
    }
  }

  return (
    <div>
      <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Webhooks &amp; Alert Channels</h1>
      <p style={{ margin: "0 0 1.5rem", color: "var(--muted)", fontSize: "0.875rem" }}>
        Register your webhook or Slack endpoint to receive instant POST notifications whenever a new key leak is detected.
      </p>

      {error && (
        <div className="alert alert-error" style={{ marginBottom: "1rem" }}>
          {error}
        </div>
      )}

      <form className="card" onSubmit={handleCreate} style={{ display: "grid", gap: "0.875rem", marginBottom: "1.5rem", maxWidth: 680 }}>
        <h3 style={{ margin: 0, display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <Plus size={18} /> Add Alert Channel
        </h3>
        <div className="grid-1-2">
          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              Channel Type
            </label>
            <select className="input" value={channelType} onChange={(e) => setChannelType(e.target.value as "webhook" | "slack")}>
              <option value="slack">Slack Incoming Webhook</option>
              <option value="webhook">Signed JSON Webhook</option>
            </select>
          </div>
          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              Target URL
            </label>
            <input
              className="input mono"
              maxLength={512}
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={channelType === "slack" ? "https://hooks.slack.com/services/..." : "https://alerts.acme.com/hhmpz"}
              required
            />
          </div>
        </div>

        {channelType === "webhook" && (
          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              HMAC-SHA256 Signing Secret (write-only, sent as X-KeyWatch-Signature)
            </label>
            <input className="input mono" type="password" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="Optional signing secret" />
          </div>
        )}

        <div>
          <button className="btn btn-primary" type="submit" disabled={!canWrite || atQuota || creating}>
            {atQuota ? "Channel Quota Reached" : creating ? "Adding..." : "Add Channel"}
          </button>
        </div>
      </form>

      <div className="card" style={{ padding: 0, overflowX: "auto" }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.875rem" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
              <th style={{ padding: "0.875rem 1rem" }}>Type</th>
              <th style={{ padding: "0.875rem 1rem" }}>Target</th>
              <th style={{ padding: "0.875rem 1rem" }}>Created</th>
              <th style={{ padding: "0.875rem 1rem" }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={4} style={{ padding: "2rem", textAlign: "center", color: "var(--muted)" }}>
                  Loading alert channels...
                </td>
              </tr>
            ) : channels.length === 0 ? (
              <tr>
                <td colSpan={4} style={{ padding: "2rem", textAlign: "center", color: "var(--muted)" }}>
                  No alert channels configured yet.
                </td>
              </tr>
            ) : (
              channels.map((ch) => (
                <tr key={ch.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td style={{ padding: "0.875rem 1rem", fontWeight: 600 }}>
                    <span style={{ display: "inline-flex", alignItems: "center", gap: "0.4rem", textTransform: "uppercase", fontSize: "0.75rem" }}>
                      <Bell size={14} color="#3b82f6" /> {ch.channel_type}
                    </span>
                  </td>
                  <td className="mono" style={{ padding: "0.875rem 1rem" }}>
                    {ch.target}
                  </td>
                  <td style={{ padding: "0.875rem 1rem", color: "var(--muted)" }}>
                    {new Date(ch.created_at).toLocaleString()}
                  </td>
                  <td style={{ padding: "0.875rem 1rem" }}>
                    <button className="btn btn-secondary" style={{ padding: "0.3rem 0.5rem" }} disabled={!canWrite} onClick={() => handleDelete(ch.id)}>
                      <Trash2 size={14} color="#ef4444" />
                    </button>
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
