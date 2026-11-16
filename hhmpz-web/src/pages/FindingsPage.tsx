import { useEffect, useMemo, useState } from "react";
import { ExternalLink, Radio, Search } from "lucide-react";
import { ApiError, Finding, orgApi } from "../lib/api";

const STATUSES = ["all", "live", "pending", "revoked", "invalid", "error"] as const;

const statusColors: Record<Finding["status"], { bg: string; fg: string }> = {
  live: { bg: "rgba(239, 68, 68, 0.16)", fg: "#fca5a5" },
  pending: { bg: "rgba(245, 158, 11, 0.16)", fg: "#fcd34d" },
  revoked: { bg: "rgba(16, 185, 129, 0.16)", fg: "#6ee7b7" },
  invalid: { bg: "rgba(148, 163, 184, 0.16)", fg: "#cbd5e1" },
  error: { bg: "rgba(239, 68, 68, 0.12)", fg: "#fda4af" },
};

export function FindingsPage() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [statusFilter, setStatusFilter] = useState<(typeof STATUSES)[number]>("all");
  const [search, setSearch] = useState("");
  const [streamState, setStreamState] = useState<"connecting" | "live" | "reconnecting">("connecting");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    setError("");
    orgApi
      .listFindings(statusFilter === "all" ? undefined : statusFilter)
      .then((res) => setFindings(res.findings ?? []))
      .catch((err) => setError(err instanceof ApiError ? err.message : "Failed to load findings"))
      .finally(() => setLoading(false));
  }, [statusFilter]);

  useEffect(() => {
    let es: EventSource | null = null;
    let timer: number | undefined;
    let cancelled = false;

    async function connect() {
      if (cancelled) return;
      setStreamState("connecting");
      try {
        const { ticket } = await orgApi.issueStreamTicket();
        if (cancelled) return;
        const base = import.meta.env.VITE_API_URL ?? "";
        es = new EventSource(`${base}/api/v1/findings/stream?ticket=${encodeURIComponent(ticket)}`);
        es.onopen = () => setStreamState("live");
        es.addEventListener("finding", (evt) => {
          try {
            const payload = JSON.parse((evt as MessageEvent).data) as {
              finding_id: string;
              redacted_preview: string;
              repo_full_name: string;
              commit_sha: string;
              file_path: string;
              html_url: string;
              status: Finding["status"];
            };
            const liveItem: Finding = {
              id: payload.finding_id,
              redacted_preview: payload.redacted_preview,
              source: "github",
              repo_full_name: payload.repo_full_name,
              commit_sha: payload.commit_sha,
              file_path: payload.file_path,
              html_url: payload.html_url,
              status: payload.status ?? "live",
              created_at: new Date().toISOString(),
            };
            setFindings((prev) => [liveItem, ...prev.filter((f) => f.id !== liveItem.id)]);
          } catch {
            // ignore malformed frame
          }
        });
        es.onerror = () => {
          es?.close();
          if (!cancelled) {
            setStreamState("reconnecting");
            timer = window.setTimeout(connect, 4000);
          }
        };
      } catch {
        if (!cancelled) {
          setStreamState("reconnecting");
          timer = window.setTimeout(connect, 5000);
        }
      }
    }

    connect();
    return () => {
      cancelled = true;
      es?.close();
      if (timer) window.clearTimeout(timer);
    };
  }, []);

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return findings;
    return findings.filter(
      (f) =>
        f.repo_full_name.toLowerCase().includes(q) ||
        f.file_path.toLowerCase().includes(q) ||
        f.redacted_preview.toLowerCase().includes(q),
    );
  }, [findings, search]);

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1.25rem", flexWrap: "wrap", gap: "1rem" }}>
        <div>
          <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Live Findings</h1>
          <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.875rem" }}>
            Deduplicated secret detections with real-time SSE updates. Raw keys are never stored.
          </p>
        </div>
        <div
          className="mono"
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: "0.4rem",
            fontSize: "0.75rem",
            padding: "0.35rem 0.75rem",
            borderRadius: "999px",
            border: "1px solid var(--border)",
            background: "var(--surface)",
            color: streamState === "live" ? "#6ee7b7" : "#fcd34d",
          }}
        >
          <Radio size={13} />
          {streamState === "live" ? "SSE LIVE" : streamState === "connecting" ? "CONNECTING" : "RECONNECTING"}
        </div>
      </div>

      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "1rem", marginBottom: "1rem", flexWrap: "wrap" }}>
        <div style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap" }}>
          {STATUSES.map((st) => (
            <button
              key={st}
              className={`btn ${statusFilter === st ? "btn-primary" : "btn-secondary"}`}
              style={{ padding: "0.4rem 0.75rem", fontSize: "0.8rem", textTransform: "capitalize" }}
              onClick={() => setStatusFilter(st)}
            >
              {st}
            </button>
          ))}
        </div>

        <div style={{ position: "relative", minWidth: 260 }}>
          <Search size={15} style={{ position: "absolute", left: 10, top: "50%", transform: "translateY(-50%)", color: "var(--muted)" }} />
          <input
            className="input"
            style={{ paddingLeft: "2rem" }}
            placeholder="Filter repo, file, or preview..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>

      {error && (
        <div className="alert alert-error" style={{ marginBottom: "1rem" }}>
          {error}
        </div>
      )}

      <div className="card" style={{ padding: 0, overflowX: "auto" }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.875rem" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
              <th style={{ padding: "0.875rem 1rem" }}>Redacted Key</th>
              <th style={{ padding: "0.875rem 1rem" }}>Status</th>
              <th style={{ padding: "0.875rem 1rem" }}>Repository</th>
              <th style={{ padding: "0.875rem 1rem" }}>File</th>
              <th style={{ padding: "0.875rem 1rem" }}>Detected</th>
              <th style={{ padding: "0.875rem 1rem" }}>Source</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={6} style={{ padding: "2rem", textAlign: "center", color: "var(--muted)" }}>
                  Loading findings...
                </td>
              </tr>
            ) : visible.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ padding: "2rem", textAlign: "center", color: "var(--muted)" }}>
                  No findings match your filters yet.
                </td>
              </tr>
            ) : (
              visible.map((f) => {
                const badge = statusColors[f.status] ?? statusColors.invalid;
                return (
                  <tr key={f.id} style={{ borderBottom: "1px solid var(--border)" }}>
                    <td className="mono" style={{ padding: "0.875rem 1rem", fontWeight: 600 }}>
                      {f.redacted_preview}
                    </td>
                    <td style={{ padding: "0.875rem 1rem" }}>
                      <span
                        className="mono"
                        style={{
                          fontSize: "0.75rem",
                          padding: "0.2rem 0.5rem",
                          borderRadius: "999px",
                          background: badge.bg,
                          color: badge.fg,
                          textTransform: "uppercase",
                        }}
                      >
                        {f.status}
                      </span>
                    </td>
                    <td className="mono" style={{ padding: "0.875rem 1rem" }}>
                      {f.repo_full_name}
                    </td>
                    <td className="mono" style={{ padding: "0.875rem 1rem", color: "var(--muted)" }}>
                      {f.file_path}
                    </td>
                    <td style={{ padding: "0.875rem 1rem", color: "var(--muted)" }}>
                      {new Date(f.created_at).toLocaleString()}
                    </td>
                    <td style={{ padding: "0.875rem 1rem" }}>
                      {f.html_url ? (
                        <a
                          href={f.html_url}
                          target="_blank"
                          rel="noopener noreferrer"
                          style={{ color: "#60a5fa", display: "inline-flex", alignItems: "center", gap: "0.25rem" }}
                        >
                          Commit <ExternalLink size={13} />
                        </a>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
