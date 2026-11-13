import { Link } from "react-router-dom";
import { ShieldCheck, Radio, Lock, Bell, ArrowRight, Terminal } from "lucide-react";

export function LandingPage() {
  return (
    <div style={{ minHeight: "100vh", display: "flex", flexDirection: "column" }}>
      <header
        style={{
          borderBottom: "1px solid var(--border)",
          padding: "1rem 2rem",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          maxWidth: 1120,
          width: "100%",
          margin: "0 auto",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "0.625rem", fontWeight: 700, fontSize: "1.125rem" }}>
          <ShieldCheck size={22} color="#3b82f6" />
          <span className="mono">HHMPZ</span>
        </div>
        <nav style={{ display: "flex", alignItems: "center", gap: "1rem" }}>
          <Link to="/login" className="btn btn-secondary">
            Sign In
          </Link>
          <Link to="/register" className="btn btn-primary">
            Create Org
          </Link>
        </nav>
      </header>

      <main style={{ flex: 1, maxWidth: 1120, width: "100%", margin: "0 auto", padding: "4rem 2rem" }}>
        <div style={{ maxWidth: 720 }}>
          <div
            className="mono"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "0.5rem",
              fontSize: "0.75rem",
              color: "#93c5fd",
              background: "rgba(59, 130, 246, 0.12)",
              border: "1px solid rgba(59, 130, 246, 0.3)",
              padding: "0.3rem 0.75rem",
              borderRadius: "999px",
              marginBottom: "1.25rem",
            }}
          >
            <Radio size={14} /> REAL-TIME GITHUB &amp; GIST SECRET MONITORING
          </div>
          <h1 style={{ fontSize: "2.75rem", lineHeight: 1.15, margin: "0 0 1.25rem", fontWeight: 800 }}>
            Catch leaked API keys before attackers do. Never store a raw secret.
          </h1>
          <p style={{ fontSize: "1.125rem", lineHeight: 1.6, color: "var(--muted)", margin: "0 0 2rem" }}>
            HHMPZ scans public GitHub commits and Gists using RE2 patterns and Shannon entropy, verifies liveness
            against your DNS-verified endpoints, and dispatches signed alerts in seconds.
          </p>
          <div style={{ display: "flex", gap: "1rem", flexWrap: "wrap" }}>
            <Link to="/register" className="btn btn-primary">
              Start Monitoring <ArrowRight size={16} />
            </Link>
            <Link to="/login" className="btn btn-secondary">
              Open Org Dashboard
            </Link>
          </div>
        </div>

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))",
            gap: "1.25rem",
            marginTop: "4rem",
          }}
        >
          <div className="card">
            <Terminal size={22} color="#3b82f6" />
            <h3 style={{ margin: "0.875rem 0 0.5rem" }}>RE2 + Entropy Scanning</h3>
            <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.9rem", lineHeight: 1.5 }}>
              Define custom key prefixes, RE2 regexes, ignore lists, and entropy thresholds with a live redacting sandbox.
            </p>
          </div>
          <div className="card">
            <Lock size={22} color="#10b981" />
            <h3 style={{ margin: "0.875rem 0 0.5rem" }}>Zero Raw Key Storage</h3>
            <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.9rem", lineHeight: 1.5 }}>
              Findings are deduplicated via salted HMAC-SHA256 digests and displayed strictly as redacted previews.
            </p>
          </div>
          <div className="card">
            <Bell size={22} color="#f59e0b" />
            <h3 style={{ margin: "0.875rem 0 0.5rem" }}>DNS-Verified Liveness</h3>
            <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.9rem", lineHeight: 1.5 }}>
              Prove domain ownership via TXT record, probe key liveness safely, and stream live alerts over SSE, Slack, or signed webhooks.
            </p>
          </div>
        </div>
      </main>
    </div>
  );
}
