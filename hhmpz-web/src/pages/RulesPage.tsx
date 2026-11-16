import React, { useEffect, useState } from "react";
import { Plus, Trash2, FlaskConical, Wand2, HelpCircle } from "lucide-react";
import { ApiError, KeyRule, orgApi, Verifier } from "../lib/api";
import { useAuth } from "../lib/auth";
import { DetectedKeyPattern, detectPatternFromSamples } from "../lib/regexDetect";

export function RulesPage() {
  const { claims, org, refreshOrg } = useAuth();
  const canWrite = !claims?.read_only && (claims?.role === "owner" || claims?.role === "admin");
  const atQuota = (org?.usage.rules ?? 0) >= (org?.quotas.max_rules ?? 10);

  const [rules, setRules] = useState<KeyRule[]>([]);
  const [verifiers, setVerifiers] = useState<Verifier[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  // Create form
  const [name, setName] = useState("");
  const [prefix, setPrefix] = useState("");
  const [regexPattern, setRegexPattern] = useState("");
  const [minEntropy, setMinEntropy] = useState("3.0");
  const [ignoreRaw, setIgnoreRaw] = useState("");
  const [verifierId, setVerifierId] = useState("");
  const [creating, setCreating] = useState(false);

  // Regex sandbox & auto-detector
  const [sample, setSample] = useState("");
  const [sandboxMatches, setSandboxMatches] = useState<string[] | null>(null);
  const [sandboxErr, setSandboxErr] = useState("");
  const [detectInput, setDetectInput] = useState("");
  const [detected, setDetected] = useState<DetectedKeyPattern | null>(null);
  const [showGuide, setShowGuide] = useState(false);

  async function load() {
    setLoading(true);
    try {
      const [rRes, vRes] = await Promise.all([orgApi.listRules(), orgApi.listVerifiers()]);
      setRules(rRes.rules ?? []);
      setVerifiers(vRes.verifiers ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load rules");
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
    if (prefix.trim().length < 3) {
      setError("Prefix must be at least 3 characters.");
      return;
    }
    const entropy = Number(minEntropy);
    if (Number.isNaN(entropy) || entropy < 0 || entropy > 8) {
      setError("Min entropy must be between 0 and 8.");
      return;
    }
    const ignorePrefixes = ignoreRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 20);

    setCreating(true);
    try {
      const created = await orgApi.createRule({
        name: name.trim(),
        prefix: prefix.trim(),
        regex_pattern: regexPattern,
        min_entropy: entropy,
        ignore_prefixes: ignorePrefixes,
        verifier_id: verifierId || null,
      });
      setRules((prev) => [created, ...prev]);
      setName("");
      setPrefix("");
      setRegexPattern("");
      setIgnoreRaw("");
      setVerifierId("");
      await refreshOrg();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create rule");
    } finally {
      setCreating(false);
    }
  }

  async function handleToggle(rule: KeyRule) {
    try {
      const updated = await orgApi.toggleRule(rule.id, !rule.is_enabled);
      setRules((prev) => prev.map((r) => (r.id === rule.id ? updated : r)));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to toggle rule");
    }
  }

  async function handleDelete(id: string) {
    try {
      await orgApi.deleteRule(id);
      setRules((prev) => prev.filter((r) => r.id !== id));
      await refreshOrg();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to delete rule");
    }
  }

  async function handleSandboxTest() {
    setSandboxErr("");
    setSandboxMatches(null);
    if (!regexPattern) {
      setSandboxErr("Enter a regex pattern in the form on the left to test.");
      return;
    }
    try {
      const res = await orgApi.testRule(regexPattern, prefix, sample);
      setSandboxMatches(res.matches ?? []);
    } catch (err) {
      setSandboxErr(err instanceof ApiError ? err.message : "Invalid RE2 regex");
    }
  }

  function handleAutoDetect() {
    const res = detectPatternFromSamples(detectInput);
    setDetected(res);
    if (res) {
      setPrefix(res.prefix);
      setRegexPattern(res.regexPattern);
      setMinEntropy(String(res.recommendedEntropy));
    }
  }

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1rem", flexWrap: "wrap", gap: "0.75rem" }}>
        <div>
          <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Key Rules</h1>
          <p style={{ margin: 0, color: "var(--muted)", fontSize: "0.875rem" }}>
            RE2 patterns and entropy filters used to detect your organization&apos;s leaked keys.
          </p>
        </div>
        <button className="btn btn-secondary" type="button" onClick={() => setShowGuide((v) => !v)}>
          <HelpCircle size={15} /> {showGuide ? "Hide Field Guide" : "Field Guide & Entropy Help"}
        </button>
      </div>

      {showGuide && (
        <div className="card" style={{ marginBottom: "1.25rem", display: "grid", gap: "0.6rem", fontSize: "0.82rem", color: "var(--muted)" }}>
          <strong style={{ color: "var(--text)" }}>How Key Rule Fields Work</strong>
          <div>
            <strong style={{ color: "var(--text)" }}>Literal Prefix:</strong> Fast pre-filter (min 3 chars, e.g. <code className="mono">pp_live_</code>). Commits without this exact string skip regex evaluation.
          </div>
          <div>
            <strong style={{ color: "var(--text)" }}>RE2 Regex Pattern:</strong> Go RE2 linear-time regex (no lookaheads <code className="mono">(?=...)</code> or backreferences <code className="mono">\1</code>). Example: <code className="mono">\bpp_live_[a-f0-9]&#123;48&#125;\b</code>.
          </div>
          <div>
            <strong style={{ color: "var(--text)" }}>Min Entropy (0–8 bits/char):</strong> Measures randomness to filter out dummy placeholders like <code className="mono">pp_live_000000...</code>. Typical values: repeated/dummy text &lt; 2.5; hex keys ≈ 3.5–3.9; alphanumeric/base64 keys ≈ 4.2–5.5. Recommended: <code className="mono">3.0</code> (hex) or <code className="mono">3.5</code> (alphanumeric).
          </div>
          <div>
            <strong style={{ color: "var(--text)" }}>Ignore Prefixes:</strong> Comma-separated prefixes to skip (e.g. <code className="mono">pp_live_test_, pp_live_example</code>).
          </div>
        </div>
      )}

      {error && (
        <div className="alert alert-error" style={{ marginBottom: "1rem" }}>
          {error}
        </div>
      )}

      <div className="grid-2" style={{ marginBottom: "1.5rem" }}>
        <form className="card" onSubmit={handleCreate} style={{ display: "grid", gap: "0.875rem" }}>
          <h3 style={{ margin: 0, display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <Plus size={18} /> Create Key Rule
          </h3>
          <div className="grid-2" style={{ gap: "0.75rem" }}>
            <div>
              <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
                Rule Name (1-80 chars)
              </label>
              <input className="input" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Live Key" required />
            </div>
            <div>
              <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
                Literal Prefix (3-32 chars)
              </label>
              <input className="input mono" minLength={3} maxLength={32} value={prefix} onChange={(e) => setPrefix(e.target.value)} placeholder="acme_live_" required />
            </div>
          </div>

          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              RE2 Regex Pattern (max 512 chars)
            </label>
            <input
              className="input mono"
              maxLength={512}
              value={regexPattern}
              onChange={(e) => setRegexPattern(e.target.value)}
              placeholder="acme_live_[A-Za-z0-9]{32}"
              required
            />
          </div>

          <div className="grid-1-2">
            <div>
              <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
                Min Entropy (0-8)
              </label>
              <input className="input mono" type="number" step="0.1" min="0" max="8" value={minEntropy} onChange={(e) => setMinEntropy(e.target.value)} />
            </div>
            <div>
              <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
                Linked Verifier (optional)
              </label>
              <select className="input" value={verifierId} onChange={(e) => setVerifierId(e.target.value)}>
                <option value="">None (detect only)</option>
                {verifiers.map((v) => (
                  <option key={v.id} value={v.id}>
                    {v.name} ({v.domain}){v.domain_verified ? "" : " [unverified]"}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              Ignore Prefixes (comma-separated, max 20)
            </label>
            <input className="input mono" value={ignoreRaw} onChange={(e) => setIgnoreRaw(e.target.value)} placeholder="acme_live_test_, acme_live_example" />
          </div>

          <button className="btn btn-primary" type="submit" disabled={!canWrite || atQuota || creating}>
            {atQuota ? "Rule Quota Reached" : creating ? "Creating..." : "Create Rule"}
          </button>
        </form>

        <div className="card" style={{ display: "grid", gap: "0.875rem", alignContent: "start" }}>
          <h3 style={{ margin: 0, display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <Wand2 size={18} color="#10b981" /> Auto-Detect Pattern (Client-Side)
          </h3>
          <p style={{ margin: 0, fontSize: "0.8rem", color: "var(--muted)" }}>
            Paste 1–5 sample keys (one per line) to auto-detect prefix, RE2 regex, and entropy locally in your browser.
          </p>
          <textarea
            className="input mono"
            rows={3}
            value={detectInput}
            onChange={(e) => setDetectInput(e.target.value)}
            placeholder={"pp_live_e95b8262...\npp_live_537b508c..."}
          />
          <button className="btn btn-secondary" type="button" onClick={handleAutoDetect} disabled={!detectInput.trim()}>
            Detect &amp; Fill Form
          </button>
          {detected && (
            <div className="alert alert-info" style={{ fontSize: "0.8rem" }}>
              Detected <strong>{detected.charsetLabel}</strong> ({detected.suffixLengths}), measured entropy{" "}
              <strong className="mono">{detected.minEntropy}</strong> → set min entropy to{" "}
              <strong className="mono">{detected.recommendedEntropy}</strong>.
            </div>
          )}

          <hr style={{ border: 0, borderTop: "1px solid var(--border)", width: "100%", margin: "0.25rem 0" }} />

          <h3 style={{ margin: 0, display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <FlaskConical size={18} color="#3b82f6" /> Live RE2 Regex Sandbox
          </h3>
          <p style={{ margin: 0, fontSize: "0.8rem", color: "var(--muted)" }}>
            Test your pattern against sample text. Matches are redacted server-side before returning.
          </p>
          <textarea
            className="input mono"
            rows={5}
            value={sample}
            onChange={(e) => setSample(e.target.value)}
            placeholder={'const apiKey = "acme_live_AbCdEf1234567890AbCdEf1234567890";'}
          />
          <button className="btn btn-secondary" type="button" onClick={handleSandboxTest}>
            Test Pattern
          </button>
          {sandboxErr && <div className="alert alert-error">{sandboxErr}</div>}
          {sandboxMatches !== null && (
            <div className="alert alert-info">
              <strong>{sandboxMatches.length}</strong> match(es):{" "}
              <span className="mono">{sandboxMatches.length ? sandboxMatches.join(", ") : "none"}</span>
            </div>
          )}
        </div>
      </div>

      <div className="card" style={{ padding: 0, overflowX: "auto" }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.875rem" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--border)", textAlign: "left", color: "var(--muted)" }}>
              <th style={{ padding: "0.875rem 1rem" }}>Name</th>
              <th style={{ padding: "0.875rem 1rem" }}>Prefix</th>
              <th style={{ padding: "0.875rem 1rem" }}>Pattern</th>
              <th style={{ padding: "0.875rem 1rem" }}>Entropy</th>
              <th style={{ padding: "0.875rem 1rem" }}>Enabled</th>
              <th style={{ padding: "0.875rem 1rem" }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={6} style={{ padding: "2rem", textAlign: "center", color: "var(--muted)" }}>
                  Loading rules...
                </td>
              </tr>
            ) : rules.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ padding: "2rem", textAlign: "center", color: "var(--muted)" }}>
                  No key rules configured yet.
                </td>
              </tr>
            ) : (
              rules.map((r) => (
                <tr key={r.id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td style={{ padding: "0.875rem 1rem", fontWeight: 600 }}>{r.name}</td>
                  <td className="mono" style={{ padding: "0.875rem 1rem" }}>
                    {r.prefix}
                  </td>
                  <td className="mono" style={{ padding: "0.875rem 1rem", color: "var(--muted)" }}>
                    {r.regex_pattern}
                  </td>
                  <td className="mono" style={{ padding: "0.875rem 1rem" }}>
                    {r.min_entropy.toFixed(1)}
                  </td>
                  <td style={{ padding: "0.875rem 1rem" }}>
                    <button
                      className={`btn ${r.is_enabled ? "btn-primary" : "btn-secondary"}`}
                      style={{ padding: "0.25rem 0.6rem", fontSize: "0.75rem" }}
                      disabled={!canWrite}
                      onClick={() => handleToggle(r)}
                    >
                      {r.is_enabled ? "Active" : "Paused"}
                    </button>
                  </td>
                  <td style={{ padding: "0.875rem 1rem" }}>
                    <button
                      className="btn btn-secondary"
                      style={{ padding: "0.3rem 0.5rem" }}
                      disabled={!canWrite}
                      onClick={() => handleDelete(r.id)}
                      title="Delete rule"
                    >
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
