import React, { useEffect, useState } from "react";
import { CheckCircle2, Copy, Globe, Plus, RefreshCw, Trash2 } from "lucide-react";
import { ApiError, orgApi, phase4Api, Verifier } from "../lib/api";
import { useAuth } from "../lib/auth";

const FQDN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const BLOCKED_HEADERS = new Set(["host", "content-length", "connection", "transfer-encoding", "cookie"]);

export function VerifiersPage() {
  const { claims, org, refreshOrg } = useAuth();
  const canWrite = !claims?.read_only && (claims?.role === "owner" || claims?.role === "admin");
  const atQuota = (org?.usage.verifiers ?? 0) >= (org?.quotas.max_verifiers ?? 3);

  const [verifiers, setVerifiers] = useState<Verifier[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");
  const [verifyingId, setVerifyingId] = useState<string | null>(null);

  // Create form
  const [name, setName] = useState("");
  const [domain, setDomain] = useState("");
  const [strategy, setStrategy] = useState<"partner_webhook" | "readonly_probe">("readonly_probe");
  const [endpointUrl, setEndpointUrl] = useState("");
  const [httpMethod, setHttpMethod] = useState("GET");
  const [authHeaderName, setAuthHeaderName] = useState("Authorization");
  const [authPrefix, setAuthPrefix] = useState("Bearer ");
  const [expectedStatus, setExpectedStatus] = useState("200");
  const [secret, setSecret] = useState("");
  const [creating, setCreating] = useState(false);

  async function load() {
    setLoading(true);
    try {
      const res = await orgApi.listVerifiers();
      setVerifiers(res.verifiers ?? []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load verifiers");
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
    setInfo("");

    const cleanDomain = domain.trim().toLowerCase();
    if (!FQDN_RE.test(cleanDomain) || cleanDomain.length > 253) {
      setError("Domain must be a valid lowercase FQDN (e.g. api.acme.com), no IPs or wildcards.");
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(endpointUrl.trim());
    } catch {
      setError("Endpoint URL must be a valid URL.");
      return;
    }
    if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
      setError("Endpoint URL must use https:// (or http:// in local dev).");
      return;
    }
    const host = parsedUrl.hostname.toLowerCase();
    if (host !== cleanDomain && !host.endsWith("." + cleanDomain)) {
      setError(`Endpoint host "${host}" must match "${cleanDomain}" or a subdomain of it.`);
      return;
    }

    if (strategy === "readonly_probe") {
      if (httpMethod !== "GET" && httpMethod !== "HEAD") {
        setError("Read-only probe only allows GET or HEAD.");
        return;
      }
      const hdr = authHeaderName.trim().toLowerCase();
      if (hdr && (BLOCKED_HEADERS.has(hdr) || !/^[a-z0-9-]+$/.test(hdr))) {
        setError("Invalid or restricted Auth Header Name.");
        return;
      }
    }

    setCreating(true);
    try {
      const created = await phase4Api.createVerifier({
        name: name.trim(),
        domain: cleanDomain,
        strategy,
        endpoint_url: endpointUrl.trim(),
        http_method: strategy === "partner_webhook" ? "POST" : httpMethod,
        auth_header_name: strategy === "readonly_probe" ? authHeaderName.trim() || undefined : undefined,
        auth_prefix: strategy === "readonly_probe" ? authPrefix : undefined,
        expected_status: Number(expectedStatus) || 200,
        secret: secret || undefined,
      });
      setVerifiers((prev) => [created, ...prev]);
      setName("");
      setDomain("");
      setEndpointUrl("");
      setSecret("");
      await refreshOrg();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create verifier");
    } finally {
      setCreating(false);
    }
  }

  async function handleVerifyDNS(id: string) {
    setError("");
    setInfo("");
    setVerifyingId(id);
    try {
      const updated = await phase4Api.verifyDNS(id);
      setVerifiers((prev) => prev.map((v) => (v.id === id ? updated : v)));
      setInfo(`DNS verified for ${updated.domain}. Verifier is now active.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "DNS TXT record not found yet");
    } finally {
      setVerifyingId(null);
    }
  }

  async function handleDelete(id: string) {
    try {
      await phase4Api.deleteVerifier(id);
      setVerifiers((prev) => prev.filter((v) => v.id !== id));
      await refreshOrg();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to delete verifier");
    }
  }

  return (
    <div>
      <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>Verifiers &amp; Domains</h1>
      <p style={{ margin: "0 0 1.5rem", color: "var(--muted)", fontSize: "0.875rem" }}>
        Prove domain ownership via DNS TXT before HHMPZ sends liveness verification probes.
      </p>

      {error && (
        <div className="alert alert-error" style={{ marginBottom: "1rem" }}>
          {error}
        </div>
      )}
      {info && (
        <div className="alert alert-info" style={{ marginBottom: "1rem" }}>
          {info}
        </div>
      )}

      <form className="card" onSubmit={handleCreate} style={{ display: "grid", gap: "0.875rem", marginBottom: "1.5rem" }}>
        <h3 style={{ margin: 0, display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <Plus size={18} /> Add Verifier
        </h3>
        <div className="grid-3">
          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              Name
            </label>
            <input className="input" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Prod Probe" required />
          </div>
          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              Domain (FQDN)
            </label>
            <input className="input mono" maxLength={253} value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="acme.com" required />
          </div>
          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              Strategy
            </label>
            <select
              className="input"
              value={strategy}
              onChange={(e) => {
                const s = e.target.value as "partner_webhook" | "readonly_probe";
                setStrategy(s);
                setHttpMethod(s === "partner_webhook" ? "POST" : "GET");
              }}
            >
              <option value="readonly_probe">readonly_probe (GET/HEAD)</option>
              <option value="partner_webhook">partner_webhook (POST)</option>
            </select>
          </div>
        </div>

        <div className="grid-2-1-1">
          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              Endpoint URL (must belong to domain)
            </label>
            <input className="input mono" value={endpointUrl} onChange={(e) => setEndpointUrl(e.target.value)} placeholder="https://api.acme.com/v1/me" required />
          </div>
          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              Method
            </label>
            {strategy === "readonly_probe" ? (
              <select className="input" value={httpMethod} onChange={(e) => setHttpMethod(e.target.value)}>
                <option value="GET">GET</option>
                <option value="HEAD">HEAD</option>
              </select>
            ) : (
              <input className="input mono" value="POST" disabled />
            )}
          </div>
          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              Expected Status
            </label>
            <input className="input mono" type="number" value={expectedStatus} onChange={(e) => setExpectedStatus(e.target.value)} />
          </div>
        </div>

        {strategy === "readonly_probe" ? (
          <div className="grid-2" style={{ gap: "0.75rem" }}>
            <div>
              <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
                Auth Header Name
              </label>
              <input className="input mono" value={authHeaderName} onChange={(e) => setAuthHeaderName(e.target.value)} placeholder="Authorization" />
            </div>
            <div>
              <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
                Auth Value Prefix
              </label>
              <input className="input mono" value={authPrefix} onChange={(e) => setAuthPrefix(e.target.value)} placeholder="Bearer " />
            </div>
          </div>
        ) : (
          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
              Webhook HMAC Secret (write-only, encrypted at rest)
            </label>
            <input className="input mono" type="password" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="Optional signing secret" />
          </div>
        )}

        <div>
          <button className="btn btn-primary" type="submit" disabled={!canWrite || atQuota || creating}>
            {atQuota ? "Verifier Quota Reached" : creating ? "Creating..." : "Create Verifier"}
          </button>
        </div>
      </form>

      <div style={{ display: "grid", gap: "1rem" }}>
        {loading ? (
          <div className="card" style={{ color: "var(--muted)" }}>
            Loading verifiers...
          </div>
        ) : verifiers.length === 0 ? (
          <div className="card" style={{ color: "var(--muted)" }}>
            No verifiers configured yet.
          </div>
        ) : (
          verifiers.map((v) => (
            <div key={v.id} className="card" style={{ display: "grid", gap: "0.75rem" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
                <div style={{ display: "flex", alignItems: "center", gap: "0.625rem" }}>
                  <Globe size={18} color="#3b82f6" />
                  <div>
                    <div style={{ fontWeight: 700 }}>{v.name}</div>
                    <div className="mono" style={{ fontSize: "0.8rem", color: "var(--muted)" }}>
                      {v.http_method} {v.endpoint_url} ({v.strategy})
                    </div>
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                  {v.domain_verified ? (
                    <span
                      className="mono"
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "0.3rem",
                        fontSize: "0.75rem",
                        padding: "0.25rem 0.6rem",
                        borderRadius: "999px",
                        background: "rgba(16, 185, 129, 0.16)",
                        color: "#6ee7b7",
                      }}
                    >
                      <CheckCircle2 size={13} /> {v.is_active ? "VERIFIED & ACTIVE" : "VERIFIED (PAUSED)"}
                    </span>
                  ) : (
                    <button
                      className="btn btn-primary"
                      style={{ padding: "0.35rem 0.75rem", fontSize: "0.8rem" }}
                      disabled={!canWrite || verifyingId === v.id}
                      onClick={() => handleVerifyDNS(v.id)}
                    >
                      <RefreshCw size={13} /> {verifyingId === v.id ? "Checking DNS..." : "Verify DNS"}
                    </button>
                  )}
                  <button className="btn btn-secondary" style={{ padding: "0.35rem 0.5rem" }} disabled={!canWrite} onClick={() => handleDelete(v.id)}>
                    <Trash2 size={14} color="#ef4444" />
                  </button>
                </div>
              </div>

              {!v.domain_verified && (
                <div className="alert alert-info" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "1rem", flexWrap: "wrap" }}>
                  <div style={{ fontSize: "0.8rem" }}>
                    Add this TXT record to <strong>{v.domain}</strong>:{" "}
                    <code className="mono" style={{ color: "#fff" }}>
                      {v.dns_txt_token}
                    </code>
                  </div>
                  <button
                    className="btn btn-secondary"
                    type="button"
                    style={{ padding: "0.25rem 0.6rem", fontSize: "0.75rem" }}
                    onClick={() => navigator.clipboard.writeText(v.dns_txt_token)}
                  >
                    <Copy size={12} /> Copy TXT
                  </button>
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
