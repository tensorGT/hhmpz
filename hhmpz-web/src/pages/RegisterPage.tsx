import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { api, ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";

export function RegisterPage() {
  const navigate = useNavigate();
  const { setSession } = useAuth();
  const [orgName, setOrgName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");

    const trimmedOrg = orgName.trim();
    if (trimmedOrg.length < 1 || trimmedOrg.length > 80) {
      setError("Organization name must be between 1 and 80 characters.");
      return;
    }
    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    if (password !== confirm) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.register(trimmedOrg, email.trim(), password);
      await setSession(res.token, false);
      navigate("/app", { replace: true });
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Unable to reach server.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div style={{ minHeight: "100vh", display: "grid", placeItems: "center", padding: "1.5rem" }}>
      <div className="card" style={{ width: "100%", maxWidth: 440 }}>
        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "1.25rem" }}>
          <ShieldCheck size={22} color="#3b82f6" />
          <span className="mono" style={{ fontWeight: 700 }}>
            HHMPZ
          </span>
        </div>
        <h2 style={{ margin: "0 0 0.35rem" }}>Create your organization</h2>
        <p style={{ margin: "0 0 1.25rem", color: "var(--muted)", fontSize: "0.875rem" }}>
          Set up your workspace and start scanning public GitHub leaks in minutes.
        </p>

        {error && (
          <div className="alert alert-error" style={{ marginBottom: "1rem" }}>
            {error}
          </div>
        )}

        <form onSubmit={onSubmit} style={{ display: "grid", gap: "1rem" }}>
          <div>
            <label style={{ display: "block", fontSize: "0.8rem", color: "var(--muted)", marginBottom: "0.35rem" }}>
              Organization Name
            </label>
            <input
              className="input"
              maxLength={80}
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              placeholder="Acme Security"
              required
            />
          </div>
          <div>
            <label style={{ display: "block", fontSize: "0.8rem", color: "var(--muted)", marginBottom: "0.35rem" }}>
              Owner Email
            </label>
            <input
              className="input"
              type="email"
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="owner@acme.com"
              required
            />
          </div>
          <div>
            <label style={{ display: "block", fontSize: "0.8rem", color: "var(--muted)", marginBottom: "0.35rem" }}>
              Password (min 8 chars)
            </label>
            <input
              className="input"
              type="password"
              autoComplete="new-password"
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              required
            />
          </div>
          <div>
            <label style={{ display: "block", fontSize: "0.8rem", color: "var(--muted)", marginBottom: "0.35rem" }}>
              Confirm Password
            </label>
            <input
              className="input"
              type="password"
              autoComplete="new-password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              placeholder="••••••••"
              required
            />
          </div>
          <button className="btn btn-primary" type="submit" disabled={submitting}>
            {submitting ? "Creating workspace..." : "Create Organization"}
          </button>
        </form>

        <p style={{ margin: "1.25rem 0 0", fontSize: "0.85rem", color: "var(--muted)", textAlign: "center" }}>
          Already have an account?{" "}
          <Link to="/login" style={{ color: "#60a5fa" }}>
            Sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
