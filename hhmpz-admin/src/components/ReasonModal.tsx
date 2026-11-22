import React, { useState } from "react";

interface ReasonModalProps {
  open: boolean;
  title: string;
  confirmLabel?: string;
  requireTicket?: boolean;
  onClose: () => void;
  onConfirm: (reason: string, ticketId: string) => Promise<void> | void;
}

export function ReasonModal({
  open,
  title,
  confirmLabel = "Confirm Action",
  requireTicket = false,
  onClose,
  onConfirm,
}: ReasonModalProps) {
  const [reason, setReason] = useState("");
  const [ticketId, setTicketId] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  if (!open) return null;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    if (reason.trim().length < 5) {
      setError("Reason must be at least 5 characters.");
      return;
    }
    if (requireTicket && !ticketId.trim()) {
      setError("Ticket ID is required.");
      return;
    }
    setSubmitting(true);
    try {
      await onConfirm(reason.trim(), ticketId.trim());
      setReason("");
      setTicketId("");
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Action failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(0,0,0,0.65)",
        display: "grid",
        placeItems: "center",
        zIndex: 50,
        padding: "1rem",
      }}
    >
      <form className="card" onSubmit={submit} style={{ width: "100%", maxWidth: 440, display: "grid", gap: "0.875rem" }}>
        <h3 style={{ margin: 0 }}>{title}</h3>
        <p style={{ margin: 0, fontSize: "0.8rem", color: "var(--muted)" }}>
          This action is recorded in the immutable platform audit log.
        </p>
        {error && <div className="alert alert-error">{error}</div>}
        <div>
          <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
            Reason (min 5 chars)
          </label>
          <input className="input" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Customer requested suspension / abuse ticket" required />
        </div>
        <div>
          <label style={{ display: "block", fontSize: "0.75rem", color: "var(--muted)", marginBottom: "0.25rem" }}>
            Ticket ID {requireTicket ? "(required)" : "(optional)"}
          </label>
          <input className="input mono" value={ticketId} onChange={(e) => setTicketId(e.target.value)} placeholder="SUP-1042" />
        </div>
        <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem" }}>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={submitting}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? "Executing..." : confirmLabel}
          </button>
        </div>
      </form>
    </div>
  );
}
