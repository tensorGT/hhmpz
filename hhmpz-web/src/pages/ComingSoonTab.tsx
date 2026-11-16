export function ComingSoonTab({ title, description }: { title: string; description: string }) {
  return (
    <div>
      <h1 style={{ margin: "0 0 0.25rem", fontSize: "1.5rem" }}>{title}</h1>
      <p style={{ margin: "0 0 1.5rem", color: "var(--muted)", fontSize: "0.875rem" }}>{description}</p>
      <div className="card" style={{ color: "var(--muted)" }}>
        Ready for Phase 4 wiring.
      </div>
    </div>
  );
}
