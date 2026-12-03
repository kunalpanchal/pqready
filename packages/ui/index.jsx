export function SectionHeading({ eyebrow, title, description }) {
  return (
    <div className="section-head">
      <div>
        <p className="eyebrow light">{eyebrow}</p>
        <h2>{title}</h2>
      </div>
      {description && <p>{description}</p>}
    </div>
  );
}

export function StatusPill({ status, children }) {
  const known = ["migration-candidate", "pqc-indicator", "review-context"];
  return (
    <span className={known.includes(status) ? "pill " + status : "pill"}>
      {children}
    </span>
  );
}
