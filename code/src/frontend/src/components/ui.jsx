import React from "react";

export const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
export const STATUS_ORDER = ["newly introduced", "modified", "exposed by the change", "pre-existing but relevant",
  "resolved", "pre-existing and unrelated", "likely non-actionable"];
const STATUS_CLASS = {
  "newly introduced": "st-new", modified: "st-mod", "exposed by the change": "st-exp", "pre-existing but relevant": "st-rel",
  "pre-existing and unrelated": "st-unrel", resolved: "st-res", "likely non-actionable": "st-na",
};

export const Sev = ({ s }) => <span className={`badge sev-${s}`}>{s}</span>;
export const Status = ({ s }) => <span className={`badge ${STATUS_CLASS[s] || ""}`}>{s}</span>;
export const Chip = ({ children, kind = "" }) => <span className={`chip ${kind}`}>{children}</span>;

export function Meter({ value, label }) {
  const pct = Math.round((value || 0) * 100);
  return (
    <div className="meter" title={`${label}: ${value}`}>
      <div className="meter-bar"><div style={{ width: `${pct}%` }} /></div>
      <span>{pct}%</span>
    </div>
  );
}

export function Spinner({ text = "Working…" }) {
  return <div className="spinner"><span className="dot" /> {text}</div>;
}

export function ErrorBox({ error }) {
  return error ? <div className="error" role="alert">{String(error.message || error)}</div> : null;
}

export function Code({ text, start }) {
  if (!text) return null;
  const lines = text.split("\n");
  return (
    <pre className="code">
      {lines.map((l, i) => {
        const cls = l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : l.startsWith("@@") ? "hunk" : "";
        return <div key={i} className={cls}>{start ? <span className="ln">{start + i}</span> : null}{l}</div>;
      })}
    </pre>
  );
}

export function Gate({ gate }) {
  if (!gate) return null;
  return (
    <div className={`gate ${gate.passed ? "pass" : "fail"}`} data-testid="gate">
      <strong>{gate.passed ? "✔ Policy gate passed" : gate.status === "incomplete" ? "⚠ Policy gate incomplete" : "⛔ Policy gate failed"}</strong>
      <span>{gate.summary}</span>
      {gate.incomplete?.map((r) => <span key={r} className="small">analyzer failed: {r}</span>)}
      {gate.exceptions?.length > 0 && <span className="muted">{gate.exceptions.length} honoured engineer decision(s)</span>}
      {gate.policy_version != null && <span className="muted small" data-testid="gate-policy" title={`sha256 ${gate.policy_sha256}`}>policy {gate.policy} v{gate.policy_version}</span>}
    </div>
  );
}

export function Stat({ label, value, tone }) {
  return <div className={`stat ${tone || ""}`}><div className="v">{value}</div><div className="l">{label}</div></div>;
}
