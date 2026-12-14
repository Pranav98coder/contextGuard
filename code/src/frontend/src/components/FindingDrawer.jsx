import React, { useEffect, useState } from "react";
import { api } from "../api.js";
import { Chip, Code, ErrorBox, Meter, Sev, Spinner, Status } from "./ui.jsx";
import { useSession } from "../session.js";

const DISPOSITIONS = ["false_positive", "true_positive", "needs_context", "non_actionable", "accepted_risk", "mitigated", "fixed", "needs_more_info"];

export default function FindingDrawer({ scan, finding, onClose, onChanged }) {
  const [fix, setFix] = useState(null);
  const [verify, setVerify] = useState(null);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState(null);
  const [explain, setExplain] = useState(null);
  const f = finding;
  const ctxItems = (scan.context?.items || []).filter((i) => (f.context_refs || []).includes(i.id));

  useEffect(() => { setFix(null); setVerify(null); setErr(null); setExplain(null); }, [f.fingerprint]);

  const run = async (label, fn) => {
    setBusy(label); setErr(null);
    try { return await fn(); } catch (e) { setErr(e); } finally { setBusy(""); }
  };

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()} data-testid="finding-drawer">
        <header>
          <div>
            <div className="row gap"><Sev s={f.severity} /><Status s={f.status} />{f.disposition && <Chip>{f.disposition.replaceAll("_", " ")}</Chip>}{f.origin === "ai-assisted" && <Chip>AI-assisted code - scored identically</Chip>}</div>
            <h2>{f.title}</h2>
            <div className="mono muted">{f.location} · {f.symbol} · {f.rule_id} · {f.cwe} · {f.owasp}</div>
          </div>
          <button className="ghost" onClick={onClose} aria-label="close">✕</button>
        </header>

        <section className="metrics">
          <div><label>Confidence</label><Meter value={f.confidence} label="confidence" /><span className="muted small">{f.confidence_label}</span></div>
          <div><label>Exploitability</label><Meter value={f.exploitability} label="exploitability" /><span className="muted small">{f.exploitability_label}</span></div>
          <div><label>Priority</label><div className="big">{f.priority}<span className="muted small"> / 10</span></div></div>
          <div><label>Verdict</label><div>{f.validation?.verdict}</div></div>
        </section>

        <section>
          <h3>Why this status</h3>
          <p data-testid="status-reason">{f.status_reason}</p>
          {f.extra?.change_relation && f.extra.change_relation !== f.status && <p className="muted small">Change relation: {f.extra.change_relation}</p>}
        </section>

        <section>
          <h3>Evidence</h3>
          <ul className="evidence">{(f.evidence || []).map((e, i) => <li key={i}>{e}</li>)}
            {(f.validation?.reasons || []).map((e, i) => <li key={`v${i}`} className="valid">✓ {e}</li>)}
            {(f.corroborated_by || []).length > 0 && <li className="valid">Corroborated by {f.corroborated_by.join(", ")}</li>}
          </ul>
          <p className="muted small"><b>Reachability:</b> {f.reachability?.summary}</p>
          <Code text={f.snippet} start={f.line} />
        </section>

        {f.flow?.length > 0 && (
          <section>
            <h3>Data flow (source → sink)</h3>
            <ol className="flow" data-testid="flow">{f.flow.map((s, i) => <li key={i}><span className="mono">{s.file}:{s.line}</span> {s.description}</li>)}</ol>
          </section>
        )}

        {ctxItems.length > 0 && (
          <section>
            <h3>Context used for this decision</h3>
            {ctxItems.map((c) => <div key={c.id} className="ctx-mini"><Chip kind={`k-${c.kind}`}>{c.kind}</Chip> <span className="mono">{c.file}:{c.start}-{c.end}</span> <span className="muted">{c.reason}</span></div>)}
          </section>
        )}

        <section>
          <h3>Explanation</h3>
          {!explain ? <button onClick={() => run("explain", async () => setExplain(await api.explain(scan.id, f.fingerprint)))}>Explain for developer</button>
            : <div className="explain"><div className="muted small">source: {explain.provider}</div>{explain.text.split("\n\n").map((p, i) => <p key={i}>{p.replaceAll("**", "")}</p>)}</div>}
        </section>

        <section>
          <h3>Remediation</h3>
          <p>{f.remediation}</p>
          {scan.mode === "ci" && <p className="muted small" data-testid="ci-no-fix">Reported by CI: the code is not on this server, so fixes are
            proposed on a scan run here (Diff analysis → compare branches). Decisions work as usual.</p>}
          {f.status !== "resolved" && scan.mode !== "ci" && (
            <div className="row gap">
              <button data-testid="btn-fix" onClick={() => run("fix", async () => setFix(await api.fix(scan.id, f.fingerprint)))}>Generate fix</button>
              <button data-testid="btn-verify" onClick={() => run("verify", async () => { const r = await api.verify(scan.id, f.fingerprint); setFix(r.proposal); setVerify(r.verification); })}>Generate + verify fix</button>
              {verify?.verdict === "verified" && <button className="primary" data-testid="btn-apply" onClick={() => run("apply", async () => { await api.apply(scan.id, f.fingerprint); setErr(null); alert("Patch applied to the scan workspace. Use 'Re-scan workspace' to confirm."); })}>Apply to workspace</button>}
            </div>
          )}
          {busy && <Spinner text={busy === "verify" ? "Re-scanning, running tests and exploit probe on before/after copies…" : "Working…"} />}
          <ErrorBox error={err} />
          {fix && <div className="fixbox"><p className={fix.fixable ? "" : "warn"}>{fix.explanation}</p><Code text={fix.patch} /></div>}
          {verify && <Verification v={verify} />}
        </section>

        <Decisions scan={scan} f={f} onChanged={onChanged} />
      </aside>
    </div>
  );
}

function Verification({ v }) {
  return (
    <div className={`verify ${v.verdict}`} data-testid="verification">
      <strong>{v.verdict === "verified" ? "✔ Fix verified" : `✘ ${v.verdict}`}</strong>
      <ul>{(v.reasons || []).map((r, i) => <li key={i}>{r}</li>)}</ul>
      {v.probe && (
        <div className="probe">
          <div><b>Exploit probe</b> (payload <code>{v.probe.before?.payload}</code>)</div>
          <div>Before fix: {v.probe.before?.exploitable ? "exploitable ⚠" : "not exploitable"} <code className="small">{JSON.stringify(v.probe.before?.observed || v.probe.before?.blocked_by)}</code></div>
          <div>After fix: {v.probe.after?.exploitable ? "still exploitable ✘" : "blocked ✔"} <code className="small">{JSON.stringify(v.probe.after?.observed || v.probe.after?.blocked_by)}</code></div>
        </div>
      )}
    </div>
  );
}

function Decisions({ scan, f, onChanged }) {
  const { user } = useSession();  // signed in: decisions are recorded under this identity, not a typed name
  const [form, setForm] = useState({ disposition: "false_positive", reviewer: user ? user.username : (localStorage.getItem("cg_reviewer") || ""), comment: "", valid_until: "" });
  const [claims, setClaims] = useState(f.suggested_claims || []);
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);
  const submit = async (prior) => {
    setErr(null);
    try {
      if (!user) localStorage.setItem("cg_reviewer", form.reviewer);
      const body = { ...form, valid_until: form.valid_until || null, evidence: prior ? undefined : { claims, notes: form.comment } };
      if (prior) { body.prior_id = prior.decision.id; body.disposition = prior.confirm ? prior.decision.disposition : form.disposition; }
      const r = await api.decide(scan.id, f.fingerprint, body);
      setMsg(`Recorded decision #${r.decision.id} (${r.decision.action}). Lineage: ${r.lineage.map((d) => "#" + d.id).join(" → ")}. Gate: ${r.scan.gate.summary}`);
      onChanged && onChanged();
    } catch (e) { setErr(e); }
  };
  return (
    <section data-testid="decisions">
      <h3>Engineering decisions (human-governed memory)</h3>
      <p className="muted small">Review state: <b>{f.review?.label}</b>. Findings are never suppressed automatically - prior decisions are context only and need engineer confirmation.</p>
      {(f.memory || []).map((m) => (
        <div key={m.decision.id} className={`memory ${m.applicability}`} data-testid="memory-match">
          <div className="row gap"><b>{m.decision.external_id ? `${m.decision.external_id} (#${m.decision.id})` : `#${m.decision.id}`}</b> <Chip kind={`ap-${m.applicability}`}>{m.applicability.replaceAll("_", " ")}</Chip>
            {m.decision.approval_status === "pending" && <Chip kind="ap-not_approved">pending engineer confirmation</Chip>}
            <span className="muted small">{m.match_type} · similarity {m.similarity}</span></div>
          <div><b>{m.decision.disposition}</b> by {m.decision.reviewer} on {m.decision.created_at.slice(0, 10)} · valid until {m.decision.valid_until || "-"} · scope {JSON.stringify(m.decision.scope)}</div>
          {m.decision.evidence?.recommendation && <div className="small">Recorded recommendation: {m.decision.evidence.recommendation}</div>}
          <div className="quote">"{m.decision.comment}"</div>
          <ul className="small">{m.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
          <div className="muted small">{m.suggested_action}{!form.reviewer && " - enter your name as reviewer below to confirm or reject"}</div>
          <div className="row gap">
            <button data-testid="btn-confirm" disabled={!form.reviewer} onClick={() => submit({ ...m, confirm: true })}>
              {m.match_type === "historical-precedent" ? "Adopt precedent for this repository" : "Confirm prior decision applies"}</button>
            <button className="ghost" disabled={!form.reviewer} onClick={() => submit({ ...m, confirm: false })}>Reject - record new disposition below</button>
          </div>
        </div>
      ))}
      <div className="form">
        <div className="row gap wrap">
          <label>Reviewer<input data-testid="reviewer" value={form.reviewer} readOnly={!!user} title={user ? "recorded as your signed-in identity" : ""}
            onChange={(e) => setForm({ ...form, reviewer: e.target.value })} placeholder="name (role)" /></label>
          <label>Disposition<select data-testid="disposition" value={form.disposition} onChange={(e) => setForm({ ...form, disposition: e.target.value })}>{DISPOSITIONS.map((d) => <option key={d}>{d}</option>)}</select></label>
          <label>Valid until<input type="date" value={form.valid_until} onChange={(e) => setForm({ ...form, valid_until: e.target.value })} /></label>
        </div>
        <label>Comment / justification<textarea rows={2} value={form.comment} onChange={(e) => setForm({ ...form, comment: e.target.value })} /></label>
        <div className="small">Machine-checkable evidence (re-validated on every future match):
          {claims.length === 0 && <span className="muted"> none suggested</span>}
          {claims.map((c, i) => <Chip key={i}>{c.type}{c.value ? `=${c.value}` : ""} <a onClick={() => setClaims(claims.filter((_, j) => j !== i))}>✕</a></Chip>)}
        </div>
        <button className="primary" data-testid="btn-record" disabled={!form.reviewer} onClick={() => submit(null)}>Record decision</button>
      </div>
      {msg && <div className="ok" data-testid="decision-msg">{msg}</div>}
      <ErrorBox error={err} />
    </section>
  );
}
