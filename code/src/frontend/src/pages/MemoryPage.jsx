import React, { useEffect, useState } from "react";
import { api } from "../api.js";
import FindingDrawer from "../components/FindingDrawer.jsx";
import { Chip, ErrorBox, Sev, Status } from "../components/ui.jsx";
import { can, useSession } from "../session.js";

export default function MemoryPage() {
  const [decisions, setDecisions] = useState([]);
  const [queue, setQueue] = useState([]);
  const [lineage, setLineage] = useState(null);
  const [open, setOpen] = useState(null);
  const [err, setErr] = useState(null);
  const session = useSession();
  const user = session.user;  // signed in: approvals are recorded under this identity
  const mayApprove = can(session, "approver");
  const [typedApprover, setApprover] = useState(localStorage.getItem("cg_approver") || "");
  const approver = user ? user.username : typedApprover;
  const [note, setNote] = useState(null);
  const same = (a, b) => (a || "").trim().replace(/\s+/g, " ").toLowerCase() === (b || "").trim().replace(/\s+/g, " ").toLowerCase();
  const decide = async (d, verdict) => {
    setErr(null); setNote(null);
    try {
      if (!user) localStorage.setItem("cg_approver", approver);
      const r = await api.approve(d.id, { approver, verdict });
      setNote(`Decision #${d.id} ${verdict} by ${approver}` + (r.scan ? `. Gate: ${r.scan.gate.summary}` : ""));
      load();
    } catch (e) { setErr(e); }
  };
  const load = () => Promise.all([api.decisions(), api.queue()]).then(([d, q]) => { setDecisions(d); setQueue(q); }).catch(setErr);
  useEffect(() => { load(); }, []);
  const openFinding = async (q) => { const s = await api.scan(q.scan_id); setOpen({ scan: s, f: s.findings.find((f) => f.fingerprint === q.fingerprint) }); };
  return (
    <div>
      <h1>Human-governed decision memory</h1>
      <p className="lead">Reviewed findings, dispositions, comments, machine-checkable evidence, scope and validity. Similar patterns are raised again
        with the earlier decision as context; nothing is suppressed without an engineer's confirmation. The store is append-only.
        A decision that would change the gate counts only after a <b>second, different person</b> approves it (maker ≠ checker).</p>
      <ErrorBox error={err} />
      <div className="card" data-testid="review-queue">
        <h3>Review queue ({queue.length})</h3>
        {queue.length === 0 && <p className="muted">Run a full or diff scan to populate the queue.</p>}
        <table className="findings"><thead><tr><th>Queue</th><th>Finding</th><th>Location</th><th>Status</th><th>Prior decision</th></tr></thead>
          <tbody>{queue.map((q) => (
            <tr key={q.fingerprint} className="clickable" onClick={() => openFinding(q)} data-testid="queue-row">
              <td><Chip kind={`rv-${q.queue}`}>{q.queue.replaceAll("_", " ")}</Chip></td>
              <td><Sev s={q.severity} /> {q.title}</td><td className="mono">{q.location}</td><td><Status s={q.status} /></td>
              <td className="small">{q.memory.map((m) => <div key={m.decision.id}>{m.decision.external_id || `#${m.decision.id}`} {m.decision.disposition} → <b>{m.applicability.replaceAll("_", " ")}</b> ({m.match_type})</div>)}</td>
            </tr>))}</tbody></table>
      </div>
      <div className="card">
        <h3>All decisions ({decisions.length})</h3>
        <label className="small">Approver (you)<input data-testid="approver" value={approver} readOnly={!!user}
          title={user ? "your signed-in identity" : ""} onChange={(e) => setApprover(e.target.value)} placeholder="name (role)" /></label>
        {!mayApprove && <p className="small muted" data-testid="approver-role-note">Approving needs the approver role; you can see the decisions but not approve them.</p>}
        {note && <p className="small" data-testid="approval-msg">{note}</p>}
        <table className="findings" data-testid="decisions-table"><thead><tr><th>#</th><th>When</th><th>Action</th><th>Disposition</th><th>Rule / location</th><th>Reviewer</th><th>Valid until</th><th>Approval</th><th>Links</th><th>Comment</th></tr></thead>
          <tbody>{decisions.map((d) => (
            <tr key={d.id} className={`clickable ${d.superseded ? "superseded" : ""}`} onClick={async () => setLineage(await api.history(d.id))}>
              <td>#{d.id}{d.external_id ? <div className="small">{d.external_id}</div> : null}</td><td className="small">{d.created_at.slice(0, 16).replace("T", " ")}</td><td><Chip>{d.action}</Chip></td><td><b>{d.disposition}</b></td>
              <td className="mono small">{d.rule_id} {d.file}{d.line ? `:${d.line}` : ""}{d.repo ? ` (${d.repo})` : d.scope?.systems ? ` (precedent: ${d.scope.systems.join(", ")})` : ""}</td><td className="small">{d.reviewer}</td>
              <td className="small">{d.valid_until || "-"}</td>
              <td className="small" data-testid="approval-cell" onClick={(e) => e.stopPropagation()}>
                {d.approval_status === "pending" ? "pending (historical record)"
                  : d.second_approval.state === "approved" ? `✔ approved by ${d.second_approval.by}`
                  : d.second_approval.state === "rejected" ? `✖ rejected by ${d.second_approval.by}`
                  : d.superseded ? "-"
                  : !mayApprove ? "awaiting second reviewer"
                  : <span>awaiting second reviewer{" "}
                      <button data-testid="btn-approve" disabled={!approver || same(approver, d.reviewer)} title={same(approver, d.reviewer) ? "maker ≠ checker: you recorded this decision" : ""} onClick={() => decide(d, "approved")}>Approve</button>{" "}
                      <button className="ghost" disabled={!approver || same(approver, d.reviewer)} onClick={() => decide(d, "rejected")}>Reject</button></span>}
              </td>
              <td className="small">{d.supersedes_id ? `supersedes #${d.supersedes_id} ` : ""}{d.related_prior_id ? `based on #${d.related_prior_id}` : ""}{d.superseded ? " (superseded)" : ""}</td>
              <td className="small">{d.comment}</td>
            </tr>))}</tbody></table>
      </div>
      {lineage && <div className="card" data-testid="lineage"><h3>Lineage of decision</h3>
        {lineage.map((d) => <div key={d.id} className="small">#{d.id} · {d.created_at.slice(0, 10)} · {d.action} · <b>{d.disposition}</b> · {d.reviewer} · {d.comment}</div>)}</div>}
      {open?.f && <FindingDrawer scan={open.scan} finding={open.f} onClose={() => setOpen(null)} onChanged={() => { load(); openFinding({ scan_id: open.scan.id, fingerprint: open.f.fingerprint }); }} />}
    </div>
  );
}
