import React, { useEffect, useState } from "react";
import { api } from "../api.js";
import FindingDrawer from "../components/FindingDrawer.jsx";
import FindingsTable from "../components/FindingsTable.jsx";
import { Chip, ErrorBox, Gate, Stat } from "../components/ui.jsx";

const verdict = (g) => (g?.status || (g?.passed ? "passed" : "failed") || "").toUpperCase();
const tone = (g) => (g?.passed ? "ap-applicable" : "ap-not_approved");

export default function CiPage() {
  const [rows, setRows] = useState(null);
  const [scan, setScan] = useState(null);
  const [open, setOpen] = useState(null);
  const [err, setErr] = useState(null);
  const load = () => api.ciResults().then(setRows).catch(setErr);
  useEffect(() => { load(); }, []);
  const show = async (id) => { setErr(null); try { setScan(await api.scan(id)); setOpen(null); } catch (e) { setErr(e); } };
  const reload = async () => { const s = await api.scan(scan.id); setScan(s); load(); if (open) setOpen(s.findings.find((f) => f.fingerprint === open.fingerprint) || null); };

  return (
    <div>
      <h1>CI results</h1>
      <p className="lead">Every pull request the CI security gate checks is reported here: the same diff scan with whole-repository context,
        the verdict CI gave, and the verdict with this server's current decisions. Record and approve decisions here; the next CI run
        imports the approved ones, so a finding approved as a false positive stops blocking.</p>
      <ErrorBox error={err} />
      {rows && rows.length === 0 && (
        <div className="card small" data-testid="ci-empty">No results yet. To connect a repository's CI: create an account <span className="mono">ci</span> (role
          developer) and an API token for it on <b>Account &amp; users</b>, then in GitHub set the repository variable <span className="mono">CG_SERVER_URL</span> (this
          server's https:// address) and the secret <span className="mono">CG_SERVER_TOKEN</span>. The workflow must be able to reach this server
          (HTTPS deployment or a self-hosted runner). Details: docs/GIT_AND_CI.md.</div>)}
      {rows && rows.length > 0 && (
        <table className="findings card" data-testid="ci-table">
          <thead><tr><th>Reported</th><th>Repository</th><th>Change</th><th>CI verdict</th><th>Now</th><th>Blocking now</th><th>By</th><th></th></tr></thead>
          <tbody>{rows.map((r) => (
            <tr key={r.id} className={scan?.id === r.id ? "sel" : ""} onClick={() => show(r.id)} style={{ cursor: "pointer" }} data-testid="ci-row">
              <td>{r.created_at.slice(0, 16).replace("T", " ")}</td><td className="mono">{r.repo}</td>
              <td>{r.ci?.pr ? `PR #${r.ci.pr}` : r.ci?.ref || "-"}{r.ci?.sha && <span className="mono muted"> {r.ci.sha.slice(0, 7)}</span>}</td>
              <td><Chip kind={tone(r.ci?.reported_gate)}>{verdict(r.ci?.reported_gate)}</Chip></td>
              <td><Chip kind={tone(r.gate)}>{verdict(r.gate)}</Chip></td>
              <td>{r.blocking}</td><td className="mono">{r.ci?.reported_by}</td>
              <td>{r.ci?.run_url && <a href={r.ci.run_url} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}>CI run</a>}</td>
            </tr>))}</tbody>
        </table>)}
      {scan && (
        <div data-testid="ci-detail">
          <h2>{scan.label}</h2>
          <div className="muted small">CI verdict: <b>{verdict(scan.ci.reported_gate)}</b> ({scan.ci.reported_gate.summary}) · policy {scan.ci.reported_gate.policy} v{scan.ci.reported_gate.policy_version}
            {scan.ci.run_url && <> · <a href={scan.ci.run_url} target="_blank" rel="noreferrer">CI run</a></>}</div>
          <Gate gate={scan.gate} />
          <div className="stats">
            <Stat label="actionable findings" value={scan.summary.actionable} />
            <Stat label="changed files" value={(scan.diff || []).length} />
            <Stat label="awaiting approval" value={scan.summary.review.awaiting_approval || 0} />
            <Stat label="reviewed" value={scan.summary.review.reviewed || 0} />
          </div>
          <FindingsTable findings={scan.findings} onOpen={setOpen} groupByStatus />
        </div>)}
      {open && <FindingDrawer scan={scan} finding={open} onClose={() => setOpen(null)} onChanged={reload} />}
    </div>
  );
}
