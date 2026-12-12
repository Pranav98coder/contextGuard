import React, { useEffect, useState } from "react";
import { api } from "../api.js";

export default function AuditPage() {
  const [audit, setAudit] = useState([]);
  const [scans, setScans] = useState([]);
  const [chain, setChain] = useState(null);
  const [token, setToken] = useState(localStorage.getItem("cg_token") || "");
  useEffect(() => { api.audit().then(setAudit).catch(() => {}); api.scans().then(setScans).catch(() => {});
    api.auditVerify().then(setChain).catch(() => {}); }, []);
  return (
    <div>
      <h1>Audit trail & reports</h1>
      <p className="lead">Append-only, hash-chained audit log of scans, decisions, remediations and deployments. Each scan exports SARIF (IDE / code scanning),
        a PR comment and a traceability report with the OWASP compliance view.</p>
      <div className="card">
        <h3>Scans</h3>
        <table className="findings"><thead><tr><th>Scan</th><th>Mode</th><th>When</th><th>Gate</th><th>Findings</th><th>Reports</th></tr></thead>
          <tbody>{scans.map((s) => (
            <tr key={s.id}><td className="mono small">{s.id}<div className="muted">{s.label}</div></td><td>{s.mode}</td><td className="small">{s.created_at.slice(0, 19).replace("T", " ")}</td>
              <td>{s.gate_passed ? "✔ passed" : "⛔ failed"}</td><td className="small">{JSON.stringify(s.summary.by_status)}</td>
              <td className="small"><a href={`/api/scans/${s.id}/report/sarif`} target="_blank">SARIF</a> · <a href={`/api/scans/${s.id}/report/pr-comment`} target="_blank">PR comment</a> · <a href={`/api/scans/${s.id}/report/traceability`} target="_blank">traceability</a> · <a href={`/api/scans/${s.id}/workspace-patch`} target="_blank">applied patch</a></td></tr>))}</tbody></table>
      </div>
      <div className="card">
        <h3>Audit log</h3>
        {chain && <p data-testid="audit-chain" className={chain.ok ? "small" : "small error"}>
          {chain.ok ? `✔ Hash chain intact: ${chain.checked} entries verified · head ${chain.head.slice(0, 16)}…`
                    : `⛔ Hash chain broken at entry #${chain.first_bad_id}: ${chain.reason}`}</p>}
        <table className="findings" data-testid="audit-table"><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Detail</th></tr></thead>
          <tbody>{audit.map((a) => <tr key={a.id}><td className="small">{a.ts.slice(0, 19).replace("T", " ")}</td><td>{a.actor}</td><td><b>{a.action}</b></td><td className="small">{a.details.summary}</td></tr>)}</tbody></table>
      </div>
      <div className="card small">API token (only if the server sets CG_API_TOKEN): <input value={token} onChange={(e) => { setToken(e.target.value); localStorage.setItem("cg_token", e.target.value); }} /></div>
    </div>
  );
}
