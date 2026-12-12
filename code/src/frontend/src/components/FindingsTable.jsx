import React, { useMemo, useState } from "react";
import { Chip, Meter, Sev, Status, STATUS_ORDER } from "./ui.jsx";

export default function FindingsTable({ findings, onOpen, groupByStatus }) {
  const [filter, setFilter] = useState("");
  const [hideNA, setHideNA] = useState(false);
  const rows = useMemo(() => findings.filter((f) => (!hideNA || f.status !== "likely non-actionable") &&
    (!filter || `${f.title} ${f.location} ${f.rule_id} ${f.status} ${f.vuln_type}`.toLowerCase().includes(filter.toLowerCase()))), [findings, filter, hideNA]);
  const groups = groupByStatus ? STATUS_ORDER.map((s) => [s, rows.filter((f) => f.status === s)]).filter(([, r]) => r.length) : [["", rows]];
  return (
    <div className="card">
      <div className="toolbar">
        <input placeholder="Filter findings…" value={filter} onChange={(e) => setFilter(e.target.value)} data-testid="filter" />
        <label className="check"><input type="checkbox" checked={hideNA} onChange={(e) => setHideNA(e.target.checked)} /> hide non-actionable</label>
        <span className="muted">{rows.length} of {findings.length}</span>
      </div>
      {groups.map(([status, list]) => (
        <div key={status || "all"}>
          {status && <h4 className="group"><Status s={status} /> <span className="muted">{list.length}</span></h4>}
          <table className="findings" data-testid="findings-table">
            <thead><tr><th>Priority</th><th>Severity</th><th>Finding</th><th>Location</th>{!groupByStatus && <th>Status</th>}<th>Confidence</th><th>Exploitability</th><th>Review</th></tr></thead>
            <tbody>
              {list.map((f) => (
                <tr key={f.fingerprint + f.status} onClick={() => onOpen(f)} className="clickable" data-testid="finding-row">
                  <td className="prio">{f.priority}</td>
                  <td><Sev s={f.severity} /></td>
                  <td><div className="title">{f.title}</div><div className="muted small">{f.rule_id} · {f.cwe} · {f.vuln_type}{f.origin === "ai-assisted" ? " · AI-assisted code" : ""}</div></td>
                  <td className="mono">{f.location}</td>
                  {!groupByStatus && <td><Status s={f.status} /></td>}
                  <td><Meter value={f.confidence} label="confidence" /></td>
                  <td><Chip kind={`ex-${f.exploitability_label}`}>{f.exploitability_label}</Chip></td>
                  <td className="small">{f.review?.state === "unreviewed" ? <span className="muted">-</span> : <Chip kind={`rv-${f.review?.state}`}>{(f.review?.state || "").replaceAll("_", " ")}</Chip>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </div>
  );
}
