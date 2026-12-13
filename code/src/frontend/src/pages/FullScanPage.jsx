import React, { useEffect, useState } from "react";
import { api } from "../api.js";
import FindingDrawer from "../components/FindingDrawer.jsx";
import FindingsTable from "../components/FindingsTable.jsx";
import { ErrorBox, Gate, SEV_ORDER, Spinner, Stat } from "../components/ui.jsx";
import { can, useSession } from "../session.js";

export default function FullScanPage() {
  const session = useSession();
  const [repos, setRepos] = useState([]);
  const [repo, setRepo] = useState("");
  const [scan, setScan] = useState(null);
  const [open, setOpen] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [upName, setUpName] = useState("");

  useEffect(() => { api.repos().then((rs) => { setRepos(rs); if (rs.length) setRepo(rs[0].name); }).catch(setErr); }, []);
  const run = async (fn) => { setBusy(true); setErr(null); try { await fn(); } catch (e) { setErr(e); } finally { setBusy(false); } };
  const reload = async () => { const s = await api.scan(scan.id); setScan(s); if (open) setOpen(s.findings.find((f) => f.fingerprint === open.fingerprint) || null); };

  return (
    <div>
      <h1>Full-repository analysis</h1>
      <p className="lead">Analyses the complete codebase, dependencies, configuration and infrastructure definitions. Every finding is validated
        (taint/reachability, sanitisers, test code, cross-file context) and ranked by severity × confidence × exploitability.</p>
      <div className="card row gap wrap">
        <label>Repository <select value={repo} onChange={(e) => setRepo(e.target.value)} data-testid="repo-select">
          {repos.map((r) => <option key={r.name} value={r.name}>{r.name} ({r.source}{r.read_only ? ", read-only" : ""}, {r.files} files)</option>)}</select></label>
        <button className="primary" data-testid="run-full" disabled={busy} onClick={() => run(async () => setScan(await api.fullScan(repo)))}>Run full scan</button>
        {scan && <button onClick={() => run(async () => setScan(await api.rescan(scan.id)))} disabled={busy}>Re-scan workspace</button>}
        <span className="sep" />
        {can(session, "admin") && <label className="small">Upload repo (.zip) <input placeholder="name" value={upName} onChange={(e) => setUpName(e.target.value)} style={{ width: 110 }} />
          <input type="file" accept=".zip" onChange={(e) => e.target.files[0] && upName && run(async () => { await api.upload(upName, e.target.files[0]); setRepos(await api.repos()); setRepo(upName); })} /></label>}
      </div>
      {busy && <Spinner text="Indexing repository, analysing, validating and correlating scanners…" />}
      <ErrorBox error={err} />
      {scan && (
        <>
          <Gate gate={scan.gate} />
          <div className="stats">
            <Stat label="actionable findings" value={scan.summary.actionable} />
            {SEV_ORDER.filter((s) => scan.summary.by_severity[s]).map((s) => <Stat key={s} label={s} value={scan.summary.by_severity[s]} tone={`sev-${s}`} />)}
            <Stat label="likely non-actionable" value={scan.summary.non_actionable} tone="muted" />
            <Stat label="prior decisions surfaced" value={(scan.summary.review.reviewed || 0) + (scan.summary.review.awaiting_confirmation || 0) + (scan.summary.review.needs_human_review || 0)} />
            <Stat label={`${scan.meta.files_scanned} files · ${scan.meta.loc_scanned} lines`} value={`${Math.round(scan.meta.analysis_ms)} ms`} />
          </div>
          <div className="muted small">Languages: {scan.meta.languages.join(", ")} · scanners: {scan.meta.scanners.join(", ")} ·
            <a href={`/api/scans/${scan.id}/report/sarif`} target="_blank"> SARIF</a> · <a href={`/api/scans/${scan.id}/report/traceability`} target="_blank">traceability report</a></div>
          <FindingsTable findings={scan.findings} onOpen={setOpen} />
        </>
      )}
      {open && <FindingDrawer scan={scan} finding={open} onClose={() => setOpen(null)} onChanged={reload} />}
    </div>
  );
}
