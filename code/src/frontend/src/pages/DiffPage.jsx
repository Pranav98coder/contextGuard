import React, { useEffect, useMemo, useState } from "react";
import { api } from "../api.js";
import FindingDrawer from "../components/FindingDrawer.jsx";
import FindingsTable from "../components/FindingsTable.jsx";
import { Chip, Code, ErrorBox, Gate, Spinner, Stat, Status, STATUS_ORDER } from "../components/ui.jsx";

const KIND_HELP = {
  change: "changed lines", enclosing: "enclosing function", caller: "caller up to entry point", callee: "called by changed code",
  data_flow: "source → sink path through the change", auth_control: "authn/authz guarding changed routes", app_config: "app entry-point config",
  peer_pattern: "protected sibling route (the established pattern)",
  configuration: "configuration read by changed code", dependency: "dependency manifest", api_contract: "OpenAPI contract", test: "tests for verification",
  iac: "infrastructure", consumer: "client code calling changed endpoints",
};

export default function DiffPage() {
  const [patches, setPatches] = useState([]);
  const [patch, setPatch] = useState("");
  const [repos, setRepos] = useState([]);
  const [customRepo, setCustomRepo] = useState("");
  const [custom, setCustom] = useState("");
  const [scan, setScan] = useState(null);
  const [open, setOpen] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [diffText, setDiffText] = useState("");

  const key = (p) => `${p.repo}::${p.name}`;
  const current = patches.find((p) => key(p) === patch);
  useEffect(() => {
    api.patches().then((ps) => { setPatches(ps); if (ps.length) setPatch(key(ps.find((p) => p.name === "candidate-b") || ps[0])); }).catch(setErr);
    api.repos().then((rs) => { setRepos(rs); if (rs.length) setCustomRepo(rs[0].name); }).catch(() => {});
  }, []);
  useEffect(() => { if (current) api.get(`/api/patches/${current.name}?repo=${encodeURIComponent(current.repo)}`).then(setDiffText).catch(() => {}); }, [patch]);
  const run = async () => {
    setBusy(true); setErr(null);
    try { setScan(await api.diffScan(patch === "custom" ? { repo: customRepo, patch_text: custom } : { repo: current.repo, patch_name: current.name })); }
    catch (e) { setErr(e); } finally { setBusy(false); }
  };
  const reload = async () => { const s = await api.scan(scan.id); setScan(s); if (open) setOpen(s.findings.find((f) => f.fingerprint === open.fingerprint) || null); };
  const byKind = useMemo(() => {
    const m = {};
    (scan?.context.items || []).forEach((i) => { (m[i.kind] = m[i.kind] || []).push(i); });
    return m;
  }, [scan]);

  return (
    <div>
      <h1>Diff-based, context-aware analysis</h1>
      <p className="lead">Starts from the changed lines, then retrieves only the unchanged repository context needed to judge security impact -
        and explains why each piece was selected (or skipped). Findings are classified relative to the change.</p>
      <div className="card">
        <div className="row gap wrap">
          <label>Change <select value={patch} onChange={(e) => setPatch(e.target.value)} data-testid="patch-select">
            {patches.map((p) => <option key={key(p)} value={key(p)}>{p.title}</option>)}
            <option value="custom">Paste a unified diff…</option></select></label>
          {patch === "custom" && <label>Against repository <select value={customRepo} onChange={(e) => setCustomRepo(e.target.value)} data-testid="custom-repo">
            {repos.map((r) => <option key={r.name} value={r.name}>{r.name}</option>)}</select></label>}
          <button className="primary" onClick={run} disabled={busy} data-testid="run-diff">Analyse change</button>
          {scan && <button onClick={async () => { setBusy(true); try { setScan(await api.rescan(scan.id)); } catch (e) { setErr(e); } finally { setBusy(false); } }}>Re-scan workspace</button>}
        </div>
        <p className="muted small">{current?.description}</p>
        {patch === "custom" ? <textarea rows={8} className="mono" value={custom} onChange={(e) => setCustom(e.target.value)} placeholder="diff --git a/app.py b/app.py ..." />
          : <details><summary>Show diff</summary><Code text={diffText} /></details>}
      </div>
      {busy && <Spinner text="Indexing base & head, expanding context, analysing scope, classifying…" />}
      <ErrorBox error={err} />
      {scan && (
        <>
          <Gate gate={scan.gate} />
          <div className="stats">
            {STATUS_ORDER.filter((s) => scan.summary.by_status[s]).map((s) => <div key={s} className="stat"><div className="v">{scan.summary.by_status[s]}</div><div className="l"><Status s={s} /></div></div>)}
            <Stat label={`context: ${scan.context.stats.files_selected}/${scan.context.stats.files_total} files`} value={`${scan.context.stats.lines_selected} lines`} />
            <Stat label={`${scan.context.stats.percent_of_repo}% of repo · total time`} value={`${Math.round(scan.meta.timing_ms.total)} ms`} />
          </div>
          <div className="grid2">
            <div className="card" data-testid="context-panel">
              <h3>Context selected ({scan.context.items.length} items)</h3>
              {Object.entries(byKind).map(([kind, items]) => (
                <div key={kind} className="ctx-group">
                  <h4><Chip kind={`k-${kind}`}>{kind}</Chip> <span className="muted small">{KIND_HELP[kind]}</span></h4>
                  {items.map((i) => (
                    <details key={i.id} className="ctx-item">
                      <summary><span className="mono">{i.file}:{i.start}-{i.end}</span> {i.symbol !== i.file && !i.symbol.includes("/") && <b>{i.symbol.split(".").slice(-1)[0]}</b>}
                        <div className="reason">{i.reason.split(" | ").map((r, k) => <div key={k}>• {r}</div>)}</div></summary>
                      <Code text={i.preview} />
                    </details>
                  ))}
                </div>
              ))}
              <h4>Considered but not selected</h4>
              {scan.context.skipped.map((s, i) => <div key={i} className="small skipped">✕ <b>{s.kind}</b> {(s.files || []).join(", ")} - {s.reason}</div>)}
              {scan.context.notes.length > 0 && <><h4>Observations</h4>{scan.context.notes.map((n, i) => <div key={i} className="small note">! {n}</div>)}</>}
            </div>
            <div>
              <div className="card small">
                <h3>Changed files</h3>
                {scan.diff.map((d) => <div key={d.path} className="mono">{d.status === "added" ? "A" : d.status === "deleted" ? "D" : "M"} {d.path} <span className="add">+{d.added}</span> <span className="del">-{d.removed}</span></div>)}
              </div>
              <FindingsTable findings={scan.findings} onOpen={setOpen} groupByStatus />
            </div>
          </div>
        </>
      )}
      {open && <FindingDrawer scan={scan} finding={open} onClose={() => setOpen(null)} onChanged={reload} />}
    </div>
  );
}
