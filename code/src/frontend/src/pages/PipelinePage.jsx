import React, { useEffect, useRef, useState } from "react";
import { api } from "../api.js";
import { Code } from "../components/ui.jsx";

const ICON = { passed: "✔", failed: "✘", info: "ℹ", running: "…" };

export default function PipelinePage() {
  const [patches, setPatches] = useState([]);
  const [patch, setPatch] = useState("");
  const [remediate, setRemediate] = useState(true);
  const [events, setEvents] = useState([]);
  const [running, setRunning] = useState(false);
  const es = useRef(null);
  const key = (p) => `${p.repo}::${p.name}`;
  useEffect(() => {
    api.patches().then((ps) => { setPatches(ps); if (ps.length) setPatch(key(ps.find((p) => p.name === "candidate-b") || ps[0])); });
    return () => es.current && es.current.close();
  }, []);
  const start = () => {
    setEvents([]); setRunning(true);
    const [repo, name] = patch.split("::");
    es.current = new EventSource(`/api/pipeline/run?repo=${encodeURIComponent(repo)}&patch=${encodeURIComponent(name)}&remediate=${remediate}`);
    es.current.onmessage = (m) => { const ev = JSON.parse(m.data); if (ev.stage) setEvents((x) => [...x, ev]); };
    es.current.addEventListener("end", () => { es.current.close(); setRunning(false); });
    es.current.onerror = () => {
      es.current.close(); setRunning(false);
      setEvents((x) => x.length ? x : [{ stage: "error", status: "failed", title: "Pipeline could not start",
        detail: "Running the pipeline needs the developer role; your session may also have expired." }]);
    };
  };
  const last = events[events.length - 1];
  return (
    <div>
      <h1>End-to-end CI workflow</h1>
      <p className="lead">Code submission → build → build-time scan → policy gate → developer feedback → remediation (verified patches) → re-scan →
        gate → deployment. Events stream live (server-sent events), like feedback in a PR check.</p>
      <div className="card row gap wrap">
        <label>Pull request <select value={patch} onChange={(e) => setPatch(e.target.value)}>{patches.map((p) => <option key={key(p)} value={key(p)}>{p.title}</option>)}</select></label>
        <label className="check"><input type="checkbox" checked={remediate} onChange={(e) => setRemediate(e.target.checked)} /> developer applies suggested fixes</label>
        <button className="primary" onClick={start} disabled={running} data-testid="run-pipeline">{running ? "Running…" : "Run pipeline"}</button>
      </div>
      <ol className="timeline" data-testid="timeline">
        {events.map((e, i) => (
          <li key={i} className={e.status} data-testid={`stage-${e.stage}`}>
            <div className="dot">{ICON[e.status] || "·"}</div>
            <div className="body">
              <div><b>{e.title}</b> <span className="muted small">[{e.stage}] {e.ts?.slice(11, 19)}</span></div>
              {e.stage === "feedback" ? <details><summary>PR comment (markdown posted to the pull request)</summary><pre className="md">{e.detail}</pre></details>
                : <div className="small">{e.detail}</div>}
              {e.data?.blocking?.length > 0 && <ul className="small">{e.data.blocking.map((b) => <li key={b.fingerprint}>⛔ {b.severity} {b.rule_id} {b.location} ({b.status})</li>)}</ul>}
              {e.data?.patch && <details><summary>patch</summary><Code text={e.data.patch} /></details>}
            </div>
          </li>
        ))}
      </ol>
      {last?.stage === "done" && <div className={`gate ${last.status === "passed" ? "pass" : "fail"}`} data-testid="pipeline-result"><strong>{last.title}</strong> {last.detail}</div>}
    </div>
  );
}
