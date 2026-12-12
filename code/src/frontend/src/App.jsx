import React, { useState } from "react";
import FullScanPage from "./pages/FullScanPage.jsx";
import DiffPage from "./pages/DiffPage.jsx";
import MemoryPage from "./pages/MemoryPage.jsx";
import PipelinePage from "./pages/PipelinePage.jsx";
import AuditPage from "./pages/AuditPage.jsx";

const PAGES = [
  { id: "full", label: "Full repository", sub: "Scenario A", el: FullScanPage },
  { id: "diff", label: "Diff analysis", sub: "Scenario B", el: DiffPage },
  { id: "memory", label: "Decision memory", sub: "Scenario C", el: MemoryPage },
  { id: "pipeline", label: "CI pipeline", sub: "End-to-end", el: PipelinePage },
  { id: "audit", label: "Audit & reports", sub: "Traceability", el: AuditPage },
];

export default function App() {
  const [page, setPage] = useState(() => (location.hash || "#full").slice(1));
  const Current = (PAGES.find((p) => p.id === page) || PAGES[0]).el;
  const go = (id) => { setPage(id); location.hash = id; };
  return (
    <div className="layout">
      <nav className="sidebar">
        <div className="brand"><span className="logo">◆</span> ContextGuard<div className="tag">context-aware AppSec</div></div>
        {PAGES.map((p) => (
          <button key={p.id} className={`nav ${page === p.id ? "active" : ""}`} onClick={() => go(p.id)} data-testid={`nav-${p.id}`}>
            <span>{p.label}</span><small>{p.sub}</small>
          </button>
        ))}
        <div className="foot">Synthetic data only · offline-capable</div>
      </nav>
      <main><Current go={go} /></main>
    </div>
  );
}
