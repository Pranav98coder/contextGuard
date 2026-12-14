import React, { useEffect, useState } from "react";
import { api } from "./api.js";
import { Session } from "./session.js";
import FullScanPage from "./pages/FullScanPage.jsx";
import DiffPage from "./pages/DiffPage.jsx";
import MemoryPage from "./pages/MemoryPage.jsx";
import PipelinePage from "./pages/PipelinePage.jsx";
import AuditPage from "./pages/AuditPage.jsx";
import CiPage from "./pages/CiPage.jsx";
import AccountPage from "./pages/AccountPage.jsx";
import LoginPage from "./pages/LoginPage.jsx";

const PAGES = [
  { id: "full", label: "Full repository", sub: "Scenario A", el: FullScanPage },
  { id: "diff", label: "Diff analysis", sub: "Scenario B", el: DiffPage },
  { id: "memory", label: "Decision memory", sub: "Scenario C", el: MemoryPage },
  { id: "pipeline", label: "CI pipeline", sub: "End-to-end", el: PipelinePage },
  { id: "ci", label: "CI results", sub: "Pull requests", el: CiPage },
  { id: "audit", label: "Audit & reports", sub: "Traceability", el: AuditPage },
  { id: "account", label: "Account & users", sub: "Login and roles", el: AccountPage },
];

export default function App() {
  const [session, setSession] = useState(null);  // null while loading
  const [page, setPage] = useState(() => (location.hash || "#full").slice(1));
  const load = () => api.me().then((m) => setSession({ authEnabled: m.auth_enabled, user: m.user }))
    .catch(() => setSession({ authEnabled: true, user: null }));
  useEffect(() => {
    load();
    const out = () => setSession((s) => (s ? { ...s, user: null } : s));
    window.addEventListener("cg-signed-out", out);
    return () => window.removeEventListener("cg-signed-out", out);
  }, []);
  if (!session) return null;
  if (session.authEnabled && !session.user) {
    return <LoginPage onLogin={(user) => setSession({ authEnabled: true, user })} />;
  }
  const Current = (PAGES.find((p) => p.id === page) || PAGES[0]).el;
  const go = (id) => { setPage(id); location.hash = id; };
  const signOut = async () => { try { await api.logout(); } catch { /* already signed out */ } setSession({ ...session, user: null }); };
  const u = session.user;
  return (
    <Session.Provider value={session}>
      <div className="layout">
        <nav className="sidebar">
          <div className="brand"><span className="logo">◆</span> ContextGuard<div className="tag">context-aware AppSec</div></div>
          {PAGES.map((p) => (
            <button key={p.id} className={`nav ${page === p.id ? "active" : ""}`} onClick={() => go(p.id)} data-testid={`nav-${p.id}`}>
              <span>{p.id === "account" && u && u.role !== "admin" ? "Account" : p.label}</span><small>{p.sub}</small>
            </button>
          ))}
          <div className="foot">
            {u ? <div className="who" data-testid="signed-in-as">Signed in as <b>{u.username}</b> · {u.role}
                   <button className="link" data-testid="btn-sign-out" onClick={signOut}>Sign out</button></div>
               : <div className="who warn" data-testid="single-user-mode">Login off: local single-user mode</div>}
            Synthetic data only · offline-capable
          </div>
        </nav>
        <main><Current go={go} onSignedOut={() => setSession({ ...session, user: null })} /></main>
      </div>
    </Session.Provider>
  );
}
