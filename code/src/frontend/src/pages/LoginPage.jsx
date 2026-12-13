import React, { useState } from "react";
import { api } from "../api.js";
import { ErrorBox } from "../components/ui.jsx";

export default function LoginPage({ onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setErr(null);
    try { const r = await api.login(username, password); setPassword(""); onLogin(r.user); }
    catch (x) { setErr(x); } finally { setBusy(false); }
  };
  return (
    <div className="login-wrap">
      <form className="card login" onSubmit={submit} data-testid="login-form">
        <div className="brand dark"><span className="logo">◆</span> ContextGuard<div className="tag">context-aware AppSec</div></div>
        <h2>Sign in</h2>
        <label>Username<input data-testid="login-username" autoComplete="username" autoFocus value={username} onChange={(e) => setUsername(e.target.value)} /></label>
        <label>Password<input data-testid="login-password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        <button className="primary" data-testid="login-submit" disabled={busy || !username || !password}>{busy ? "Signing in…" : "Sign in"}</button>
        <ErrorBox error={err} />
        <p className="muted small">Accounts are created by an admin (Account &amp; users page, or <code>python -m contextguard user add</code>).
          On first start the admin password is in <code>initial-admin-password</code> in the data folder unless <code>CG_ADMIN_PASSWORD</code> was set.</p>
      </form>
    </div>
  );
}
