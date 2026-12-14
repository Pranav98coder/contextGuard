import React, { useEffect, useState } from "react";
import { api } from "../api.js";
import { Chip, ErrorBox } from "../components/ui.jsx";
import { useSession } from "../session.js";

const ROLES = ["viewer", "developer", "approver", "admin"];
const ROLE_HELP = {
  viewer: "read scans, findings, decisions, reports and the audit log",
  developer: "+ run scans and the pipeline, propose / verify / apply fixes, record decisions",
  approver: "+ approve or reject someone else's decision (maker ≠ checker)",
  admin: "+ add repositories (upload or Git) and manage users and API tokens",
};

function ChangePassword({ onSignedOut }) {
  const [cur, setCur] = useState(""); const [next, setNext] = useState(""); const [again, setAgain] = useState("");
  const [err, setErr] = useState(null);
  const submit = async (e) => {
    e.preventDefault(); setErr(null);
    if (next !== again) { setErr(new Error("the new passwords do not match")); return; }
    try { await api.changePassword(cur, next); onSignedOut(); } catch (x) { setErr(x); }
  };
  return (
    <form className="card" onSubmit={submit}>
      <h3>Change my password</h3>
      <div className="row gap wrap">
        <label>Current<input type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} /></label>
        <label>New (10+ characters)<input type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} /></label>
        <label>Repeat<input type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} /></label>
        <button disabled={!cur || next.length < 10}>Change password</button>
      </div>
      <p className="muted small">Changing it signs you out everywhere.</p>
      <ErrorBox error={err} />
    </form>
  );
}

function Users({ me, users, setUsers }) {
  const [form, setForm] = useState({ username: "", display_name: "", role: "developer", password: "" });
  const [err, setErr] = useState(null); const [note, setNote] = useState(null);
  const load = () => api.users().then(setUsers).catch(setErr);
  useEffect(() => { load(); }, []);
  const act = async (fn, msg) => { setErr(null); setNote(null); try { await fn(); setNote(msg); load(); } catch (x) { setErr(x); } };
  return (
    <div className="card" data-testid="users">
      <h3>Users ({users.length})</h3>
      <table className="findings" data-testid="users-table"><thead><tr><th>Username</th><th>Name</th><th>Role</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>{users.map((u) => (
          <tr key={u.username} data-testid={`user-${u.username}`}>
            <td className="mono">{u.username}{u.username === me.username ? " (you)" : ""}</td><td>{u.display_name}</td>
            <td><select data-testid="user-role" value={u.role} onChange={(e) => act(() => api.updateUser(u.username, { role: e.target.value }), `${u.username} is now ${e.target.value}`)}>
              {ROLES.map((r) => <option key={r}>{r}</option>)}</select></td>
            <td>{u.disabled ? <Chip kind="ap-not_approved">disabled</Chip> : u.locked ? <Chip kind="ap-expired">locked</Chip> : <Chip kind="ap-applicable">active</Chip>}</td>
            <td className="row gap">
              <button className="ghost" onClick={() => act(() => api.updateUser(u.username, { disabled: !u.disabled }), `${u.username} ${u.disabled ? "enabled" : "disabled"}`)}>{u.disabled ? "Enable" : "Disable"}</button>
              <button className="ghost" onClick={() => { const p = window.prompt(`New password for ${u.username} (10+ characters)`); if (p) act(() => api.updateUser(u.username, { password: p }), `password of ${u.username} reset`); }}>Reset password</button>
            </td>
          </tr>))}</tbody></table>
      <h3>Add user</h3>
      <form className="row gap wrap" onSubmit={(e) => { e.preventDefault(); act(async () => { await api.createUser(form); setForm({ ...form, username: "", display_name: "", password: "" }); }, `user ${form.username} created`); }}>
        <label>Username<input data-testid="new-username" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value.toLowerCase() })} placeholder="e.g. priya.s" /></label>
        <label>Display name<input data-testid="new-name" value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} /></label>
        <label>Role<select data-testid="new-role" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>{ROLES.map((r) => <option key={r}>{r}</option>)}</select></label>
        <label>Initial password<input data-testid="new-password" type="password" autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></label>
        <button className="primary" data-testid="btn-create-user" disabled={!form.username || form.password.length < 10}>Add user</button>
      </form>
      {note && <div className="ok" data-testid="users-msg">{note}</div>}
      <ErrorBox error={err} />
      <table className="small roles"><tbody>{ROLES.map((r) => <tr key={r}><td><b>{r}</b></td><td>{ROLE_HELP[r]}</td></tr>)}</tbody></table>
    </div>
  );
}

function Tokens({ users }) {
  const [tokens, setTokens] = useState([]);
  const [form, setForm] = useState({ username: "", name: "github actions", role: "developer", days: 90 });
  const [created, setCreated] = useState(null);
  const [err, setErr] = useState(null);
  const load = () => api.tokens().then(setTokens).catch(setErr);
  useEffect(() => { load(); }, []);
  const eligible = users.filter((u) => !u.disabled && u.role !== "viewer");
  const username = form.username || eligible[0]?.username || "";
  const create = async (e) => {
    e.preventDefault(); setErr(null); setCreated(null);
    try { setCreated(await api.createToken({ ...form, username, days: Number(form.days) })); load(); } catch (x) { setErr(x); }
  };
  return (
    <div className="card" data-testid="tokens">
      <h3>API tokens (for CI)</h3>
      <p className="muted small">The CI security gate signs in with a token instead of a password: it reads approved decisions and reports
        each pull request's result. A token acts for its account with at most the <b>developer</b> role, so automation can never approve
        or administer. Use a dedicated account (e.g. <span className="mono">ci</span>, role developer). The token is shown once; only a hash is stored.</p>
      <form className="row gap wrap" onSubmit={create}>
        <label>Account<select data-testid="token-user" value={username} onChange={(e) => setForm({ ...form, username: e.target.value })}>
          {eligible.map((u) => <option key={u.username} value={u.username}>{u.username} ({u.role})</option>)}</select></label>
        <label>Name<input data-testid="token-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
        <label>Role<select data-testid="token-role" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
          <option>developer</option><option>viewer</option></select></label>
        <label>Valid (days)<input data-testid="token-days" type="number" min="1" max="365" value={form.days} onChange={(e) => setForm({ ...form, days: e.target.value })} style={{ width: 80 }} /></label>
        <button className="primary" data-testid="btn-create-token" disabled={!username || form.name.trim().length < 2}>Create token</button>
      </form>
      {created && <div className="ok" data-testid="new-token">Copy this token now, it will not be shown again:
        <div className="mono tokenbox">{created.token}</div>
        Save it as the repository secret <span className="mono">CG_SERVER_TOKEN</span> (GitHub → Settings → Secrets and variables → Actions).</div>}
      <ErrorBox error={err} />
      <table className="findings" data-testid="tokens-table"><thead><tr><th>Name</th><th>Account</th><th>Role</th><th>Token</th><th>Expires</th><th>Last used</th><th>State</th><th></th></tr></thead>
        <tbody>{tokens.map((t) => (
          <tr key={t.id}><td>{t.name}</td><td className="mono">{t.username}</td><td>{t.role}</td><td className="mono">{t.prefix}…</td>
            <td>{t.expires_at.slice(0, 10)}</td><td>{t.last_used_at ? t.last_used_at.slice(0, 16).replace("T", " ") : "never"}</td>
            <td><Chip kind={t.state === "active" ? "ap-applicable" : "ap-not_approved"}>{t.state}</Chip></td>
            <td>{t.state === "active" && <button className="ghost" onClick={async () => { try { await api.revokeToken(t.id); load(); } catch (x) { setErr(x); } }}>Revoke</button>}</td>
          </tr>))}</tbody></table>
    </div>
  );
}

function Admin({ me }) {
  const [users, setUsers] = useState([]);
  return <><Users me={me} users={users} setUsers={setUsers} /><Tokens users={users} /></>;
}

export default function AccountPage({ onSignedOut }) {
  const { authEnabled, user } = useSession();
  if (!authEnabled) {
    return (<div><h1>Account</h1>
      <div className="card">Login is turned off (<code>CG_AUTH=off</code>): local single-user mode. Names are typed in and not verified,
        so maker ≠ checker is not enforced by identity. Turn login on before sharing this dashboard.</div></div>);
  }
  return (
    <div>
      <h1>{user.role === "admin" ? "Account & users" : "Account"}</h1>
      <p className="lead">Signed in as <b>{user.display_name}</b> (<span className="mono">{user.username}</span>, role <b>{user.role}</b>).
        Every decision, approval and audit entry you make is recorded under this identity.</p>
      <ChangePassword onSignedOut={onSignedOut} />
      {user.role === "admin" && <Admin me={user} />}
    </div>
  );
}
