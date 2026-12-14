// The session is an HttpOnly cookie set by /api/auth/login; fetch sends it on same-origin requests.
function check(res, data, path) {
  if (res.status === 401 && !path.startsWith("/api/auth/")) window.dispatchEvent(new Event("cg-signed-out"));
  if (!res.ok) throw new Error((data && data.detail) || res.statusText);
  return data;
}

async function req(method, path, body) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { method, headers, credentials: "same-origin", body: body === undefined ? undefined : JSON.stringify(body) });
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("json") ? await res.json() : await res.text();
  return check(res, data, path);
}

export const api = {
  get: (p) => req("GET", p),
  post: (p, b = {}) => req("POST", p, b),
  repos: () => req("GET", "/api/repos"),
  patches: () => req("GET", "/api/patches"),
  scans: () => req("GET", "/api/scans"),
  scan: (id) => req("GET", `/api/scans/${id}`),
  fullScan: (repo) => req("POST", "/api/scans/full", { repo }),
  diffScan: (body) => req("POST", "/api/scans/diff", body),
  fix: (s, f) => req("POST", `/api/scans/${s}/findings/${f}/fix`),
  verify: (s, f) => req("POST", `/api/scans/${s}/findings/${f}/verify`),
  apply: (s, f) => req("POST", `/api/scans/${s}/findings/${f}/apply`),
  rescan: (s) => req("POST", `/api/scans/${s}/rescan`),
  explain: (s, f) => req("GET", `/api/scans/${s}/findings/${f}/explain`),
  decide: (s, f, body) => req("POST", `/api/scans/${s}/findings/${f}/decisions`, body),
  decisions: () => req("GET", "/api/decisions"),
  queue: () => req("GET", "/api/decisions/review-queue"),
  history: (id) => req("GET", `/api/decisions/${id}/history`),
  approve: (id, body) => req("POST", `/api/decisions/${id}/approvals`, body),
  audit: () => req("GET", "/api/audit"),
  auditVerify: () => req("GET", "/api/audit/verify"),
  meta: () => req("GET", "/api/meta"),
  me: () => req("GET", "/api/auth/me"),
  login: (username, password) => req("POST", "/api/auth/login", { username, password }),
  logout: () => req("POST", "/api/auth/logout"),
  changePassword: (current_password, new_password) => req("POST", "/api/auth/password", { current_password, new_password }),
  users: () => req("GET", "/api/users"),
  createUser: (body) => req("POST", "/api/users", body),
  updateUser: (name, body) => req("POST", `/api/users/${encodeURIComponent(name)}`, body),
  addGitRepo: (body) => req("POST", "/api/repos/git", body),
  fetchRepo: (name) => req("POST", `/api/repos/${encodeURIComponent(name)}/fetch`),
  branches: (name) => req("GET", `/api/repos/${encodeURIComponent(name)}/branches`),
  ciResults: () => req("GET", "/api/ci/results"),
  tokens: () => req("GET", "/api/tokens"),
  createToken: (body) => req("POST", "/api/tokens", body),
  revokeToken: (id) => req("POST", `/api/tokens/${id}/revoke`),
  upload: async (name, file) => {
    const res = await fetch(`/api/repos/upload?name=${encodeURIComponent(name)}`, {
      method: "POST", headers: { "Content-Type": "application/zip" }, credentials: "same-origin", body: file });
    return check(res, await res.json(), "/api/repos/upload");
  },
};
