const token = () => localStorage.getItem("cg_token") || "";

async function req(method, path, body) {
  const headers = { "X-API-Token": token() };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error((data && data.detail) || res.statusText);
  return data;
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
  upload: async (name, file) => {
    const res = await fetch(`/api/repos/upload?name=${encodeURIComponent(name)}`, {
      method: "POST", headers: { "Content-Type": "application/zip", "X-API-Token": token() }, body: file });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || res.statusText);
    return data;
  },
};
