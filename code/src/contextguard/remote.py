"""Client for a ContextGuard server, used by the CI security gate:

    contextguard remote pull-decisions --repo NAME        approved decisions -> this run's decision memory
    contextguard remote push-result cg.json --repo NAME   the scan -> the server's "CI results" page

Server: --server or CG_SERVER_URL (https://..., or http:// only to this machine). Token: CG_SERVER_TOKEN, an API token
an admin created on the server (Account & users -> API tokens); it is read from the environment, never an argument.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request

LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def server_url(url: str | None) -> str:
    url = (url or os.environ.get("CG_SERVER_URL") or "").strip().rstrip("/")
    p = urllib.parse.urlsplit(url)
    if not p.hostname:
        raise ValueError("no server: pass --server or set CG_SERVER_URL")
    if p.scheme != "https" and not (p.scheme == "http" and p.hostname in LOOPBACK):
        raise ValueError("the server URL must be https:// (http:// only for this machine), so the token is never sent in clear")
    if p.username or p.password or p.query or p.fragment:
        raise ValueError("the server URL must not contain credentials, a query or a fragment")
    return url


def _token() -> str:
    token = (os.environ.get("CG_SERVER_TOKEN") or "").strip()
    if not token:
        raise ValueError("CG_SERVER_TOKEN is not set (an API token from the server's Account & users page)")
    return token


def request(method: str, url: str, body: dict | None = None, timeout: int = 120) -> dict:
    data = None if body is None else json.dumps(body, default=str).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {_token()}", "Accept": "application/json", "User-Agent": "contextguard-cli",
        **({"Content-Type": "application/json"} if data is not None else {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - scheme checked in server_url()
            return json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode("utf-8")).get("detail")
        except ValueError:
            detail = e.reason
        raise RuntimeError(f"server answered {e.code}: {detail}") from None
    except urllib.error.URLError as e:
        raise RuntimeError(f"cannot reach the server: {e.reason}") from None


def pull_decisions(svc, server: str | None, repo: str) -> dict:
    base = server_url(server)
    data = request("GET", f"{base}/api/decisions/export?repo={urllib.parse.quote(repo)}")
    return svc.import_decisions(data, origin=urllib.parse.urlsplit(base).hostname or "server", actor="ci")


def push_result(server: str | None, repo: str, scan: dict, pr: int | None = None, sha: str | None = None,
                ref: str | None = None, run_url: str | None = None) -> dict:
    base = server_url(server)
    body = {"repo": repo, "scan": scan, "pr": pr, "sha": sha, "ref": ref, "run_url": run_url}
    return request("POST", f"{base}/api/ci/results", {k: v for k, v in body.items() if v not in (None, "")})
