"""Repositories added from Git (clone, fetch, compare branches), API tokens, and the CI gate reporting to the
website and reading its approved decisions."""
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import PATCHES, SAMPLE
from contextguard import gitrepos, remote

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

ADMIN_PW = "admin-password-1"
PW = "correct-horse-1"
SQLI = '''

def find_customer(name):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(f"SELECT id, email FROM users WHERE email = '{name}'")
    return [dict(r) for r in cur.fetchall()]
'''


def git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=cwd,
                          capture_output=True, text=True, check=True).stdout


@pytest.fixture()
def origin(tmp_path):
    """A 'remote' repository: main, a feature branch adding a SQL injection, then an unrelated commit on main."""
    repo = tmp_path / "origin"
    shutil.copytree(SAMPLE, repo)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    git(repo, "checkout", "-qb", "feature")
    with open(repo / "db.py", "a") as fh:
        fh.write(SQLI)
    git(repo, "commit", "-qam", "customer lookup")
    git(repo, "checkout", "-q", "main")
    with open(repo / "README.md", "a") as fh:
        fh.write("\nMore docs.\n")
    git(repo, "commit", "-qam", "docs")
    return repo


@pytest.fixture()
def app_on(svc, monkeypatch):
    monkeypatch.setenv("CG_AUTH", "on")
    monkeypatch.setenv("CG_ADMIN_USER", "admin")
    monkeypatch.setenv("CG_ADMIN_PASSWORD", ADMIN_PW)
    monkeypatch.setenv("CG_GIT_ALLOW_LOCAL", "1")
    from contextguard import api
    api.set_service(svc)
    for name, role in (("vera", "viewer"), ("dev", "developer"), ("appr", "approver"), ("ci", "developer")):
        svc.accounts.create(name, PW, role)
    return api.app


def login(app, username, password=PW):
    c = TestClient(app)
    assert c.post("/api/auth/login", json={"username": username, "password": password}).status_code == 200
    return c


def bearer(app, token):
    return TestClient(app, headers={"Authorization": f"Bearer {token}"})


# ------------------------------------------------------------------ URL and ref rules
def test_only_https_urls_to_allowed_hosts_and_plain_refs(monkeypatch):
    monkeypatch.delenv("CG_GIT_ALLOW_LOCAL", raising=False)
    monkeypatch.delenv("CG_GIT_HOSTS", raising=False)
    assert gitrepos.check_url("https://github.com/owner/repo.git/") == "https://github.com/owner/repo.git"
    for bad in ("http://github.com/o/r", "git@github.com:o/r.git", "ssh://github.com/o/r", "https://user:pw@github.com/o/r",
                "https://ghp_x@github.com/o/r", "https://github.com/o/r?x=1", "https://evil.example/o/r",
                "https://github.com:8443/o/r", "https://github.com/", "file:///etc", "/tmp", "ext::sh -c id"):
        with pytest.raises(ValueError):
            gitrepos.check_url(bad)
    monkeypatch.setenv("CG_GIT_HOSTS", "git.internal.example")
    assert gitrepos.check_url("https://git.internal.example/team/app")
    assert gitrepos.name_from_url("https://github.com/owner/My.Repo.git") == "My.Repo"
    for ok in ("main", "origin/feature/x-1", "HEAD~2", "v1.2.0", "a1b2c3d"):
        assert gitrepos.check_ref(ok) == ok
    for bad in ("-x", "--output=/tmp/x", "main..evil", "HEAD@{1}", "a b", "x;id", ""):
        with pytest.raises(ValueError):
            gitrepos.check_ref(bad)


# ------------------------------------------------------------------ add, compare, fetch
def test_add_from_git_compare_branches_and_fetch(app_on, svc, origin):
    admin, dev = login(app_on, "admin", ADMIN_PW), login(app_on, "dev")
    assert dev.post("/api/repos/git", json={"url": str(origin), "name": "shop"}).status_code == 403
    r = admin.post("/api/repos/git", json={"url": str(origin), "name": "shop"})
    assert r.status_code == 200, r.text
    assert r.json()["git"]["branch"] == "main"
    assert admin.post("/api/repos/git", json={"url": str(origin), "name": "shop"}).status_code == 400  # name taken
    repo = next(x for x in dev.get("/api/repos").json() if x["name"] == "shop")
    assert repo["source"] == "git" and repo["git"]["head"]["subject"] == "docs"
    names = {b["name"] for b in dev.get("/api/repos/shop/branches").json()}
    assert {"main", "feature"} <= names

    # compare branches like a pull request: only what 'feature' changed since it left main
    r = dev.post("/api/scans/diff", json={"repo": "shop", "base_ref": "origin/main", "head_ref": "origin/feature"})
    assert r.status_code == 200, r.text
    scan = r.json()
    assert [d["path"] for d in scan["diff"]] == ["db.py"]  # main's later README commit is not part of the change
    assert scan["refs"]["merge_base"] != scan["refs"]["base_sha"]
    assert any(f["rule_id"].startswith("PY-SQLI") and f["status"] == "newly introduced" and f["file"] == "db.py"
               for f in scan["findings"])
    assert "origin/feature against origin/main" in scan["label"]
    for bad in ("--output=/tmp/x", "main..feature"):
        assert dev.post("/api/scans/diff", json={"repo": "shop", "base_ref": bad, "head_ref": "origin/feature"}).status_code == 422
    assert dev.post("/api/scans/diff", json={"repo": "shop", "base_ref": "origin/nope", "head_ref": "origin/feature"}).status_code == 400

    # a new commit on the remote appears after Fetch latest
    with open(origin / "notes.txt", "w") as fh:
        fh.write("new\n")
    git(origin, "add", "notes.txt")
    git(origin, "commit", "-qm", "notes")
    assert login(app_on, "vera").post("/api/repos/shop/fetch").status_code == 403
    r = dev.post("/api/repos/shop/fetch")
    assert r.status_code == 200 and r.json()["new_commits"] == 1 and r.json()["head"]["subject"] == "notes"
    assert os.path.exists(os.path.join(svc.data_dir, "git", "shop", "notes.txt"))
    assert dev.post("/api/repos/acme-orders/fetch").status_code == 400  # not a Git repository of the website
    actions = [e["action"] for e in admin.get("/api/audit").json()]
    assert "repo.git_added" in actions and "repo.git_fetched" in actions


def test_clone_is_hardened(app_on, svc, origin, monkeypatch):
    os.symlink("/etc/hostname", origin / "leak")
    git(origin, "add", "leak")
    git(origin, "commit", "-qm", "symlink")
    monkeypatch.setenv("CG_GIT_TOKEN", "secret-token-value-123")
    admin = login(app_on, "admin", ADMIN_PW)
    assert admin.post("/api/repos/git", json={"url": str(origin), "name": "shop"}).status_code == 200
    clone = os.path.join(svc.data_dir, "git", "shop")
    assert not os.path.islink(os.path.join(clone, "leak"))  # checked out as a plain file holding the link text
    assert open(os.path.join(clone, "leak")).read() == "/etc/hostname"
    assert "secret-token" not in open(os.path.join(clone, ".git", "config")).read()
    monkeypatch.delenv("CG_GIT_ALLOW_LOCAL")
    assert admin.post("/api/repos/git", json={"url": str(origin), "name": "other"}).status_code == 400
    env = gitrepos._env("https://github.com/o/r")
    cfg = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(int(env["GIT_CONFIG_COUNT"]))}
    assert cfg["core.symlinks"] == "false" and cfg["protocol.allow"] == "never" and env["GIT_TERMINAL_PROMPT"] == "0"
    assert "Authorization: Basic" in cfg["http.https://github.com/.extraHeader"]  # only for the token's host
    env = gitrepos._env("https://gitlab.com/o/r")
    assert not any("extraHeader" in env[f"GIT_CONFIG_KEY_{i}"] for i in range(int(env["GIT_CONFIG_COUNT"])))


# ------------------------------------------------------------------ API tokens
def test_api_tokens(app_on, svc):
    admin = login(app_on, "admin", ADMIN_PW)
    assert login(app_on, "dev").post("/api/tokens", json={"username": "ci", "name": "ci"}).status_code == 403
    assert admin.post("/api/tokens", json={"username": "ci", "name": "x", "role": "admin"}).status_code == 422
    assert admin.post("/api/tokens", json={"username": "vera", "name": "too much", "role": "developer"}).status_code == 400
    r = admin.post("/api/tokens", json={"username": "ci", "name": "github actions", "role": "developer", "days": 30})
    assert r.status_code == 200, r.text
    token, tid = r.json()["token"], r.json()["id"]
    assert token.startswith("cgt_") and r.json()["state"] == "active"
    raw = sqlite3.connect(os.path.join(svc.data_dir, "auth.db")).execute("SELECT * FROM api_tokens").fetchall()
    assert token not in json.dumps(raw)  # only a hash is stored
    assert "token" not in admin.get("/api/tokens").json()[0]

    c = bearer(app_on, token)
    assert c.get("/api/auth/me").json()["user"]["username"] == "ci"
    assert c.get("/api/repos").status_code == 200
    assert c.get("/api/users").status_code == 403
    assert c.post("/api/decisions/1/approvals", json={}).status_code == 403  # a token never approves
    assert bearer(app_on, "cgt_wrong").get("/api/repos").status_code == 401
    assert bearer(app_on, "not-a-token").get("/api/repos").status_code == 401

    assert admin.post(f"/api/tokens/{tid}/revoke").json()["state"] == "revoked"
    assert c.get("/api/repos").status_code == 401
    token2 = admin.post("/api/tokens", json={"username": "ci", "name": "second"}).json()["token"]
    assert bearer(app_on, token2).get("/api/repos").status_code == 200
    svc.accounts.set_disabled("ci", True)
    assert bearer(app_on, token2).get("/api/repos").status_code == 401
    svc.accounts.set_disabled("ci", False)
    svc.accounts.conn.execute("UPDATE api_tokens SET expires_at='2000-01-01T00:00:00+00:00'")
    svc.accounts.conn.commit()
    assert bearer(app_on, token2).get("/api/repos").status_code == 401
    actions = [e["action"] for e in admin.get("/api/audit").json()]
    assert "token.created" in actions and "token.revoked" in actions


# ------------------------------------------------------------------ CI results and decisions
def _approved_false_positive(app_on, svc):
    """On the website: dev marks the PR-101 SQL injection a false positive, appr approves it."""
    scan = svc.scan_diff("acme-orders", patch_name="pr-101-customer-lookup-and-discounts")
    f = next(x for x in scan["findings"] if x["rule_id"].startswith("PY-SQLI") and x["status"] == "newly introduced")
    d = login(app_on, "dev").post(f"/api/scans/{scan['id']}/findings/{f['fingerprint']}/decisions",
                                  json={"disposition": "false_positive", "comment": "input is an internal enum"}).json()["decision"]
    assert login(app_on, "appr").post(f"/api/decisions/{d['id']}/approvals", json={"verdict": "approved"}).status_code == 200
    return f["fingerprint"]


def test_ci_reads_approved_decisions_and_reports_its_result(app_on, svc, tmp_path):
    from contextguard.service import Service
    fp = _approved_false_positive(app_on, svc)
    admin = login(app_on, "admin", ADMIN_PW)
    viewer_token = admin.post("/api/tokens", json={"username": "ci", "name": "read", "role": "viewer"}).json()["token"]
    ci_token = admin.post("/api/tokens", json={"username": "ci", "name": "ci"}).json()["token"]

    export = bearer(app_on, viewer_token).get("/api/decisions/export?repo=acme-orders").json()
    d = next(x for x in export["decisions"] if x["finding_fingerprint"] == fp)
    assert d["reviewer"] == "dev" and d["approvals"][0]["approver"] == "appr"
    assert not any((x.get("pattern") or {}).get("kind") == "historical" for x in export["decisions"])
    assert bearer(app_on, viewer_token).get("/api/decisions/export?repo=other").json()["decisions"] == []

    # the CI run: its own fresh memory; before the import the finding blocks, after it the approved decision applies
    ci = Service(data_dir=str(tmp_path / "ci-data"))
    before = ci.scan_diff("acme-orders", patch_name="pr-101-customer-lookup-and-discounts")
    assert fp in {b["fingerprint"] for b in before["gate"]["blocking"]}
    assert ci.import_decisions(export, origin="server")["added"] >= 1
    assert ci.import_decisions(export, origin="server") == {"added": 0, "approvals": 0, "skipped": 0}
    after = ci.scan_diff("acme-orders", patch_name="pr-101-customer-lookup-and-discounts")
    assert fp not in {b["fingerprint"] for b in after["gate"]["blocking"]}
    f = next(x for x in after["findings"] if x["fingerprint"] == fp)
    assert f["review"]["state"] == "reviewed" and f["review"]["approved_by"] == "appr"

    # ... and reports its scan to the website
    c = bearer(app_on, ci_token)
    payload = {"repo": "acme-orders", "scan": after, "pr": 7, "sha": "abc1234", "ref": "feature",
               "run_url": "https://github.com/o/r/actions/runs/1"}
    assert bearer(app_on, viewer_token).post("/api/ci/results", json=payload).status_code == 403
    r = c.post("/api/ci/results", json=payload)
    assert r.status_code == 200, r.text
    sid = r.json()["id"]
    assert sid.startswith("ci-") and r.json()["ci"]["reported_by"] == "ci"
    listed = login(app_on, "vera").get("/api/ci/results").json()
    assert listed[0]["id"] == sid and listed[0]["ci"]["pr"] == 7
    stored = c.get(f"/api/scans/{sid}").json()
    g = next(x for x in stored["findings"] if x["fingerprint"] == fp)
    assert g["review"]["state"] == "reviewed" and g["review"]["approved_by"] == "appr"  # this server's decision
    dev = login(app_on, "dev")
    r = dev.post(f"/api/scans/{sid}/findings/{fp}/fix")
    assert r.status_code == 400 and "no workspace" in r.json()["detail"]
    other = next(x for x in stored["findings"] if x["fingerprint"] != fp)
    assert dev.post(f"/api/scans/{sid}/findings/{other['fingerprint']}/decisions",
                    json={"disposition": "true_positive"}).status_code == 200

    bad = dict(payload, scan={"findings": [{"rule_id": "X"}]})
    assert c.post("/api/ci/results", json=bad).status_code == 400
    assert c.post("/api/ci/results", json=dict(payload, run_url="http://evil.example/x")).status_code == 400
    assert c.post("/api/ci/results", json=dict(payload, repo="../x")).status_code == 400
    assert c.post("/api/ci/results", content=b"not json", headers={"Content-Type": "application/json"}).status_code == 400


def test_server_url_rules(monkeypatch):
    assert remote.server_url("https://cg.example.com/") == "https://cg.example.com"
    assert remote.server_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    for bad in ("http://cg.example.com", "https://u:p@cg.example.com", "ftp://x", ""):
        with pytest.raises(ValueError):
            remote.server_url(bad)
    monkeypatch.delenv("CG_SERVER_TOKEN", raising=False)
    with pytest.raises(ValueError):
        remote.request("GET", "https://cg.example.com/api/repos")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_cli_as_in_the_ci_workflow(app_on, svc, tmp_path, monkeypatch):
    """The commands the security-gate workflow runs, against a live server: pull-decisions, diff --repo-name, push-result."""
    import uvicorn
    from contextguard import cli, service
    fp = _approved_false_positive(app_on, svc)
    token = login(app_on, "admin", ADMIN_PW).post("/api/tokens", json={"username": "ci", "name": "ci"}).json()["token"]
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app_on, host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    try:
        work = tmp_path / "checkout"
        shutil.copytree(SAMPLE, work)
        git(work, "init", "-q", "-b", "main")
        git(work, "add", "-A")
        git(work, "commit", "-qm", "base")
        git(work, "apply", os.path.join(PATCHES, "pr-101-customer-lookup-and-discounts.patch"))
        git(work, "commit", "-qam", "pr")
        monkeypatch.setattr(service, "DATA_DIR", str(tmp_path / "ci-data"))
        monkeypatch.setenv("CG_SERVER_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("CG_SERVER_TOKEN", token)
        assert cli.main(["remote", "pull-decisions", "--repo", "acme-orders"]) == 0
        out = tmp_path / "cg.json"
        cli.main(["diff", str(work), "--base", "main~1", "--head", "HEAD", "--repo-name", "acme-orders", "--json", str(out)])
        scan = json.loads(out.read_text())
        assert scan["repo"] == "acme-orders" and fp not in {b["fingerprint"] for b in scan["gate"]["blocking"]}
        assert cli.main(["remote", "push-result", str(out), "--repo", "acme-orders", "--pr", "3", "--sha", "abcdef1"]) == 0
        assert svc.ci_results()[0]["ci"]["pr"] == 3
        monkeypatch.setenv("CG_SERVER_TOKEN", "cgt_wrong")
        assert cli.main(["remote", "pull-decisions", "--repo", "acme-orders"]) == 1
    finally:
        server.should_exit = True
        th.join(timeout=10)
