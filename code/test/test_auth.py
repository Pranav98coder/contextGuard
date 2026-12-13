"""Login, roles and identity binding (CG_AUTH=on)."""
import os
import stat

import pytest
from fastapi.testclient import TestClient

from contextguard import auth

ADMIN_PW = "admin-password-1"
PW = "correct-horse-1"


@pytest.fixture()
def app_on(svc, monkeypatch):
    monkeypatch.setenv("CG_AUTH", "on")
    monkeypatch.setenv("CG_ADMIN_USER", "admin")
    monkeypatch.setenv("CG_ADMIN_PASSWORD", ADMIN_PW)
    from contextguard import api
    api.set_service(svc)  # creates the admin on first start
    return api.app


def client_for(app, username=None, password=PW):
    c = TestClient(app)
    if username:
        r = c.post("/api/auth/login", json={"username": username, "password": password})
        assert r.status_code == 200, r.text
    return c


@pytest.fixture()
def team(app_on, svc):
    for name, role in (("vera", "viewer"), ("dev", "developer"), ("dev2", "developer"), ("appr", "approver")):
        svc.accounts.create(name, PW, role, name.title())
    return app_on


def test_passwords_are_hashed_and_checked():
    h = auth.hash_password("s3cret-password", rounds=1000)
    assert "s3cret" not in h and h.startswith("pbkdf2_sha256$1000$")
    assert auth.check_password("s3cret-password", h) and not auth.check_password("wrong-password", h)


def test_everything_but_health_and_login_needs_a_session(app_on):
    c = TestClient(app_on)
    assert c.get("/api/health").status_code == 200
    for method, path in (("get", "/api/auth/me"), ("get", "/api/repos"), ("get", "/api/scans"), ("get", "/api/audit"), ("get", "/api/v1/decisions"),
                         ("post", "/api/scans/full"), ("get", "/api/pipeline/run"), ("get", "/api/users")):
        assert getattr(c, method)(path).status_code == 401, path


def test_login_sets_a_safe_cookie_and_logout_ends_the_session(app_on, svc):
    c = TestClient(app_on)
    r = c.post("/api/auth/login", json={"username": "Admin", "password": ADMIN_PW})
    assert r.status_code == 200 and r.json()["user"]["role"] == "admin"
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert c.get("/api/auth/me").json()["user"]["username"] == "admin"
    token = c.cookies.get("cg_session")
    stored = svc.accounts.conn.execute("SELECT token_hash FROM sessions").fetchall()
    assert stored and all(row[0] != token for row in stored)  # only a hash is kept
    assert c.post("/api/auth/logout").status_code == 200
    c.cookies.set("cg_session", token)  # replaying the old cookie does not work
    assert c.get("/api/repos").status_code == 401
    actions = [e["action"] for e in svc.store.audit_log()]
    assert "auth.login" in actions and "auth.logout" in actions


def test_wrong_passwords_lock_the_account(app_on, svc):
    c = TestClient(app_on)
    for _ in range(auth.MAX_FAILURES):
        assert c.post("/api/auth/login", json={"username": "admin", "password": "nope-nope-nope"}).status_code == 401
    r = c.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW})
    assert r.status_code == 401 and "try again later" in r.json()["detail"]
    assert c.post("/api/auth/login", json={"username": "ghost", "password": "whatever-123"}).json()["detail"] == \
        "invalid username or password"
    assert any(e["action"] == "auth.login_failed" for e in svc.store.audit_log())


def test_roles_limit_what_each_user_can_do(team):
    viewer, dev = client_for(team, "vera"), client_for(team, "dev")
    assert viewer.get("/api/repos").status_code == 200
    r = viewer.post("/api/scans/full", json={"repo": "acme-orders"})
    assert r.status_code == 403 and "developer role" in r.json()["detail"]
    s = dev.post("/api/scans/full", json={"repo": "acme-orders"})
    assert s.status_code == 200
    assert dev.post("/api/repos/upload?name=x", content=b"zip").status_code == 403  # admins only
    assert dev.get("/api/users").status_code == 403
    assert dev.post("/api/decisions/1/approvals", json={"verdict": "approved"}).status_code == 403  # approvers only
    scan_audit = next(e for e in dev.get("/api/audit").json() if e["action"] == "scan.full")
    assert scan_audit["actor"] == "dev"  # the audit names the signed-in user


def test_identity_comes_from_the_session_not_the_request(team, svc):
    dev, dev2, appr = client_for(team, "dev"), client_for(team, "dev2"), client_for(team, "appr")
    s = dev.post("/api/scans/full", json={"repo": "acme-orders"}).json()
    fp = next(f["fingerprint"] for f in s["findings"] if f["location"] == "files.py:7")
    d = dev.post(f"/api/scans/{s['id']}/findings/{fp}/decisions",
                 json={"disposition": "accepted_risk", "reviewer": "Somebody Else", "comment": "test"}).json()["decision"]
    assert d["reviewer"] == "dev"  # the typed name is ignored
    # a developer cannot approve at all; an approver cannot pretend to be someone else
    assert dev2.post(f"/api/decisions/{d['id']}/approvals", json={"approver": "appr"}).status_code == 403
    r = appr.post(f"/api/decisions/{d['id']}/approvals", json={"approver": "dev", "verdict": "approved"})
    assert r.status_code == 200 and r.json()["decision"]["second_approval"]["by"] == "appr"
    assert r.json()["decision"]["second_approval"]["state"] == "approved"


def test_an_approver_cannot_approve_their_own_decision(team):
    appr = client_for(team, "appr")
    s = appr.post("/api/scans/full", json={"repo": "acme-orders"}).json()
    fp = next(f["fingerprint"] for f in s["findings"] if f["location"] == "files.py:7")
    d = appr.post(f"/api/scans/{s['id']}/findings/{fp}/decisions",
                  json={"disposition": "accepted_risk", "comment": "mine"}).json()["decision"]
    r = appr.post(f"/api/decisions/{d['id']}/approvals", json={"verdict": "approved"})
    assert r.status_code == 400 and "maker != checker" in r.json()["detail"]


def test_admin_manages_users_and_the_last_admin_is_protected(app_on, svc):
    admin = client_for(app_on, "admin", ADMIN_PW)
    r = admin.post("/api/users", json={"username": "newbie", "password": "short", "role": "viewer"})
    assert r.status_code == 400  # password too short
    assert admin.post("/api/users", json={"username": "newbie", "password": PW, "role": "viewer"}).status_code == 200
    newbie = client_for(app_on, "newbie")
    assert newbie.post("/api/scans/full", json={"repo": "acme-orders"}).status_code == 403
    assert admin.post("/api/users/newbie", json={"role": "developer"}).json()["role"] == "developer"
    assert newbie.post("/api/scans/full", json={"repo": "acme-orders"}).status_code == 200  # role read per request
    assert admin.post("/api/users/newbie", json={"disabled": True}).json()["disabled"] is True
    assert newbie.get("/api/repos").status_code == 401  # disabling ends the session
    assert admin.post("/api/users/admin", json={"role": "viewer"}).status_code == 400
    assert admin.post("/api/users/admin", json={"disabled": True}).status_code == 400
    assert {e["action"] for e in svc.store.audit_log()} >= {"user.created", "user.role_changed", "user.disabled"}


def test_changing_your_password_signs_you_out(app_on):
    admin = client_for(app_on, "admin", ADMIN_PW)
    assert admin.post("/api/auth/password", json={"current_password": "wrong-one-123", "new_password": "x" * 12}).status_code == 400
    assert admin.post("/api/auth/password", json={"current_password": ADMIN_PW, "new_password": "brand-new-pass"}).status_code == 200
    assert admin.get("/api/repos").status_code == 401
    assert client_for(app_on, "admin", "brand-new-pass").get("/api/repos").status_code == 200


def test_cross_origin_posts_are_refused(app_on):
    admin = client_for(app_on, "admin", ADMIN_PW)
    r = admin.post("/api/scans/full", json={"repo": "acme-orders"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    ok = admin.post("/api/scans/full", json={"repo": "acme-orders"}, headers={"Origin": "http://testserver"})
    assert ok.status_code == 200


def test_first_start_without_a_password_writes_a_one_time_file(data_dir, monkeypatch):
    monkeypatch.delenv("CG_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("CG_ADMIN_USER", raising=False)
    accounts = auth.Accounts(os.path.join(data_dir, "auth.db"))
    msg = auth.bootstrap_admin(accounts, data_dir)
    path = os.path.join(data_dir, "initial-admin-password")
    assert msg and path in msg
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    user, password = open(path).read().split()
    assert user == "admin" and accounts.login("admin", password)[1]["role"] == "admin"
    assert auth.bootstrap_admin(accounts, data_dir) is None  # only once


def test_cli_user_commands(data_dir, monkeypatch, capsys):
    from contextguard import cli
    monkeypatch.setenv("CG_DATA_DIR", data_dir)
    monkeypatch.setenv("CG_NEW_PASSWORD", PW)
    assert cli.main(["user", "add", "carol", "--role", "approver", "--name", "Carol"]) == 0
    assert cli.main(["user", "list"]) == 0
    assert "carol" in capsys.readouterr().out
    assert cli.main(["user", "set-role", "carol", "viewer"]) == 0
    assert cli.main(["user", "disable", "carol"]) == 0
    accounts = auth.Accounts(os.path.join(data_dir, "auth.db"))
    assert accounts.get("carol")["role"] == "viewer" and accounts.get("carol")["disabled"]
