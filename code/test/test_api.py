"""REST API smoke tests (FastAPI TestClient, no network)."""
import io
import zipfile

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(svc):
    from contextguard import api
    api.set_service(svc)
    return TestClient(api.app)


def test_health_and_meta(client):
    assert client.get("/api/health").json()["status"] == "ok"
    assert "PY-SQLI" in {r["id"] for r in client.get("/api/meta").json()["rules"]}


def test_full_and_diff_scan_flow(client):
    s = client.post("/api/scans/full", json={"repo": "acme-orders"}).json()
    assert s["summary"]["total"] > 20
    fp = next(f["fingerprint"] for f in s["findings"] if f["rule_id"] == "PY-SQLI" and f["symbol"] == "db.search_orders")
    fix = client.post(f"/api/scans/{s['id']}/findings/{fp}/fix").json()
    assert fix["fixable"]
    sarif = client.get(f"/api/scans/{s['id']}/report/sarif").json()
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    d = client.post("/api/scans/diff", json={"repo": "acme-orders", "patch_name": "pr-102-invoices"}).json()
    assert d["context"]["items"]
    assert client.get("/api/decisions/review-queue").json()
    md = client.get(f"/api/scans/{d['id']}/report/pr-comment").text
    assert "ContextGuard security review" in md


def test_decision_validation(client):
    s = client.post("/api/scans/full", json={"repo": "acme-orders"}).json()
    fp = s["findings"][0]["fingerprint"]
    r = client.post(f"/api/scans/{s['id']}/findings/{fp}/decisions", json={"disposition": "nonsense", "reviewer": "x y"})
    assert r.status_code == 400


def test_rejects_bad_names_and_zip_slip(client):
    assert client.post("/api/scans/full", json={"repo": "../etc"}).status_code == 400
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../evil.py", "x=1")
    r = client.post("/api/repos/upload?name=evil", content=buf.getvalue())
    assert r.status_code == 400 and "unsafe" in r.json()["detail"]


def test_upload_repo_and_scan(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("myrepo/app.py", "import os\n\ndef run(x):\n    os.system('ls ' + x)\n")
    assert client.post("/api/repos/upload?name=myrepo", content=buf.getvalue()).status_code == 200
    s = client.post("/api/scans/full", json={"repo": "myrepo"}).json()
    assert any(f["rule_id"] == "PY-CMDI" for f in s["findings"])


def test_single_user_mode_has_no_login(client):
    """CG_AUTH=off (set for these tests): no session needed, typed names are used. Login tests: test_auth.py."""
    assert client.get("/api/auth/me").json() == {"auth_enabled": False, "user": None}
    assert client.get("/api/repos").status_code == 200
    assert client.post("/api/auth/login", json={"username": "a", "password": "b"}).status_code == 400
