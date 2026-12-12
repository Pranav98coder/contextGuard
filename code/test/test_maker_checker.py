"""Maker != checker: a decision that would change the gate needs a second, different person."""
import sqlite3

import pytest
from fastapi.testclient import TestClient


def _risk(svc):
    scan = svc.scan_full("acme-orders")
    f = next(x for x in scan["findings"] if x["rule_id"] == "PY-CMDI" and x["file"] == "reports.py")
    assert f["fingerprint"] in {b["fingerprint"] for b in scan["gate"]["blocking"]}
    out = svc.record_decision(scan["id"], f["fingerprint"], "accepted_risk", "Dev One", "internal tool only",
                              valid_until="2099-12-31")
    return scan, f, out["decision"]


def _blocking(svc, scan_id):
    return {b["fingerprint"] for b in svc.get_scan(scan_id)["gate"]["blocking"]}


def test_single_reviewer_decision_does_not_change_the_gate(svc):
    scan, f, d = _risk(svc)
    assert f["fingerprint"] in _blocking(svc, scan["id"])
    assert svc.finding(scan["id"], f["fingerprint"])[1]["review"]["state"] == "awaiting_approval"
    assert f["fingerprint"] in {q["fingerprint"] for q in svc.review_queue()}


@pytest.mark.parametrize("same", ["Dev One", "  dev one ", "DEV  ONE"])
def test_maker_cannot_approve_own_decision(svc, same):
    scan, f, d = _risk(svc)
    with pytest.raises(ValueError, match="maker != checker"):
        svc.approve_decision(d["id"], same)
    assert f["fingerprint"] in _blocking(svc, scan["id"])


def test_second_person_approval_is_honoured_and_rejection_withdraws_it(svc):
    scan, f, d = _risk(svc)
    out = svc.approve_decision(d["id"], "Lead Two", comment="checked the call sites")
    assert f["fingerprint"] not in {b["fingerprint"] for b in out["scan"]["gate"]["blocking"]}
    exc = next(e for e in out["scan"]["gate"]["exceptions"] if e["fingerprint"] == f["fingerprint"])
    assert exc["reviewer"] == "Dev One" and exc["approved_by"] == "Lead Two"
    svc.approve_decision(d["id"], "AppSec Three", verdict="rejected", comment="not convinced")
    assert f["fingerprint"] in _blocking(svc, scan["id"])
    actions = [a["action"] for a in svc.store.audit_log()]
    assert "decision.approved" in actions and "decision.rejected" in actions
    assert svc.store.verify_audit_chain()["ok"]


def test_approvals_are_append_only(svc):
    scan, f, d = _risk(svc)
    svc.approve_decision(d["id"], "Lead Two")
    with pytest.raises(sqlite3.DatabaseError):
        svc.memory.conn.execute("UPDATE approvals SET approver='Dev One'")
    with pytest.raises(sqlite3.DatabaseError):
        svc.memory.conn.execute("DELETE FROM approvals")


def test_pending_precedents_and_superseded_decisions_cannot_be_approved(svc):
    scan, f, d = _risk(svc)
    newer = svc.record_decision(scan["id"], f["fingerprint"], "true_positive", "Dev One", "on second thought")["decision"]
    assert newer["supersedes_id"] == d["id"]
    with pytest.raises(ValueError, match="superseded"):
        svc.approve_decision(d["id"], "Lead Two")


def test_policy_switch_turns_the_requirement_off(svc):
    from contextguard import policy
    pol = policy.load_policy()
    pol["exceptions"]["require_second_approver"] = False
    scan, f, d = _risk(svc)
    fs = svc.get_scan(scan["id"])["findings"]
    for x in fs:
        svc._overlay(x, "acme-orders", pol)
    assert f["fingerprint"] not in {b["fingerprint"] for b in policy.evaluate(fs, pol)["blocking"]}


def test_api_refuses_self_approval(svc):
    import contextguard.api as api
    api.set_service(svc)
    client = TestClient(api.app)
    scan, f, d = _risk(svc)
    r = client.post(f"/api/v1/decisions/{d['id']}/approvals", json={"approver": "Dev One"})
    assert r.status_code == 400 and "maker != checker" in r.json()["detail"]
    r = client.post(f"/api/v1/decisions/{d['id']}/approvals", json={"approver": "Lead Two", "verdict": "approved"})
    assert r.status_code == 200 and r.json()["decision"]["second_approval"]["by"] == "Lead Two"
    assert client.post("/api/decisions/99999/approvals", json={"approver": "x y"}).status_code == 404
