"""Scenario C: human-governed decision memory."""
import datetime as dt
import sqlite3

import pytest

from contextguard.memory import DecisionMemory, similarity


def finding(**kw):
    base = {"rule_id": "PY-SQLI", "file": "db.py", "symbol": "db.get_x", "line": 3, "fingerprint": "fp1", "match_key": "k1",
            "snippet": "cur.execute(f'... {int(x)}')", "severity": "high", "validation": {"sanitizers": ["int"]},
            "reachability": {"level": "sanitised"},
            "pattern": {"rule_id": "PY-SQLI", "sink": "cur.execute", "construction": "f-string", "sanitizers": ["int"], "shape": ["ID", "SELECT", "int"]}}
    base.update(kw)
    return base


@pytest.fixture()
def mem(tmp_path):
    return DecisionMemory(str(tmp_path / "m.db"))


def test_append_only(mem):
    d = mem.record(finding(), "false_positive", "rev")
    with pytest.raises(sqlite3.DatabaseError):
        mem.conn.execute("UPDATE decisions SET disposition='true_positive' WHERE id=?", (d["id"],))
    with pytest.raises(sqlite3.DatabaseError):
        mem.conn.execute("DELETE FROM decisions WHERE id=?", (d["id"],))


def test_reviewer_required(mem):
    with pytest.raises(ValueError):
        mem.record(finding(), "false_positive", "")


def test_similar_pattern_surfaces_but_requires_confirmation(mem):
    mem.record(finding(), "false_positive", "rev", evidence={"claims": [{"type": "sanitizer", "value": "int"}]},
               scope={"repos": ["r"], "paths": ["*.py"]}, valid_until="2099-01-01")
    new = finding(fingerprint="fp2", match_key="k2", symbol="db.get_y")
    m = mem.surface(new, "r")
    assert m and m[0]["match_type"] == "similar-pattern" and m[0]["applicability"] == "applicable"
    assert m[0]["requires_confirmation"] is True and m[0]["queue"] == "awaiting_confirmation"


def test_conflicting_evidence_routes_to_review(mem):
    mem.record(finding(), "false_positive", "rev", evidence={"claims": [{"type": "sanitizer", "value": "int"}]}, valid_until="2099-01-01")
    no_cast = finding(validation={"sanitizers": []})
    m = mem.surface(no_cast, None)
    assert m[0]["applicability"] == "conflicting" and m[0]["queue"] == "human_review"


def test_expired_and_out_of_scope(mem):
    mem.record(finding(), "accepted_risk", "rev", valid_until="2020-01-01", scope={"repos": ["r"], "paths": ["*.py"]})
    assert mem.surface(finding(), "r", today=dt.date(2026, 12, 4))[0]["applicability"] == "expired"
    assert mem.surface(finding(), "other", today=dt.date(2026, 12, 4))[0]["applicability"] == "out_of_scope"


def test_dissimilar_patterns_do_not_match(mem):
    mem.record(finding(), "false_positive", "rev")
    concat = finding(fingerprint="z", match_key="z", pattern={"rule_id": "PY-SQLI", "sink": "cur.execute", "construction": "concatenation",
                                                             "sanitizers": [], "shape": ["ID", "+"]})
    assert mem.surface(concat, None) == []
    assert similarity({"rule_id": "A"}, {"rule_id": "B"}) == 0


def test_service_confirm_preserves_both_decisions(svc):
    scan = svc.scan_diff("acme-orders", patch_name="pr-102-invoices")
    f = next(x for x in scan["findings"] if x["symbol"] == "db.get_invoice")
    assert f["review"]["state"] == "awaiting_confirmation"
    assert f["status"] == "likely non-actionable"  # still raised, not suppressed
    prior = f["memory"][0]["decision"]["id"]
    out = svc.record_decision(scan["id"], f["fingerprint"], "false_positive", "dev", "same cast", prior_id=prior)
    assert out["decision"]["action"] == "confirmed_prior" and out["decision"]["related_prior_id"] == prior
    assert [d["id"] for d in out["lineage"]] == [prior, out["decision"]["id"]]
    assert svc.memory.get(prior)["disposition"] == "false_positive"  # original kept
    f2 = svc.finding(scan["id"], f["fingerprint"])[1]
    assert f2["review"]["state"] == "awaiting_approval"  # maker != checker: one person's decision is not enough
    svc.approve_decision(out["decision"]["id"], "lead")
    f3 = svc.finding(scan["id"], f["fingerprint"])[1]
    assert f3["review"]["state"] == "reviewed" and f3["review"]["approved_by"] == "lead"


def test_accepted_risk_becomes_conflicting_when_change_exposes_it(svc):
    scan = svc.scan_diff("acme-orders", patch_name="pr-101-customer-lookup-and-discounts")
    f = next(x for x in scan["findings"] if x["rule_id"] == "PY-EVAL")
    assert f["status"] == "exposed by the change"
    assert f["memory"][0]["applicability"] == "conflicting"
    assert f["review"]["state"] == "needs_human_review"
    assert f["fingerprint"] in {b["fingerprint"] for b in scan["gate"]["blocking"]}  # risk acceptance NOT honoured
