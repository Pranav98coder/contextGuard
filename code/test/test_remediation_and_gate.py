"""Remediation quality, fix verification and policy enforcement."""
import pytest
from conftest import SAMPLE

from contextguard.remediation import propose_fix
from contextguard.verify import verify_fix


@pytest.fixture(scope="module")
def by_rule(full_findings):
    fs, _ = full_findings
    return {(f["rule_id"], f["symbol"]): f for f in fs}


@pytest.mark.parametrize("key", [("PY-SQLI", "db.search_orders"), ("PY-CMDI", "reports.export_orders"),
                                 ("PY-PATH", "files.resolve_upload"), ("PY-EVAL", "utils.calc.evaluate")])
def test_fix_is_verified_with_exploit_probe(by_rule, key):
    f = by_rule[key]
    p = propose_fix(f, SAMPLE)
    assert p["fixable"] and p["patch"].startswith("--- a/")
    v = verify_fix(f, SAMPLE, p)
    assert v["verdict"] == "verified", v
    assert v["rescan"]["finding_removed"] and not v["rescan"]["new_findings"]
    assert v["tests"]["after"]["failed"] == 0 and v["tests"]["after"]["passed"] >= 7
    assert v["probe"]["exploit_reproduced_before"] and v["probe"]["blocked_after"]


def test_sqli_fix_is_parameterised(by_rule):
    p = propose_fix(by_rule[("PY-SQLI", "db.search_orders")], SAMPLE)
    assert 'LIKE ?", (f"%{term}%",))' in p["files"]["db.py"]


def test_unsafe_autofix_is_refused(full_findings):
    fs, _ = full_findings
    xss = next(f for f in fs if f["rule_id"] == "JS-XSS" and f["line"] == 9)
    p = propose_fix(xss, SAMPLE)
    assert not p["fixable"] and "DOM" in p["explanation"]


@pytest.mark.parametrize("target", [None, ("acme-orders", "pr-101-customer-lookup-and-discounts")])
def test_gate_blocks_then_passes_after_pipeline(svc, target):
    from contextguard import pipeline
    events = list(pipeline.run(svc, *(target or (None, None))))
    # every blocking finding is either fixed or confirmed resolved by re-detection, never assumed
    assert all(e["status"] == "passed" for e in events if e["stage"] == "remediate")
    gates = [e for e in events if e["stage"] == "gate"]
    assert gates[0]["status"] == "failed" and gates[-1]["status"] == "passed"
    assert events[-1]["stage"] == "done" and events[-1]["status"] == "passed"
    assert any(e["stage"] == "deploy" and e["status"] == "passed" for e in events)


def test_gate_honours_only_exact_valid_decisions(svc):
    scan = svc.scan_full("acme-orders")
    blocking = {b["location"] for b in scan["gate"]["blocking"]}
    exceptions = {e["finding"] for e in scan["gate"]["exceptions"]}
    assert "PY-EVAL utils/calc.py:5" in exceptions  # accepted risk, still valid & evidence holds
    assert "db.py:34" in blocking  # reviewed true positive keeps blocking
