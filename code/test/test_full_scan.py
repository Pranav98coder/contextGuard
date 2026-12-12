"""Scenario A: full repository analysis against the ground truth."""
import json
import os

from conftest import SRC

GT = json.load(open(os.path.join(SRC, "contextguard", "data", "ground_truth", "acme-orders.json")))["full_scan"]


def _match(e, f):
    from contextguard.groundtruth import match as m
    return m(e, f)


def test_all_seeded_vulnerabilities_detected(full_findings):
    fs, _ = full_findings
    actionable = [f for f in fs if f["status"] != "likely non-actionable"]
    missed = [e["id"] for e in GT["actionable"] if not any(_match(e, f) for f in actionable)]
    assert missed == []
    # anything the gate could block (confidence >= policy min_confidence) is labelled a true positive, not needs_context
    wrong = [e["id"] for e in GT["actionable"] if not any(_match(e, f) and f["disposition"] == "true_positive" for f in actionable)]
    assert wrong == []
    for e in GT.get("needs_context", []):
        assert next(f for f in fs if _match(e, f))["disposition"] == "needs_context", e


def test_non_actionable_findings_are_separated(full_findings):
    fs, _ = full_findings
    for e in GT["non_actionable"]:
        f = next(f for f in fs if _match(e, f))
        assert f["status"] == "likely non-actionable", e
        assert f["validation"]["reasons"], "non-actionable verdict must be explained"


def test_precision_traps(full_findings):
    fs, _ = full_findings
    actionable = [f for f in fs if f["status"] != "likely non-actionable"]
    for e in GT["must_not_report"]:
        assert not any(_match(e, f) for f in actionable), e


def test_required_finding_fields(full_findings):
    fs, _ = full_findings
    for f in fs:
        for k in ("vuln_type", "severity", "confidence", "file", "line", "status", "evidence", "remediation", "reachability", "fingerprint"):
            assert f[k] not in (None, ""), (k, f["rule_id"])


def test_prioritisation_puts_reachable_critical_first(full_findings):
    fs, _ = full_findings
    top = [f["rule_id"] for f in fs[:3]]
    assert "PY-CMDI" in top
    evalf = next(f for f in fs if f["rule_id"] == "PY-EVAL")
    cmdi = next(f for f in fs if f["rule_id"] == "PY-CMDI")
    assert cmdi["priority"] > evalf["priority"]  # reachable beats unreachable


def test_multi_language_coverage(full_findings):
    _, meta = full_findings
    assert {"python", "javascript", "terraform", "dockerfile"} <= set(meta["languages"])


def test_dependency_reachability(full_findings):
    fs, _ = full_findings
    dep = {f["anchor"]: f for f in fs if f["rule_id"] == "SCA-VULN-DEP"}
    assert dep["pyyaml"]["reachability"]["level"] == "vulnerable-api-used"
    assert dep["lodash"]["reachability"]["level"] == "not-imported"
    assert dep["pyyaml"]["priority"] > dep["lodash"]["priority"]
