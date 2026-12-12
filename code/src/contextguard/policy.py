"""Policy gate: blocks promotion of builds with critical/high findings (configurable, YAML policy-as-code)."""
from __future__ import annotations

import yaml

from .settings import POLICY_FILE


def load_policy(path: str | None = None) -> dict:
    with open(path or POLICY_FILE, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def evaluate(findings: list[dict], policy: dict | None = None) -> dict:
    policy = policy or load_policy()
    b, w = policy["block"], policy.get("warn", {})
    honour = set(policy.get("exceptions", {}).get("honour_dispositions", []))
    second = bool(policy.get("exceptions", {}).get("require_second_approver", False))
    blocking, warnings, exceptions = [], [], []
    for f in findings:
        if f["status"] in b["statuses"] and f["severity"] in b["severities"] and f["confidence"] >= b.get("min_confidence", 0):
            rev = f.get("review") or {}
            if rev.get("state") == "reviewed" and rev.get("disposition") in honour and (not second or rev.get("approved_by")):
                exceptions.append({"fingerprint": f["fingerprint"], "finding": f"{f['rule_id']} {f['location']}",
                                   "decision_id": rev.get("decision_id"), "disposition": rev.get("disposition"),
                                   "valid_until": rev.get("valid_until"), "reviewer": rev.get("reviewer"),
                                   "approved_by": rev.get("approved_by")})
                continue
            blocking.append({"fingerprint": f["fingerprint"], "rule_id": f["rule_id"], "title": f["title"], "severity": f["severity"],
                             "status": f["status"], "location": f["location"], "confidence": f["confidence"]})
        elif f["status"] in w.get("statuses", []) and f["severity"] in w.get("severities", []):
            warnings.append({"fingerprint": f["fingerprint"], "rule_id": f["rule_id"], "severity": f["severity"], "location": f["location"]})
    return {"policy": policy.get("name"), "passed": not blocking, "blocking": blocking, "warnings": warnings,
            "exceptions": exceptions,
            "summary": ("PASSED - build may be promoted" if not blocking else
                        f"FAILED - {len(blocking)} blocking finding(s) (critical/high, change-related or relevant)")}
