"""Policy gate: blocks promotion of builds with critical/high findings (configurable, YAML policy-as-code)."""
from __future__ import annotations

import hashlib
import json

import yaml

from .settings import POLICY_FILE


def load_policy(path: str | None = None) -> dict:
    with open(path or POLICY_FILE, encoding="utf-8") as fh:
        pol = yaml.safe_load(fh)
    validate(pol)
    return pol


def validate(pol) -> None:
    """Refuse a malformed policy instead of silently gating with defaults."""
    if not isinstance(pol, dict):
        raise ValueError("policy must be a mapping")
    if not isinstance(pol.get("version"), int) or pol["version"] < 1:
        raise ValueError("policy.version must be a positive integer (bump it on every change)")
    b = pol.get("block")
    if not isinstance(b, dict) or not b.get("severities") or not b.get("statuses"):
        raise ValueError("policy.block needs non-empty 'severities' and 'statuses'")


def fingerprint(pol: dict) -> dict:
    """Which policy produced a verdict: name, version and a SHA-256 of its effective content (canonical JSON,
    so comments and formatting do not change it, but any rule change does)."""
    body = json.dumps(pol, sort_keys=True, separators=(",", ":"), default=str)
    return {"name": pol.get("name"), "version": pol.get("version"), "sha256": hashlib.sha256(body.encode()).hexdigest()}


def incomplete_reasons(meta: dict | None, policy: dict) -> list[str]:
    """Required analyzers that crashed. Optional ones (corroboration only) are reported but do not block."""
    inc = policy.get("incomplete", {})
    if not inc.get("fail_on_analyzer_error", True):
        return []
    optional = set(inc.get("optional_analyzers", []))
    return [f"{e['analyzer']}{' (base)' if e.get('side') == 'base' else ''}: {e['error']}"
            for e in (meta or {}).get("analyzer_errors", []) if e["analyzer"] not in optional]


def evaluate(findings: list[dict], policy: dict | None = None, meta: dict | None = None) -> dict:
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
    incomplete = incomplete_reasons(meta, policy)
    if incomplete:
        status = "incomplete"
        summary = (f"INCOMPLETE - {len(incomplete)} analyzer(s) failed, so the result is partial and cannot pass"
                   + (f"; also {len(blocking)} blocking finding(s)" if blocking else ""))
    elif blocking:
        status, summary = "failed", f"FAILED - {len(blocking)} blocking finding(s) (critical/high, change-related or relevant)"
    else:
        status, summary = "passed", "PASSED - build may be promoted"
    fp = fingerprint(policy)
    return {"policy": fp["name"], "policy_version": fp["version"], "policy_sha256": fp["sha256"], "status": status, "passed": status == "passed", "blocking": blocking,
            "warnings": warnings, "exceptions": exceptions, "incomplete": incomplete, "summary": summary}
