"""Import historical review records (CSV shipped inside a scanned repository) into the decision memory as precedents.

`participant_reference/historical_findings.csv` describes reviews of *other* (fictional) systems. Each row
becomes an append-only decision that keeps the source id (HIST-003), the system alias as its scope and
the verification status. Because the scope is another system, a match in the repository under review is
always surfaced as `out_of_scope` (or `not_approved` while the record is pending engineer confirmation):
the precedent is shown as context and an engineer decides whether to adopt it. Nothing is suppressed.

Each record is mapped to a ContextGuard rule plus a few *signals* taken from its evidence summary
(e.g. HIST-003 "dynamic sort expression selected from a fixed allow-list, filter bound"). The signals are
what makes a precedent similar to a finding (see memory.historical_similarity).
"""
from __future__ import annotations

import csv
import os

from .memory import DecisionMemory

# record_id -> (rule_id, signals). Keyed by id because two CWE-89 records reach opposite conclusions.
MAPPING: dict[str, tuple[str, list[dict]]] = {
    "HIST-001": ("PY-AUTHN", [
        {"type": "evidence_contains", "value": "bypasses the established guard",
         "label": "handler skips the policy guard its sibling routes use"}]),
    "HIST-002": ("PY-SQLI", [
        {"type": "no_sanitizer", "label": "search value reaches SQL without sanitising"},
        {"type": "construction", "value": ["f-string", "concatenation", "%-formatting", ".format()"],
         "label": "SQL text built by string construction"},
        {"type": "symbol_contains", "value": "search", "label": "search handler"}]),
    "HIST-003": ("PY-SQLI", [
        {"type": "sanitizer", "value": "allow-list", "label": "sort expression selected from a fixed allow-list"},
        {"type": "snippet_contains", "value": [" :", ".params("], "label": "filter value bound as a parameter"}]),
    "HIST-004": ("PY-PATH", [
        {"type": "evidence_contains", "value": "no resolve()", "label": "name joined to a storage root without a resolved-location check"}]),
    "HIST-005": ("PY-SSRF", [
        {"type": "evidence_contains", "value": "any host is accepted", "label": "callback target accepts any HTTP host"},
        {"type": "evidence_contains", "value": "approved-destination", "label": "no approved-destination policy"}]),
    "HIST-006": ("PY-LOG-SENSITIVE", [
        {"type": "evidence_contains", "value": "complete incoming map", "label": "request events store complete incoming headers"}]),
    "HIST-007": ("SCA-VULN-DEP", [
        {"type": "reachability_level", "value": "not-installed", "label": "package name not in the resolved inventory"}]),
    "HIST-008": ("PY-PROBE", [
        {"type": "evidence_contains", "value": "answers without authentication", "label": "unauthenticated probe at the boundary"}]),
}
CWE_FALLBACK = {"CWE-89": "PY-SQLI", "CWE-22": "PY-PATH", "CWE-918": "PY-SSRF", "CWE-532": "PY-LOG-SENSITIVE",
                "CWE-862": "PY-AUTHN", "CWE-306": "PY-AUTHN", "CWE-798": "PY-SECRET", "CWE-78": "PY-CMDI"}
DISPOSITION = {"true_positive": "true_positive", "false_positive": "false_positive", "needs_context": "needs_context",
               "non_actionable": "non_actionable"}
QUARTER_END = {"Q1": "03-31", "Q2": "06-30", "Q3": "09-30", "Q4": "12-31"}


def find_csv(repo_dir: str) -> str | None:
    p = os.path.join(repo_dir, "participant_reference", "historical_findings.csv")
    return p if os.path.isfile(p) else None


def _created_at(period: str) -> str | None:
    year, _, q = (period or "").partition("-")
    return f"{year}-{QUARTER_END[q]}T00:00:00+00:00" if year.isdigit() and q in QUARTER_END else None


def import_historical(memory: DecisionMemory, csv_path: str) -> int:
    """Idempotent: a record whose id is already in memory is skipped (GUIDE 4.7)."""
    n = 0
    with open(csv_path, encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            rid = (row.get("record_id") or "").strip()
            if not rid or memory.by_external_id(rid):
                continue
            rule_id, signals = MAPPING.get(rid) or (CWE_FALLBACK.get(row.get("cwe", ""), ""), [])
            if not rule_id:
                continue
            disposition = DISPOSITION.get(row.get("disposition", ""), "needs_more_info")
            pending = row.get("verification_status") != "verified"
            pattern = {"kind": "historical", "rule_id": rule_id, "cwe": row.get("cwe"), "category": row.get("category"),
                       "signals": signals}
            finding = {"rule_id": rule_id, "fingerprint": "", "file": None, "symbol": row.get("system_alias"),
                       "snippet": row.get("evidence_summary"), "pattern": pattern}
            evidence = {"summary": row.get("evidence_summary"), "recommendation": row.get("recommendation_summary"),
                        "owasp_2025": row.get("owasp_2025"), "severity": row.get("severity"), "confidence": row.get("confidence"),
                        "verification_status": row.get("verification_status"), "claims": []}
            memory.record(finding, disposition, f"historical review ({row.get('system_alias')}, {row.get('review_period')})",
                          comment=f"{row.get('evidence_summary')} Recommendation: {row.get('recommendation_summary')}",
                          evidence=evidence, scope={"systems": [row.get("system_alias")], "repos": [], "paths": []},
                          action="seeded", created_at=_created_at(row.get("review_period", "")),
                          approval_status="pending" if pending else "approved", external_id=rid,
                          source="historical_findings.csv")
            n += 1
    return n
