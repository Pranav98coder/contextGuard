"""Optional Bandit integration used for multi-scanner correlation (Apache-2.0)."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys

from ..models import Finding
from ..rules import BANDIT_MAP


def available() -> bool:
    return shutil.which("bandit") is not None


def run(root: str, files: list[str]) -> list[dict]:
    if not files or not available():
        return []
    try:
        proc = subprocess.run([shutil.which("bandit"), "-f", "json", "-q", *files], cwd=root,
                              capture_output=True, text=True, timeout=180, check=False)
        return json.loads(proc.stdout or "{}").get("results", [])
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError) as exc:  # pragma: no cover
        print(f"[contextguard] bandit failed: {exc}", file=sys.stderr)
        return []


def correlate(findings: list[Finding], results: list[dict], lines_of) -> list[Finding]:
    """Raise confidence of matching findings; promote unmatched medium/high Bandit results."""
    extra: list[Finding] = []
    for r in results:
        tid = r.get("test_id", "")
        rel = r["filename"].lstrip("./")
        line = r.get("line_number", 0)
        mapped = BANDIT_MAP.get(tid, "unmapped")
        if mapped is None:
            continue  # informational checks (asserts, imports) are not promoted
        match = None
        if mapped != "unmapped":
            match = next((f for f in findings if f.rule_id == mapped and f.file == rel and abs(f.line - line) <= 2), None)
        if match:
            if f"bandit:{tid}" not in match.corroborated_by:
                match.corroborated_by.append(f"bandit:{tid}")
            continue
        if r.get("issue_severity") not in ("MEDIUM", "HIGH") or r.get("issue_confidence") == "LOW":
            continue
        if mapped != "unmapped":
            continue  # ContextGuard's AST analysis evaluated this location and dismissed it (e.g. constant input)
        src = lines_of(rel)
        f = Finding(rule_id=f"BANDIT-{tid}", title=r.get("issue_text", tid), vuln_type=r.get("test_name", tid),
                    cwe=f"CWE-{(r.get('issue_cwe') or {}).get('id', '')}", owasp="A05:2021 Security Misconfiguration",
                    severity=r["issue_severity"].lower(), file=rel, line=line, end_line=line, symbol=rel, anchor=tid,
                    snippet=src[line - 1] if 0 < line <= len(src) else "", message=r.get("issue_text", ""), language="python",
                    source="bandit", confidence={"HIGH": 0.7, "MEDIUM": 0.5}.get(r.get("issue_confidence"), 0.3),
                    evidence=[f"Bandit {tid}: {r.get('issue_text')}"], remediation=r.get("more_info", ""))
        extra.append(f)
    return extra
