"""Developer-facing outputs: SARIF 2.1.0 (IDE / code-scanning), PR comment markdown, traceability report."""
from __future__ import annotations

from .models import CHANGE_RELATED
from .rules import RULES

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def sarif(scan: dict) -> dict:
    rules, results = {}, []
    for f in scan["findings"]:
        if f["status"] == "resolved":
            continue
        rules.setdefault(f["rule_id"], {"id": f["rule_id"], "name": f["vuln_type"], "shortDescription": {"text": f["title"][:120]},
                                        "help": {"text": RULES[f["rule_id"]].remediation if f["rule_id"] in RULES else f.get("remediation", "")},
                                        "properties": {"tags": [f["cwe"], f["owasp"]]}})
        results.append({
            "ruleId": f["rule_id"], "level": SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": f"[{f['status']}] {f['title']}. {f['status_reason']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]},
                                                "region": {"startLine": f["line"], "endLine": f["end_line"]}}}],
            "partialFingerprints": {"contextguard/v1": f["fingerprint"]},
            "properties": {"severity": f["severity"], "confidence": f["confidence"], "exploitability": f["exploitability"],
                           "priority": f["priority"], "status": f["status"]},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "ContextGuard", "version": "1.0.0", "rules": list(rules.values())}}, "results": results,
                      "properties": {"gate": {k: scan.get("gate", {}).get(k) for k in
                                              ("status", "passed", "policy", "policy_version", "policy_sha256")},
                                     "excluded": (scan.get("meta") or {}).get("excluded")}}]}


def pr_comment(scan: dict, max_items: int = 12) -> str:
    gate = scan["gate"]
    icon = "✅" if gate["passed"] else ("⚠️" if gate.get("status") == "incomplete" else "⛔")
    lines = [f"## {icon} ContextGuard security review - {gate['summary']}", ""]
    for r in gate.get("incomplete", []):
        lines.append(f"> ⚠️ Analyzer failed, results are partial: `{r}`")
    meta = scan.get("meta") or {}
    exc = meta.get("excluded") or {}
    if exc.get("patterns"):
        lines.append(f"> {exc.get('files', 0)} file(s) not analysed, excluded by `.contextguard.yml`: "
                     + ", ".join(f"`{p}`" for p in exc["patterns"]))
    if meta.get("repo_config_changed"):
        lines.append("> ⚠️ This change edits `.contextguard.yml`; its exclusions apply only after it is reviewed and merged.")
    if gate.get("incomplete"):
        lines.append("")
    s = scan.get("summary", {}).get("by_status", {})
    if s:
        lines.append(" · ".join(f"**{v}** {k}" for k, v in s.items()))
        lines.append("")
    focus = [f for f in scan["findings"] if f["status"] in CHANGE_RELATED or f["fingerprint"] in {b["fingerprint"] for b in gate["blocking"]}]
    if focus:
        lines += ["| | Severity | Finding | Location | Status |", "|---|---|---|---|---|"]
        blocking = {b["fingerprint"] for b in gate["blocking"]}
        for f in focus[:max_items]:
            lines.append(f"| {'⛔' if f['fingerprint'] in blocking else '⚠️'} | {f['severity']} | {f['title']} | `{f['location']}` | {f['status']} |")
        lines.append("")
        for f in focus[:max_items]:
            lines.append(f"<details><summary><b>{f['rule_id']}</b> {f['location']} - {f['vuln_type']}</summary>\n")
            lines.append(f"- **Why:** {f['status_reason']}")
            if f.get("reachability", {}).get("summary"):
                lines.append(f"- **Reachability:** {f['reachability']['summary']}")
            lines.append(f"- **Fix:** {f['remediation']}")
            for m in f.get("memory", [])[:1]:
                d = m["decision"]
                lines.append(f"- **Prior decision #{d['id']}** ({d['disposition']} by {d['reviewer']}): {m['applicability']} - {m['suggested_action']}")
            lines.append("\n</details>")
    resolved = [f for f in scan["findings"] if f["status"] == "resolved"]
    if resolved:
        lines.append(f"\n🎉 Resolved by this change: " + ", ".join(f"{f['rule_id']} `{f['location']}`" for f in resolved))
    if gate.get("policy_version") is not None:
        lines.append(f"\n<sub>Policy `{gate.get('policy')}` v{gate['policy_version']} · sha256 `{gate['policy_sha256'][:12]}`</sub>")
    return "\n".join(lines)


def traceability(scan: dict, decisions: list[dict], audit: list[dict]) -> str:
    lines = [f"# Traceability report - scan {scan['id']}", "", f"- Repository: **{scan['repo']}**  ·  mode: **{scan['mode']}**  ·  "
             f"created: {scan['created_at']}", f"- Policy: {scan['gate']['policy']} → **{scan['gate']['summary']}**", ""]
    lines += ["## Findings", "", "| Fingerprint | Rule | CWE | OWASP | Severity | Conf. | Status | Location | Review |", "|---|---|---|---|---|---|---|---|---|"]
    for f in scan["findings"]:
        rev = f.get("review", {})
        lines.append(f"| `{f['fingerprint']}` | {f['rule_id']} | {f['cwe']} | {f['owasp'].split(' ')[0]} | {f['severity']} | {f['confidence']} | "
                     f"{f['status']} | `{f['location']}` | {rev.get('label', 'unreviewed')} |")
    owasp = {}
    for f in scan["findings"]:
        if f["status"] not in ("resolved", "likely non-actionable"):
            owasp[f["owasp"]] = owasp.get(f["owasp"], 0) + 1
    lines += ["", "## Compliance view (OWASP Top 10 2021)", ""] + [f"- {k}: {v} open finding(s)" for k, v in sorted(owasp.items())]
    lines += ["", "## Engineering decisions (append-only)", ""]
    for d in decisions:
        lines.append(f"- #{d['id']} {d['created_at']} **{d['disposition']}** ({d['action']}) on {d['rule_id']} `{d['file']}` by {d['reviewer']}"
                     f"{' supersedes #' + str(d['supersedes_id']) if d['supersedes_id'] else ''}"
                     f"{' related to #' + str(d['related_prior_id']) if d['related_prior_id'] else ''} - {d['comment']}")
    lines += ["", "## Remediation and audit trail", ""]
    for a in audit:
        lines.append(f"- {a['ts']} {a['actor']} **{a['action']}** {a.get('fingerprint') or ''} {a['details'].get('summary', '')}")
    return "\n".join(lines)
