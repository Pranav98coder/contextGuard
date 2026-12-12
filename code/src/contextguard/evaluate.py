"""Evaluation harness: runs Scenarios A, B and C against the ground truth and writes docs/evaluation/.

Primary target (when its archive is in repo-archives/): atlas-order-services (full scan, the two repository-provided candidate
patches, historical-precedent memory and an engineer adopting a precedent). Secondary: the synthetic acme-orders
fixture, which exercises more languages, IaC and dependency advisories.
"""
from __future__ import annotations

import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time

from .analyzers import bandit_adapter
from .groundtruth import GT_DIR, match as _match
from .service import Service
from .settings import SAMPLES_DIR, SRC_DIR

ROOT = os.path.dirname(os.path.dirname(SRC_DIR))
OUT = os.path.join(ROOT, "docs", "evaluation")
NON_ACTIONABLE = "likely non-actionable"


def _mem(scan: dict, e: dict) -> dict:
    f = next((f for f in scan["findings"] if _match(e, f)), None)
    ms = f["memory"] if f else []
    want = e.get("decision")
    m = next((m for m in ms if not want or m["decision"].get("external_id") == want or f"#{m['decision']['id']}" == want), None)
    ok = bool(m) and m["applicability"] == e["applicability"] and (("match_type" not in e) or m["match_type"] == e["match_type"])
    return {"finding": f"{e['rule_id']} {f['location'] if f else e['file']}", "expected": f"{want or ''} {e['applicability']}".strip(),
            "actual": f"{m['decision'].get('external_id') or '#' + str(m['decision']['id'])} {m['applicability']} "
                      f"({m['match_type']}, sim {m['similarity']})" if m else "none",
            "correct": ok, "finding_still_raised": f is not None and f["status"] != "resolved"}


def eval_full(svc: Service, repo: str, gt: dict, runs: int = 3) -> dict:
    times, scan = [], None
    for _ in range(runs):
        t0 = time.perf_counter()
        scan = svc.scan_full(repo, actor="evaluation")
        times.append((time.perf_counter() - t0) * 1000)
    fs = scan["findings"]
    actionable = [f for f in fs if f["status"] != NON_ACTIONABLE and f.get("disposition") != "needs_context"]
    rows, matched = [], set()
    for e in gt["actionable"]:
        hit = next((f for f in actionable if _match(e, f) and f["fingerprint"] not in matched), None)
        na = next((f for f in fs if f["status"] == NON_ACTIONABLE and _match(e, f)), None)
        if hit:
            matched.add(hit["fingerprint"])
        rows.append({"id": e["id"], "expected": f"{e['rule_id']} {e['file']}", "why": e.get("why", ""),
                     "result": "detected" if hit else ("wrongly non-actionable" if na else "missed"),
                     "location": hit["location"] if hit else "", "severity": hit["severity"] if hit else "", "expected_severity": e["severity"],
                     "confidence": hit["confidence"] if hit else "", "exploitability": hit["exploitability_label"] if hit else "",
                     "priority": hit["priority"] if hit else "", "disposition": hit.get("disposition", "") if hit else ""})
    na_rows = []
    for e in gt["non_actionable"]:
        f = next((f for f in fs if _match(e, f)), None)
        ok = f is None or f["status"] == NON_ACTIONABLE
        if f:
            matched.add(f["fingerprint"])
        na_rows.append({"id": e["id"], "expected": f"{e['rule_id']} {e['file']}", "why": e["why"],
                        "result": "correctly non-actionable" if f and ok else ("not reported" if not f else "reported as actionable"),
                        "disposition": f.get("disposition", "") if f else ""})
    ctx_rows = []
    for e in gt.get("needs_context", []):
        f = next((f for f in fs if _match(e, f)), None)
        if f:
            matched.add(f["fingerprint"])
        ctx_rows.append({"id": e["id"], "expected": f"{e['rule_id']} {e['file']} {e.get('anchor', '')}".strip(), "why": e["why"],
                         "result": "needs_context" if f and f.get("disposition") == "needs_context" else ("missed" if not f else f.get("disposition"))})
    fp = [f for f in fs if f["status"] != NON_ACTIONABLE and f["fingerprint"] not in matched]
    traps = []
    for e in gt["must_not_report"]:
        f = next((f for f in fs if _match(e, f) and f["status"] != NON_ACTIONABLE), None)
        traps.append({"expected": f"{e['rule_id']} {e['file']}", "why": e["why"], "result": "correctly not reported" if not f else "FALSE POSITIVE"})
    detected = sum(1 for r in rows if r["result"] == "detected")
    sev_ok = sum(1 for r in rows if r["result"] == "detected" and r["severity"] == r["expected_severity"])
    return {"scan_id": scan["id"], "expected": len(gt["actionable"]), "detected": detected, "missed": len(gt["actionable"]) - detected,
            "false_positives": len(fp), "false_positive_list": [f"{f['rule_id']} {f['location']}" for f in fp],
            "non_actionable_expected": len(gt["non_actionable"]),
            "non_actionable_correct": sum(1 for r in na_rows if r["result"] == "correctly non-actionable"),
            "needs_context_expected": len(ctx_rows), "needs_context_correct": sum(r["result"] == "needs_context" for r in ctx_rows),
            "recall": round(detected / len(gt["actionable"]), 3), "precision": round(detected / max(detected + len(fp), 1), 3),
            "severity_agreement": round(sev_ok / max(detected, 1), 3),
            "traps_passed": sum(t["result"] == "correctly not reported" for t in traps), "traps": len(traps),
            "time_ms": {"median": round(statistics.median(times), 1), "runs": [round(t, 1) for t in times]},
            "loc_scanned": scan["meta"]["loc_scanned"], "files_scanned": scan["meta"]["files_scanned"],
            "languages": scan["meta"]["languages"], "scanners": scan["meta"]["scanners"],
            "dependency_inventory": scan["meta"].get("dependency_inventory"),
            "rows": rows, "non_actionable_rows": na_rows, "needs_context_rows": ctx_rows, "precision_traps": traps,
            "gate": scan["gate"]["summary"]}


def eval_diff(svc: Service, repo: str, name: str, gt: dict, runs: int = 3) -> dict:
    times, scan = [], None
    for _ in range(runs):
        t0 = time.perf_counter()
        scan = svc.scan_diff(repo, patch_name=name, actor="evaluation")
        times.append((time.perf_counter() - t0) * 1000)
    rows, used = [], set()
    for e in gt["expected"]:
        f = next((f for f in scan["findings"] if _match(e, f) and f["fingerprint"] not in used), None)
        if f:
            used.add(f["fingerprint"])
        ok = f is not None and f["status"] == e["status"] and (("change_relation" not in e) or f["extra"].get("change_relation") == e["change_relation"])
        rows.append({"expected": f"{e['rule_id']} {e['file']} {e.get('symbol', e.get('anchor', e.get('line', '')))}".strip(),
                     "expected_status": e["status"], "actual_status": f["status"] if f else "missed",
                     "change_relation": f["extra"].get("change_relation") if f else "", "correct": ok,
                     "reason": f["status_reason"][:160] if f else ""})
    change_related = [f for f in scan["findings"] if f["status"] in ("newly introduced", "modified", "exposed by the change")]
    unexpected = [f"{f['rule_id']} {f['location']} ({f['status']})" for f in change_related if f["fingerprint"] not in used] \
        if gt.get("no_other_change_related") else []
    gate_ok = ("gate_passed" not in gt) or scan["gate"]["passed"] == gt["gate_passed"]
    mem_rows = [_mem(scan, e) for e in gt.get("memory", [])]
    reported_out_of_scope = [f"{f['rule_id']} {f['location']}" for f in scan["findings"]
                             if f["file"] not in scan["meta"]["scope_files"] and f["status"] != "resolved"]
    ctx = scan["context"]["stats"]
    correct = sum(r["correct"] for r in rows)
    return {"scan_id": scan["id"], "expected": len(rows), "correct": correct,
            "status_accuracy": round(correct / max(len(rows), 1), 3) if rows else 1.0, "rows": rows,
            "unexpected_change_related": unexpected, "gate": scan["gate"]["summary"], "gate_as_expected": gate_ok,
            "memory": mem_rows, "context": ctx, "context_items": [{"kind": i["kind"], "where": f"{i['file']}:{i['start']}-{i['end']}",
                                                                 "reason": i["reason"]} for i in scan["context"]["items"]],
            "skipped_context": scan["context"]["skipped"], "notes": scan["context"]["notes"],
            "time_ms": {"median": round(statistics.median(times), 1), "runs": [round(t, 1) for t in times],
                        "breakdown": scan["meta"]["timing_ms"]},
            "scope_files": len(scan["meta"]["scope_files"]), "out_of_scope_reported": reported_out_of_scope,
            "change_related": len(change_related)}


def eval_full_memory(svc: Service, scan_id: str, gt: list[dict]) -> list[dict]:
    scan = svc.get_scan(scan_id)
    return [_mem(scan, e) for e in gt]


def eval_adoption(svc: Service, repo: str, full_scan_id: str, gt: dict) -> dict:
    """Scenario C end to end: an engineer reviews a precedent from another system and adopts it for this repo.
    The precedent stays in memory, the new decision points to it, and the next scan sees an exact, applicable decision."""
    scan = svc.get_scan(full_scan_id)
    f = next(f for f in scan["findings"] if _match(gt, f))
    prior = svc.memory.by_external_id(gt["precedent"])
    before = next((m for m in f["memory"] if m["decision"]["id"] == prior["id"]), None)
    res = svc.record_decision(full_scan_id, f["fingerprint"], gt["disposition"], "evaluation engineer",
                              comment=f"Reviewed {f['location']}: ORDER BY column comes from a fixed mapping and the filter is bound. "
                                      f"Adopting {gt['precedent']} for {repo}.",
                              evidence={"claims": f.get("suggested_claims", [])}, scope={"repos": [repo], "paths": [f["file"]]},
                              valid_until=time.strftime("%Y") + "-12-31", prior_id=prior["id"])
    rescan = svc.scan_full(repo, actor="evaluation", label="Re-scan after engineer decision")
    g = next(x for x in rescan["findings"] if _match(gt, x))
    after = g["memory"][0] if g["memory"] else None
    lineage = res["lineage"]
    return {"finding": f"{f['rule_id']} {f['location']}", "precedent": gt["precedent"],
            "before": before["applicability"] if before else "none", "decision": f"#{res['decision']['id']} {res['decision']['action']}",
            "after": f"{after['applicability']} ({after['match_type']})" if after else "none", "review_state": g["review"]["state"],
            "lineage": [f"#{d['id']} {d.get('external_id') or ''} {d['disposition']} ({d['action']})".replace("  ", " ") for d in lineage],
            "precedent_preserved": svc.memory.by_external_id(gt["precedent"]) is not None,
            "finding_still_raised": True, "status_after": g["status"],
            "correct": bool(after) and after["applicability"] == "applicable" and len(lineage) >= 2}


def eval_remediation(svc: Service, scan_id: str, only_change_related: bool = False) -> dict:
    scan = svc.get_scan(scan_id)
    rows = []
    for f in scan["findings"]:
        if f["status"] == NON_ACTIONABLE or f.get("disposition") == "needs_context":
            continue
        if only_change_related and f["status"] not in ("newly introduced", "modified", "exposed by the change"):
            continue
        r = svc.verify(scan_id, f["fingerprint"], actor="evaluation")
        v, p = r["verification"], r["proposal"]
        probe = v.get("probe") or {}
        rows.append({"finding": f"{f['rule_id']} {f['location']}", "fixable": p.get("fixable"), "verdict": v.get("verdict"),
                     "finding_removed": (v.get("rescan") or {}).get("finding_removed"),
                     "tests": f"{(v.get('tests') or {}).get('before', {}).get('summary', '')} -> {(v.get('tests') or {}).get('after', {}).get('summary', '')}" if p.get("fixable") else "",
                     "exploit_before": probe.get("exploit_reproduced_before"), "blocked_after": probe.get("blocked_after"),
                     "explanation": p.get("explanation", "")[:140]})
    fixable = [r for r in rows if r["fixable"]]
    return {"actionable": len(rows), "auto_fixable": len(fixable), "verified": sum(r["verdict"] == "verified" for r in rows),
            "exploits_reproduced_and_blocked": sum(1 for r in rows if r["exploit_before"] and r["blocked_after"]), "rows": rows}


def eval_pipeline(svc: Service) -> dict:
    from . import pipeline
    repo, patch = pipeline.default_target(svc)
    t0 = time.perf_counter()
    events = list(pipeline.run(svc, repo=repo, patch_name=patch, actor="evaluation"))
    return {"repo": repo, "patch": patch, "seconds": round(time.perf_counter() - t0, 2), "final": events[-1]["status"],
            "stages": [{"stage": e["stage"], "status": e["status"], "title": e["title"]} for e in events]}


def _repo_md(repo: str, r: dict, primary: bool) -> list[str]:
    fs = r["full"]
    L = [f"## {'Primary target' if primary else 'Secondary fixture'}: `{repo}`", ""]
    diffs = r["diff"]
    hdr = "| Metric | Scenario A (full repo) | " + " | ".join(f"Scenario B/C: `{k}`" for k in diffs) + " |"
    L += [hdr, "|---" * (2 + len(diffs)) + "|"]
    L.append(f"| Expected | {fs['expected']} actionable, {fs['non_actionable_expected']} non-actionable"
             + (f", {fs['needs_context_expected']} needs-context" if fs.get("needs_context_expected") else "") + " | "
             + " | ".join(f"{d['expected']} classified" for d in diffs.values()) + " |")
    L.append(f"| Detected / correct | {fs['detected']} detected | " + " | ".join(f"{d['correct']} correct status" for d in diffs.values()) + " |")
    L.append(f"| Missed | {fs['missed']} | " + " | ".join(str(sum(1 for x in d['rows'] if x['actual_status'] == 'missed')) for d in diffs.values()) + " |")
    L.append(f"| False positives | {fs['false_positives']} | " + " | ".join(str(len(d['unexpected_change_related'])) + " unexpected change-related"
                                                               for d in diffs.values()) + " |")
    L.append(f"| Non-actionable correctly identified | {fs['non_actionable_correct']}/{fs['non_actionable_expected']} | " + " | ".join("-" for _ in diffs) + " |")
    L.append(f"| Precision traps passed | {fs['traps_passed']}/{fs['traps']} | " + " | ".join("-" for _ in diffs) + " |")
    L.append(f"| Recall / precision | {fs['recall']} / {fs['precision']} | " + " | ".join(f"status accuracy {d['status_accuracy']}" for d in diffs.values()) + " |")
    L.append(f"| Decision-memory checks | " + (f"{sum(m['correct'] for m in r.get('memory_full_scan', []))}/{len(r.get('memory_full_scan', []))}"
                                              if r.get("memory_full_scan") else "-") + " | "
             + " | ".join(f"{sum(m['correct'] for m in d['memory'])}/{len(d['memory'])}" if d["memory"] else "-" for d in diffs.values()) + " |")
    L.append(f"| Execution time (median of 3) | {fs['time_ms']['median']} ms | " + " | ".join(f"{d['time_ms']['median']} ms" for d in diffs.values()) + " |")
    L.append(f"| Code analysed | {fs['files_scanned']} files / {fs['loc_scanned']} lines | "
             + " | ".join(f"{d['scope_files']} changed files, {d['context']['lines_selected']} context lines ({d['context']['percent_of_repo']}% of repo)"
                          for d in diffs.values()) + " |")
    L.append(f"| Policy gate | {fs['gate']} | " + " | ".join(d["gate"] + ("" if d["gate_as_expected"] else " (UNEXPECTED)") for d in diffs.values()) + " |")
    rem = r["remediation"]
    L += ["", f"**Remediation (Scenario A findings):** {rem['auto_fixable']} of {rem['actionable']} actionable findings have an automatic patch; "
          f"**{rem['verified']} verified** (finding removed on re-scan, no new findings, the repository's tests unchanged); "
          f"**{rem['exploits_reproduced_and_blocked']} exploit probes** reproduced the vulnerability before the fix and were blocked after it."]
    for k, dr in r.get("diff_remediation", {}).items():
        L.append(f"**Remediation (`{k}` change-related findings):** {dr['verified']} of {dr['actionable']} verified, "
                 f"{dr['exploits_reproduced_and_blocked']} exploit probes reproduced and blocked.")
    b = r.get("bandit_baseline") or {}
    if b.get("available"):
        L += ["", f"**Noise comparison:** Bandit alone reports {b['raw_results']} raw results on the Python code ({b['by_severity']}), with no "
              f"reachability, change status, IaC or dependency coverage. ContextGuard reports {fs['detected']} actionable findings, separates "
              f"{fs['non_actionable_correct']} non-actionable ones with reasons and ranks by exploitability."]
    inv = fs.get("dependency_inventory") or {}
    if inv.get("lockfiles"):
        L += ["", f"**Dependency inventory:** {inv['resolved_packages']} resolved packages from {', '.join(inv['lockfiles'])}; "
              f"{len(inv['not_installed_references'])} referenced-but-not-installed name(s) correctly not reported"
              + (": " + "; ".join(f"`{n['package']}` ({n['file']}:{n['line']}, [{n['section']}])" for n in inv["not_installed_references"]) if inv["not_installed_references"] else "") + "."]
    L += ["", "### Scenario A - full repository", "", "| ID | Expected | Why | Result | Location | Severity | Confidence | Exploitability | Priority |",
          "|---|---|---|---|---|---|---|---|---|"]
    L += [f"| {x['id']} | {x['expected']} | {x.get('why', '')} | {x['result']} | {x['location']} | {x['severity']} | {x['confidence']} | "
          f"{x['exploitability']} | {x['priority']} |" for x in fs["rows"]]
    L += ["", "| ID | Expected non-actionable | Why | Result |", "|---|---|---|---|"]
    L += [f"| {x['id']} | {x['expected']} | {x['why']} | {x['result']} ({x['disposition']}) |" for x in fs["non_actionable_rows"]]
    if fs.get("needs_context_rows"):
        L += ["", "| ID | Expected needs-context | Why | Result |", "|---|---|---|---|"]
        L += [f"| {x['id']} | {x['expected']} | {x['why']} | {x['result']} |" for x in fs["needs_context_rows"]]
    L += ["", "**Precision traps** (must not be reported):", ""] + [f"- {x['expected']} - {x['why']}: **{x['result']}**" for x in fs["precision_traps"]]
    if fs["false_positive_list"]:
        L += ["", "Unexpected actionable findings: " + ", ".join(fs["false_positive_list"])]
    if r.get("memory_full_scan"):
        L += ["", "Decision memory on the full scan (historical precedents):", ""]
        L += [f"- {m['finding']}: expected **{m['expected']}**, got **{m['actual']}** {'✔' if m['correct'] else '✘'} - finding still raised: {m['finding_still_raised']}"
              for m in r["memory_full_scan"]]
    for name, d in diffs.items():
        L += ["", f"### Scenario B - `{name}` (diff-based, full-repository context)", "",
              "| Finding | Expected status | Actual status | OK | Why |", "|---|---|---|---|---|"]
        L += [f"| {x['expected']} | {x['expected_status']} | {x['actual_status']} | {'✔' if x['correct'] else '✘'} | {x['reason']} |" for x in d["rows"]]
        if d["unexpected_change_related"]:
            L += ["", "Unexpected change-related findings: " + ", ".join(d["unexpected_change_related"])]
        if d["memory"]:
            L += ["", "Decision memory:", ""] + [f"- {m['finding']}: expected **{m['expected']}**, got **{m['actual']}** {'✔' if m['correct'] else '✘'} - finding still raised: {m['finding_still_raised']}" for m in d["memory"]]
        c = d["context"]
        L += ["", f"Context: {c['items']} items from {c['files_selected']}/{c['files_total']} files, {c['lines_selected']} of {c['repo_lines']} lines "
              f"({c['percent_of_repo']}%), by kind {c['by_kind']}.", ""]
        L += ["| Kind | Where | Why selected |", "|---|---|---|"] + [f"| {i['kind']} | {i['where']} | {i['reason'][:150]} |" for i in d["context_items"]]
        L += [""] + [f"- Not selected: {s['kind']} {s.get('files', '')} - {s['reason']}" for s in d["skipped_context"]]
        L += [f"- Note: {n}" for n in d["notes"]]
    if r.get("adoption"):
        a = r["adoption"]
        L += ["", "### Scenario C - engineer adopts a historical precedent", "",
              f"- Finding: {a['finding']}; precedent {a['precedent']} was surfaced as **{a['before']}** (different system).",
              f"- Engineer recorded {a['decision']} referencing the precedent; re-scan shows **{a['after']}**, review state `{a['review_state']}`, "
              f"status `{a['status_after']}` (the finding is still raised).",
              f"- Lineage preserved: {' → '.join(a['lineage'])}; original precedent still in memory: {a['precedent_preserved']}. {'✔' if a['correct'] else '✘'}"]
    L += ["", "### Remediation outcomes (Scenario A findings)", "",
          "| Finding | Auto-fix | Verdict | Removed | Tests (before -> after) | Exploit before | Blocked after |", "|---|---|---|---|---|---|---|"]
    rows = rem["rows"] + [x for dr in r.get("diff_remediation", {}).values() for x in dr["rows"]]
    L += [f"| {x['finding']} | {'yes' if x['fixable'] else 'guidance'} | {x['verdict']} | {x['finding_removed'] if x['fixable'] else ''} | {x['tests']} | "
          f"{'' if x['exploit_before'] is None else x['exploit_before']} | {'' if x['blocked_after'] is None else x['blocked_after']} |" for x in rows]
    return L


def to_markdown(res: dict) -> str:
    repos = list(res["repos"])
    L = ["# Evaluation results", "",
         f"_Generated by `python -m contextguard evaluate` on {res['generated_at']}. Expected results: "
         "`code/src/contextguard/data/ground_truth/<repo>.json` (prepared by manual review; no external answer key exists)._", ""]
    for i, repo in enumerate(repos):
        L += _repo_md(repo, res["repos"][repo], i == 0) + [""]
    pl = res["pipeline"]
    L += ["## End-to-end pipeline", "",
          f"`{pl.get('repo')}` / `{pl.get('patch')}`: {' → '.join(s['stage'] + ('✔' if s['status'] == 'passed' else '✘' if s['status'] == 'failed' else '') for s in pl['stages'])} "
          f"- finished **{pl['final']}** in {pl['seconds']} s.", ""]
    return "\n".join(L) + "\n"


def bandit_baseline(repo_dir: str) -> dict:
    if not bandit_adapter.available():
        return {"available": False}
    from .pyindex import iter_repo_files
    res = bandit_adapter.run(repo_dir, [f for f in iter_repo_files(repo_dir) if f.endswith(".py")])
    return {"available": True, "raw_results": len(res), "by_severity": {s: sum(1 for r in res if r["issue_severity"] == s) for s in ("HIGH", "MEDIUM", "LOW")}}


def eval_repo(svc: Service, repo: str) -> dict:
    gt = json.load(open(os.path.join(GT_DIR, f"{repo}.json")))
    r = {"full": eval_full(svc, repo, gt["full_scan"])}
    r["diff"] = {k: eval_diff(svc, repo, k, v) for k, v in gt["diff_scans"].items()}
    if gt.get("memory_full_scan"):
        r["memory_full_scan"] = eval_full_memory(svc, r["full"]["scan_id"], gt["memory_full_scan"])
    r["remediation"] = eval_remediation(svc, r["full"]["scan_id"])
    diff_rem = {}
    for k in gt["diff_scans"]:
        d = r["diff"][k]
        if any(x["actual_status"] == "newly introduced" for x in d["rows"]):
            diff_rem[k] = eval_remediation(svc, d["scan_id"], only_change_related=True)
    r["diff_remediation"] = diff_rem
    if gt.get("adoption"):
        r["adoption"] = eval_adoption(svc, repo, r["full"]["scan_id"], gt["adoption"])
    r["bandit_baseline"] = bandit_baseline(svc.repo_path(repo))
    return r


def main() -> int:
    data = tempfile.mkdtemp(prefix="cg_eval_")
    os.environ["CG_DATA_DIR"] = data
    try:
        svc = Service(data_dir=data)
        repos = [r["name"] for r in svc.repos() if os.path.exists(os.path.join(GT_DIR, f"{r['name']}.json"))]
        res = {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"), "repos": {}}
        for repo in repos:
            res["repos"][repo] = eval_repo(svc, repo)
        res["pipeline"] = eval_pipeline(svc)
        os.makedirs(OUT, exist_ok=True)
        with open(os.path.join(OUT, "results.json"), "w") as fh:
            json.dump(res, fh, indent=2, default=str)
        md = to_markdown(res)
        with open(os.path.join(OUT, "EVALUATION.md"), "w") as fh:
            fh.write(md)
        print(md.split("## Scenario A")[0])
        print(f"Written to {OUT}")
        return 0
    finally:
        shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
