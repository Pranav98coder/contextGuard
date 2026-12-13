"""End-to-end workflow: code submission -> build -> build-time scan -> policy gate -> developer feedback ->
remediation (patch + verification) -> re-scan -> gate -> deployment (simulated, local, no external systems)."""
from __future__ import annotations

import compileall
import json
import os
import shutil
import time
from typing import Iterator

from .engine import scan_files
from .models import SEVERITY_ORDER
from .reporting import pr_comment
from .store import now
from .verify import run_tests


def _ev(stage, status, title, detail="", **data):
    return {"ts": now(), "stage": stage, "status": status, "title": title, "detail": detail, "data": data}


def default_target(svc) -> tuple[str, str]:
    """atlas-order-services' riskier candidate patch when that archive is loaded, else the synthetic fixture's PR-101."""
    pats = svc.patches()
    for want in (("atlas-order-services", "candidate-b"), ("acme-orders", "pr-101-customer-lookup-and-discounts")):
        if any(p["repo"] == want[0] and p["name"] == want[1] for p in pats):
            return want
    return (pats[0]["repo"], pats[0]["name"]) if pats else ("acme-orders", "pr-101-customer-lookup-and-discounts")


def _still_detected(head: str, f: dict) -> bool:
    """Re-run the analyzers on the patched workspace; fingerprints do not depend on line numbers."""
    findings, _ = scan_files(head)
    return any(x.fingerprint == f["fingerprint"] for x in findings)


def run(svc, repo: str | None = None, patch_name: str | None = None, actor: str = "ci-pipeline",
        auto_remediate: bool = True, developer: str = "developer") -> Iterator[dict]:
    """`actor` is recorded for the CI stages, `developer` for the fixes (the signed-in user when login is on)."""
    if not repo or not patch_name:
        repo, patch_name = default_target(svc)
    t0 = time.perf_counter()
    yield _ev("submit", "passed", f"Code submitted: {patch_name}", f"Developer opened a pull request against {repo}")
    scan = svc.scan_diff(repo, patch_name=patch_name, actor=actor, label=f"CI build-time scan of {patch_name}")
    head = svc._ws(scan["id"], "head")
    ok = compileall.compile_dir(head, quiet=1, force=True)
    yield _ev("build", "passed" if ok else "failed", "Build", "python -m compileall: all modules compile" if ok else "compilation errors")
    t = run_tests(head)
    yield _ev("test", "passed" if t.get("ok", True) else "failed", "Unit tests", t.get("summary", ""))
    s = scan["summary"]
    yield _ev("scan", "passed", "Build-time security scan (diff mode, full-repo context)",
              f"{s['total']} findings · {s['by_status']} · context {scan['context']['stats']['lines_selected']} of "
              f"{scan['context']['stats']['repo_lines']} repo lines · {scan['meta']['timing_ms']['total']} ms", scan_id=scan["id"],
              by_status=s["by_status"])
    gate = scan["gate"]
    yield _ev("gate", "passed" if gate["passed"] else "failed", "Policy gate", gate["summary"], blocking=gate["blocking"])
    yield _ev("feedback", "info", "Developer feedback (PR comment)", pr_comment(scan), scan_id=scan["id"])
    if gate["passed"]:
        yield from _deploy(svc, scan, head, t0)
        return
    if not auto_remediate:
        yield _ev("done", "failed", "Build not promoted", "Fix the blocking findings and push again")
        return
    by_fp = {f["fingerprint"]: f for f in scan["findings"]}
    ordered = sorted(gate["blocking"], key=lambda b: (by_fp[b["fingerprint"]]["file"], -by_fp[b["fingerprint"]]["line"]))
    applied = 0
    patched_files: set[str] = set()  # files changed by an earlier verified fix in this run
    for b in ordered:
        f = by_fp[b["fingerprint"]]
        if f["file"] in patched_files and not _still_detected(head, f):
            # one fix can cover several sinks (e.g. two queries in one function): confirm by re-detection, never assume
            yield _ev("remediate", "passed", f"Fix {b['rule_id']} at {b['location']}",
                      f"Already resolved by the previous verified patch to {f['file']}; confirmed by re-detection")
            continue
        res = svc.apply_fix(scan["id"], b["fingerprint"], actor=developer)
        if res.get("applied"):
            patched_files.update(res["proposal"].get("files", {}).keys())
        v = res["verification"]
        status = "passed" if res.get("applied") else "failed"
        applied += bool(res.get("applied"))
        yield _ev("remediate", status, f"Fix {b['rule_id']} at {b['location']}",
                  res["proposal"].get("explanation", "") + (" | " + "; ".join(v.get("reasons", [])) if v.get("reasons") else ""),
                  patch=res["proposal"].get("patch", ""), verification=v)
    rescan = svc.rescan(scan["id"], actor=actor)
    s2 = rescan["summary"]
    yield _ev("rescan", "passed", "Re-scan of remediated change", f"{s2['total']} findings · {s2['by_status']}", scan_id=rescan["id"],
              by_status=s2["by_status"])
    g2 = rescan["gate"]
    yield _ev("gate", "passed" if g2["passed"] else "failed", "Policy gate (after remediation)", g2["summary"], blocking=g2["blocking"])
    yield _ev("feedback", "info", "Updated PR comment", pr_comment(rescan), scan_id=rescan["id"])
    if g2["passed"]:
        yield from _deploy(svc, rescan, svc._ws(rescan["id"], "head"), t0)
    else:
        yield _ev("done", "failed", "Build not promoted", f"{len(g2['blocking'])} blocking finding(s) need manual remediation or review")


def _deploy(svc, scan, head, t0):
    t = run_tests(head)
    if t.get("ran") and not t.get("ok"):
        yield _ev("deploy", "failed", "Deployment aborted", f"smoke tests failed: {t.get('summary')}")
        return
    dest = os.path.join(svc.data_dir, "deployments", scan["id"])
    if os.path.exists(dest):
        shutil.rmtree(dest)
    shutil.copytree(head, dest)
    manifest = {"deployed_at": now(), "environment": "staging (simulated)", "scan_id": scan["id"], "gate": scan["gate"]["summary"],
                "policy": {k: scan["gate"].get(k) for k in ("policy", "policy_version", "policy_sha256")},
                "open_findings_by_severity": scan["summary"]["by_severity"], "tests": t.get("summary")}
    with open(os.path.join(dest, "DEPLOYMENT_MANIFEST.json"), "w") as fh:
        json.dump(manifest, fh, indent=2)
    svc.store.audit("ci-pipeline", "deploy", scan["id"], summary="promoted to staging (simulated)")
    yield _ev("deploy", "passed", "Deployed to staging (simulated)", f"artifact: {dest} · smoke tests: {t.get('summary')}", manifest=manifest)
    yield _ev("done", "passed", "Pipeline finished", f"Total {round(time.perf_counter() - t0, 1)} s from submission to deployment")
