"""Diff-based, context-aware analysis.

1. Build base and head trees (patch applied to a copy, or git refs exported).
2. Parse the diff and build repository indexes for both trees (full-repo context, parse only).
3. Expand context from the changed lines (context.py) - this defines the analysis scope.
4. Analyse the scope in head *and* base, then correlate findings by stable keys to classify each one:
   newly introduced / modified / exposed by the change / pre-existing but relevant /
   pre-existing and unrelated / resolved / likely non-actionable.
"""
from __future__ import annotations

import os
import time

from .context import RELEVANT_KINDS, build_context
from .diffparse import FileDiff, parse_diff
from .engine import scan_files
from .models import (ST_EXPOSED, ST_MODIFIED, ST_NEW, ST_NON_ACTIONABLE, ST_PRE_RELEVANT, ST_PRE_UNRELATED, ST_RESOLVED,
                     Finding)
from .pyindex import REPO_CONFIG, RepoIndex


def _region(f: Finding, index: RepoIndex) -> tuple[int, int]:
    if f.rule_id in ("PY-AUTHZ", "PY-AUTHN"):
        fi = index.functions.get(f.symbol)
        if fi:
            return fi.start, fi.def_line
    return f.line, max(f.end_line, f.line)


def _overlap(region, lines: set[int]) -> list[int]:
    return sorted(l for l in lines if region[0] <= l <= region[1])


def classify(head_f: list[Finding], base_f: list[Finding], diff: dict[str, FileDiff], ctx: dict,
             head_ix: RepoIndex, base_ix: RepoIndex) -> list[Finding]:
    base_by_key = {f.match_key: f for f in base_f}
    head_keys = {f.match_key for f in head_f}
    items = ctx["items"]
    out: list[Finding] = []
    for h in head_f:
        fd = diff.get(h.file)
        changed = fd.changed_head_lines if fd else set()
        region = _region(h, head_ix)
        touched = _overlap(region, changed)
        b = base_by_key.get(h.match_key)
        refs = [it for it in items if it.file == h.file and it.start <= region[1] and region[0] <= it.end]
        h.context_refs = [it.key for it in refs]
        status, reason = None, ""
        if b is None:
            if touched or (fd and fd.status == "added"):
                status, reason = ST_NEW, f"Not present before the change; introduced at changed line(s) {touched or 'new file'} of {h.file}"
            else:
                status, reason = ST_EXPOSED, "Not detected before the change although this code is unchanged: the change altered its context " \
                                             f"({'; '.join(r.reason for r in refs[:2]) or 'call graph / configuration'})"
        elif b.fingerprint != h.fingerprint:
            status = ST_MODIFIED
            reason = f"Vulnerable statement edited by the change. Before: `{b.snippet.strip()[:120]}` After: `{h.snippet.strip()[:120]}`"
        elif touched:
            status, reason = ST_MODIFIED, f"Changed line(s) {touched} touch the vulnerable code"
        else:
            exposure = []
            if h.exploitability > b.exploitability + 0.1:
                exposure.append(f"exploitability rose from {b.exploitability:.2f} ({b.reachability.get('summary', '')}) to "
                                f"{h.exploitability:.2f} ({h.reachability.get('summary', '')})")
            if h.rule_id.startswith("SCA-"):
                base_uses = {(u[0], u[2]) for u in b.extra.get("uses", [])}
                new_uses = [u for u in h.extra.get("uses", []) if (u[0], u[2]) not in base_uses
                            and u[1] in (diff.get(u[0]).changed_head_lines if diff.get(u[0]) else set())]
                if new_uses:
                    exposure.append("the change adds calls to vulnerable API(s): " +
                                    ", ".join(f"{u[3]!r} at {u[0]}:{u[1]}" for u in new_uses))
            if exposure:
                status, reason = ST_EXPOSED, "Pre-existing code, but " + "; ".join(exposure)
            elif any(it.kind in RELEVANT_KINDS for it in refs):
                rel = next(it for it in refs if it.kind in RELEVANT_KINDS)
                status, reason = ST_PRE_RELEVANT, f"Unchanged, but inside selected context [{rel.kind}]: {rel.reason.split(' | ')[0]}"
            else:
                status, reason = ST_PRE_UNRELATED, "Unchanged and outside the change's data-flow, call-graph, auth and configuration context"
        h.extra["change_relation"] = status
        if h.validation.get("verdict") == "likely false positive":
            h.status = ST_NON_ACTIONABLE
            h.status_reason = f"{'; '.join(h.validation.get('reasons', [])[-2:])} (change relation: {status})"
        else:
            h.status, h.status_reason = status, reason
        out.append(h)
    for b in base_f:
        if b.match_key in head_keys:
            continue
        fd = diff.get(b.file)
        b.status = ST_RESOLVED
        if fd and fd.status == "deleted":
            b.status_reason = f"{b.file} was deleted by the change"
        else:
            touched = _overlap(_region(b, base_ix), fd.removed if fd else set())
            b.status_reason = f"No longer detected after the change (vulnerable line(s) {touched or [b.line]} rewritten in {b.file})"
        b.extra["change_relation"] = ST_RESOLVED
        out.append(b)
    order = [ST_NEW, ST_MODIFIED, ST_EXPOSED, ST_PRE_RELEVANT, ST_RESOLVED, ST_PRE_UNRELATED, ST_NON_ACTIONABLE]
    return sorted(out, key=lambda f: (order.index(f.status), -f.priority))


def analyze_diff(base_dir: str, head_dir: str, patch_text: str, budget_lines: int = 1500) -> dict:
    t0 = time.perf_counter()
    diff = parse_diff(patch_text)
    if not diff:
        raise ValueError("The diff is empty or could not be parsed")
    # exclusions come from the base tree: a change cannot exclude its own code
    head_ix, base_ix = RepoIndex(head_dir, config_root=base_dir), RepoIndex(base_dir)
    t_index = time.perf_counter()
    ctx = build_context(head_ix, base_ix, diff, budget_lines)
    t_ctx = time.perf_counter()
    scope = set(ctx["files"]) | {p for p, fd in diff.items() if fd.status != "deleted"}
    head_f, head_meta = scan_files(head_dir, head_ix, scope)
    base_scope = {p for p in scope if os.path.exists(os.path.join(base_dir, p))} | \
                 {fd.old_path for fd in diff.values() if fd.status in ("deleted", "renamed")}
    base_f, base_meta = scan_files(base_dir, base_ix, base_scope)
    # a crash on either side would mis-classify statuses (e.g. head-side findings reported as "resolved")
    head_meta["analyzer_errors"] = head_meta.get("analyzer_errors", []) + \
        [{**e, "side": "base"} for e in base_meta.get("analyzer_errors", [])]
    findings = classify(head_f, base_f, diff, ctx, head_ix, base_ix)
    t_end = time.perf_counter()
    return {
        "diff": [fd.to_dict() for fd in diff.values()],
        "context": {"items": [i.to_dict() for i in ctx["items"]], "skipped": ctx["skipped"], "notes": ctx["notes"], "stats": ctx["stats"]},
        "findings": findings,
        "meta": {**head_meta, "scope_files": sorted(scope),
                 "repo_config_changed": REPO_CONFIG in diff,
                 "timing_ms": {"index": round((t_index - t0) * 1000, 1), "context": round((t_ctx - t_index) * 1000, 1),
                               "analysis": round((t_end - t_ctx) * 1000, 1), "total": round((t_end - t0) * 1000, 1)}},
    }
