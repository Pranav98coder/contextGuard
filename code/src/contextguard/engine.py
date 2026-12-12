"""Scan orchestration: runs all analyzers on a file scope with full-repository context."""
from __future__ import annotations

import os
import time

from .analyzers import bandit_adapter, generic, iac, python_ast, sca
from .models import Finding
from .pyindex import RepoIndex, is_test_path
from .triage import triage


def use_bandit() -> bool:
    return (os.environ.get("CG_SCANNERS") or "builtin,bandit").find("bandit") >= 0 and bandit_adapter.available()


def _run(name: str, errors: list[dict], fn, *args, default=None):
    """Run one analyzer. A crash is recorded (never swallowed silently) so the gate can report INCOMPLETE
    instead of passing on partial results; the other analyzers still run."""
    try:
        return fn(*args)
    except Exception as e:  # noqa: BLE001 - any analyzer bug must surface in the result, not abort or vanish
        errors.append({"analyzer": name, "error": f"{type(e).__name__}: {e}"[:500]})
        return default


def scan_files(root: str, index: RepoIndex | None = None, scope: set[str] | None = None) -> tuple[list[Finding], dict]:
    """Analyse `scope` (default: whole repo). Context (index, call graph) always covers the full repo."""
    t0 = time.perf_counter()
    index = index or RepoIndex(root)
    t_index = time.perf_counter() - t0
    files = [f for f in index.files if scope is None or f in scope]
    errors: list[dict] = []
    findings, envs = _run("contextguard-ast", errors, python_ast.analyze, index, set(files), default=([], {}))
    findings += _run("contextguard-patterns", errors, generic.analyze, root, files, default=[])
    findings += _run("contextguard-iac", errors, iac.analyze, root, files, default=[])
    findings += _run("contextguard-sca", errors, sca.analyze, root, index.files, [f for f in files if sca.is_manifest(f)], default=[])
    scanners = ["contextguard-ast", "contextguard-patterns", "contextguard-iac", "contextguard-sca"]
    if use_bandit():
        py = [f for f in files if f.endswith(".py")]
        results = _run("bandit", errors, bandit_adapter.run, root, py, default=[])
        findings += _run("bandit", errors, bandit_adapter.correlate, findings, results, index.read_lines, default=[])
        scanners.append("bandit")
    out = triage(findings, index, envs, root)
    loc = index.line_count() if scope is None else sum(index.line_count(f) for f in files)
    meta = {"files_scanned": len(files), "files_total": len(index.files), "loc_scanned": loc,
            "index_ms": round(t_index * 1000, 1), "analysis_ms": round((time.perf_counter() - t0) * 1000, 1),
            "scanners": scanners, "analyzer_errors": errors, "parse_errors": index.parse_errors,
            "excluded": {"patterns": index.exclude_patterns, "files": len(index.excluded_files)},
            "dependency_inventory": sca.inventory_notes(root, index.files),
            "languages": sorted({generic.language_of(f) for f in files if not is_test_path(f)} - {"text", "json"})}
    return out, meta
