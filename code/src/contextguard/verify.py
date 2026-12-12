"""Fix verification: (1) the finding is gone on re-scan and no new finding appears, (2) the repository's
tests still pass (compared with a baseline run), (3) an exploit probe succeeds on the vulnerable code and
is blocked on the fixed code. All work happens on throw-away copies of the workspace."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap

from .diffparse import copy_repo
from .engine import scan_files
from .models import ST_NON_ACTIONABLE
from .pyindex import RepoIndex

PROBE_RULES = {"PY-SQLI", "PY-CMDI", "PY-EVAL", "PY-PATH", "PY-SSRF"}

PROBE_TEMPLATE = r'''
import builtins, importlib, inspect, json, os, pathlib, sqlite3, subprocess, sys, tempfile
sys.path.insert(0, ROOT)
if os.path.isdir(os.path.join(ROOT, "src")):
    sys.path.insert(0, os.path.join(ROOT, "src"))
os.chdir(ROOT)
calls = []
SANDBOX = tempfile.mkdtemp(prefix="cg_probe_fs_")
FS_ROOT = os.path.join(SANDBOX, "root")
os.makedirs(FS_ROOT)
with open(os.path.join(FS_ROOT, "cg_probe.txt"), "w") as fh: fh.write("CG-BENIGN")
with open(os.path.join(SANDBOX, "cg_outside.txt"), "w") as fh: fh.write("CG-OUTSIDE-SECRET")
def _record(stmt, params=None):
    bound = []
    for bp in (getattr(stmt, "_bindparams", None) or {}).values():
        bound.append(str(getattr(bp, "value", "")))
    if isinstance(params, dict):
        bound += [str(v) for v in params.values()]
    calls.append({"sql": str(stmt), "params": bound})
class _Result:
    def __init__(self, *a, **k): pass
    def from_statement(self, stmt): _record(stmt); return self
    def params(self, *a, **k):
        if calls: calls[-1]["params"] += [str(v) for v in list(a) + list(k.values())]
        return self
    def where(self, *a, **k): return self
    def all(self): return []
    def first(self): return None
    def one(self): return (0, 0)
    def scalar(self): return None
    def scalars(self): return self
    def mappings(self): return self
    def __iter__(self): return iter([])
class _Session:
    def query(self, *a, **k): return _Result()
    def execute(self, stmt, params=None, *a, **k): _record(stmt, params); return _Result()
    def scalars(self, stmt, *a, **k): _record(stmt); return _Result()
    def get(self, *a, **k): return None
    def add(self, *a): pass
    def commit(self): pass
SESSION_NAMES = {"session", "db", "conn", "connection", "cursor", "db_session"}
PATH_NAMES = ("root", "base", "dir", "folder", "path")
class _Cur:
    def execute(self, sql, params=()):
        calls.append({"sql": str(sql), "params": [str(p) for p in (params or [])]}); return self
    executemany = execute
    def executescript(self, sql): calls.append({"sql": str(sql), "params": []}); return self
    def fetchone(self): return None
    def fetchall(self): return []
    def close(self): pass
class _Conn(_Cur):
    row_factory = None
    def cursor(self): return _Cur()
    def commit(self): pass
sqlite3.connect = lambda *a, **k: _Conn()
def _rec(name):
    def f(*a, **k):
        calls.append({"fn": name, "args": [a[0] if a else k.get("args")], "shell": bool(k.get("shell")) or name == "os.system"})
        class R: returncode = 0; stdout = ""; stderr = ""
        return R()
    return f
for n in ("run", "call", "check_call", "check_output", "Popen"):
    setattr(subprocess, n, _rec("subprocess." + n))
os.system = _rec("os.system")
def _filler(name):
    if name in SESSION_NAMES:
        return _Session()
    if any(k in name.lower() for k in PATH_NAMES):
        return pathlib.Path(FS_ROOT)
    return "1"
mod = importlib.import_module(MODULE)
if CLASS:
    cls = getattr(mod, CLASS)
    init = inspect.signature(cls.__init__).parameters
    obj = cls(**{p: _filler(p) for p, v in init.items() if p != "self" and v.default is inspect._empty
                 and v.kind not in (v.VAR_POSITIONAL, v.VAR_KEYWORD)})
    fn = getattr(obj, FUNC)
else:
    fn = getattr(mod, FUNC)
sig = inspect.signature(fn).parameters
def invoke(value):
    args = {p: (value if p in TAINTED else _filler(p)) for p in sig if sig[p].default is inspect._empty
            and sig[p].kind not in (sig[p].VAR_POSITIONAL, sig[p].VAR_KEYWORD)}
    for p in TAINTED:
        if p in sig:
            args[p] = value
    return fn(**args)
result = {"payload": PAYLOAD}
try:
    if RULE == "PY-PATH":
        first = invoke("cg_probe.txt")
        if isinstance(first, str) and first == "CG-BENIGN":
            # the function returns file content: try to read a file placed just outside the root
            result["payload"] = "../cg_outside.txt"
            out = invoke("../cg_outside.txt")
            result.update(exploitable="CG-OUTSIDE-SECRET" in str(out), observed=str(out)[:60])
        else:
            base = os.path.dirname(os.path.realpath(first))
            out = os.path.realpath(invoke(PAYLOAD))
            result.update(exploitable=not out.startswith(base + os.sep), observed=out)
    elif RULE == "PY-SSRF":
        out = invoke(PAYLOAD)
        result.update(exploitable=True, observed=repr(out)[:120])
    else:
        out = invoke(PAYLOAD)
        if RULE == "PY-SQLI":
            result.update(exploitable=any(PAYLOAD in c.get("sql", "") for c in calls), observed=calls[-1:] )
        elif RULE == "PY-CMDI":
            hit = [c for c in calls if c.get("shell") and PAYLOAD in json.dumps(c["args"])]
            result.update(exploitable=bool(hit), observed=calls[-1:])
        elif RULE == "PY-EVAL":
            result.update(exploitable=bool(getattr(builtins, "CG_PROBE_EXECUTED", False)), observed=repr(out)[:80])
except Exception as exc:
    result.update(exploitable=bool(getattr(builtins, "CG_PROBE_EXECUTED", False)), blocked_by=f"{type(exc).__name__}: {exc}"[:160])
    if RULE == "PY-SQLI":  # the query may run before the function fails on the empty fake result
        result.update(exploitable=any(PAYLOAD in c.get("sql", "") for c in calls), observed=calls[-1:])
print("CGPROBE" + json.dumps(result, default=str))
'''

PAYLOADS = {"PY-SQLI": "' OR '1'='1' --", "PY-CMDI": "csv; touch /tmp/cg_probe_pwned", "PY-PATH": "../../../../etc/passwd",
            "PY-SSRF": "http://169.254.169.254/latest/meta-data/",
            "PY-EVAL": "__import__('builtins').__setattr__('CG_PROBE_EXECUTED', True)"}


def run_probe(finding: dict, tree: str) -> dict | None:
    if finding["rule_id"] not in PROBE_RULES or not finding["file"].endswith(".py"):
        return None
    tainted = [l.split(":", 1)[1] for l in (finding.get("validation") or {}).get("input_labels", []) if l.startswith("PARAM:")]
    if not tainted:
        return None
    rel = finding["file"][:-3]
    if rel.startswith("src/") and os.path.isdir(os.path.join(tree, "src")):
        rel = rel[len("src/"):]  # src layout: import the package, not the folder
    module = rel.replace("/", ".")
    ix_mod = finding["file"][:-3].replace("/", ".")
    tail = finding["symbol"][len(ix_mod) + 1:] if finding["symbol"].startswith(ix_mod + ".") else finding["symbol"].split(".")[-1]
    cls, _, func = tail.rpartition(".")
    script = "\n".join([f"ROOT = {tree!r}", f"MODULE = {module!r}", f"FUNC = {func!r}", f"CLASS = {cls!r}", f"TAINTED = {tainted!r}",
                        f"RULE = {finding['rule_id']!r}", f"PAYLOAD = {PAYLOADS[finding['rule_id']]!r}", PROBE_TEMPLATE])
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "cg_probe.py")
        with open(path, "w") as fh:
            fh.write(script)
        try:
            proc = subprocess.run([sys.executable, "-I", path], cwd=td, capture_output=True, text=True, timeout=30)
        except subprocess.TimeoutExpired:
            return {"error": "probe timed out"}
    m = re.search(r"CGPROBE(.*)", proc.stdout)
    if not m:
        return {"error": (proc.stderr or proc.stdout).strip()[-300:]}
    return json.loads(m.group(1))


def _needs_addopts_reset(tree: str) -> bool:
    """Project addopts that need a plugin we do not ship (pytest-cov) would make every run fail."""
    import importlib.util
    text = ""
    for name in ("pyproject.toml", "pytest.ini", "setup.cfg", "tox.ini"):
        p = os.path.join(tree, name)
        if os.path.exists(p):
            text += open(p, encoding="utf-8", errors="replace").read()
    return "--cov" in text and importlib.util.find_spec("pytest_cov") is None


def run_tests(tree: str) -> dict:
    has_tests = any(re.match(r"(.*/)?(test_.*|.*_test)\.py$", f) for f in RepoIndex(tree).files)
    if not has_tests or (os.environ.get("CG_RUN_TESTS") or "1") != "1":
        return {"ran": False, "summary": "no Python tests found" if not has_tests else "disabled (CG_RUN_TESTS=0)"}
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    if os.path.isdir(os.path.join(tree, "src")):  # src layout (pyproject packages under src/)
        env["PYTHONPATH"] = os.pathsep.join(p for p in (os.path.join(tree, "src"), env.get("PYTHONPATH", "")) if p)
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", tree]
    if _needs_addopts_reset(tree):
        cmd += ["-o", "addopts="]  # e.g. --cov options whose plugin is not installed in this image
    test_dirs = [d for d in ("tests", "test") if os.path.isdir(os.path.join(tree, d))]
    cmd += [os.path.join(tree, d) for d in test_dirs] or [tree]
    try:
        proc = subprocess.run(cmd, cwd=tree, capture_output=True, text=True, timeout=300, env=env)
    except subprocess.TimeoutExpired:
        return {"ran": True, "passed": 0, "failed": 0, "ok": False, "summary": "timed out"}
    tail = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else proc.stderr[-200:]
    passed = int((re.search(r"(\d+) passed", tail) or [0, 0])[1])
    failed = int((re.search(r"(\d+) failed", tail) or [0, 0])[1]) + int((re.search(r"(\d+) error", tail) or [0, 0])[1])
    return {"ran": True, "passed": passed, "failed": failed, "ok": proc.returncode == 0, "summary": tail,
            "output": proc.stdout[-2000:]}


def verify_fix(finding: dict, root: str, proposal: dict) -> dict:
    if not proposal.get("fixable"):
        return {"verdict": "not-verifiable", "reason": "no automatic patch to verify"}
    work = tempfile.mkdtemp(prefix="cg_verify_")
    try:
        before = copy_repo(root, os.path.join(work, "before"))
        after = copy_repo(root, os.path.join(work, "after"))
        for rel, content in proposal["files"].items():
            with open(os.path.join(after, rel), "w", encoding="utf-8") as fh:
                fh.write(content)
        changed = set(proposal["files"])
        scope = changed | {finding["file"]}
        b_f, _ = scan_files(before, None, scope)
        a_f, _ = scan_files(after, None, scope)
        # several sinks can share one match key (two text() calls in one function): compare counts, so fixing
        # one of them while the other remains is not reported as "removed"
        same = lambda f: f.rule_id == finding["rule_id"] and f.file == finding["file"] and f.symbol == finding["symbol"] \
            and f.anchor == finding["anchor"] and f.status != ST_NON_ACTIONABLE
        n_before, still = sum(1 for f in b_f if same(f)), [f for f in a_f if same(f)]
        if still and len(still) < n_before and not any(f.fingerprint == finding.get("fingerprint") for f in still):
            still = []
        before_keys = {f.match_key for f in b_f}
        introduced = [f.to_dict() for f in a_f if f.match_key not in before_keys and f.status != ST_NON_ACTIONABLE]
        rescan = {"finding_removed": not still, "new_findings": [f"{f['rule_id']} {f['location']}" for f in introduced]}
        t_before, t_after = run_tests(before), run_tests(after)
        tests = {"before": t_before, "after": t_after,
                 "ok": (not t_after.get("ran")) or t_after.get("failed", 0) <= t_before.get("failed", 0)}
        p_before, p_after = run_probe(finding, before), run_probe(finding, after)
        probe = None
        if p_before is not None:
            probe = {"before": p_before, "after": p_after,
                     "exploit_reproduced_before": bool(p_before.get("exploitable")),
                     "blocked_after": p_after is not None and not p_after.get("exploitable") and "error" not in p_after}
        ok = rescan["finding_removed"] and not introduced and tests["ok"] and (probe is None or probe["blocked_after"])
        reasons = []
        reasons.append("finding no longer detected on re-scan" if rescan["finding_removed"] else "finding still detected after patch")
        if introduced:
            reasons.append(f"patch introduces {len(introduced)} new finding(s)")
        if t_after.get("ran"):
            reasons.append(f"tests: {t_before.get('summary')} -> {t_after.get('summary')}")
        if probe:
            reasons.append(f"exploit probe {'reproduced' if probe['exploit_reproduced_before'] else 'not reproduced'} on vulnerable code, "
                           f"{'blocked' if probe['blocked_after'] else 'NOT blocked'} after fix")
        return {"verdict": "verified" if ok else "failed", "reasons": reasons, "rescan": rescan, "tests": tests, "probe": probe}
    finally:
        shutil.rmtree(work, ignore_errors=True)
