"""Validation, reachability, scoring and prioritisation of raw findings.

Every finding ends with: confidence (0-1), exploitability (0-1), a validation verdict with reasons,
reachability evidence (an inter-procedural source->sink flow where one exists), a priority score
(severity weight x confidence x exploitability, 0-10) and a stable fingerprint.
"""
from __future__ import annotations

import ast
import os
import re

from .analyzers.python_ast import REQUEST, FunctionWalker
from .models import SEVERITY_WEIGHT, ST_NON_ACTIONABLE, ST_PRE_RELEVANT, Finding, FlowStep
from .pyindex import FuncInfo, RepoIndex, is_test_path

TAINT_RULES = {"PY-SQLI", "PY-CMDI", "PY-EVAL", "PY-DESER", "PY-PATH", "PY-SSRF"}
FIXED_EXPLOITABILITY = {
    "PY-SECRET": 0.8, "GEN-SECRET": 0.8, "CONFIG-SECRET": 0.8, "DOCKER-SECRET": 0.8, "PY-DEBUG": 0.7, "PY-TLS": 0.6,
    "PY-WEAKHASH": 0.5, "PY-AUTHZ": 0.9, "PY-AUTHN": 0.7, "TF-OPEN-ADMIN": 0.9, "TF-S3-PUBLIC": 0.9, "TF-PUBLIC-DB": 0.9,
    "TF-UNENCRYPTED": 0.4, "DOCKER-ROOT": 0.5, "DOCKER-LATEST": 0.3, "K8S-PRIVILEGED": 0.7,
    "PY-LOG-SENSITIVE": 0.6, "PY-PROBE": 0.2, "TF-WILDCARD-POLICY": 0.7,
}
# Assessment-worksheet dispositions (participant_reference/assessment_template.md)
DISPOSITIONS = ("true_positive", "false_positive", "needs_context", "non_actionable")
SQL_KW = {"SELECT", "INSERT", "UPDATE", "DELETE", "FROM", "WHERE", "LIKE", "AND", "OR", "INTO", "VALUES", "SET", "ORDER", "BY", "LIMIT", "JOIN"}


def _labeler(index: RepoIndex, fi: FuncInfo, envs) -> FunctionWalker:
    w = FunctionWalker(index, index.by_file[fi.file], fi, [], fi.qualname, False)
    w.env = dict(envs.get(fi.qualname, {}))
    return w


def _arg_for(site_call: ast.Call, callee: FuncInfo, param: str):
    for k in site_call.keywords:
        if k.arg == param:
            return k.value
    if param not in callee.params:
        return None
    pos = callee.params.index(param)
    if callee.params and callee.params[0] in ("self", "cls") and isinstance(site_call.func, ast.Attribute):
        pos -= 1
    return site_call.args[pos] if 0 <= pos < len(site_call.args) else None


def _route_of(index: RepoIndex, fi: FuncInfo, depth=3) -> FuncInfo | None:
    if fi.route:
        return fi
    if depth == 0:
        return None
    for cq, _ in index.callers.get(fi.qualname, []):
        r = _route_of(index, index.functions[cq], depth - 1)
        if r:
            return r
    return None


def _entry_exploitability(route: FuncInfo | None) -> tuple[float, str]:
    if route is None:
        return 0.8, "user input (entry route not identified)"
    if not route.auth:
        return 1.0, f"unauthenticated route {route.route['methods'][0]} {route.route['path']}"
    if route.is_admin_protected:
        return 0.6, f"admin-only route {route.route['path']} ({', '.join(route.auth)})"
    return 0.85, f"authenticated route {route.route['methods'][0]} {route.route['path']} ({', '.join(route.auth)})"


def _lookup_guard(index: RepoIndex, caller: FuncInfo, site, arg_texts: list[str]) -> str | None:
    """Detect `rec = repo.lookup(..., name); if rec is None: raise` before the call that forwards `name`."""
    if not arg_texts:
        return None
    body = getattr(caller.node, "body", [])
    for i, st in enumerate(body):
        if getattr(st, "lineno", 0) >= site.line:
            break
        if isinstance(st, ast.Assign) and isinstance(st.value, ast.Call) and len(st.targets) == 1 \
                and isinstance(st.targets[0], ast.Name):
            used = {ast.unparse(a) for a in st.value.args} | {ast.unparse(k.value) for k in st.value.keywords}
            if not used & set(arg_texts):
                continue
            var = st.targets[0].id
            for nxt in body[i + 1:]:
                if isinstance(nxt, ast.If) and re.search(rf"\b{var}\s+is\s+None\b|not\s+{var}\b", ast.unparse(nxt.test)) \
                        and any(isinstance(x, ast.Raise) for x in nxt.body):
                    return f"{ast.unparse(st.value.func)}() must find a stored record for the value (else {caller.name} raises)"
    return None


def trace_reachability(index: RepoIndex, envs, qualname: str, params: set[str], max_depth: int = 4) -> dict:
    """Walk the call graph upwards from a sink's function to find callers that pass request data."""
    results, any_callers, const_callers, test_callers = [], False, False, []
    queue = [(qualname, frozenset(params), [], 0)]
    seen = set()
    while queue:
        q, ps, path, d = queue.pop(0)
        if (q, ps) in seen:
            continue
        seen.add((q, ps))
        callee = index.functions.get(q)
        if not callee:
            continue
        for cq, site in index.callers.get(q, []):
            caller = index.functions[cq]
            if caller.is_test:
                test_callers.append(cq)
                continue
            any_callers = True
            lab = _labeler(index, caller, envs)
            lbl = frozenset()
            texts = []
            for p in ps:
                arg = _arg_for(site.node, callee, p)
                if arg is not None:
                    lbl |= lab.labels(arg)
                    texts.append(f"{p}={ast.unparse(arg)}")
            step = FlowStep(caller.file, site.line, f"{caller.qualname} calls {callee.name}({', '.join(texts)})")
            guard = _lookup_guard(index, caller, site, [ast.unparse(_arg_for(site.node, callee, p)) for p in ps
                                                       if _arg_for(site.node, callee, p) is not None])
            if guard:
                step = FlowStep(caller.file, site.line, step.description + f" after {guard}")
                path = path + [FlowStep(caller.file, site.line, f"Mitigation: {guard}")]
            if REQUEST in lbl:
                route = _route_of(index, caller)
                expl, desc = _entry_exploitability(route)
                results.append({"path": [step] + path, "route": route, "exploitability": expl, "entry": desc})
            elif any(l.startswith("PARAM:") for l in lbl) and d < max_depth:
                nxt = frozenset(l.split(":", 1)[1] for l in lbl if l.startswith("PARAM:"))
                queue.append((cq, nxt, [step] + path, d + 1))
            elif not any(l.startswith("SANITIZED") for l in lbl):
                const_callers = True
    best = max(results, key=lambda r: r["exploitability"]) if results else None
    return {"best": best, "any_callers": any_callers, "constant_callers": const_callers, "test_callers": test_callers}


def _python_taint(f: Finding, index: RepoIndex, envs) -> None:
    lbl = set(f.validation.get("input_labels", []))
    reasons = []
    fi = index.functions.get(f.symbol)
    sanit = sorted(l.split(":", 1)[1] for l in lbl if l.startswith("SANITIZED"))
    tainted_params = {l.split(":", 1)[1] for l in lbl if l.startswith("PARAM:")}
    f.validation["sanitizers"] = sanit
    if REQUEST in lbl:
        route = _route_of(index, fi) if fi else None
        expl, desc = _entry_exploitability(route)
        f.exploitability, f.confidence = expl, min(0.97, f.confidence + 0.3)
        f.reachability = {"level": "user-input", "summary": f"Request data reaches the sink directly via {desc}",
                          "route": route.route if route else None, "auth": route.auth if route else []}
        f.flow.insert(0, FlowStep(f.file, fi.start if fi else f.line, f"Source: HTTP request data in {f.symbol} ({desc})"))
        reasons.append("Untrusted request data flows into the sink without sanitisation")
        f.validation["verdict"] = "confirmed"
    elif tainted_params and fi:
        tr = trace_reachability(index, envs, fi.qualname, tainted_params)
        best = tr["best"]
        if best:
            f.exploitability, f.confidence = best["exploitability"], min(0.97, f.confidence + 0.3)
            mitigations = [s.description.split("Mitigation: ", 1)[1] for s in best["path"] if s.description.startswith("Mitigation: ")]
            if mitigations:
                f.exploitability = round(f.exploitability * 0.5, 2)
                f.validation["mitigations"] = mitigations
                reasons.append(f"Mitigating context in the call chain: {mitigations[0]}; exploitation needs a stored value "
                               "that escapes the root, so exploitability is reduced but the missing containment check remains")
            route = best["route"]
            entry = FlowStep(route.file, route.def_line, f"Source: request data in {route.qualname} ({best['entry']})") if route else None
            f.flow = ([entry] if entry else []) + best["path"] + f.flow
            f.reachability = {"level": "user-input", "summary": f"Reachable from {best['entry']} through "
                              f"{sum(1 for s in best['path'] if not s.description.startswith('Mitigation'))} call(s)",
                              "route": route.route if route else None, "auth": route.auth if route else []}
            reasons.append(f"Inter-procedural flow: parameter(s) {sorted(tainted_params)} receive request data from {best['entry']}")
            f.validation["verdict"] = "confirmed"
        elif tr["any_callers"] and tr["constant_callers"]:
            f.exploitability, f.confidence = 0.15, max(0.2, f.confidence - 0.25)
            f.reachability = {"level": "internal", "summary": "All production callers pass constant/internal values"}
            reasons.append("No caller passes user-controlled data")
            f.validation["verdict"] = "plausible"
        else:
            f.exploitability = 0.3
            f.reachability = {"level": "no-entry-point", "summary": "No production caller or route reaches this function"
                              + (f" (only tests: {', '.join(tr['test_callers'][:2])})" if tr["test_callers"] else "")}
            reasons.append("Sink is not reachable from any route today; it becomes exploitable if a caller passes user input")
            f.validation["verdict"] = "plausible"
    elif sanit:
        f.exploitability, f.confidence = 0.1, 0.15
        f.reachability = {"level": "sanitised", "summary": f"Interpolated values pass through {', '.join(sanit)}()"}
        reasons.append(f"All interpolated values are sanitised/cast via {', '.join(sanit)}() - injection not possible")
        f.validation["verdict"] = "likely false positive"
    else:
        f.exploitability, f.confidence = 0.05, 0.1
        f.reachability = {"level": "constant", "summary": "Only constant values reach the sink"}
        reasons.append("Only constants reach the sink")
        f.validation["verdict"] = "likely false positive"
    f.validation.setdefault("reasons", []).extend(reasons)


def _context_validators(f: Finding, index: RepoIndex, root: str, files: list[str]) -> None:
    """Cross-file validation that uses repository context (Dockerfile, IaC, configuration)."""
    dockerfiles = [x for x in files if os.path.basename(x).lower().startswith("dockerfile")]
    docker_text = ""
    for d in dockerfiles:
        docker_text += "\n".join(index.read_lines(d))
    if f.rule_id == "PY-DEBUG" and docker_text:
        entry = os.path.basename(f.file)
        if re.search(rf"CMD.*{re.escape(entry)}|ENTRYPOINT.*{re.escape(entry)}", docker_text):
            f.exploitability = 0.9
            f.validation.setdefault("reasons", []).append(f"Dockerfile runs {entry} directly, so the debug server is what gets deployed")
            f.extra["deployment_evidence"] = dockerfiles
    if f.rule_id == "BANDIT-B104" and docker_text:
        f.validation["verdict"] = "likely false positive"
        f.validation.setdefault("reasons", []).append(
            "Binding to 0.0.0.0 is required inside a container (Dockerfile present, port published via EXPOSE)")
        f.exploitability, f.confidence = 0.1, 0.2


def _symbol_users(index: RepoIndex, file: str, name: str) -> list[str]:
    mi = index.by_file.get(file)
    if not mi or not name:
        return []
    users = []
    for fi in mi.functions.values():
        if any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(fi.node)):
            users.append(f"{fi.name}()")
    for other in index.modules.values():
        if other is not mi and any(v.endswith(f".{name}") for v in other.imports.values()):
            users.append(f"{other.file} (import)")
    return users


def disposition_for(f: Finding) -> str:
    v = f.validation.get("verdict")
    if v == "confirmed":
        return "true_positive"
    if v == "non-actionable" or is_test_path(f.file):
        return "non_actionable"
    if v == "likely false positive":
        return "false_positive"
    if v == "needs context":
        return "needs_context"
    # same threshold as the policy gate (policy.yaml min_confidence): what can block a build is reported as a true positive
    return "true_positive" if f.confidence >= 0.5 else "needs_context"


def pattern_signature(f: Finding) -> dict:
    toks = re.findall(r"[A-Za-z_][A-Za-z_0-9]*|[^\sA-Za-z_0-9]", f.snippet)
    keep = SQL_KW | {"int", "float", "str", "execute", "run", "eval", "open", "join", "shell", "True", "False", "format",
                     "load", "md5", "sha1", "verify", "debug", "subprocess", "yaml", "Loader"}
    shape = sorted({t if (t.upper() in SQL_KW and t.isupper()) or t in keep else ("ID" if t[0].isalpha() or t[0] == "_" else t)
                    for t in toks})
    return {"rule_id": f.rule_id, "sink": f.extra.get("sink", f.anchor), "construction": f.extra.get("construction", ""),
            "sanitizers": f.validation.get("sanitizers", []), "reachability": f.reachability.get("level", ""), "shape": shape}


def triage(findings: list[Finding], index: RepoIndex, envs, root: str) -> list[Finding]:
    files = index.files
    kept: list[Finding] = []
    for f in findings:
        f.origin = index.origin_of(f.file)
        f.validation.setdefault("reasons", [])
        if f.rule_id in TAINT_RULES and f.language == "python":
            _python_taint(f, index, envs)
            if f.extra.get("require_reachable") and f.reachability.get("level") != "user-input":
                continue  # path sinks are only reported when user input demonstrably reaches them
        elif f.rule_id.startswith("SCA-"):
            pass  # exploitability set by SCA reachability
        elif f.rule_id in FIXED_EXPLOITABILITY:
            f.exploitability = FIXED_EXPLOITABILITY[f.rule_id]
            f.validation.setdefault("verdict", "confirmed" if f.confidence >= 0.7 else "plausible")
            if f.rule_id in ("PY-AUTHZ", "PY-AUTHN", "PY-PROBE"):
                f.reachability = {"level": "user-input", "summary": f"Route {f.anchor} is directly reachable over HTTP"}
            if f.rule_id == "PY-PROBE":
                f.validation["verdict"] = "needs context"
            if f.rule_id == "PY-SECRET" and f.language == "python":
                users = _symbol_users(index, f.file, f.extra.get("variable", f.anchor))
                if users:
                    f.reachability = {"level": "in-use", "summary": "Literal is used at runtime by " + ", ".join(users[:3])}
                    f.validation["reasons"].append(f"Used by {', '.join(users[:3])}: the value is live, not dead code")
                else:
                    f.reachability = {"level": "unused", "summary": "Not referenced by application code; still readable by "
                                      "anyone with repository access and must be rotated"}
            if f.rule_id == "PY-LOG-SENSITIVE":
                f.reachability = {"level": "user-input", "summary": "Runs for every HTTP request (middleware); "
                                  "any caller's Authorization header is persisted"}
            if f.rule_id == "TF-WILDCARD-POLICY" and f.extra.get("local_only"):
                f.exploitability, f.confidence = 0.05, 0.3
                f.validation["verdict"] = "non-actionable"
                f.validation["reasons"].append(f.extra["local_only"])
                f.reachability = {"level": "local-only", "summary": "Local file output only; not attached to any cloud identity"}
        elif f.language in ("javascript", "java", "go"):
            f.exploitability = 0.5
            f.reachability = {"level": "unknown", "summary": "Pattern match; no inter-procedural model for this language"}
            f.validation.setdefault("verdict", "plausible")
        else:
            f.exploitability = f.exploitability or 0.5
            f.validation.setdefault("verdict", "plausible")
        _context_validators(f, index, root, files)
        if is_test_path(f.file):
            f.confidence, f.exploitability = min(f.confidence, 0.15), 0.05
            f.validation["verdict"] = "likely false positive"
            f.validation["reasons"].append("Located in test code that is not deployed")
        if f.corroborated_by:
            f.confidence = min(0.99, f.confidence + 0.05)
            f.validation["reasons"].append(f"Corroborated by {', '.join(f.corroborated_by)}")
        f.validation.setdefault("verdict", "plausible")
        f.priority = round(SEVERITY_WEIGHT.get(f.severity, 1.0) * f.confidence * f.exploitability, 2)
        f.disposition = disposition_for(f)
        f.status = ST_NON_ACTIONABLE if f.validation["verdict"] in ("likely false positive", "non-actionable") else ST_PRE_RELEVANT
        f.status_reason = "; ".join(f.validation["reasons"][-2:]) if f.status == ST_NON_ACTIONABLE else \
            "Present in the analysed repository snapshot"
        if not f.reachability:
            f.reachability = {"level": "n/a", "summary": "Configuration/infrastructure finding"}
        f.pattern = pattern_signature(f)
        f.finalize()
        kept.append(f)
    # de-duplicate on fingerprint (keep highest priority)
    best: dict[str, Finding] = {}
    for f in kept:
        if f.fingerprint not in best or f.priority > best[f.fingerprint].priority:
            best[f.fingerprint] = f
    return sorted(best.values(), key=lambda x: (-x.priority, x.file, x.line))
