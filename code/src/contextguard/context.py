"""Adaptive context expansion for diff-based analysis.

Starting from the changed lines, the engine selects *only* the unchanged repository context needed
to judge security impact, and records WHY every item was selected (and why other context was not):

  change           the changed hunks themselves
  enclosing        enclosing function of each changed line (new / modified functions)
  callee           functions called by changed code (depth 2 only if they contain a sink)
  caller           functions calling changed code, up to the entry point (route)
  data_flow        source->sink paths that pass through changed code (inter-procedural taint)
  auth_control     authentication / authorisation guards (decorators or FastAPI Depends) of changed routes, incl.
                   removed ones and the guard that sibling routes use when a changed route has none
  peer_pattern     a protected sibling route on the same router: the established pattern the change should follow
  app_config       application entry-point configuration serving changed routes (debug, host, config)
  configuration    configuration classes/values read by changed code or its callees
  dependency       manifest entries for changed dependencies or third-party APIs newly used by the change
  api_contract     OpenAPI declaration of changed endpoints
  test             tests that exercise changed functions (used for fix verification)
  iac / consumer   infrastructure files or client code tied to the change
"""
from __future__ import annotations

import ast
import os
import re

from .analyzers import python_ast
from .analyzers.iac import is_iac
from .analyzers.sca import is_manifest, norm, parse_manifest
from .diffparse import FileDiff
from .models import ContextItem
from .pyindex import FuncInfo, RepoIndex, dotted, is_test_path
from .triage import trace_reachability

KIND_PRIORITY = ["change", "enclosing", "data_flow", "auth_control", "peer_pattern", "caller", "callee", "configuration", "app_config",
                 "dependency", "api_contract", "iac", "consumer", "test"]
RELEVANT_KINDS = set(KIND_PRIORITY) - {"test"}
IMPORT_NAME = {"pyyaml": "yaml", "pyjwt": "jwt", "beautifulsoup4": "bs4", "pillow": "PIL", "scikit-learn": "sklearn",
               "python-dateutil": "dateutil", "flask": "flask", "requests": "requests", "django": "django"}


class ContextBuilder:
    def __init__(self, head: RepoIndex, base: RepoIndex | None, diff: dict[str, FileDiff], budget_lines: int = 1500):
        self.head, self.base, self.diff, self.budget = head, base, diff, budget_lines
        self.items: dict[str, ContextItem] = {}
        self.skipped: list[dict] = []
        self.notes: list[str] = []

    # ---------------------------------------------------------------- helpers
    def _preview(self, file, start, end, limit=40):
        lines = self.head.read_lines(file)
        seg = lines[max(0, start - 1): min(len(lines), end, start - 1 + limit)]
        return "\n".join(f"{start + i:>4}  {l}" for i, l in enumerate(seg))

    def add(self, kind, file, start, end, symbol, reason, trigger="", depth=0, preview=None):
        item = ContextItem(kind, file, start, end, symbol, reason, trigger, depth)
        key = item.key
        # merge with an existing item covering the same span (keep the most important kind, all reasons)
        for k, it in self.items.items():
            if it.file == file and it.start == start and it.end == end:
                if reason not in it.reason:
                    it.reason += f" | {reason}"
                if KIND_PRIORITY.index(kind) < KIND_PRIORITY.index(it.kind):
                    it.kind = kind
                return it
        item.preview = preview if preview is not None else self._preview(file, start, end)
        self.items[key] = item
        return item

    def add_func(self, kind, fi: FuncInfo, reason, trigger="", depth=0):
        return self.add(kind, fi.file, fi.start, fi.end, fi.qualname, reason, trigger, depth)

    def changed_functions(self) -> dict[str, tuple[FuncInfo, list[int]]]:
        out: dict[str, tuple[FuncInfo, list[int]]] = {}
        for path, fd in self.diff.items():
            if not path.endswith(".py") or fd.status == "deleted":
                continue
            for ln in sorted(fd.changed_head_lines):
                fi = self.head.function_at(path, ln)
                if fi:
                    out.setdefault(fi.qualname, (fi, []))[1].append(ln)
        return out

    # -------------------------------------------------------------- strategy
    def build(self) -> dict:
        changed = self.changed_functions()
        changed_routes: list[FuncInfo] = []
        # 1. the change itself
        for path, fd in self.diff.items():
            for h in fd.hunks:
                # span only the lines this hunk actually touches (not the 3 lines of diff context)
                ln, touched = h["head_start"], []
                for l in h["lines"]:
                    if l.startswith("+"):
                        touched.append(ln)
                        ln += 1
                    elif l.startswith("-"):
                        touched.append(ln)
                    else:
                        ln += 1
                if not touched or fd.status == "deleted":
                    continue
                # one item per contiguous run of touched lines, so unchanged lines between edits are not "change"
                runs, rs = [], None
                for t in sorted(set(touched)):
                    if rs and t == rs[1] + 1:
                        rs[1] = t
                    else:
                        rs = [t, t]
                        runs.append(rs)
                desc = f"{sum(1 for l in h['lines'] if l.startswith('+'))} added / {sum(1 for l in h['lines'] if l.startswith('-'))} removed"
                for start, end in runs:
                    seg = [l for l in h["lines"] if l.startswith(("+", "-"))]
                    self.add("change", path, start, end, path, f"Changed lines {start}-{end} ({desc} in hunk)", "diff", 0,
                             preview="\n".join(seg[:60]))
            if fd.status == "deleted":
                self.notes.append(f"{path} deleted by the change; findings that only existed there are reported as resolved")
        # 2. enclosing functions
        for q, (fi, lines) in changed.items():
            is_new = self.base is not None and q not in self.base.functions
            reason = (f"New function introduced by the change" if is_new else f"Encloses changed line(s) {_ranges(lines)}")
            self.add_func("enclosing", fi, reason, "diff")
            if fi.route:
                changed_routes.append(fi)
        # 3. callees (depth 1; depth 2 only when the callee leads to a sink)
        sink_funcs = self._sink_functions()
        for q, (fi, _) in changed.items():
            for cs in fi.calls:
                g = self.head.functions.get(cs.resolved or "")
                if not g or g.qualname == q or g.is_test:
                    continue
                extra = f"; contains sink {sink_funcs[g.qualname]}" if g.qualname in sink_funcs else ""
                self.add_func("callee", g, f"Called by changed {fi.name}() at line {cs.line}{extra}", q, 1)
                for cs2 in g.calls:
                    g2 = self.head.functions.get(cs2.resolved or "")
                    if g2 and g2.qualname in sink_funcs and g2.qualname not in changed:
                        self.add_func("callee", g2, f"Reached via {g.name}() from changed code; contains sink {sink_funcs[g2.qualname]}", g.qualname, 2)
                    elif g2 and g2.config_refs:
                        self.add_func("callee", g2, f"Called by {g.name}() (callee of changed code); reads configuration", g.qualname, 2)
        # 4. callers up to the entry point
        for q, (fi, _) in changed.items():
            self._callers(fi, depth=1, seen=set())
        # 5. data flows through changed code (inter-procedural taint)
        self._data_flows(changed)
        # 6. auth controls guarding changed routes / callers that are routes
        routes = {it.symbol for it in self.items.values()}
        for q in list(routes):
            fi = self.head.functions.get(q)
            if fi and fi.route:
                self._auth(fi)
                if fi not in changed_routes and q in changed:
                    changed_routes.append(fi)
        # 7. application entry-point config for changed routes
        if changed_routes:
            self._app_config(changed_routes)
        # 8. configuration read by selected code
        self._configuration()
        # 9. dependencies
        self._dependencies(changed)
        # 10. API contract
        self._api_contract([r for r in changed_routes])
        # 11. IaC and client consumers
        self._iac_and_consumers(changed_routes)
        # 12. tests (for verification)
        self._tests(changed)
        return self._apply_budget()

    def _sink_functions(self) -> dict[str, str]:
        out = {}
        for q, fi in self.head.functions.items():
            for cs in fi.calls:
                name = self.head.canonical(self.head.by_file[fi.file], cs.raw)
                short = cs.raw.split(".")[-1]
                if short in python_ast.SQL_METHODS or name in python_ast.CMD_FUNCS | python_ast.SHELL_FUNCS | python_ast.DESER_FUNCS \
                        or cs.raw in ("eval", "exec") or name in ("yaml.load", "open", "os.path.join", "send_file"):
                    out[q] = f"{cs.raw}()"
                    break
        return out

    def _callers(self, fi: FuncInfo, depth: int, seen: set):
        if depth > 2 or fi.qualname in seen:
            return
        seen.add(fi.qualname)
        for cq, cs in self.head.callers.get(fi.qualname, []):
            g = self.head.functions[cq]
            if g.is_test:
                continue
            entry = f" (entry point {g.route['methods'][0]} {g.route['path']})" if g.route else ""
            self.add_func("caller", g, f"Calls changed {fi.name}() at line {cs.line}; determines what data reaches it{entry}", fi.qualname, depth)
            if not g.route:
                self._callers(g, depth + 1, seen)

    def _data_flows(self, changed):
        files = {fi.file for fi, _ in changed.values()} | {it.file for it in self.items.values() if it.file.endswith(".py")}
        findings, envs = python_ast.analyze(self.head, files)
        self._envs = envs
        selected = {it.symbol for it in self.items.values()}
        for f in findings:
            if f.symbol not in selected or f.rule_id not in ("PY-SQLI", "PY-CMDI", "PY-EVAL", "PY-DESER", "PY-PATH"):
                continue
            params = {l.split(":", 1)[1] for l in f.validation["input_labels"] if l.startswith("PARAM:")}
            sink_fi = self.head.functions.get(f.symbol)
            if not sink_fi:
                continue
            if "REQUEST" in f.validation["input_labels"]:
                self.add_func("data_flow", sink_fi, f"Request data reaches {f.extra.get('sink')} directly at line {f.line}", f.symbol)
                continue
            if not params:
                continue
            tr = trace_reachability(self.head, envs, sink_fi.qualname, params)
            best = tr["best"]
            if not best:
                continue
            via_change = sink_fi.qualname in changed or any(
                (self.head.function_at(s.file, s.line) or sink_fi).qualname in changed for s in best["path"])
            if not via_change:
                continue
            chain = " -> ".join([s.description.split(" calls ")[0] for s in best["path"]] + [f"{sink_fi.name}() [{f.extra.get('sink')}]"])
            self.add_func("data_flow", sink_fi, f"Sink on a data-flow path through the change: {chain}", "taint", 1)
            for s in best["path"]:
                g = self.head.function_at(s.file, s.line)
                if g:
                    self.add_func("data_flow", g, f"Source side of flow into {sink_fi.name}() ({best['entry']})", "taint", 1)

    def _auth(self, route: FuncInfo):
        base_fi = self.base.functions.get(route.qualname) if self.base else None
        removed = sorted(set(base_fi.auth) - set(route.auth)) if base_fi else []
        mi = self.head.by_file[route.file]
        for dec in route.auth:
            target = self.head.resolve(mi, _guard_name(dec))
            if target:
                self.add_func("auth_control", self.head.functions[target],
                              f"Guards {route.route['path']} via {_guard_label(dec)}; verifies who can reach the changed path", route.qualname)
        for dec in removed:
            target = self.head.resolve(mi, _guard_name(dec)) or \
                (self.base.resolve(self.base.by_file[base_fi.file], _guard_name(dec)) if base_fi else None)
            fi = self.head.functions.get(target or "")
            reason = f"@{dec} was REMOVED from {route.route['path']} by this change (authorisation weakened)"
            self.notes.append(reason)
            if fi:
                self.add_func("auth_control", fi, reason, route.qualname)
        if not route.auth:
            self.notes.append(f"Changed route {route.route['path']} has no authentication guard")
            self._peer_guard(route, mi)

    def _peer_guard(self, route: FuncInfo, mi):
        """A changed route without a guard: show the guard its siblings use and one protected sibling."""
        siblings = [g for g in mi.functions.values() if g.route and g is not route and g.route.get("router") == route.route.get("router")]
        guarded = [g for g in siblings if g.auth]
        if not guarded:
            return
        counts: dict[str, int] = {}
        for g in guarded:
            for a in g.auth:
                counts[a] = counts.get(a, 0) + 1
        guard = max(counts, key=counts.get)
        target = self.head.resolve(mi, _guard_name(guard))
        if target:
            self.add_func("auth_control", self.head.functions[target],
                          f"{_guard_label(guard)} protects {counts[guard]} of {len(siblings)} sibling routes but is missing on "
                          f"{route.route['path']}", route.qualname)
        # the closest protected sibling: same path prefix first, then same HTTP method
        prefix = route.route["path"].rsplit("/", 1)[0]
        peer = sorted(guarded, key=lambda g: (not route.route["path"].startswith(g.route["path"]) and
                                              not g.route["path"].startswith(prefix), g.route["methods"] != route.route["methods"],
                                              abs(g.def_line - route.def_line)))[0]
        diffs = [f"{p}: {peer.param_types.get(p)} there vs {route.param_types.get(p)} here" for p in route.param_types
                 if p in peer.param_types and peer.param_types[p] != route.param_types[p] and p not in route.param_deps]
        self.add_func("peer_pattern", peer, f"Protected sibling {peer.route['methods'][0]} {peer.route['path']} shows the established "
                      f"pattern ({', '.join(peer.auth)})" + (f"; parameter types differ ({'; '.join(diffs)})" if diffs else ""),
                      route.qualname)

    def _app_config(self, routes):
        for mod_file in sorted({r.file for r in routes}):
            mi = self.head.by_file[mod_file]
            for node in ast.walk(mi.tree):
                if isinstance(node, ast.Call):
                    name = dotted(node.func) or ""
                    if name.endswith((".run", "config.from_object", "config.update")) or name in ("Flask", "FastAPI"):
                        paths = ", ".join(r.route["path"] for r in routes if r.file == mod_file)
                        self.add("app_config", mod_file, node.lineno, node.end_lineno or node.lineno, f"{mi.module}.<module>",
                                 f"Application entry point serving changed route(s) {paths}: {ast.unparse(node)[:80]}", "route")

    def _configuration(self):
        for it in list(self.items.values()):
            fi = self.head.functions.get(it.symbol)
            if not fi:
                continue
            for ref, line in fi.config_refs:
                base = ref.split(".")[0]
                if base == "os":
                    continue
                mi = self.head.by_file[fi.file]
                target = self.head.canonical(mi, base)
                mod, _, cls = target.rpartition(".")
                tmi = self.head.find_module(mod) if mod else mi
                if tmi and cls in tmi.classes:
                    s, e = tmi.classes[cls]
                    self.add("configuration", tmi.file, s, e, f"{tmi.module}.{cls}", f"{fi.name}() reads {ref} (line {line})", fi.qualname, it.depth + 1)

    def _dependencies(self, changed):
        manifests = [f for f in self.head.files if is_manifest(f)]
        # (a) changed manifest lines
        for path, fd in self.diff.items():
            if is_manifest(path):
                for ln in sorted(fd.added):
                    self.add("dependency", path, ln, ln, path, "Dependency added/changed by this change", "diff")
        # (b) third-party APIs used by changed code
        used: dict[str, list[str]] = {}
        for q, (fi, lines) in changed.items():
            mi = self.head.by_file[fi.file]
            for node in ast.walk(fi.node):
                if isinstance(node, (ast.Call, ast.Attribute)):
                    d = dotted(node.func if isinstance(node, ast.Call) else node)
                    if not d:
                        continue
                    canon = self.head.canonical(mi, d)
                    top = canon.split(".")[0]
                    if top and not self.head.find_module(top) and getattr(node, "lineno", 0) in lines:
                        if canon not in used.setdefault(top, []) and not any(u.startswith(canon + ".") for u in used[top]):
                            used[top] = [u for u in used[top] if not canon.startswith(u + ".")] + [canon]
        for m in manifests:
            for eco, pkg, ver, line, text in parse_manifest(self.head.root, m):
                imp = IMPORT_NAME.get(norm(pkg), norm(pkg).replace("-", "_"))
                if imp in used:
                    self.add("dependency", m, line, line, m,
                             f"Changed code uses {imp} API ({', '.join(sorted(used[imp])[:4])}); version pinned here: {text.strip()}", "import")

    def _api_contract(self, routes):
        specs = [f for f in self.head.files if re.search(r"(openapi|swagger)[^/]*\.(ya?ml|json)$", f, re.I)]
        if not specs or not routes:
            if routes and not specs:
                self.skipped.append({"kind": "api_contract", "reason": "No OpenAPI/Swagger contract found in the repository"})
            return
        for r in routes:
            path = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", r.route["path"])
            found = False
            for spec in specs:
                lines = self.head.read_lines(spec)
                for i, l in enumerate(lines, 1):
                    if l.strip().rstrip(":").strip("'\"") == path:
                        indent = len(l) - len(l.lstrip())
                        end = i
                        while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > indent):
                            end += 1
                        self.add("api_contract", spec, i, end, f"{spec}#{path}", f"Declared contract (methods, security scheme, parameters) for changed endpoint {path}", r.qualname)
                        found = True
            if not found:
                self.notes.append(f"Endpoint {path} is not declared in {', '.join(specs)} (undocumented endpoint, no declared security scheme)")

    def _iac_and_consumers(self, routes):
        iac_files = [f for f in self.head.files if is_iac(f) and not is_manifest(f) and not re.search(r"openapi|swagger", f, re.I)
                     and (f.endswith(".tf") or os.path.basename(f).lower().startswith(("dockerfile", "docker-compose")) or "k8s" in f or "helm" in f)]
        changed_iac = [f for f in iac_files if f in self.diff]
        for f in changed_iac:
            n = len(self.head.read_lines(f))
            self.add("iac", f, 1, n, f, "Infrastructure definition changed by this change", "diff")
        changed_text = "\n".join(l for fd in self.diff.values() for h in fd.hunks for l in h["lines"] if l.startswith("+"))
        env_names = set(re.findall(r"environ(?:\.get)?\(\s*[\"'](\w+)", changed_text)) | set(re.findall(r"getenv\(\s*[\"'](\w+)", changed_text))
        ports = set(re.findall(r"port\s*=\s*(\d+)", changed_text))
        linked = []
        for f in iac_files:
            if f in changed_iac:
                continue
            text = "\n".join(self.head.read_lines(f))
            hit = [e for e in env_names if e in text] + [p for p in ports if re.search(rf"\b{p}\b", text)]
            if hit:
                self.add("iac", f, 1, len(text.splitlines()), f, f"Changed code references {', '.join(hit)} also defined in this infrastructure file", "link")
                linked.append(f)
        unselected = [f for f in iac_files if f not in changed_iac and f not in linked]
        if unselected:
            self.skipped.append({"kind": "iac", "files": unselected,
                                 "reason": "Not selected: no infrastructure file changed and the changed code does not reference ports, "
                                           "environment variables or resources they define"})
        # client code consuming changed endpoints
        js = [f for f in self.head.files if f.endswith((".js", ".ts", ".jsx", ".tsx")) and not is_test_path(f)]
        consumers = []
        for f in js:
            lines = self.head.read_lines(f)
            for r in routes:
                base_path = re.sub(r"<[^>]+>.*", "", r.route["path"])
                for i, l in enumerate(lines, 1):
                    if base_path and base_path in l:
                        self.add("consumer", f, i, i, f, f"Client code calls changed endpoint {r.route['path']}", r.qualname)
                        consumers.append(f)
        others = [f for f in js if f not in consumers]
        if others:
            self.skipped.append({"kind": "consumer", "files": others, "reason": "Not selected: client code does not call any changed endpoint"})

    def _tests(self, changed):
        names = {fi.name: q for q, (fi, _) in changed.items()}
        covered = set()
        for q, fi in self.head.functions.items():
            if not fi.is_test:
                continue
            hits = [cs.resolved for cs in fi.calls if cs.resolved in changed or cs.resolved in {it.symbol for it in self.items.values()}]
            if hits:
                self.add_func("test", fi, f"Exercises {', '.join(sorted(set(h.split('.')[-1] for h in hits)))}(); re-run to verify fixes keep behaviour", hits[0], 1)
                covered.update(hits)
        # tests that reach a changed route over HTTP (TestClient / requests): match the route path in the test source
        for q, (fi, _) in changed.items():
            if not fi.route:
                continue
            pat = re.compile(re.sub(r"\\\{[^}]*\\\}", r"[^/\"'?]+", re.escape(fi.route["path"])) + r"[\"'?]")
            for tq, tfi in self.head.functions.items():
                if not tfi.is_test:
                    continue
                src = "\n".join(self.head.read_lines(tfi.file)[tfi.start - 1: tfi.end])
                if pat.search(src):
                    if tq not in {it.symbol for it in self.items.values()}:
                        self.add_func("test", tfi, f"Calls {fi.route['methods'][0]} {fi.route['path']} over HTTP; re-run to verify "
                                      "fixes keep behaviour", q, 1)
                    covered.add(q)
                    covered.update(cs.resolved for cs in fi.calls if cs.resolved in changed)
        for n, q in names.items():
            if q not in covered and not self.head.functions[q].is_test:
                self.notes.append(f"No test exercises changed function {q} (coverage gap)")

    def _apply_budget(self) -> dict:
        items = sorted(self.items.values(), key=lambda i: (KIND_PRIORITY.index(i.kind), i.depth, i.file, i.start))
        selected, used = [], 0
        for it in items:
            n = it.end - it.start + 1
            if used + n > self.budget and it.kind not in ("change", "enclosing"):
                self.skipped.append({"kind": it.kind, "files": [it.file], "reason": f"Dropped by context budget ({self.budget} lines): {it.reason}"})
                continue
            used += n
            selected.append(it)
        repo_lines = self.head.line_count()
        files = sorted({i.file for i in selected})
        return {"items": selected, "skipped": self.skipped, "notes": self.notes,
                "stats": {"items": len(selected), "files_selected": len(files), "files_total": len(self.head.files),
                          "lines_selected": used, "repo_lines": repo_lines,
                          "percent_of_repo": round(100.0 * used / max(repo_lines, 1), 1), "budget_lines": self.budget,
                          "by_kind": {k: sum(1 for i in selected if i.kind == k) for k in KIND_PRIORITY if any(i.kind == k for i in selected)}},
                "files": files}


def _guard_name(dec: str) -> str:
    """'Depends(require_role(administrator))' -> 'require_role'; 'login_required' -> 'login_required'."""
    m = re.match(r"(?:Depends|Security)\(([\w.]+)", dec)
    return m.group(1) if m else dec


def _guard_label(dec: str) -> str:
    return dec if dec.startswith(("Depends(", "Security(")) else f"@{dec}"


def _ranges(lines: list[int]) -> str:
    lines = sorted(set(lines))
    out, start, prev = [], None, None
    for l in lines:
        if start is None:
            start = prev = l
        elif l == prev + 1:
            prev = l
        else:
            out.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = l
    if start is not None:
        out.append(f"{start}-{prev}" if start != prev else str(start))
    return ", ".join(out)


def build_context(head: RepoIndex, base: RepoIndex | None, diff: dict[str, FileDiff], budget_lines: int = 1500) -> dict:
    return ContextBuilder(head, base, diff, budget_lines).build()
