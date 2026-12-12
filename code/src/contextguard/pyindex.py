"""Repository index for Python code: modules, functions, routes, auth controls and a call graph.

The index is cheap to build (parse only) and is always built for the *whole* repository,
even in diff mode: it is the repository context used for reachability and context expansion.
"""
from __future__ import annotations

import ast
import fnmatch
import os
import re
from dataclasses import dataclass, field

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", ".pytest_cache", "dist", "build",
             ".tox", ".mypy_cache", ".idea", ".vscode", "site-packages"}
AUTH_DECORATOR_RE = re.compile(r"(login|auth|admin|permission|role|jwt|token|staff|superuser)_?(required|only)|requires?_|protected|authenticated", re.I)
ADMIN_DECORATOR_RE = re.compile(r"admin|role|permission|staff|superuser", re.I)
ROUTE_ATTRS = {"route", "get", "post", "put", "delete", "patch", "api_route"}
# FastAPI dependencies whose name signals an authentication / authorisation guard.
AUTH_DEP_RE = re.compile(r"principal|current_user|get_user|auth|require|login|verify|role|permission|admin|jwt", re.I)
DEPENDS_FUNCS = {"Depends", "Security", "fastapi.Depends", "fastapi.Security"}
# Parameter annotations that FastAPI validates (a non-matching value is rejected with 422 before the handler runs).
VALIDATED_TYPES = {"int", "float", "bool", "UUID", "uuid.UUID", "date", "datetime", "Decimal", "PositiveInt", "conint"}
AI_MARKER_RE = re.compile(r"(generated (with|by)|ai[- ]assisted|copilot|chatgpt|codewhisperer|llm[- ]generated|ai[- ]generated)", re.I)


def iter_repo_files(root: str) -> list[str]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info"))
        for fn in sorted(filenames):
            if fn.endswith((".pyc", ".db", ".sqlite")):
                continue
            out.append(os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/"))
    return out


REPO_CONFIG = ".contextguard.yml"


def load_repo_config(root: str) -> dict:
    """Optional per-repository settings (.contextguard.yml at the repository root):

        exclude_paths:            # glob patterns, relative to the root, e.g. deliberately vulnerable test fixtures
          - code/src/sample_data/**

    Diff scans read this file from the BASE tree, so a change cannot exclude its own code: an edited exclusion list
    only takes effect after it has been reviewed and merged. Every scan reports what was excluded."""
    path = os.path.join(root, REPO_CONFIG)
    if not os.path.isfile(path):
        return {"exclude_paths": []}
    import yaml
    with open(path, encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    pats = cfg.get("exclude_paths") or [] if isinstance(cfg, dict) else None
    if not isinstance(pats, list) or not all(isinstance(p, str) and p.strip() for p in pats):
        raise ValueError(f"{REPO_CONFIG}: exclude_paths must be a list of glob patterns")
    return {"exclude_paths": [p.strip().lstrip("./") for p in pats]}


def is_excluded(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) or (p.endswith("/**") and rel.startswith(p[:-2])) for p in patterns)


def is_test_path(rel: str) -> bool:
    parts = rel.lower().split("/")
    name = parts[-1]
    return any(p in ("test", "tests", "__tests__", "spec", "testing") for p in parts[:-1]) or name.startswith("test_") \
        or name.endswith(("_test.py", ".test.js", ".spec.js", ".test.ts", ".spec.ts", "test.java", "_test.go")) or name == "conftest.py"


def dotted(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    if isinstance(node, ast.Call):
        return dotted(node.func)
    return None


def _depends_target(node) -> str | None:
    """`Depends(fn)` / `Security(fn)` / `Depends(require_role("x"))` -> 'fn' / 'require_role(x)'."""
    if isinstance(node, ast.Call) and (dotted(node.func) or "") in DEPENDS_FUNCS and node.args:
        a = node.args[0]
        if isinstance(a, ast.Call):
            inner = ", ".join(str(x.value) for x in a.args if isinstance(x, ast.Constant))
            return f"{dotted(a.func)}({inner})"
        return dotted(a)
    return None


def _annotation_dependency(node) -> str | None:
    """`Annotated[T, Depends(fn)]` -> 'fn'."""
    if isinstance(node, ast.Subscript) and dotted(node.value) in ("Annotated", "typing.Annotated") \
            and isinstance(node.slice, ast.Tuple):
        for e in node.slice.elts[1:]:
            dep = _depends_target(e)
            if dep:
                return dep
    return None


@dataclass
class CallSite:
    raw: str
    line: int
    node: ast.Call
    resolved: str | None = None


@dataclass
class FuncInfo:
    qualname: str
    module: str
    name: str
    file: str
    start: int
    def_line: int
    end: int
    params: list[str]
    decorators: list[str]
    node: ast.AST
    cls: str | None = None
    route: dict | None = None
    auth: list[str] = field(default_factory=list)
    calls: list[CallSite] = field(default_factory=list)
    config_refs: list[tuple[str, int]] = field(default_factory=list)
    is_test: bool = False
    param_types: dict[str, str] = field(default_factory=dict)
    param_deps: dict[str, str] = field(default_factory=dict)
    var_types: dict[str, str] = field(default_factory=dict)
    is_nested: bool = False

    @property
    def is_admin_protected(self) -> bool:
        return any(ADMIN_DECORATOR_RE.search(a) for a in self.auth)


@dataclass
class ModuleInfo:
    module: str
    file: str
    source: str
    tree: ast.Module
    imports: dict[str, str] = field(default_factory=dict)
    functions: dict[str, FuncInfo] = field(default_factory=dict)
    classes: dict[str, tuple[int, int]] = field(default_factory=dict)
    origin: str = "developer-written"
    router_prefixes: dict[str, str] = field(default_factory=dict)
    router_deps: dict[str, list[str]] = field(default_factory=dict)
    dep_aliases: dict[str, str] = field(default_factory=dict)
    attr_types: dict[str, dict[str, str]] = field(default_factory=dict)

    @property
    def lines(self) -> list[str]:
        return self.source.splitlines()


class RepoIndex:
    def __init__(self, root: str, config_root: str | None = None):
        """config_root: where .contextguard.yml is read from (a diff scan passes the base tree)."""
        self.root = os.path.abspath(root)
        self.exclude_patterns = load_repo_config(config_root or self.root)["exclude_paths"]
        listed = iter_repo_files(self.root)
        self.excluded_files = [f for f in listed if is_excluded(f, self.exclude_patterns)]
        self.files = [f for f in listed if not is_excluded(f, self.exclude_patterns)]
        self.modules: dict[str, ModuleInfo] = {}
        self.by_file: dict[str, ModuleInfo] = {}
        self.functions: dict[str, FuncInfo] = {}
        self.callers: dict[str, list[tuple[str, CallSite]]] = {}
        self.parse_errors: list[str] = []
        self._build()

    # ------------------------------------------------------------------ build
    def _build(self) -> None:
        for rel in self.files:
            if not rel.endswith(".py"):
                continue
            path = os.path.join(self.root, rel)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    src = fh.read()
                tree = ast.parse(src, filename=rel)
            except (SyntaxError, ValueError):
                self.parse_errors.append(rel)
                continue
            mod = rel[:-3].replace("/", ".")
            if mod.endswith(".__init__"):
                mod = mod[: -len(".__init__")]
            mi = ModuleInfo(mod, rel, src, tree)
            head = "\n".join(src.splitlines()[:10])
            if AI_MARKER_RE.search(head):
                mi.origin = "ai-assisted"
            self.modules[mod] = mi
            self.by_file[rel] = mi
        for mi in self.modules.values():
            self._collect_imports(mi)
            self._collect_module_symbols(mi)
        for mi in self.modules.values():
            self._collect(mi)
        for fi in self.functions.values():
            mi = self.by_file[fi.file]
            for cs in fi.calls:
                cs.resolved = self.resolve(mi, self._typed_call(mi, fi, cs.raw))
                if cs.resolved:
                    self.callers.setdefault(cs.resolved, []).append((fi.qualname, cs))

    def _collect_imports(self, mi: ModuleInfo) -> None:
        for node in ast.walk(mi.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    mi.imports[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module is not None or isinstance(node, ast.ImportFrom) and node.level:
                base = node.module or ""
                if node.level:  # relative import
                    pkg = mi.module.split(".")[: -node.level] if not mi.file.endswith("__init__.py") else mi.module.split(".")[: len(mi.module.split(".")) - node.level + 1]
                    base = ".".join([p for p in pkg if p] + ([node.module] if node.module else []))
                for a in node.names:
                    mi.imports[a.asname or a.name] = f"{base}.{a.name}" if base else a.name

    def _collect_module_symbols(self, mi: ModuleInfo) -> None:
        """Module-level FastAPI wiring: APIRouter prefixes/dependencies and Annotated[..., Depends(x)] aliases."""
        for node in mi.tree.body:
            if not (isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names = [t.id for t in targets if isinstance(t, ast.Name)]
            if not names:
                continue
            v = node.value
            if isinstance(v, ast.Call) and (dotted(v.func) or "").split(".")[-1] in ("APIRouter", "Blueprint", "FastAPI"):
                kw = {k.arg: k.value for k in v.keywords if k.arg}
                prefix = kw.get("prefix") or kw.get("url_prefix")
                deps = [d for d in (_depends_target(e) for e in getattr(kw.get("dependencies"), "elts", [])) if d]
                for n in names:
                    if isinstance(prefix, ast.Constant) and isinstance(prefix.value, str):
                        mi.router_prefixes[n] = prefix.value
                    if deps:
                        mi.router_deps[n] = deps
            dep = _annotation_dependency(v)
            if dep:
                for n in names:
                    mi.dep_aliases[n] = dep

    def _alias_dependency(self, mi: ModuleInfo, name: str) -> str | None:
        if name in mi.dep_aliases:
            return mi.dep_aliases[name]
        target = mi.imports.get(name)
        if target:
            mod, _, short = target.rpartition(".")
            tm = self.find_module(mod) if mod else None
            if tm and short in tm.dep_aliases:
                return tm.dep_aliases[short]
        return None

    def _typed_call(self, mi: ModuleInfo, fi: FuncInfo, raw: str) -> str:
        """Rewrite `var.method` / `self.attr.method` to `Class.method` using simple local type inference."""
        parts = raw.split(".")
        if len(parts) >= 3 and parts[0] == "self" and fi.cls:
            t = mi.attr_types.get(fi.cls, {}).get(parts[1])
            if t:
                return ".".join([t] + parts[2:])
        if len(parts) >= 2 and parts[0] in fi.var_types:
            return ".".join([fi.var_types[parts[0]]] + parts[1:])
        if len(parts) == 2 and parts[0] == "self" and fi.cls:
            return f"{fi.cls}.{parts[1]}"
        return raw

    def _collect(self, mi: ModuleInfo) -> None:
        for node in mi.tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._add_function(mi, node, None)
                # route handlers registered inside a factory function (e.g. add_probe_routes(app_router))
                for sub in ast.walk(node):
                    if sub is not node and isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                            isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTE_ATTRS
                            for d in sub.decorator_list):
                        self._add_function(mi, sub, node.name, nested=True)
            elif isinstance(node, ast.ClassDef):
                start = min([d.lineno for d in node.decorator_list] + [node.lineno])
                mi.classes[node.name] = (start, node.end_lineno or node.lineno)
                types: dict[str, str] = {}
                for sub in node.body:
                    if isinstance(sub, ast.FunctionDef) and sub.name == "__init__":
                        for st in ast.walk(sub):
                            if isinstance(st, ast.Assign) and isinstance(st.value, ast.Call):
                                cname = dotted(st.value.func) or ""
                                for t in st.targets:
                                    if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self" \
                                            and cname[:1].isupper():
                                        types[t.attr] = cname
                mi.attr_types[node.name] = types
                for sub in node.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self._add_function(mi, sub, node.name)

    def _add_function(self, mi: ModuleInfo, node, cls: str | None, nested: bool = False) -> None:
        qual = f"{mi.module}.{cls + '.' if cls else ''}{node.name}"
        decos = [dotted(d) or "" for d in node.decorator_list]
        start = min([d.lineno for d in node.decorator_list] + [node.lineno])
        params = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
        fi = FuncInfo(qual, mi.module, node.name, mi.file, start, node.lineno, node.end_lineno or node.lineno,
                      params, decos, node, cls=cls, is_test=is_test_path(mi.file))
        for d in node.decorator_list:
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTE_ATTRS:
                path = d.args[0].value if d.args and isinstance(d.args[0], ast.Constant) else None
                if isinstance(path, str):
                    methods = [d.func.attr.upper()] if d.func.attr not in ("route", "api_route") else ["GET"]
                    router_var = dotted(d.func.value) or ""
                    for kw in d.keywords:
                        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                            methods = [e.value for e in kw.value.elts if isinstance(e, ast.Constant)]
                        if kw.arg == "dependencies":
                            for e in getattr(kw.value, "elts", []):
                                dep = _depends_target(e)
                                if dep:
                                    fi.param_deps[f"<route:{dep}>"] = dep
                    for dep in mi.router_deps.get(router_var, []):
                        fi.param_deps[f"<router:{dep}>"] = dep
                    full = mi.router_prefixes.get(router_var, "").rstrip("/") + path if router_var in mi.router_prefixes else path
                    fi.route = {"path": full or "/", "methods": methods, "line": d.lineno, "router": router_var}
        # FastAPI: parameter annotations and Depends(...) guards
        all_args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        defaults = [None] * (len(node.args.posonlyargs + node.args.args) - len(node.args.defaults)) + list(node.args.defaults) \
            + list(node.args.kw_defaults)
        for a, default in zip(all_args, defaults):
            ann = a.annotation
            dep = _depends_target(default) if default is not None else None
            if dep is None and ann is not None:
                dep = _annotation_dependency(ann)
                if dep is None and isinstance(ann, ast.Name):
                    dep = self._alias_dependency(mi, ann.id)
            if dep:
                fi.param_deps[a.arg] = dep
            if ann is not None:
                base = ann.slice.elts[0] if isinstance(ann, ast.Subscript) and dotted(ann.value) in ("Annotated", "typing.Annotated") \
                    and isinstance(ann.slice, ast.Tuple) else ann
                fi.param_types[a.arg] = ast.unparse(base)
        fi.auth = [d for d in decos if d and AUTH_DECORATOR_RE.search(d.split(".")[-1])]
        fi.auth += [f"Depends({dep})" for dep in dict.fromkeys(fi.param_deps.values()) if AUTH_DEP_RE.search(dep)]
        for sub in self._walk_no_nested(node):
            if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Call) and len(sub.targets) == 1 \
                    and isinstance(sub.targets[0], ast.Name):
                cname = dotted(sub.value.func) or ""
                if cname.split(".")[-1][:1].isupper():
                    fi.var_types[sub.targets[0].id] = cname
            if isinstance(sub, ast.Call):
                raw = dotted(sub.func)
                if raw:
                    fi.calls.append(CallSite(raw, sub.lineno, sub))
            elif isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name):
                base = sub.value.id
                target = mi.imports.get(base, "")
                if base in ("Config", "settings", "config", "CONFIG") or "config" in target.lower() or "settings" in target.lower():
                    fi.config_refs.append((f"{base}.{sub.attr}", sub.lineno))
                elif base == "os" and sub.attr in ("environ", "getenv"):
                    fi.config_refs.append(("os.environ", sub.lineno))
        mi.functions[qual.split(".", mi.module.count(".") + 1)[-1]] = fi
        self.functions[qual] = fi
        if nested:
            fi.is_nested = True

    @staticmethod
    def _walk_no_nested(fn):
        stack = list(ast.iter_child_nodes(fn))
        while stack:
            n = stack.pop()
            yield n
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                # nested wrappers (e.g. decorator bodies) still belong to the outer function
                stack.extend(ast.iter_child_nodes(n))
                continue
            stack.extend(ast.iter_child_nodes(n))

    # --------------------------------------------------------------- queries
    def find_module(self, name: str) -> ModuleInfo | None:
        if name in self.modules:
            return self.modules[name]
        for m, mi in self.modules.items():
            if m.endswith("." + name):
                return mi
        return None

    def canonical(self, mi: ModuleInfo, raw: str) -> str:
        """Expand the first segment of a dotted name through the module's imports."""
        head, _, rest = raw.partition(".")
        target = mi.imports.get(head)
        if target:
            return f"{target}.{rest}" if rest else target
        return raw

    def resolve(self, mi: ModuleInfo, raw: str) -> str | None:
        """Resolve a call name to a function qualname in the repo, if any."""
        if "." not in raw and raw in mi.functions:
            return mi.functions[raw].qualname
        canon = self.canonical(mi, raw)
        if canon in self.functions:
            return canon
        mod, _, fn = canon.rpartition(".")
        if mod:
            target = self.find_module(mod)
            if target and fn in target.functions:
                return target.functions[fn].qualname
            # Class.method
            mod2, _, cls = mod.rpartition(".")
            target = self.find_module(mod2) if mod2 else mi
            if target and f"{cls}.{fn}" in target.functions:
                return target.functions[f"{cls}.{fn}"].qualname
        return None

    def function_at(self, file: str, line: int) -> FuncInfo | None:
        mi = self.by_file.get(file)
        if not mi:
            return None
        best = None
        for fi in mi.functions.values():
            if fi.start <= line <= fi.end and (best is None or fi.start >= best.start):
                best = fi
        return best

    def class_at(self, file: str, line: int) -> str | None:
        mi = self.by_file.get(file)
        if not mi:
            return None
        for name, (s, e) in mi.classes.items():
            if s <= line <= e:
                return f"{mi.module}.{name}"
        return None

    def symbol_at(self, file: str, line: int) -> str:
        fi = self.function_at(file, line)
        if fi:
            return fi.qualname
        cls = self.class_at(file, line)
        if cls:
            return cls
        mi = self.by_file.get(file)
        return f"{mi.module}.<module>" if mi else "<file>"

    def routes(self) -> list[FuncInfo]:
        return [f for f in self.functions.values() if f.route]

    def line_count(self, file: str | None = None) -> int:
        files = [file] if file else self.files
        total = 0
        for f in files:
            try:
                with open(os.path.join(self.root, f), encoding="utf-8", errors="replace") as fh:
                    total += sum(1 for _ in fh)
            except OSError:
                pass
        return total

    def read_lines(self, file: str) -> list[str]:
        try:
            with open(os.path.join(self.root, file), encoding="utf-8", errors="replace") as fh:
                return fh.read().splitlines()
        except OSError:
            return []

    def origin_of(self, file: str) -> str:
        mi = self.by_file.get(file)
        if mi:
            return mi.origin
        head = "\n".join(self.read_lines(file)[:10])
        return "ai-assisted" if AI_MARKER_RE.search(head) else "developer-written"
