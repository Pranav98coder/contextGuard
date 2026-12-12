"""AST-based Python analyzer with intra-procedural taint tracking.

Each function is walked in source order. Variables carry *labels*:
  REQUEST           value derived from an HTTP request (or a route parameter)
  PARAM:<name>      value derived from a function parameter (resolved later through the call graph)
  SANITIZED:<fn>    value passed through a sanitiser/cast (int(), shlex.quote(), secure_filename(), ...)
Sinks record the labels of the dangerous argument; the triage step turns PARAM labels into
inter-procedural reachability evidence using the repository call graph.
"""
from __future__ import annotations

import ast
import re

from ..models import Finding, FlowStep
from ..pyindex import FuncInfo, ModuleInfo, RepoIndex, dotted
from ..rules import rule

REQUEST = "REQUEST"
SANITIZERS = {"int", "float", "bool", "abs", "round", "len", "shlex.quote", "quote", "secure_filename",
              "werkzeug.utils.secure_filename", "os.path.basename", "basename", "html.escape", "escape",
              "markupsafe.escape", "uuid.UUID", "UUID", "bleach.clean"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query", "mogrify"}
CMD_FUNCS = {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call"}
SHELL_FUNCS = {"os.system", "os.popen", "commands.getoutput", "subprocess.getoutput", "subprocess.getstatusoutput"}
DESER_FUNCS = {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "yaml.unsafe_load", "dill.loads", "shelve.open"}
UNSAFE_YAML_LOADERS = {"yaml.Loader", "yaml.UnsafeLoader", "yaml.FullLoader", "Loader", "UnsafeLoader", "FullLoader"}
SECRET_NAME_RE = re.compile(r"(secret|passw(or)?d|pwd|token|api_?key|apikey|private_?key|access_?key|credential|auth_?key|client_?key)", re.I)
SQL_TEXT_FUNCS = {"sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text"}
PATH_METHODS = {"read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink", "rmdir", "touch", "iterdir", "rename"}
URL_PARSE_FUNCS = {"urllib.parse.urlparse", "urllib.parse.urlsplit", "urlparse", "urlsplit"}
OUTBOUND_FUNCS = {"requests.get", "requests.post", "requests.put", "requests.request", "httpx.get", "httpx.post",
                  "httpx.request", "urllib.request.urlopen", "urlopen"}
HOST_ALLOWLIST_RE = re.compile(r"\.(hostname|netloc|host)\s*(not\s+)?in\b|\.(hostname|netloc|host)\s*[!=]=|allowed_hosts|approved_hosts|ALLOWED_HOSTS|APPROVED_", re.I)
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
SENSITIVE_REQUEST_ATTRS = {"headers", "cookies"}
VALIDATED_TYPE_RE = re.compile(r"^(int|float|bool|UUID|uuid\.UUID|date|datetime|Decimal|PositiveInt|NonNegativeInt)(\s*\|\s*None)?$")
IMPLICIT_PARAMS = {"self", "cls"}
PLACEHOLDER_RE = re.compile(r"^(changeme|change_me|example|dummy|placeholder|xxx+|\*+|<.*>|\$\{.*\}|your[-_].*|todo|none|null|test)$", re.I)
PUBLIC_ROUTE_RE = re.compile(r"(health|healthz|status|ping|login|logout|register|signup|public|docs|openapi|version|ready|live|token|oauth|signin)", re.I)
PASSWORD_CTX_RE = re.compile(r"pass|pwd|credential", re.I)

Labels = frozenset
EMPTY: frozenset = frozenset()


def is_tainted(lbl) -> bool:
    return any(l == REQUEST or l.startswith("PARAM:") for l in lbl)


class FunctionWalker:
    def __init__(self, index: RepoIndex, mi: ModuleInfo, fi: FuncInfo | None, body, symbol: str, emit: bool):
        self.index, self.mi, self.fi, self.body, self.symbol, self.emit = index, mi, fi, body, symbol, emit
        self.env: dict[str, frozenset] = {}
        self.kinds: dict[str, str] = {}
        self.defs: dict[str, int] = {}
        self.findings: list[Finding] = []
        self._seen: set[str] = set()
        self.const_maps: set[str] = set()   # names bound to literal allow-lists ({"a": "a", ...}, {"x", "y"})
        self.path_vars: set[str] = set()    # names bound to filesystem paths built with `/` or Path(...)
        if fi:
            for p in fi.params:
                if p in IMPLICIT_PARAMS:
                    self.env[p] = EMPTY
                elif not fi.route:
                    self.env[p] = frozenset({f"PARAM:{p}"})
                elif p in fi.param_deps:
                    self.env[p] = EMPTY  # injected by the framework (session, principal, settings)
                elif VALIDATED_TYPE_RE.match(fi.param_types.get(p, "")):
                    self.env[p] = frozenset({f"SANITIZED:{fi.param_types[p]} (validated by FastAPI)"})
                else:
                    self.env[p] = frozenset({REQUEST})
        self.src_lines = mi.lines
        fn_src = "\n".join(self.src_lines[fi.start - 1: fi.end]) if fi else ""
        self.has_containment = bool(re.search(r"realpath|abspath|\.resolve\(", fn_src) and
                                    re.search(r"startswith|commonpath|is_relative_to|relative_to", fn_src))
        self.has_host_allowlist = bool(HOST_ALLOWLIST_RE.search(fn_src))

    # ------------------------------------------------------------- labels
    def canon(self, node) -> str:
        d = dotted(node)
        return self.index.canonical(self.mi, d) if d else ""

    def labels(self, e) -> frozenset:
        if e is None or isinstance(e, ast.Constant):
            return EMPTY
        if isinstance(e, ast.Name):
            if e.id == "request":
                return frozenset({REQUEST})
            return self.env.get(e.id, EMPTY)
        if isinstance(e, ast.Attribute):
            d = self.canon(e)
            if d.startswith(("request.", "flask.request")):
                return frozenset({REQUEST})
            return self.labels(e.value)
        if isinstance(e, ast.Subscript):
            if isinstance(e.value, ast.Name) and e.value.id in self.const_maps:
                return frozenset({"SANITIZED:allow-list"}) if is_tainted(self.labels(e.slice)) else EMPTY
            return self.labels(e.value)
        if isinstance(e, ast.Call):
            name = self.canon(e.func)
            raw = dotted(e.func) or ""
            if isinstance(e.func, ast.Attribute) and e.func.attr == "get" and isinstance(e.func.value, ast.Name) \
                    and e.func.value.id in self.const_maps:
                # value selected from a fixed mapping: the result is always one of the literal values
                return frozenset({"SANITIZED:allow-list"})
            if name.startswith(("request.", "flask.request")) or raw.startswith("request."):
                return frozenset({REQUEST})
            args = EMPTY
            for a in e.args:
                args |= self.labels(a)
            for k in e.keywords:
                args |= self.labels(k.value)
            short = raw.split(".")[-1]
            if name in SANITIZERS or raw in SANITIZERS or short in ("secure_filename", "basename", "quote", "escape"):
                return frozenset({f"SANITIZED:{raw or name}"}) | frozenset(l for l in args if l.startswith("SANITIZED")) if is_tainted(args) or args else EMPTY
            if isinstance(e.func, ast.Attribute):
                args |= self.labels(e.func.value)
            return args
        if isinstance(e, ast.JoinedStr):
            out = EMPTY
            for v in e.values:
                if isinstance(v, ast.FormattedValue):
                    out |= self.labels(v.value)
            return out
        if isinstance(e, ast.FormattedValue):
            return self.labels(e.value)
        if isinstance(e, ast.BinOp):
            return self.labels(e.left) | self.labels(e.right)
        if isinstance(e, ast.BoolOp):
            out = EMPTY
            for v in e.values:
                out |= self.labels(v)
            return out
        if isinstance(e, ast.IfExp):
            return self.labels(e.body) | self.labels(e.orelse)
        if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
            out = EMPTY
            for v in e.elts:
                out |= self.labels(v)
            return out
        if isinstance(e, ast.Dict):
            out = EMPTY
            for v in e.values:
                out |= self.labels(v)
            return out
        if isinstance(e, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            out = self.labels(e.elt)
            for g in e.generators:
                out |= self.labels(g.iter)
            return out
        if isinstance(e, ast.Starred):
            return self.labels(e.value)
        if isinstance(e, ast.Await):
            return self.labels(e.value)
        return EMPTY

    def string_kind(self, e) -> str | None:
        if isinstance(e, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) for v in e.values):
            return "f-string"
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            if self._stringish(e.left) or self._stringish(e.right):
                return "concatenation"
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Mod) and isinstance(e.left, (ast.Constant, ast.JoinedStr)):
            return "%-formatting"
        if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "format":
            return ".format()"
        if isinstance(e, ast.Name) and e.id in self.kinds:
            return self.kinds[e.id]
        return None

    def _stringish(self, e) -> bool:
        return (isinstance(e, ast.Constant) and isinstance(e.value, str)) or isinstance(e, ast.JoinedStr) or \
            (isinstance(e, ast.Name) and e.id in self.kinds) or (isinstance(e, ast.BinOp) and self.string_kind(e) is not None)

    # ---------------------------------------------------------- statements
    def run(self):
        self.visit_body(self.body)
        return self

    def visit_body(self, stmts):
        for s in stmts:
            self.visit_stmt(s)

    @staticmethod
    def _is_literal_collection(v) -> bool:
        if isinstance(v, ast.Dict):
            return all(isinstance(x, ast.Constant) for x in v.keys + v.values if x is not None)
        if isinstance(v, (ast.Set, ast.List, ast.Tuple)):
            return all(isinstance(x, ast.Constant) for x in v.elts)
        return False

    def _is_path_expr(self, v) -> bool:
        if isinstance(v, ast.BinOp) and isinstance(v.op, ast.Div):
            return True
        if isinstance(v, ast.Call):
            n = self.canon(v.func)
            return n in ("pathlib.Path", "Path", "os.path.join", "pathlib.PurePath") or \
                (isinstance(v.func, ast.Attribute) and v.func.attr in ("joinpath", "resolve") and self._is_path_expr(v.func.value))
        return isinstance(v, ast.Name) and v.id in self.path_vars

    def assign(self, target, lbl, value=None, line=0):
        if isinstance(target, ast.Name):
            if value is not None and self._is_literal_collection(value):
                self.const_maps.add(target.id)
            else:
                self.const_maps.discard(target.id)
            if value is not None and self._is_path_expr(value):
                self.path_vars.add(target.id)
            else:
                self.path_vars.discard(target.id)
            self.env[target.id] = lbl
            kind = self.string_kind(value) if value is not None else None
            if kind:
                self.kinds[target.id] = kind
            else:
                self.kinds.pop(target.id, None)
            self.defs[target.id] = line
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                self.assign(t, lbl, None, line)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, lbl, None, line)

    def visit_stmt(self, s):
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        if isinstance(s, ast.ClassDef):
            return
        for expr in self.header_exprs(s):
            for node in ast.walk(expr):
                if isinstance(node, ast.Call):
                    self.check_call(node)
        if isinstance(s, ast.Assign):
            self.check_secret(s.targets, s.value, s)
            lbl = self.labels(s.value)
            for t in s.targets:
                self.assign(t, lbl, s.value, s.lineno)
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            self.check_secret([s.target], s.value, s)
            self.assign(s.target, self.labels(s.value), s.value, s.lineno)
        elif isinstance(s, ast.AugAssign) and isinstance(s.target, ast.Name):
            n = s.target.id
            self.env[n] = self.env.get(n, EMPTY) | self.labels(s.value)
            if isinstance(s.op, ast.Add) and (n in self.kinds or self._stringish(s.value)):
                self.kinds[n] = self.kinds.get(n, "concatenation")
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            self.assign(s.target, self.labels(s.iter), None, s.lineno)
            self.visit_body(s.body)
            self.visit_body(s.orelse)
        elif isinstance(s, (ast.While, ast.If)):
            self.visit_body(s.body)
            self.visit_body(s.orelse)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for it in s.items:
                if it.optional_vars is not None:
                    self.assign(it.optional_vars, self.labels(it.context_expr), None, s.lineno)
            self.visit_body(s.body)
        elif isinstance(s, ast.Try) or s.__class__.__name__ == "TryStar":
            self.visit_body(s.body)
            for h in s.handlers:
                self.visit_body(h.body)
            self.visit_body(s.orelse)
            self.visit_body(s.finalbody)

    @staticmethod
    def header_exprs(s):
        if isinstance(s, (ast.For, ast.AsyncFor)):
            return [s.iter]
        if isinstance(s, (ast.While, ast.If)):
            return [s.test]
        if isinstance(s, (ast.With, ast.AsyncWith)):
            return [i.context_expr for i in s.items]
        if isinstance(s, ast.Try) or s.__class__.__name__ == "TryStar":
            return []
        return [s]

    # --------------------------------------------------------------- sinks
    def check_call(self, c: ast.Call):
        if not self.emit:
            return
        raw = dotted(c.func) or ""
        name = self.canon(c.func) or raw
        attr = c.func.attr if isinstance(c.func, ast.Attribute) else ""
        kw = {k.arg: k.value for k in c.keywords if k.arg}
        a0 = c.args[0] if c.args else None

        # SQL injection
        if attr in SQL_METHODS and a0 is not None:
            kind = self.string_kind(a0)
            if kind:
                lbl = self.labels(a0)
                ev = [f"Query passed to {raw or attr}() is built with {kind}"]
                if isinstance(a0, ast.Name) and a0.id in self.defs:
                    ev.append(f"Query variable '{a0.id}' assembled at line {self.defs[a0.id]}")
                self.add("PY-SQLI", c, attr, lbl, ev, {"construction": kind, "sink": raw or attr})

        # SQL injection through SQLAlchemy text(): the raw SQL string is the dangerous argument
        if (name in SQL_TEXT_FUNCS or (raw == "text" and name.startswith("sqlalchemy"))) and a0 is not None:
            kind = self.string_kind(a0)
            if kind:
                lbl = self.labels(a0)
                ev = [f"SQL text passed to sqlalchemy.text() is built with {kind}"]
                if isinstance(a0, ast.Name) and a0.id in self.defs:
                    ev.append(f"Query variable '{a0.id}' assembled at line {self.defs[a0.id]}")
                interp = [ast.unparse(v.value) for v in ast.walk(a0) if isinstance(v, ast.FormattedValue)]
                if interp:
                    ev.append(f"Interpolated value(s): {', '.join(interp)}")
                self.add("PY-SQLI", c, "text", lbl, ev, {"construction": kind, "sink": "sqlalchemy.text"})

        # Path traversal through pathlib: (root / name).read_text()
        if attr in PATH_METHODS and isinstance(c.func, ast.Attribute) and self._is_path_expr(c.func.value):
            lbl = self.labels(c.func.value)
            if is_tainted(lbl) and not self.has_containment and not any(l.startswith("SANITIZED") for l in lbl):
                self.add("PY-PATH", c, "path", lbl,
                         [f"Path.{attr}() opens a location joined from input with '/' and no resolve()/relative_to() check"],
                         {"sink": f"pathlib.Path.{attr}", "require_reachable": True})

        # Server-side request forgery: outbound target accepted without an approved-destination policy
        if (name in URL_PARSE_FUNCS or name in OUTBOUND_FUNCS) and a0 is not None and is_tainted(self.labels(a0)) \
                and not self.has_host_allowlist:
            fn_src = "\n".join(self.src_lines[self.fi.start - 1: self.fi.end]) if self.fi else ""
            ev = [f"{name}() receives a caller-supplied URL"]
            if ".scheme" in fn_src:
                ev.append("Only the URL scheme (and presence of a host) is checked; any host is accepted, "
                          "including internal or metadata addresses such as 127.0.0.1 or 169.254.169.254")
            ev.append("No approved-destination (host allow-list) policy in the function")
            self.add("PY-SSRF", c, "ssrf", self.labels(a0), ev, {"sink": name, "require_reachable": True})

        # Sensitive data written to logs: whole request header / cookie maps
        if attr in LOG_METHODS and "log" in raw.lower():
            leaked = self._sensitive_request_maps(c)
            if leaked:
                self.add("PY-LOG-SENSITIVE", c, "log", frozenset({REQUEST}),
                         [f"Log event includes {', '.join(leaked)} (complete incoming map, including Authorization / Cookie)",
                          "Bearer tokens and caller metadata end up in log storage"], {"sink": raw, "fields": leaked})

        # Command injection
        if name in CMD_FUNCS:
            shell = kw.get("shell")
            if isinstance(shell, ast.Constant) and shell.value is True and a0 is not None and not isinstance(a0, ast.Constant) \
                    and not isinstance(a0, (ast.List, ast.Tuple)):
                kind = self.string_kind(a0) or "variable"
                self.add("PY-CMDI", c, name, self.labels(a0),
                         [f"{name}() executes through a shell (shell=True)", f"Command string built with {kind}"],
                         {"construction": kind, "sink": name})
        elif name in SHELL_FUNCS and a0 is not None and not isinstance(a0, ast.Constant):
            self.add("PY-CMDI", c, name, self.labels(a0), [f"{name}() always invokes a shell"],
                     {"construction": self.string_kind(a0) or "variable", "sink": name})

        # Code injection
        if raw in ("eval", "exec") and a0 is not None and not isinstance(a0, ast.Constant):
            self.add("PY-EVAL", c, raw, self.labels(a0), [f"{raw}() evaluates a non-constant expression"], {"sink": raw})

        # Deserialisation
        if name in DESER_FUNCS:
            self.add("PY-DESER", c, name, self.labels(a0) if a0 else EMPTY, [f"{name}() can instantiate arbitrary objects"], {"sink": name})
        elif name in ("yaml.load", "yaml.full_load"):
            loader = kw.get("Loader") or (c.args[1] if len(c.args) > 1 else None)
            loader_name = self.canon(loader) if loader is not None else ""
            if name == "yaml.full_load" or loader is None or loader_name in UNSAFE_YAML_LOADERS or loader_name.split(".")[-1] in UNSAFE_YAML_LOADERS:
                self.add("PY-DESER", c, name, self.labels(a0) if a0 else EMPTY,
                         [f"yaml.load with {'no Loader' if loader is None else loader_name} constructs arbitrary Python objects"], {"sink": name})

        # Path traversal
        if name in ("open", "os.path.join", "send_file", "flask.send_file", "io.open", "pathlib.Path", "codecs.open"):
            path_args = c.args[1:] if name == "os.path.join" else c.args[:1]
            # a path produced by an internal helper is analysed inside that helper (avoid duplicate symptoms)
            path_args = [a for a in path_args if not (isinstance(a, ast.Call) and dotted(a.func)
                                                      and self.index.resolve(self.mi, dotted(a.func)))]
            lbl = EMPTY
            for a in path_args:
                lbl |= self.labels(a)
            if is_tainted(lbl) and not self.has_containment and not any(l.startswith("SANITIZED") for l in lbl):
                self.add("PY-PATH", c, "path", lbl, [f"{name}() receives a path derived from input without a base-directory check"],
                         {"sink": name, "require_reachable": True})

        # Weak password hashing
        if name in ("hashlib.md5", "hashlib.sha1") or (name == "hashlib.new" and a0 is not None and isinstance(a0, ast.Constant)
                                                       and str(a0.value).lower() in ("md5", "sha1")):
            ctx = (self.fi.name if self.fi else "") + " " + ast.unparse(c)
            if PASSWORD_CTX_RE.search(ctx):
                self.add("PY-WEAKHASH", c, name, EMPTY, [f"{name} used in password context ('{self.fi.name if self.fi else ''}')"], {"sink": name})

        # Debug mode
        if attr == "run" and isinstance(kw.get("debug"), ast.Constant) and kw["debug"].value is True:
            self.add("PY-DEBUG", c, "debug", EMPTY, ["app.run(..., debug=True) enables the interactive debugger"], {"sink": raw})

        # TLS verification disabled
        if isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False and \
                (name.startswith(("requests.", "httpx.", "urllib3.")) or attr in ("get", "post", "put", "patch", "delete", "request")):
            self.add("PY-TLS", c, name or attr, EMPTY, [f"{name or attr}(verify=False) disables certificate validation"], {"sink": name})

    @staticmethod
    def _sensitive_request_maps(c: ast.Call) -> list[str]:
        out = []
        for node in ast.walk(c):
            cand = None
            if isinstance(node, ast.Call) and dotted(node.func) in ("dict", "list") and node.args:
                cand = node.args[0]
            elif isinstance(node, ast.Dict):
                cand = next((v for v in node.values if isinstance(v, ast.Attribute) and v.attr in SENSITIVE_REQUEST_ATTRS), None)
            if isinstance(cand, ast.Attribute) and cand.attr in SENSITIVE_REQUEST_ATTRS:
                txt = ast.unparse(cand)
                if txt not in out:
                    out.append(txt)
        return out

    @staticmethod
    def _secretish(v: str) -> bool:
        if len(v) < 8 or PLACEHOLDER_RE.match(v) or v.startswith(("http://", "https://")) or " " in v:
            return False
        return sum([any(ch.islower() for ch in v), any(ch.isupper() for ch in v), any(ch.isdigit() for ch in v),
                    any(not ch.isalnum() for ch in v)]) >= 2

    def _check_secret_table(self, tname, value, stmt):
        """Credential tables: {"<token>": Principal(...)} or {"user": ("<password>", "<token>")}."""
        lits = [k.value for k in value.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)]
        for v in value.values:
            elts = v.elts if isinstance(v, (ast.Tuple, ast.List)) else [v]
            lits += [x.value for x in elts if isinstance(x, ast.Constant) and isinstance(x.value, str)]
        found = list(dict.fromkeys(x for x in lits if self._secretish(x)))
        if not found:
            return
        masked = [x[:3] + "*" * max(3, len(x) - 5) + x[-2:] for x in found]
        self.add("PY-SECRET", stmt, tname, EMPTY,
                 [f"'{tname}' is a credential table with {len(found)} literal value(s) in source: {', '.join(masked[:4])}",
                  "Anyone with read access to the repository can authenticate with these values"],
                 {"variable": tname, "masked": ", ".join(masked), "count": len(found)})

    def check_secret(self, targets, value, stmt):
        if self.emit and isinstance(value, ast.Dict):
            for t in targets:
                tname = t.id if isinstance(t, ast.Name) else None
                if tname and SECRET_NAME_RE.search(tname):
                    self._check_secret_table(tname, value, stmt)
            return
        if not self.emit or not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            return
        v = value.value
        for t in targets:
            tname = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else None
            if not tname or not SECRET_NAME_RE.search(tname):
                continue
            if len(v) < 8 or PLACEHOLDER_RE.match(v) or v.startswith(("http://", "https://")) or " " in v:
                continue
            classes = sum([any(ch.islower() for ch in v), any(ch.isupper() for ch in v), any(ch.isdigit() for ch in v),
                           any(not ch.isalnum() for ch in v)])
            if classes < 2:
                continue
            masked = v[:3] + "*" * max(3, len(v) - 5) + v[-2:]
            self.add("PY-SECRET", stmt, tname, EMPTY, [f"'{tname}' is assigned a literal secret value ({masked}, {len(v)} chars)"],
                     {"variable": tname, "masked": masked})

    def add(self, rule_id, node, anchor, lbl, evidence, extra):
        key = f"{rule_id}:{anchor}:{getattr(node, 'lineno', 0)}"
        if key in self._seen or (rule_id == "PY-PATH" and any(k.startswith("PY-PATH") for k in self._seen)):
            return
        self._seen.add(key)
        r = rule(rule_id)
        line = node.lineno
        end = getattr(node, "end_lineno", line) or line
        snippet = "\n".join(self.src_lines[line - 1:end])
        f = Finding(rule_id=r.id, title=r.title, vuln_type=r.vuln_type, cwe=r.cwe, owasp=r.owasp, severity=r.severity,
                    file=self.mi.file, line=line, end_line=end, symbol=self.symbol, anchor=anchor, snippet=snippet,
                    message=r.title, language="python", confidence=r.base_confidence, evidence=list(evidence),
                    remediation=r.remediation, extra=dict(extra))
        f.validation["input_labels"] = sorted(l for l in lbl if l not in ("PARAM:self", "PARAM:cls"))
        f.flow.append(FlowStep(self.mi.file, line, f"Sink: {extra.get('sink', anchor)} in {self.symbol}"))
        self.findings.append(f)


def analyze(index: RepoIndex, files: set[str] | None = None):
    """Return (findings, envs). envs maps function qualname -> final label environment (used for reachability)."""
    findings: list[Finding] = []
    envs: dict[str, dict[str, frozenset]] = {}
    for mi in index.modules.values():
        emit = files is None or mi.file in files
        for fi in mi.functions.values():
            w = FunctionWalker(index, mi, fi, fi.node.body, fi.qualname, emit).run()
            envs[fi.qualname] = w.env
            findings.extend(w.findings)
        if not emit:
            continue
        # module level statements (and class bodies) - secrets, debug flags, module level sinks
        top = [s for s in mi.tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        w = FunctionWalker(index, mi, None, top, f"{mi.module}.<module>", True).run()
        findings.extend(w.findings)
        for node in mi.tree.body:
            if isinstance(node, ast.ClassDef):
                body = [s for s in node.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))]
                w = FunctionWalker(index, mi, None, body, f"{mi.module}.{node.name}", True).run()
                findings.extend(w.findings)
        # route level checks: authentication / authorisation
        for fi in mi.functions.values():
            if not fi.route:
                continue
            path = fi.route["path"]
            r = None
            extra_ev: list[str] = []
            severity = None
            last = path.rstrip("/").split("/")[-1] or "root"
            siblings = [g for g in mi.functions.values() if g.route and g is not fi
                        and g.route.get("router") == fi.route.get("router")]
            guarded = [g for g in siblings if g.auth]
            if "/admin" in path.lower() and not fi.is_admin_protected:
                r = rule("PY-AUTHZ")
                ev = [f"Route {path} is administrative but decorators are {fi.auth or ['(none)']}; no role/admin check"]
            elif not fi.auth and re.search(r"(health|healthz|ready|live|ping|status)$", last, re.I):
                r = rule("PY-PROBE")
                ev = [f"Probe route {fi.route['methods'][0]} {path} answers without authentication",
                      "Intended network exposure (gateway routing, monitoring) is deployment context the code does not show"]
            elif not fi.auth and not PUBLIC_ROUTE_RE.search(last) and path != "/":
                r = rule("PY-AUTHN")
                ev = [f"Route {fi.route['methods'][0]} {path} has no authentication guard (decorator or Depends)"]
                if guarded and len(guarded) * 2 >= len(siblings):
                    common = sorted({a for g in guarded for a in g.auth}, key=lambda a: -sum(a in g.auth for g in guarded))[0]
                    extra_ev.append(f"{len(guarded)} of {len(siblings)} sibling routes on the same router use {common}; "
                                    "this one bypasses the established guard")
                    severity = "high"
            if r:
                lines = mi.lines
                snippet = "\n".join(lines[fi.start - 1: fi.def_line])
                f = Finding(rule_id=r.id, title=r.title, vuln_type=r.vuln_type, cwe=r.cwe, owasp=r.owasp, severity=r.severity,
                            file=mi.file, line=fi.def_line, end_line=fi.def_line, symbol=fi.qualname, anchor=path,
                            snippet=snippet, message=r.title, language="python", confidence=r.base_confidence,
                            evidence=ev + extra_ev, remediation=r.remediation,
                            extra={"route": fi.route, "decorators": fi.decorators, "params": fi.param_types})
                if severity:
                    f.severity, f.confidence = severity, max(f.confidence, 0.85)
                findings.append(f)
    return findings, envs
