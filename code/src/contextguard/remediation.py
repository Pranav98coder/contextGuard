"""Remediation: deterministic, AST-guided fixers that produce a unified-diff patch.

Fixers exist for the most common classes (SQLi, command injection, eval, path traversal, secrets, unsafe YAML,
debug mode, TLS verification, missing role check, vulnerable dependencies, Dockerfile/Terraform settings, DOM XSS).
Anything without a safe automatic transformation gets guidance only - we never emit a patch we cannot verify.
"""
from __future__ import annotations

import ast
import difflib
import os
import re
from typing import Any

from .analyzers.python_ast import SQL_METHODS
from .pyindex import ADMIN_DECORATOR_RE, RepoIndex, dotted


class FixError(Exception):
    pass


def _read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8") as fh:
        return fh.read()


def _offsets(src: str) -> list[int]:
    offs, total = [0], 0
    for line in src.splitlines(keepends=True):
        total += len(line)
        offs.append(total)
    return offs


def _span(src, node):
    o = _offsets(src)
    return o[node.lineno - 1] + _col(src, node.lineno, node.col_offset), o[node.end_lineno - 1] + _col(src, node.end_lineno, node.end_col_offset)


def _col(src, lineno, byte_col):
    line = src.splitlines(keepends=True)[lineno - 1]
    return len(line.encode("utf-8")[:byte_col].decode("utf-8", errors="ignore"))


def _splice(src: str, edits: list[tuple[int, int, str]]) -> str:
    for s, e, txt in sorted(edits, key=lambda x: -x[0]):
        src = src[:s] + txt + src[e:]
    return src


def _pystr(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _ensure_import(src: str, stmt: str) -> str:
    if re.search(rf"^{re.escape(stmt)}\s*$", src, re.M):
        return src
    tree = ast.parse(src)
    last = 0
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            last = node.end_lineno
        elif isinstance(node, ast.Expr) and isinstance(getattr(node, "value", None), ast.Constant) and last == 0:
            last = node.end_lineno
        else:
            break
    lines = src.splitlines(keepends=True)
    lines.insert(last, stmt + "\n")
    return "".join(lines)


def _call_at(tree, line, pred):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.lineno <= line <= node.end_lineno and pred(node):
            return node
    return None


def _parts(expr) -> list[tuple[str, Any]]:
    """Flatten an f-string / concatenation into [('lit', str) | ('expr', node)]."""
    if isinstance(expr, ast.JoinedStr):
        out = []
        for v in expr.values:
            if isinstance(v, ast.Constant):
                out.append(("lit", v.value))
            elif isinstance(v, ast.FormattedValue):
                out.append(("expr", v.value))
        return out
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _parts(expr.left) + _parts(expr.right)
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return [("lit", expr.value)]
    return [("expr", expr)]


def _func_node(tree, line):
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno <= line <= node.end_lineno:
            if best is None or node.lineno >= best.lineno:
                best = node
    return best


# ------------------------------------------------------------------ fixers
def _wrap_literal(text: str, indent: str, width: int = 88) -> str:
    """Split a long SQL string into implicitly concatenated literals, one per line."""
    chunks, cur = [], ""
    for word in re.split(r"(?<= )", text):
        if cur and len(cur) + len(word) > width:
            chunks.append(cur)
            cur = ""
        cur += word
    if cur:
        chunks.append(cur)
    if len(chunks) == 1:
        return _pystr(chunks[0])
    return "\n".join(f"{indent}{_pystr(c)}" if i else _pystr(c) for i, c in enumerate(chunks))


def fix_sqli_text(src, f, root):
    """sqlalchemy.text(f"... {x} ...") -> text("... :x ...").bindparams(x=x).

    Every interpolated text() call in the same function is fixed in one patch: fixing only one of two
    injectable statements would leave the function exploitable (the probe would still succeed).
    """
    tree = ast.parse(src)
    is_text = lambda c: (dotted(c.func) or "").split(".")[-1] == "text" and c.args and _has_interpolation(c.args[0])
    call = _call_at(tree, f["line"], is_text)
    if call is None:
        raise FixError("text() call not found")
    fn = _func_node(tree, f["line"])
    calls = sorted({c for c in ast.walk(fn or tree) if isinstance(c, ast.Call) and is_text(c)}, key=lambda c: c.lineno)
    edits, names = [], []
    for c in calls:
        new_call, used = _text_call_fix(src, c)
        s_, e_ = _span(src, c)
        edits.append((s_, e_, new_call))
        names += sorted(used)
    extra = f" ({len(calls)} statements in {fn.name}())" if fn is not None and len(calls) > 1 else ""
    return _splice(src, edits), (f"Interpolated value(s) are now bound parameters (:{', :'.join(dict.fromkeys(names))}) via "
                                 f"TextClause.bindparams(){extra}; quote characters can no longer change the statement.")


def _has_interpolation(expr) -> bool:
    return any(k == "expr" for k, _ in _parts(expr))


def _text_call_fix(src, call):
    parts = _parts(call.args[0])
    if not any(k == "expr" for k, _ in parts):
        raise FixError("SQL text has no interpolated values")
    query, binds, used = "", [], set()
    i = 0
    while i < len(parts):
        kind, val = parts[i]
        if kind == "lit":
            query += val
        else:
            expr_src = ast.unparse(val)
            name = re.sub(r"\W+", "_", expr_src.split(".")[-1]).strip("_") or "param"
            base, n = name, 2
            while name in used:
                name, n = f"{base}_{n}", n + 1
            used.add(name)
            m = re.search(r"(['\"])(%?)$", query)
            nxt = parts[i + 1][1] if i + 1 < len(parts) and parts[i + 1][0] == "lit" else ""
            trail = re.match(r"(%?)" + re.escape(m.group(1)), nxt) if m else None
            if m and trail:  # '...{x}...' / '%{x}%': the quotes go, the wildcards move into the bound value
                prefix, suffix = m.group(2), trail.group(1)
                query = query[: m.start()]
                parts[i + 1] = ("lit", nxt[trail.end():])
                binds.append(f'{name}=f"{prefix}{{{expr_src}}}{suffix}"' if prefix or suffix else f"{name}={expr_src}")
            else:
                binds.append(f"{name}={expr_src}")
            query += f":{name}"
        i += 1
    first_line = src.splitlines()[call.lineno - 1]
    line_indent = re.match(r"\s*", first_line).group(0)
    inner = line_indent + "    "
    lit = _wrap_literal(query, inner)
    single = f"{ast.unparse(call.func)}({lit}).bindparams({', '.join(binds)})"
    if "\n" in lit or len(first_line) - (call.end_col_offset - call.col_offset) + len(single) > 100:
        return f"{ast.unparse(call.func)}(\n{inner}{lit}\n{line_indent}).bindparams({', '.join(binds)})", used
    return single, used


def fix_sqli(src, f, root):
    if (f.get("extra") or {}).get("sink") == "sqlalchemy.text":
        return fix_sqli_text(src, f, root)
    tree = ast.parse(src)
    call = _call_at(tree, f["line"], lambda c: isinstance(c.func, ast.Attribute) and c.func.attr in SQL_METHODS and c.args)
    if call is None:
        raise FixError("query call not found")
    arg = call.args[0]
    assign = None
    if isinstance(arg, ast.Name):
        fn = _func_node(tree, f["line"])
        for node in ast.walk(fn or tree):
            if isinstance(node, ast.Assign) and node.lineno < call.lineno and any(isinstance(t, ast.Name) and t.id == arg.id for t in node.targets):
                if assign is None or node.lineno > assign.lineno:
                    assign = node
        if assign is None:
            raise FixError("cannot locate query construction")
        qexpr = assign.value
    else:
        qexpr = arg
    parts = _parts(qexpr)
    if not any(k == "expr" for k, _ in parts):
        raise FixError("query has no interpolated values")
    placeholder = "?" if "sqlite3" in src else "%s"
    query, params = "", []
    i = 0
    while i < len(parts):
        kind, val = parts[i]
        if kind == "lit":
            query += val
        else:
            expr_src = ast.unparse(val)
            prefix = suffix = ""
            # a quoted literal around the value ('...{x}...' or '%{x}%') becomes part of the bound parameter
            m = re.search(r"(['\"])(%?)$", query)
            nxt = parts[i + 1][1] if i + 1 < len(parts) and parts[i + 1][0] == "lit" else ""
            trail = re.match(r"(%?)" + re.escape(m.group(1)), nxt) if m else None
            if m and trail:
                prefix, suffix = m.group(2), trail.group(1)
                query = query[: m.start()]
                parts[i + 1] = ("lit", nxt[trail.end():])
            query += placeholder
            if prefix or suffix:
                params.append(f'f"{prefix}{{{expr_src}}}{suffix}"')
            else:
                params.append(expr_src)
        i += 1
    param_src = "(" + ", ".join(params) + ("," if len(params) == 1 else "") + ")"
    edits = []
    if assign is not None:
        s, e = _span(src, assign.value)
        edits.append((s, e, _pystr(query)))
        s, e = _span(src, call)
        edits.append((s, e, f"{ast.unparse(call.func)}({arg.id}, {param_src})"))
    else:
        s, e = _span(src, call)
        edits.append((s, e, f"{ast.unparse(call.func)}({_pystr(query)}, {param_src})"))
    return _splice(src, edits), f"Replaced string-built SQL with a parameterised query ({placeholder} placeholders, {len(params)} bound parameter(s))."


def fix_cmdi(src, f, root):
    tree = ast.parse(src)
    call = _call_at(tree, f["line"], lambda c: dotted(c.func) and dotted(c.func).split(".")[-1] in ("run", "call", "Popen", "check_output", "check_call", "system"))
    if call is None or not call.args:
        raise FixError("command call not found")
    arg = call.args[0]
    parts = _parts(arg)
    lit_text = "".join(v for k, v in parts if k == "lit")
    if re.search(r"[|;&><`$]", lit_text):
        raise FixError("command uses shell features (pipes/redirection); manual refactor required")
    tokens, cur = [], []
    for kind, val in parts:
        if kind == "expr":
            cur.append(("expr", val))
            continue
        pieces = re.split(r"(\s+)", val)
        for p in pieces:
            if not p:
                continue
            if p.isspace():
                if cur:
                    tokens.append(cur)
                    cur = []
            else:
                cur.append(("lit", p))
    if cur:
        tokens.append(cur)
    elems = []
    for tok in tokens:
        if all(k == "lit" for k, _ in tok):
            elems.append(_pystr("".join(v for _, v in tok)))
        elif len(tok) == 1:
            elems.append(f"str({ast.unparse(tok[0][1])})")
        else:
            elems.append('f"' + "".join(v.replace('"', '\\"').replace("{", "{{").replace("}", "}}") if k == "lit" else "{" + ast.unparse(v) + "}"
                                        for k, v in tok) + '"')
    argv = "[" + ", ".join(elems) + "]"
    edits = []
    name = dotted(call.func) or ""
    if name.endswith("system"):
        s, e = _span(src, call)
        new = _splice(src, [(s, e, f"subprocess.run({argv}, shell=False, check=False)")])
        return _ensure_import(new, "import subprocess"), "Replaced os.system with subprocess.run and an argument list (no shell)."
    s, e = _span(src, arg)
    edits.append((s, e, argv))
    for kw in call.keywords:
        if kw.arg == "shell":
            s, e = _span(src, kw.value)
            edits.append((s, e, "False"))
    return _splice(src, edits), "Command is now passed as an argument list with shell=False, so shell metacharacters in input are not interpreted."


SAFE_EVAL_HELPER = '''

_SAFE_BINOPS = {
    _ast.Add: _operator.add, _ast.Sub: _operator.sub, _ast.Mult: _operator.mul,
    _ast.Div: _operator.truediv, _ast.FloorDiv: _operator.floordiv, _ast.Mod: _operator.mod,
}
_SAFE_UNARY = {_ast.USub: _operator.neg, _ast.UAdd: _operator.pos}


def _safe_eval(expression):
    """Evaluate a plain arithmetic expression without executing code (ContextGuard remediation)."""

    def _ev(node):
        if isinstance(node, _ast.Expression):
            return _ev(node.body)
        if isinstance(node, _ast.Constant) and type(node.value) in (int, float):
            return node.value
        if isinstance(node, _ast.BinOp) and type(node.op) in _SAFE_BINOPS:
            return _SAFE_BINOPS[type(node.op)](_ev(node.left), _ev(node.right))
        if isinstance(node, _ast.UnaryOp) and type(node.op) in _SAFE_UNARY:
            return _SAFE_UNARY[type(node.op)](_ev(node.operand))
        raise ValueError("unsupported expression")

    if len(str(expression)) > 200:
        raise ValueError("expression too long")
    return _ev(_ast.parse(str(expression), mode="eval"))
'''


def fix_eval(src, f, root):
    tree = ast.parse(src)
    call = _call_at(tree, f["line"], lambda c: isinstance(c.func, ast.Name) and c.func.id in ("eval",))
    if call is None:
        raise FixError("eval call not found (exec needs a manual redesign)")
    s, e = _span(src, call.func)
    new = _splice(src, [(s, e, "_safe_eval")])
    if "def _safe_eval(" not in new:
        new = _ensure_import(new, "import operator as _operator")
        new = _ensure_import(new, "import ast as _ast")
        tree2 = ast.parse(new)
        last = 0
        for node in tree2.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)) or (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)):
                last = node.end_lineno
            else:
                break
        lines = new.splitlines(keepends=True)
        lines.insert(last, SAFE_EVAL_HELPER)
        new = "".join(lines)
    return new, "Replaced eval() with an AST-based arithmetic evaluator that only accepts numbers and + - * / // % operators."


def fix_path_pathlib(src, f, root):
    """location = base / name; location.read_text() -> resolve and require the result to stay under base."""
    tree = ast.parse(src)
    call = _call_at(tree, f["line"], lambda c: isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name))
    if call is None:
        raise FixError("path method call not found")
    var = call.func.value.id
    fn = _func_node(tree, f["line"])
    assign = None
    for node in ast.walk(fn or tree):
        if isinstance(node, ast.Assign) and node.lineno < call.lineno and any(isinstance(t, ast.Name) and t.id == var for t in node.targets) \
                and isinstance(node.value, ast.BinOp) and isinstance(node.value.op, ast.Div):
            assign = node
    if assign is None:
        raise FixError("cannot locate the path construction")
    indent = re.match(r"\s*", src.splitlines()[assign.lineno - 1]).group(0)
    used = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} if fn else set()
    base_var = "root" if "root" not in used else "base_dir"
    left = assign.value.left
    left_src = ast.unparse(left) if isinstance(left, (ast.Name, ast.Attribute, ast.Call)) else f"({ast.unparse(left)})"
    block = (f"{base_var} = {left_src}.resolve()\n"
             f"{indent}{var} = ({base_var} / {ast.unparse(assign.value.right)}).resolve()\n"
             f"{indent}if not {var}.is_relative_to({base_var}):\n"
             f"{indent}    raise ValueError(\"Requested name is outside the configured root\")")
    o = _offsets(src)
    s_ = o[assign.lineno - 1] + len(indent)
    e_ = o[assign.end_lineno - 1] + _col(src, assign.end_lineno, assign.end_col_offset)
    return _splice(src, [(s_, e_, block)]), ("The candidate location is resolved and must stay under the resolved root "
                                             "(same rule the module already applies when writing); '../' names are rejected.")


def fix_path(src, f, root):
    if str((f.get("extra") or {}).get("sink", "")).startswith("pathlib"):
        return fix_path_pathlib(src, f, root)
    tree = ast.parse(src)
    call = _call_at(tree, f["line"], lambda c: dotted(c.func) in ("os.path.join", "path.join", "join"))
    if call is None or len(call.args) < 2:
        raise FixError("os.path.join call not found")
    stmt = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.Return, ast.Assign)) and node.lineno <= call.lineno <= node.end_lineno and node.value is call:
            stmt = node
    if stmt is None:
        raise FixError("unsupported statement shape")
    indent = re.match(r"\s*", src.splitlines()[stmt.lineno - 1]).group(0)
    base_src = ast.unparse(call.args[0])
    rest = ", ".join(ast.unparse(a) for a in call.args[1:])
    tail = "return _path" if isinstance(stmt, ast.Return) else f"{ast.unparse(stmt.targets[0])} = _path"
    block = (f"_base = os.path.realpath({base_src})\n{indent}_path = os.path.realpath(os.path.join(_base, {rest}))\n"
             f"{indent}if not _path.startswith(_base + os.sep):\n{indent}    raise ValueError(\"path escapes the allowed directory\")\n{indent}{tail}")
    o = _offsets(src)
    s = o[stmt.lineno - 1] + len(indent)
    e = o[stmt.end_lineno - 1] + _col(src, stmt.end_lineno, stmt.end_col_offset)
    return _splice(src, [(s, e, block)]), "Resolve the joined path and reject anything outside the base directory (blocks ../ traversal and absolute paths)."


def fix_secret(src, f, root):
    var = f.get("extra", {}).get("variable") or f["anchor"]
    if (f.get("extra") or {}).get("count"):
        raise FixError(f"'{var}' is a credential table used for authentication; replacing it automatically would lock out "
                       "existing clients. Move the values to managed configuration (store token hashes) and rotate them")
    lines = src.splitlines(keepends=True)
    idx = f["line"] - 1
    m = re.match(rf"(\s*{re.escape(var)}\s*(?::[^=]+)?=\s*)(['\"]).*?\2(.*)$", lines[idx].rstrip("\n"))
    if not m:
        raise FixError("assignment not found")
    lines[idx] = f'{m.group(1)}os.environ.get("{var}", ""){m.group(3)}\n'
    return _ensure_import("".join(lines), "import os"), f"{var} is now read from the environment; rotate the leaked value and add {var} to .env.example."


def fix_yaml(src, f, root):
    tree = ast.parse(src)
    call = _call_at(tree, f["line"], lambda c: dotted(c.func) in ("yaml.load", "yaml.full_load", "yaml.unsafe_load"))
    if call is None:
        raise FixError("pickle/marshal need a format change (manual)")
    s, e = _span(src, call)
    return _splice(src, [(s, e, f"yaml.safe_load({ast.unparse(call.args[0])})")]), "Use yaml.safe_load, which only constructs plain data types."


def _replace_kw(src, f, kwname, new_value, imports=()):
    tree = ast.parse(src)
    call = _call_at(tree, f["line"], lambda c: any(k.arg == kwname for k in c.keywords))
    if call is None:
        raise FixError(f"{kwname}= keyword not found")
    kw = next(k for k in call.keywords if k.arg == kwname)
    s, e = _span(src, kw.value)
    new = _splice(src, [(s, e, new_value)])
    for imp in imports:
        new = _ensure_import(new, imp)
    return new


def fix_debug(src, f, root):
    return _replace_kw(src, f, "debug", 'os.environ.get("FLASK_DEBUG") == "1"', ["import os"]), \
        "Debug mode is now opt-in via FLASK_DEBUG=1 and off by default."


def fix_tls(src, f, root):
    return _replace_kw(src, f, "verify", "True"), "Certificate verification re-enabled (verify=True)."


def fix_authz(src, f, root):
    ix = RepoIndex(root)
    fi = ix.functions.get(f["symbol"])
    if not fi:
        raise FixError("route not found")
    mi = ix.by_file[f["file"]]
    candidates = [name for name, tgt in mi.imports.items() if ADMIN_DECORATOR_RE.search(name) and ix.functions.get(ix.canonical(mi, name))]
    if not candidates:
        candidates = [q.split(".")[-1] for q, g in ix.functions.items() if ADMIN_DECORATOR_RE.search(g.name) and g.name.endswith("required")]
        if not candidates:
            raise FixError("no role-check decorator exists in the repository")
    dec = candidates[0]
    lines = src.splitlines(keepends=True)
    for i in range(fi.start - 1, fi.def_line - 1):
        if re.match(r"\s*@(\w+\.)?(login_required|auth_required|authenticated)\b", lines[i]):
            lines[i] = re.sub(r"@[\w.]+", f"@{dec}", lines[i], count=1)
            break
    else:
        indent = re.match(r"\s*", lines[fi.def_line - 1]).group(0)
        lines.insert(fi.def_line - 1, f"{indent}@{dec}\n")
    new = "".join(lines)
    if dec not in mi.imports:
        target = ix.canonical(mi, dec) if ix.canonical(mi, dec) != dec else next(q for q in ix.functions if q.endswith("." + dec))
        new = _ensure_import(new, f"from {target.rsplit('.', 1)[0]} import {dec}")
    return new, f"Administrative route now requires @{dec} (role check) instead of authentication only."


def fix_dependency(src, f, root):
    ex = f.get("extra", {})
    pkg, old, new_v = ex.get("package"), ex.get("version"), ex.get("fixed_version")
    lines = src.splitlines(keepends=True)
    idx = f["line"] - 1
    if old not in lines[idx]:
        raise FixError("version string not found on manifest line")
    lines[idx] = lines[idx].replace(old, new_v, 1)
    return "".join(lines), f"Upgrade {pkg} {old} -> {new_v} (minimum version fixing all listed advisories)."


def fix_ssrf(src, f, root):
    """Add an approved-destination (host allow-list) check after the URL is parsed."""
    tree = ast.parse(src)
    call = _call_at(tree, f["line"], lambda c: (dotted(c.func) or "").split(".")[-1] in ("urlparse", "urlsplit"))
    if call is None:
        raise FixError("URL parsing call not found")
    fn = _func_node(tree, f["line"])
    assign = next((n for n in ast.walk(fn) if isinstance(n, ast.Assign) and n.value is call), None)
    if assign is None or not isinstance(assign.targets[0], ast.Name):
        raise FixError("parsed URL is not bound to a name")
    parsed = assign.targets[0].id
    # insert after the last guard (if ... raise) that inspects the parsed URL, else right after the parse
    after = assign
    for st in fn.body:
        if isinstance(st, ast.If) and st.lineno > assign.lineno and parsed in ast.unparse(st.test) \
                and any(isinstance(x, ast.Raise) for x in st.body):
            after = st
    indent = re.match(r"\s*", src.splitlines()[assign.lineno - 1]).group(0)
    lines = src.splitlines(keepends=True)
    lines.insert(after.end_lineno, f"{indent}if {parsed}.hostname not in APPROVED_CALLBACK_HOSTS:\n"
                                   f"{indent}    raise ValueError(\"Callback target is not an approved destination\")\n")
    new = "".join(lines)
    hosts = _approved_hosts_hint(root)
    const = ("# Approved outbound destinations (engineer-confirmed integration owners). Configure per environment.\n"
             "APPROVED_CALLBACK_HOSTS = frozenset(\n"
             f"    h.strip() for h in os.environ.get(\"ATLAS_CALLBACK_ALLOWED_HOSTS\", {_pystr(','.join(hosts))}).split(\",\") if h.strip()\n"
             ")\n")
    tree2 = ast.parse(new)
    first_def = next(n for n in tree2.body if isinstance(n, (ast.ClassDef, ast.FunctionDef)) or
                     (isinstance(n, ast.Assign) and not isinstance(n.value, ast.Constant)) or isinstance(n, ast.ClassDef))
    lines = new.splitlines(keepends=True)
    lines.insert(first_def.lineno - 1, const + "\n\n")
    new = _ensure_import("".join(lines), "import os")
    return new, (f"Outbound targets must now be on an approved-destination list (ATLAS_CALLBACK_ALLOWED_HOSTS, default "
                 f"{', '.join(hosts) or 'empty'}). The default list is a policy decision: an engineer must confirm the "
                 "integration owners before merging.")


def _approved_hosts_hint(root: str) -> list[str]:
    """Hosts the project's own tests use as legitimate callback targets (keeps expected behaviour)."""
    hosts = set()
    for dirpath, _, files in os.walk(root):
        if "/tests" not in dirpath.replace(os.sep, "/") + "/" and not os.path.basename(dirpath).startswith("test"):
            continue
        for fn in files:
            if fn.endswith(".py"):
                text = open(os.path.join(dirpath, fn), encoding="utf-8", errors="replace").read()
                hosts.update(h for h in re.findall(r"https://([a-z0-9.-]+\.[a-z]+)[/\"']", text)
                             if h not in ("localhost",) and not h.startswith("127."))
    return sorted(hosts)


def fix_log_sensitive(src, f, root):
    """dict(request.headers) in a log event -> a small allow-list of operational headers."""
    fields = (f.get("extra") or {}).get("fields") or []
    if not fields:
        raise FixError("no logged request map recorded")
    new = src
    for fld in fields:
        new, n = re.subn(rf"dict\(\s*{re.escape(fld)}\s*\)",
                         f"{{k: v for k, v in {fld}.items() if k.lower() in LOGGABLE_HEADERS}}", new)
        if not n:
            raise FixError(f"{fld} not found as dict(...)")
    tree = ast.parse(new)
    first = next(n for n in tree.body if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)))
    lines = new.splitlines(keepends=True)
    lines.insert(first.lineno - 1, "# Request headers that are safe to log: never Authorization, Cookie or caller metadata.\n"
                                   "LOGGABLE_HEADERS = frozenset({\"content-type\", \"content-length\", \"accept\", "
                                   "\"x-correlation-id\"})\n\n\n")
    return "".join(lines), "Log events keep only an allow-list of operational headers; credentials and caller metadata are dropped."


def fix_authn(src, f, root):
    """FastAPI route without the guard its siblings use: add the same dependency parameter."""
    ix = RepoIndex(root)
    fi = ix.functions.get(f["symbol"])
    if not fi or not fi.route:
        raise FixError("route not found")
    mi = ix.by_file[f["file"]]
    siblings = [g for g in mi.functions.values() if g.route and g is not fi and g.auth and g.route.get("router") == fi.route.get("router")]
    counts: dict[str, int] = {}
    for g in siblings:
        for p, dep in g.param_deps.items():
            if f"Depends({dep})" in g.auth and p in g.param_types:
                counts[g.param_types[p]] = counts.get(g.param_types[p], 0) + 1
    if not counts:
        raise FixError("no guard dependency used by sibling routes (decorator-based routes need manual review)")
    ann = max(counts, key=counts.get)
    node = fi.node
    name = "_" if "_" not in fi.params else "principal"
    args = node.args.posonlyargs + node.args.args
    insert_after = args[0] if args and args[0].arg in fi.param_deps else None
    o = _offsets(src)
    if insert_after is not None:
        pos = o[insert_after.end_lineno - 1] + _col(src, insert_after.end_lineno, insert_after.end_col_offset)
        new = src[:pos] + f", {name}: {ann}" + src[pos:]
    elif args:
        a = args[0]
        pos = o[a.lineno - 1] + _col(src, a.lineno, a.col_offset)
        new = src[:pos] + f"{name}: {ann}, " + src[pos:]
    else:
        raise FixError("route has no parameters to anchor the dependency")
    return new, f"Route now declares `{name}: {ann}` like {counts[ann]} sibling routes, so requests need a valid bearer token."


def fix_docker_root(src, f, root):
    lines = src.splitlines(keepends=True)
    idx = next((i for i, l in enumerate(lines) if re.match(r"\s*(CMD|ENTRYPOINT)", l, re.I)), len(lines))
    lines[idx:idx] = ["RUN useradd --create-home --uid 10001 appuser\n", "USER appuser\n"]
    return "".join(lines), "Container now runs as an unprivileged user (uid 10001)."


def fix_docker_latest(src, f, root):
    lines = src.splitlines(keepends=True)
    idx = f["line"] - 1
    if not re.search(r"python(:latest)?\s*$", lines[idx].strip()):
        raise FixError("pin the base image to a reviewed version manually")
    lines[idx] = re.sub(r"python(:latest)?", "python:3.12-slim", lines[idx])
    return "".join(lines), "Base image pinned to python:3.12-slim (review the version against your platform baseline)."


def fix_tf(src, f, root):
    lines = src.splitlines(keepends=True)
    i = f["line"] - 1
    rid = f["rule_id"]
    if rid == "TF-S3-PUBLIC":
        lines[i] = re.sub(r'"public-read(-write)?"', '"private"', lines[i])
        msg = "Bucket ACL set to private."
    elif rid == "TF-UNENCRYPTED":
        lines[i] = lines[i].replace("false", "true")
        msg = "Encryption at rest enabled."
    elif rid == "TF-PUBLIC-DB":
        lines[i] = lines[i].replace("true", "false")
        msg = "Database no longer publicly accessible."
    elif rid == "TF-OPEN-ADMIN":
        lines[i] = lines[i].replace('"0.0.0.0/0"', "var.admin_cidr_blocks")
        lines.append('\nvariable "admin_cidr_blocks" {\n  description = "CIDR ranges allowed to reach admin ports (VPN / bastion)"\n'
                     '  type        = list(string)\n  default     = ["10.0.0.0/8"]\n}\n')
        msg = "Admin port restricted to var.admin_cidr_blocks (defaults to the private range; set your VPN CIDR)."
    else:
        raise FixError("no fixer")
    return "".join(lines), msg


def fix_xss(src, f, root):
    lines = src.splitlines(keepends=True)
    i = f["line"] - 1
    m = re.search(r"\.(innerHTML|outerHTML)\s*=\s*(.+)$", lines[i])
    if not m or "<" in m.group(2):
        raise FixError("HTML markup is built from data: render with DOM APIs (createElement + textContent) or sanitise with DOMPurify")
    lines[i] = lines[i].replace(f".{m.group(1)}", ".textContent", 1)
    return "".join(lines), "Text is written with textContent, so the browser never parses it as HTML."


FIXERS = {
    "PY-SQLI": fix_sqli, "PY-CMDI": fix_cmdi, "PY-EVAL": fix_eval, "PY-PATH": fix_path, "PY-SECRET": fix_secret,
    "PY-DESER": fix_yaml, "PY-DEBUG": fix_debug, "PY-TLS": fix_tls, "PY-AUTHZ": fix_authz, "SCA-VULN-DEP": fix_dependency,
    "DOCKER-ROOT": fix_docker_root, "DOCKER-LATEST": fix_docker_latest, "TF-S3-PUBLIC": fix_tf, "TF-UNENCRYPTED": fix_tf,
    "TF-PUBLIC-DB": fix_tf, "TF-OPEN-ADMIN": fix_tf, "JS-XSS": fix_xss,
    "PY-SSRF": fix_ssrf, "PY-LOG-SENSITIVE": fix_log_sensitive, "PY-AUTHN": fix_authn,
}


def propose_fix(finding: dict, root: str) -> dict:
    rid = finding["rule_id"]
    out = {"rule_id": rid, "fingerprint": finding.get("fingerprint"), "file": finding["file"], "guidance": finding.get("remediation", ""),
           "fixable": False, "patch": "", "files": {}, "explanation": ""}
    fixer = FIXERS.get(rid)
    if fixer is None:
        out["explanation"] = "No safe automatic fix for this class; follow the guidance."
        return out
    try:
        src = _read(root, finding["file"])
        new, msg = fixer(src, finding, root)
        if finding["file"].endswith(".py"):
            ast.parse(new)  # never emit a patch that does not compile
    except (FixError, SyntaxError, OSError, ValueError, StopIteration) as exc:
        out["explanation"] = f"Automatic fix not applied: {exc}. Follow the guidance."
        return out
    if new == src:
        out["explanation"] = "Fixer produced no change."
        return out
    out.update(fixable=True, explanation=msg, files={finding["file"]: new},
               patch="".join(difflib.unified_diff(src.splitlines(keepends=True), new.splitlines(keepends=True),
                                                  f"a/{finding['file']}", f"b/{finding['file']}")))
    return out
