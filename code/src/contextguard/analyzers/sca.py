"""Software composition analysis with *symbol-level reachability*.

Parses requirements*.txt, package.json and pom.xml, matches pinned versions against the offline
advisory snapshot and checks whether the package is imported and whether a vulnerable API is used.
"""
from __future__ import annotations

import json
import os
import re

from ..models import Finding, FlowStep, SEVERITY_ORDER
from ..pyindex import is_test_path
from ..rules import rule

DATA = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "advisories.json")
_ADV: list[dict] | None = None


def advisories() -> list[dict]:
    global _ADV
    if _ADV is None:
        path = (os.environ.get("CG_ADVISORIES") or DATA)
        with open(path, encoding="utf-8") as fh:
            _ADV = json.load(fh)["advisories"]
    return _ADV


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def vtuple(v: str) -> tuple:
    nums = [int(x) for x in re.findall(r"\d+", v.split("-")[0].split("+")[0])]
    return tuple(nums + [0] * (4 - len(nums)))


def _cmp_ok(ver: str, cond: str) -> bool:
    m = re.match(r"(<=|>=|<|>|==)\s*(.+)", cond)
    op, ref = m.group(1), vtuple(m.group(2))
    v = vtuple(ver)
    return {"<": v < ref, "<=": v <= ref, ">": v > ref, ">=": v >= ref, "==": v == ref}[op]


def affected(ver: str, ranges: list[list[str]]) -> bool:
    return any(all(_cmp_ok(ver, c) for c in rng) for rng in ranges)


def is_manifest(rel: str) -> bool:
    name = os.path.basename(rel).lower()
    return (name.startswith("requirements") and name.endswith(".txt")) or name in ("package.json", "pom.xml", "uv.lock", "poetry.lock")


def parse_manifest(root: str, rel: str) -> list[tuple[str, str, str, int, str]]:
    """Return (ecosystem, package, version, line, line_text)."""
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return []
    lines = text.splitlines()
    out = []
    name = os.path.basename(rel).lower()
    if name.endswith(".txt"):
        for i, l in enumerate(lines, 1):
            m = re.match(r"\s*([A-Za-z0-9_.\-\[\]]+?)(\[[^\]]*\])?\s*==\s*([\w.\-+]+)", l)
            if m:
                out.append(("pypi", norm(m.group(1)), m.group(3), i, l))
    elif name == "package.json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        for sec in ("dependencies", "devDependencies"):
            for pkg, ver in (data.get(sec) or {}).items():
                v = re.sub(r"^[\^~>=<\s]+", "", str(ver))
                if not re.match(r"\d", v):
                    continue
                line = next((i for i, l in enumerate(lines, 1) if f'"{pkg}"' in l), 1)
                out.append(("npm", pkg.lower(), v, line, lines[line - 1]))
    elif name in ("uv.lock", "poetry.lock"):
        # resolved environment inventory: [[package]] name = "x" / version = "1.2.3"
        cur = None
        for i, l in enumerate(lines, 1):
            if l.strip() == "[[package]]":
                cur = None
            m = re.match(r'name\s*=\s*"([^"]+)"', l)
            if m:
                cur = (norm(m.group(1)), i, l)
            m = re.match(r'version\s*=\s*"([^"]+)"', l)
            if m and cur:
                out.append(("pypi", cur[0], m.group(1), cur[1], cur[2]))
                cur = None
    elif name == "pom.xml":
        for m in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
            blk = m.group(1)
            g = re.search(r"<groupId>([^<]+)</groupId>", blk)
            a = re.search(r"<artifactId>([^<]+)</artifactId>", blk)
            v = re.search(r"<version>([^<$]+)</version>", blk)
            if g and a and v:
                line = text[: m.start()].count("\n") + 1 + blk[: a.start()].count("\n")
                out.append(("maven", f"{g.group(1).strip()}:{a.group(1).strip()}", v.group(1).strip(), line, lines[line - 1]))
    return out


def _usage(root: str, files: list[str], ecosystem: str, import_names: list[str], symbols: list[str]):
    """Find imports and vulnerable symbol usages in non-test source files."""
    exts = {"pypi": (".py",), "npm": (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"), "maven": (".java", ".kt")}[ecosystem]
    imports, uses = [], []
    for rel in files:
        if not rel.endswith(exts) or is_test_path(rel):
            continue
        try:
            with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        imported_here = False
        for i, l in enumerate(lines, 1):
            for imp in import_names:
                if ecosystem == "pypi" and re.match(rf"\s*(import\s+{re.escape(imp)}\b|from\s+{re.escape(imp)}[\s.])", l):
                    imports.append((rel, i, l.strip()))
                    imported_here = True
                elif ecosystem == "npm" and re.search(rf"(require\(\s*['\"]{re.escape(imp)}['\"]\s*\)|from\s+['\"]{re.escape(imp)}['\"])", l):
                    imports.append((rel, i, l.strip()))
                    imported_here = True
                elif ecosystem == "maven" and re.match(rf"\s*import\s+{re.escape(imp)}", l):
                    imports.append((rel, i, l.strip()))
                    imported_here = True
        if imported_here:
            for i, l in enumerate(lines, 1):
                if l.lstrip().startswith(("#", "//", "import ", "from ")):
                    continue
                for s in symbols:
                    if s in l:
                        uses.append((rel, i, l.strip(), s))
    return imports, uses


def analyze(root: str, all_files: list[str], manifests: list[str]) -> list[Finding]:
    out: list[Finding] = []
    advs = advisories()
    r = rule("SCA-VULN-DEP")
    for rel in manifests:
        if not is_manifest(rel):
            continue
        for eco, pkg, ver, line, text in parse_manifest(root, rel):
            hits = [a for a in advs if a["ecosystem"] == eco and norm(a["package"]) == norm(pkg) and affected(ver, a["ranges"])]
            if not hits:
                continue
            sev = max((a["severity"] for a in hits), key=lambda s: SEVERITY_ORDER[s])
            fixed = max((a["fixed"] for a in hits), key=vtuple)
            import_names = sorted({n for a in hits for n in a["import_names"]})
            symbols = sorted({s for a in hits for s in a["vulnerable_symbols"]})
            imports, uses = _usage(root, all_files, eco, import_names, symbols)
            if uses:
                expl, reach = 0.9, f"vulnerable API used ({uses[0][3]!r} at {uses[0][0]}:{uses[0][1]})"
            elif imports:
                expl, reach = 0.55, f"package imported at {imports[0][0]}:{imports[0][1]}; no known-vulnerable API call found"
            else:
                expl, reach = 0.2, "declared but never imported by application code (not reachable)"
            ids = ", ".join(a["id"] for a in hits)
            f = Finding(rule_id=r.id, title=f"{pkg} {ver} has {len(hits)} known vulnerabilit{'y' if len(hits) == 1 else 'ies'} ({ids})",
                        vuln_type=r.vuln_type, cwe=r.cwe, owasp=r.owasp, severity=sev, file=rel, line=line, end_line=line,
                        symbol=rel, anchor=pkg, snippet=text.rstrip(), message=f"{pkg}=={ver}: {ids}", language=eco,
                        confidence=r.base_confidence, exploitability=expl,
                        evidence=[f"{a['id']} (CVSS {a['cvss']}, {a['severity']}): {a['summary']}" for a in hits] + [f"Reachability: {reach}"],
                        remediation=f"Upgrade {pkg} from {ver} to >= {fixed} (fixes {ids}) and re-run the test-suite.")
            f.extra = {"ecosystem": eco, "package": pkg, "version": ver, "fixed_version": fixed,
                       "advisories": hits, "imports": imports[:5], "uses": uses[:5]}
            f.reachability = {"level": "vulnerable-api-used" if uses else "imported" if imports else "not-imported", "summary": reach}
            f.validation["verdict"] = "confirmed"
            f.validation["reasons"] = [f"Pinned version {ver} is inside the affected range of {ids}", f"Reachability: {reach}"]
            for u in uses[:3]:
                f.flow.append(FlowStep(u[0], u[1], f"Uses {u[3]!r}: {u[2][:80]}"))
            out.append(f)
    return out


def inventory_notes(root: str, files: list[str]) -> dict:
    """Resolved-environment inventory and package names that are referenced but not installed.

    A name that appears only in documentation or tool metadata (e.g. a `reference_package` key in
    pyproject.toml) is *not* an installed component and is never reported as a vulnerable dependency.
    """
    locks = [f for f in files if os.path.basename(f).lower() in ("uv.lock", "poetry.lock") and not is_test_path(f)]
    installed = {p for lock in locks for _, p, _, _, _ in parse_manifest(root, lock)}
    notes = []
    for rel in files:
        if os.path.basename(rel).lower() != "pyproject.toml":
            continue
        try:
            with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        section = ""
        for i, l in enumerate(lines, 1):
            m = re.match(r"\s*\[+([^\]]+)\]+", l)
            if m:
                section = m.group(1)
                continue
            if section in ("project", "dependency-groups", "build-system", "project.optional-dependencies"):
                continue
            for m in re.finditer(r'"([A-Za-z][A-Za-z0-9_.\-]+)\s*==\s*([\w.\-]+)"', l):
                pkg = norm(m.group(1))
                if installed and pkg not in installed:
                    notes.append({"package": pkg, "version": m.group(2), "file": rel, "line": i, "section": section,
                                  "reason": f"Referenced in [{section}] metadata only; not in the resolved lockfile inventory, "
                                            "so it is not an installed component and is not reported"})
    return {"lockfiles": locks, "resolved_packages": len(installed), "not_installed_references": notes}
