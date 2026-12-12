"""Pattern rules for non-Python languages (JavaScript/TypeScript, Java, Go) and generic secrets.

These rules are line based and therefore receive a lower base confidence than the AST analyzer;
the triage step marks their reachability as 'unknown (no inter-procedural model)'.
"""
from __future__ import annotations

import os
import re

from ..models import Finding
from ..rules import rule

JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue")
JAVA_EXT = (".java", ".kt")
GO_EXT = (".go",)
CODE_EXT = JS_EXT + JAVA_EXT + GO_EXT + (".php", ".rb", ".cs")

SECRET_ASSIGN = re.compile(
    r"""(?i)\b(?:const|let|var|final|static|private|public|String|val)?\s*([A-Za-z_][A-Za-z0-9_]*(?:secret|passw(?:or)?d|pwd|token|api_?key|apikey|private_?key|access_?key|credential)[A-Za-z0-9_]*)\s*[:=]\s*["']([^"'\s]{8,})["']""")
PLACEHOLDER = re.compile(r"^(changeme|example|dummy|placeholder|xxx+|\*+|<.*>|\$\{.*\}|your[-_].*|process\.env.*)$", re.I)

RULES = [
    # (rule id, extensions, regex, anchor)
    ("JS-XSS", JS_EXT, re.compile(r"\.(innerHTML|outerHTML)\s*+=\s*+(?![\"'][^\"'`$+]*[\"']\s*;?\s*$)(.+)"), "innerHTML"),
    ("JS-XSS", JS_EXT, re.compile(r"\bdocument\.write\s*\((?!\s*[\"'][^\"'+]*[\"']\s*\))"), "document.write"),
    ("JS-XSS", JS_EXT, re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?![\"'])"), "dangerouslySetInnerHTML"),
    ("JS-EVAL", JS_EXT, re.compile(r"(?<![\w.])(eval\s*\((?!\s*[\"'][^\"']*[\"']\s*\))|new\s+Function\s*\()"), "eval"),
    ("JS-CMDI", JS_EXT, re.compile(r"\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|[A-Za-z_]\w*\s*[,)])"), "child_process.exec"),
    ("JS-SQLI", JS_EXT, re.compile(r"\.(query|raw|execute)\s*\(\s*(`[^`]*\$\{|[\"'][^\"']*(SELECT|INSERT|UPDATE|DELETE)[^\"']*[\"']\s*\+)", re.I), "query"),
    ("JAVA-SQLI", JAVA_EXT, re.compile(r"\.(executeQuery|executeUpdate|execute|prepareStatement|createQuery)\s*\(\s*(\"[^\"]*\"\s*\+|[A-Za-z_]\w*\s*\+)"), "jdbc"),
    ("JAVA-CMDI", JAVA_EXT, re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(\s*(\"[^\"]*\"\s*\+|[A-Za-z_]\w*\s*\+)"), "Runtime.exec"),
    ("JAVA-DESER", JAVA_EXT, re.compile(r"new\s+ObjectInputStream\s*\("), "ObjectInputStream"),
    ("JAVA-WEAKHASH", JAVA_EXT, re.compile(r"MessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-?1)\"", re.I), "MessageDigest"),
    ("GO-SQLI", GO_EXT, re.compile(r"\.(Query|QueryRow|Exec|QueryContext|ExecContext)\s*\(\s*(ctx\s*,\s*)?(fmt\.Sprintf\(|\"[^\"]*\"\s*\+)"), "db.Query"),
    ("GO-CMDI", GO_EXT, re.compile(r"exec\.Command\s*\(\s*\"(sh|bash|/bin/sh|cmd)\"\s*,\s*\"(-c|/c)\""), "exec.Command"),
    ("GO-TLS", GO_EXT, re.compile(r"InsecureSkipVerify\s*:\s*true"), "InsecureSkipVerify"),
]


EXT_LANG = {".py": "python", ".tf": "terraform", ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".php": "php",
            ".rb": "ruby", ".cs": "csharp", ".sh": "shell", ".sql": "sql", ".html": "html"}


def language_of(path: str) -> str:
    if os.path.basename(path).lower().startswith("dockerfile"):
        return "dockerfile"
    if path.endswith(JS_EXT):
        return "javascript"
    if path.endswith(JAVA_EXT):
        return "java"
    if path.endswith(GO_EXT):
        return "go"
    return EXT_LANG.get(os.path.splitext(path)[1].lower(), "text")


def _make(rule_id, rel, lineno, line, anchor, evidence, lang):
    r = rule(rule_id)
    return Finding(rule_id=r.id, title=r.title, vuln_type=r.vuln_type, cwe=r.cwe, owasp=r.owasp, severity=r.severity,
                   file=rel, line=lineno, end_line=lineno, symbol=f"{rel}::line-scope", anchor=anchor, snippet=line.rstrip(),
                   message=r.title, language=lang, confidence=r.base_confidence, evidence=evidence,
                   remediation=r.remediation)


def enclosing_js_function(lines: list[str], idx: int) -> str | None:
    pat = re.compile(r"(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(|(?:public|private|protected|static|\s)+[\w<>\[\]]+\s+([A-Za-z_]\w*)\s*\([^)]*\)\s*\{|func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\()")
    for j in range(idx, -1, -1):
        m = pat.search(lines[j])
        if m:
            return next(g for g in m.groups() if g)
    return None


def analyze(root: str, files: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for rel in files:
        if not rel.endswith(CODE_EXT):
            continue
        try:
            with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        lang = language_of(rel)
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith(("//", "*", "/*", "#")):
                continue
            for rule_id, exts, rx, anchor in RULES:
                if rel.endswith(exts) and rx.search(line):
                    f = _make(rule_id, rel, i + 1, line, anchor, [f"Pattern '{anchor}' matched: {stripped[:120]}"], lang)
                    fn = enclosing_js_function(lines, i)
                    if fn:
                        f.symbol = f"{rel}::{fn}"
                    f.anchor = f"{anchor}@{stripped[:40]}"
                    out.append(f)
            m = SECRET_ASSIGN.search(line)
            if m and not PLACEHOLDER.match(m.group(2)):
                val = m.group(2)
                masked = val[:3] + "*" * max(3, len(val) - 5) + val[-2:]
                f = _make("GEN-SECRET", rel, i + 1, line, m.group(1),
                          [f"'{m.group(1)}' is assigned a literal secret value ({masked})"], lang)
                f.extra = {"variable": m.group(1), "masked": masked}
                out.append(f)
    return out
