"""Infrastructure-as-code and configuration checks: Dockerfile, Terraform, Kubernetes/Compose YAML, config files."""
from __future__ import annotations

import os
import re

from ..models import Finding
from ..rules import rule

ADMIN_PORTS = {22, 3389, 3306, 5432, 6379, 27017, 9200, 5601, 2375}
SECRET_KEY_RE = re.compile(r"(?i)^\s*([\w.\-]*(secret|passw(or)?d|pwd|token|api[_-]?key|private[_-]?key|access[_-]?key)[\w.\-]*)\s*[:=]\s*[\"']?([^\"'\s#]{8,})")
PLACEHOLDER = re.compile(r"^(\$\{.*\}|<.*>|changeme|example|xxx+|\*+|your[-_].*|ENC\(.*\)|vault:.*|\{\{.*\}\})$", re.I)


def is_iac(rel: str) -> bool:
    name = os.path.basename(rel).lower()
    return name.startswith("dockerfile") or rel.endswith((".tf", ".yaml", ".yml", ".properties", ".ini", ".env", ".cfg", ".toml")) \
        or name in (".env", "docker-compose.yml", "docker-compose.yaml")


def _f(rule_id, rel, line, snippet, anchor, evidence, symbol=None, lang="iac"):
    r = rule(rule_id)
    return Finding(rule_id=r.id, title=r.title, vuln_type=r.vuln_type, cwe=r.cwe, owasp=r.owasp, severity=r.severity,
                   file=rel, line=line, end_line=line, symbol=symbol or rel, anchor=anchor, snippet=snippet.rstrip(),
                   message=r.title, language=lang, confidence=r.base_confidence, evidence=evidence, remediation=r.remediation)


def _dockerfile(rel, lines):
    out = []
    has_user = any(re.match(r"\s*USER\s+(?!root\b|0\b)", l, re.I) for l in lines)
    for i, l in enumerate(lines, 1):
        m = re.match(r"\s*FROM\s+(\S+)", l, re.I)
        if m:
            img = m.group(1)
            if img.lower() != "scratch" and "@sha256" not in img and (":" not in img.split("/")[-1] or img.endswith(":latest")):
                out.append(_f("DOCKER-LATEST", rel, i, l, img, [f"Base image '{img}' is not pinned to a version"], lang="dockerfile"))
        m = re.match(r"\s*(ENV|ARG)\s+([\w]+)[ =]+[\"']?([^\"'\s]+)", l, re.I)
        if m and re.search(r"secret|passw|token|key", m.group(2), re.I) and len(m.group(3)) >= 8 and not PLACEHOLDER.match(m.group(3)):
            out.append(_f("DOCKER-SECRET", rel, i, l, m.group(2), [f"{m.group(1)} {m.group(2)} bakes a secret into the image"], lang="dockerfile"))
    if not has_user:
        cmd_line = next((i for i, l in enumerate(lines, 1) if re.match(r"\s*(CMD|ENTRYPOINT)", l, re.I)), len(lines) or 1)
        out.append(_f("DOCKER-ROOT", rel, cmd_line, lines[cmd_line - 1] if lines else "", "USER",
                      ["No USER instruction: the process runs as root inside the container"], lang="dockerfile"))
    return out


def _blocks(lines):
    """Yield (resource_label, start, end) for top-level terraform blocks."""
    depth, start, label = 0, None, None
    for i, l in enumerate(lines, 1):
        if depth == 0:
            m = re.match(r'\s*(resource|module|data)\s+"([^"]+)"\s*(?:"([^"]+)")?', l)
            if m:
                start, label = i, ".".join(x for x in m.groups()[1:] if x)
        depth += l.count("{") - l.count("}")
        if depth == 0 and start:
            yield label, start, i
            start = None


def _terraform(rel, lines):
    out = []
    for label, s, e in _blocks(lines):
        body = lines[s - 1:e]
        # ingress blocks
        j = 0
        while j < len(body):
            if re.match(r"\s*ingress\s*\{", body[j]):
                k, depth = j, 0
                while k < len(body):
                    depth += body[k].count("{") - body[k].count("}")
                    if depth == 0:
                        break
                    k += 1
                blk = "\n".join(body[j:k + 1])
                fp = re.search(r"from_port\s*=\s*(\d+)", blk)
                tp = re.search(r"to_port\s*=\s*(\d+)", blk)
                if "0.0.0.0/0" in blk or "::/0" in blk:
                    lo, hi = int(fp.group(1)) if fp else 0, int(tp.group(1)) if tp else 65535
                    exposed = sorted(p for p in ADMIN_PORTS if lo <= p <= hi)
                    if exposed:
                        line = s + j + next((n for n, l in enumerate(body[j:k + 1]) if "0.0.0.0/0" in l or "::/0" in l), 0)
                        out.append(_f("TF-OPEN-ADMIN", rel, line, lines[line - 1], f"{label}:{lo}-{hi}",
                                      [f"Ingress {lo}-{hi} (admin port(s) {exposed}) open to 0.0.0.0/0 in {label}"], symbol=label, lang="terraform"))
                j = k + 1
                continue
            j += 1
        for n, l in enumerate(body):
            line = s + n
            if re.search(r'acl\s*=\s*"public-read(-write)?"', l):
                out.append(_f("TF-S3-PUBLIC", rel, line, l, label, [f"{label} uses a public ACL"], symbol=label, lang="terraform"))
            if re.search(r"(storage_encrypted|encrypted)\s*=\s*false", l):
                out.append(_f("TF-UNENCRYPTED", rel, line, l, label, [f"{label} disables encryption at rest"], symbol=label, lang="terraform"))
            if re.search(r"publicly_accessible\s*=\s*true", l):
                out.append(_f("TF-PUBLIC-DB", rel, line, l, label, [f"{label} is publicly accessible"], symbol=label, lang="terraform"))
        text = "\n".join(body)
        act = re.search(r'(?i)"?actions?"?\s*[=:]\s*\[?\s*"\*"', text)
        res = re.search(r'(?i)"?resources?"?\s*[=:]\s*\[?\s*"\*"', text)
        if act and res:
            n = next(i for i, l in enumerate(body) if re.search(r'(?i)actions?"?\s*[=:]', l))
            f = _f("TF-WILDCARD-POLICY", rel, s + n, body[n], label,
                   [f"{label} defines a policy statement with action \"*\" on resource \"*\""], symbol=label, lang="terraform")
            providers = set(re.findall(r'source\s*=\s*"([^"]+)"', "\n".join(lines)))
            if label.startswith("local_file") or "local-only" in rel:
                f.extra["local_only"] = (f"Rendered by the {', '.join(sorted(providers)) or 'local'} provider into a local JSON file "
                                         f"({label}); no cloud principal or IAM attachment receives it, so it is not deployable as-is")
            out.append(f)
    return out


def _yaml(rel, lines):
    out = []
    text = "\n".join(lines)
    is_k8s = re.search(r"^\s*apiVersion:", text, re.M) and re.search(r"^\s*kind:", text, re.M)
    is_compose = os.path.basename(rel).startswith(("docker-compose", "compose"))
    for i, l in enumerate(lines, 1):
        if (is_k8s or is_compose) and re.search(r"(privileged:\s*true|hostNetwork:\s*true|hostPID:\s*true|runAsUser:\s*0\b|allowPrivilegeEscalation:\s*true)", l):
            out.append(_f("K8S-PRIVILEGED", rel, i, l, l.strip(), [f"Workload setting '{l.strip()}' grants host/root privileges"], lang="kubernetes" if is_k8s else "compose"))
    return out


def _config_secrets(rel, lines):
    out = []
    for i, l in enumerate(lines, 1):
        if l.lstrip().startswith(("#", ";", "//")):
            continue
        m = SECRET_KEY_RE.match(l)
        if m and not PLACEHOLDER.match(m.group(4)) and not m.group(4).startswith(("$", "{")):
            val = m.group(4)
            masked = val[:3] + "*" * max(3, len(val) - 5) + val[-2:]
            f = _f("CONFIG-SECRET", rel, i, l.split(m.group(4))[0] + masked, m.group(1), [f"'{m.group(1)}' holds a literal secret ({masked})"], lang="config")
            f.extra = {"variable": m.group(1), "masked": masked}
            out.append(f)
    return out


def analyze(root: str, files: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for rel in files:
        if not is_iac(rel):
            continue
        try:
            with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        name = os.path.basename(rel).lower()
        if name.startswith("dockerfile"):
            out += _dockerfile(rel, lines)
        elif rel.endswith(".tf"):
            out += _terraform(rel, lines)
        else:
            if rel.endswith((".yaml", ".yml")):
                out += _yaml(rel, lines)
            if not name.startswith(("openapi", "swagger")):
                out += _config_secrets(rel, lines)
    return out
