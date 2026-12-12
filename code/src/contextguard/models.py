"""Core data models shared by analyzers, context engine, API and CLI."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITY_WEIGHT = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 1.0}

# Finding status values required by the problem statement.
ST_NEW = "newly introduced"
ST_MODIFIED = "modified"
ST_EXPOSED = "exposed by the change"
ST_PRE_RELEVANT = "pre-existing but relevant"
ST_PRE_UNRELATED = "pre-existing and unrelated"
ST_RESOLVED = "resolved"
ST_NON_ACTIONABLE = "likely non-actionable"
ALL_STATUSES = [ST_NEW, ST_MODIFIED, ST_EXPOSED, ST_PRE_RELEVANT, ST_PRE_UNRELATED, ST_RESOLVED, ST_NON_ACTIONABLE]
CHANGE_RELATED = {ST_NEW, ST_MODIFIED, ST_EXPOSED}


@dataclass
class FlowStep:
    file: str
    line: int
    description: str


@dataclass
class Finding:
    rule_id: str
    title: str
    vuln_type: str
    cwe: str
    owasp: str
    severity: str
    file: str
    line: int
    end_line: int
    symbol: str  # enclosing function / class / resource ("<module>" when top level)
    anchor: str  # stable discriminator inside the symbol (sink name, variable, package)
    snippet: str
    message: str
    language: str
    source: str = "contextguard"  # analyzer that produced it
    confidence: float = 0.5
    exploitability: float = 0.5
    evidence: list[str] = field(default_factory=list)
    flow: list[FlowStep] = field(default_factory=list)
    validation: dict[str, Any] = field(default_factory=dict)
    reachability: dict[str, Any] = field(default_factory=dict)
    corroborated_by: list[str] = field(default_factory=list)
    origin: str = "developer-written"  # or ai-assisted (reported, never used for scoring)
    status: str = ST_PRE_RELEVANT
    status_reason: str = ""
    context_refs: list[str] = field(default_factory=list)
    remediation: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""
    match_key: str = ""
    pattern: dict[str, Any] = field(default_factory=dict)
    priority: float = 0.0
    memory: list[dict[str, Any]] = field(default_factory=list)
    disposition: str = ""  # true_positive | false_positive | needs_context | non_actionable

    def finalize(self) -> "Finding":
        norm = re.sub(r"\s+", " ", self.snippet).strip()
        self.match_key = f"{self.rule_id}|{self.file}|{self.symbol}|{self.anchor}"
        self.fingerprint = hashlib.sha1(f"{self.match_key}|{norm}".encode()).hexdigest()[:16]
        return self

    @property
    def confidence_label(self) -> str:
        return "high" if self.confidence >= 0.75 else "medium" if self.confidence >= 0.45 else "low"

    @property
    def exploitability_label(self) -> str:
        e = self.exploitability
        return "high" if e >= 0.8 else "medium" if e >= 0.5 else "low" if e >= 0.2 else "none"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["confidence"] = round(self.confidence, 2)
        d["exploitability"] = round(self.exploitability, 2)
        d["confidence_label"] = self.confidence_label
        d["exploitability_label"] = self.exploitability_label
        d["location"] = f"{self.file}:{self.line}"
        return d


@dataclass
class ContextItem:
    kind: str
    file: str
    start: int
    end: int
    symbol: str
    reason: str
    trigger: str = ""
    depth: int = 0
    preview: str = ""

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.file}:{self.start}-{self.end}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["id"] = self.key
        return d
