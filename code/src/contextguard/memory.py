"""Human-Governed Contextual Decision Memory (reusable module).

* Stores reviewed findings, engineer dispositions, comments, structured evidence, scope and validity.
* Append-only: SQLite triggers reject UPDATE/DELETE, so every original and subsequent decision is preserved.
  Re-decisions create a new row that points at the previous one (supersedes_id / related_prior_id).
* When a similar pattern appears, the finding is STILL raised; prior decisions are attached as context with
  an applicability verdict: applicable | not_approved | expired | out_of_scope | conflicting. Nothing is
  auto-resolved: resolution requires an explicit engineer confirmation, and not-approved/expired/conflicting/
  out-of-scope matches are routed to the human-review queue.
* Historical records (e.g. participant_reference/historical_findings.csv) are imported as *precedents*: they
  keep the source id (HIST-003), their system alias as scope and their verification status. A record that
  is still `pending_engineer_confirmation` is `not_approved` and can never be applied without review.
* Maker != checker: a decision that would change the gate (e.g. false_positive, accepted_risk) only counts once a
  second, different person has approved it. Approvals are their own append-only table; the person who recorded a
  decision can never approve it, and a later rejection withdraws an earlier approval.
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import json
import re
import sqlite3
import threading
from typing import Any

DISPOSITIONS = ("true_positive", "false_positive", "needs_context", "non_actionable", "accepted_risk", "mitigated", "fixed",
                "needs_more_info")
APPROVAL_STATES = ("approved", "pending")
APPLICABILITY_STATES = ("applicable", "not_approved", "expired", "out_of_scope", "conflicting")
SIMILARITY_THRESHOLD = 0.7
HISTORICAL_THRESHOLD = 0.8  # same weakness class + at least half of the precedent's characteristic signals

SCHEMA = """
CREATE TABLE IF NOT EXISTS decisions (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_fingerprint TEXT NOT NULL,
    match_key           TEXT,
    rule_id             TEXT NOT NULL,
    repo                TEXT,
    file                TEXT,
    symbol              TEXT,
    line                INTEGER,
    snippet             TEXT,
    pattern_json        TEXT NOT NULL,
    disposition         TEXT NOT NULL CHECK (disposition IN ('true_positive','false_positive','needs_context','non_actionable',
                                                             'accepted_risk','mitigated','fixed','needs_more_info')),
    approval_status     TEXT NOT NULL DEFAULT 'approved' CHECK (approval_status IN ('approved','pending')),
    external_id         TEXT,
    source              TEXT NOT NULL DEFAULT 'engineer',
    comment             TEXT,
    evidence_json       TEXT NOT NULL DEFAULT '{}',
    scope_json          TEXT NOT NULL DEFAULT '{}',
    reviewer            TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    valid_until         TEXT,
    action              TEXT NOT NULL DEFAULT 'recorded' CHECK (action IN ('recorded','confirmed_prior','rejected_prior','reclassified','seeded')),
    supersedes_id       INTEGER REFERENCES decisions(id),
    related_prior_id    INTEGER REFERENCES decisions(id),
    source_scan_id      TEXT
);
CREATE INDEX IF NOT EXISTS idx_decisions_rule ON decisions(rule_id);
CREATE INDEX IF NOT EXISTS idx_decisions_fp ON decisions(finding_fingerprint);
CREATE UNIQUE INDEX IF NOT EXISTS idx_decisions_external ON decisions(external_id) WHERE external_id IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS decisions_append_only_u BEFORE UPDATE ON decisions
BEGIN SELECT RAISE(ABORT, 'decision memory is append-only'); END;
CREATE TRIGGER IF NOT EXISTS decisions_append_only_d BEFORE DELETE ON decisions
BEGIN SELECT RAISE(ABORT, 'decision memory is append-only'); END;
CREATE TABLE IF NOT EXISTS approvals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id INTEGER NOT NULL REFERENCES decisions(id),
    approver    TEXT NOT NULL,
    verdict     TEXT NOT NULL CHECK (verdict IN ('approved','rejected')),
    comment     TEXT,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_decision ON approvals(decision_id);
CREATE TRIGGER IF NOT EXISTS approvals_append_only_u BEFORE UPDATE ON approvals
BEGIN SELECT RAISE(ABORT, 'approvals are append-only'); END;
CREATE TRIGGER IF NOT EXISTS approvals_append_only_d BEFORE DELETE ON approvals
BEGIN SELECT RAISE(ABORT, 'approvals are append-only'); END;
"""


def same_person(a: str | None, b: str | None) -> bool:
    norm = lambda s: re.sub(r"\s+", " ", (s or "")).strip().casefold()
    return bool(norm(a)) and norm(a) == norm(b)


def _jaccard(a, b) -> float:
    a, b = set(a or []), set(b or [])
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def similarity(p1: dict, p2: dict) -> float:
    """Structural similarity of two finding patterns (0..1); different rules never match."""
    if p1.get("rule_id") != p2.get("rule_id"):
        return 0.0
    sink = lambda p: re.split(r"[.:]", str(p.get("sink", "")))[-1]
    return round(0.25 * (sink(p1) == sink(p2)) + 0.2 * (p1.get("construction", "") == p2.get("construction", ""))
                 + 0.3 * _jaccard(p1.get("sanitizers"), p2.get("sanitizers")) + 0.25 * _jaccard(p1.get("shape"), p2.get("shape")), 3)


class DecisionMemory:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    # ------------------------------------------------------------- writes
    def record(self, finding: dict, disposition: str, reviewer: str, comment: str = "", evidence: dict | None = None,
               scope: dict | None = None, valid_until: str | None = None, action: str = "recorded",
               supersedes_id: int | None = None, related_prior_id: int | None = None, repo: str | None = None,
               scan_id: str | None = None, created_at: str | None = None, approval_status: str = "approved",
               external_id: str | None = None, source: str = "engineer") -> dict:
        if approval_status not in APPROVAL_STATES:
            raise ValueError(f"approval_status must be one of {APPROVAL_STATES}")
        if disposition not in DISPOSITIONS:
            raise ValueError(f"disposition must be one of {DISPOSITIONS}")
        if not reviewer:
            raise ValueError("reviewer is required (human-governed memory)")
        if valid_until:
            dt.date.fromisoformat(valid_until)
        scope = scope or {"repos": [repo] if repo else [], "paths": [finding.get("file", "*")]}
        with self._lock:
            cur = self.conn.execute(
                """INSERT INTO decisions (finding_fingerprint, match_key, rule_id, repo, file, symbol, line, snippet, pattern_json,
                   disposition, comment, evidence_json, scope_json, reviewer, created_at, valid_until, action, supersedes_id,
                   related_prior_id, source_scan_id, approval_status, external_id, source)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (finding.get("fingerprint", ""), finding.get("match_key"), finding["rule_id"], repo, finding.get("file"),
                 finding.get("symbol"), finding.get("line"), finding.get("snippet"), json.dumps(finding.get("pattern", {})),
                 disposition, comment, json.dumps(evidence or {}), json.dumps(scope), reviewer,
                 created_at or dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), valid_until, action, supersedes_id,
                 related_prior_id, scan_id, approval_status, external_id, source))
            self.conn.commit()
            return self.get(cur.lastrowid)

    def approve(self, decision_id: int, approver: str, verdict: str = "approved", comment: str = "",
                created_at: str | None = None) -> dict:
        """Second-person approval (or rejection) of a decision. Never by the person who recorded it."""
        d = self.get(decision_id)
        if not d:
            raise LookupError(f"decision {decision_id} not found")
        if verdict not in ("approved", "rejected"):
            raise ValueError("verdict must be 'approved' or 'rejected'")
        if not (approver or "").strip():
            raise ValueError("approver is required")
        if same_person(approver, d["reviewer"]):
            raise ValueError(f"maker != checker: decision #{decision_id} was recorded by {d['reviewer']}; "
                             "a different person must approve it")
        if d["approval_status"] == "pending":
            raise ValueError(f"{d.get('external_id') or '#' + str(decision_id)} is a historical record pending confirmation; "
                             "adopt it for this repository (a new decision) and approve that instead")
        if any(x["supersedes_id"] == decision_id for x in self.all()):
            raise ValueError(f"decision #{decision_id} has been superseded; approve the current decision")
        with self._lock:
            self.conn.execute("INSERT INTO approvals (decision_id, approver, verdict, comment, created_at) VALUES (?,?,?,?,?)",
                              (decision_id, approver.strip(), verdict, comment,
                               created_at or dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")))
            self.conn.commit()
        return self.get(decision_id)

    # -------------------------------------------------------------- reads
    def _approvals(self) -> dict[int, list[dict]]:
        out: dict[int, list[dict]] = {}
        for r in self.conn.execute("SELECT * FROM approvals ORDER BY id"):
            out.setdefault(r["decision_id"], []).append(dict(r))
        return out

    @staticmethod
    def _second_approval(d: dict, approvals: list[dict]) -> dict:
        valid = [a for a in approvals if not same_person(a["approver"], d["reviewer"])]
        if not valid:
            return {"state": "awaiting", "by": None, "at": None}
        last = valid[-1]  # the latest verdict counts: a rejection withdraws an earlier approval
        return {"state": last["verdict"], "by": last["approver"], "at": last["created_at"]}

    def _row(self, r: sqlite3.Row, approvals: dict[int, list[dict]] | None = None) -> dict:
        d = dict(r)
        for k in ("pattern_json", "evidence_json", "scope_json"):
            d[k.replace("_json", "")] = json.loads(d.pop(k) or "{}")
        aps = (approvals if approvals is not None else self._approvals()).get(d["id"], [])
        d["approvals"] = aps
        d["second_approval"] = self._second_approval(d, aps)
        return d

    def get(self, decision_id: int) -> dict | None:
        r = self.conn.execute("SELECT * FROM decisions WHERE id=?", (decision_id,)).fetchone()
        return self._row(r) if r else None

    def all(self) -> list[dict]:
        aps = self._approvals()
        rows = [self._row(r, aps) for r in self.conn.execute("SELECT * FROM decisions ORDER BY id")]
        superseded = {r["supersedes_id"] for r in rows if r["supersedes_id"]}
        for r in rows:
            r["superseded"] = r["id"] in superseded
        return rows

    def active(self) -> list[dict]:
        return [d for d in self.all() if not d["superseded"]]

    def history(self, decision_id: int) -> list[dict]:
        """Full lineage of a decision: ancestors (supersedes/related) and descendants."""
        rows = {d["id"]: d for d in self.all()}
        chain, seen = [], set()

        def walk(i):
            if i in seen or i not in rows:
                return
            seen.add(i)
            d = rows[i]
            for p in (d["supersedes_id"], d["related_prior_id"]):
                if p:
                    walk(p)
            chain.append(d)
            for c in rows.values():
                if c["supersedes_id"] == i or c["related_prior_id"] == i:
                    walk(c["id"])

        walk(decision_id)
        return sorted(chain, key=lambda d: d["id"])

    def by_external_id(self, external_id: str) -> dict | None:
        r = self.conn.execute("SELECT * FROM decisions WHERE external_id=?", (external_id,)).fetchone()
        return self._row(r) if r else None

    def for_fingerprint(self, fingerprint: str) -> list[dict]:
        return [d for d in self.active() if d["finding_fingerprint"] == fingerprint]

    # ------------------------------------------------------ applicability
    @staticmethod
    def in_path_scope(finding: dict, decision: dict) -> bool:
        paths = (decision.get("scope") or {}).get("paths")
        return not paths or any(fnmatch.fnmatch(finding["file"], g) for g in paths)

    @staticmethod
    def evaluate(finding: dict, decision: dict, repo: str | None, today: dt.date | None = None) -> dict:
        """Applicability of a prior decision.

        Precedence: not_approved > out_of_scope > expired > conflicting > applicable.
        """
        today = today or dt.date.today()
        reasons, flags = [], set()
        scope = decision.get("scope") or {}
        if decision.get("approval_status") == "pending":
            flags.add("not_approved")
            reasons.append(f"Prior decision {decision.get('external_id') or '#' + str(decision['id'])} is still pending engineer "
                           "confirmation; it cannot be applied")
        if scope.get("systems") and repo and repo not in scope["systems"]:
            flags.add("out_of_scope")
            reasons.append(f"Precedent recorded for system {', '.join(scope['systems'])}; this finding is in '{repo}'")
        if scope.get("repos") and repo and repo not in scope["repos"]:
            flags.add("out_of_scope")
            reasons.append(f"Decision scoped to repo(s) {scope['repos']}, finding is in '{repo}'")
        if not DecisionMemory.in_path_scope(finding, decision):
            flags.add("out_of_scope")
            reasons.append(f"Decision scoped to path(s) {scope['paths']}, finding is in {finding['file']}")
        if decision.get("valid_until") and dt.date.fromisoformat(decision["valid_until"]) < today:
            flags.add("expired")
            reasons.append(f"Review validity ended on {decision['valid_until']}")
        if "out_of_scope" in flags:
            reasons.append("Recorded evidence was not evaluated: it describes a different scope")
        else:
            for claim in (decision.get("evidence") or {}).get("claims", []):
                ok, why = _check_claim(claim, finding)
                if not ok:
                    flags.add("conflicting")
                reasons.append(("Evidence still holds: " if ok else "Evidence no longer holds: ") + why)
            if decision["disposition"] == "fixed":
                flags.add("conflicting")
                reasons.append("Previously marked fixed but detected again (possible regression)")
        state = next((s for s in ("not_approved", "out_of_scope", "expired", "conflicting") if s in flags), "applicable")
        if state == "applicable":
            reasons.insert(0, "Scope, validity and recorded evidence all match the current finding")
        return {"state": state, "flags": sorted(flags), "reasons": reasons}

    def surface(self, finding: dict, repo: str | None = None, today: dt.date | None = None) -> list[dict]:
        """Prior decisions relevant to a finding. Never changes the finding's status."""
        out = []
        for d in self.active():
            if d["rule_id"] != finding["rule_id"]:
                continue
            matched: list[str] = []
            if d["finding_fingerprint"] and d["finding_fingerprint"] == finding.get("fingerprint"):
                sim, match = 1.0, "exact"
            elif d.get("match_key") and d["match_key"] == finding.get("match_key"):
                sim, match = 0.95, "same-location"
            elif (d.get("pattern") or {}).get("kind") == "historical":
                sim, matched = historical_similarity(d["pattern"], finding)
                match = "historical-precedent"
                if sim < HISTORICAL_THRESHOLD:
                    continue
            else:
                sim, match = similarity(d.get("pattern") or {}, finding.get("pattern") or {}), "similar-pattern"
                # a similar pattern outside the decision's path scope is only surfaced when it is near-identical
                if sim < SIMILARITY_THRESHOLD or (sim < 0.9 and not self.in_path_scope(finding, d)):
                    continue
            ev = self.evaluate(finding, d, repo, today)
            if match == "historical-precedent":
                ev["reasons"].insert(0, "Same weakness class" + (f"; shared characteristics: {', '.join(matched)}" if matched else ""))
            route = "awaiting_confirmation" if ev["state"] == "applicable" else "human_review"
            out.append({"decision": d, "similarity": sim, "match_type": match, "applicability": ev["state"],
                        "reasons": ev["reasons"], "requires_confirmation": True, "queue": route,
                        "suggested_action": _suggest(d, ev["state"])})
        rank = {"exact": 0, "same-location": 1, "similar-pattern": 2, "historical-precedent": 3}
        return sorted(out, key=lambda m: (rank.get(m["match_type"], 9), -m["similarity"]))


def _signal(sig: dict, f: dict) -> bool:
    t, v = sig.get("type"), sig.get("value")
    val = f.get("validation") or {}
    if t == "sanitizer":
        return v in val.get("sanitizers", [])
    if t == "no_sanitizer":
        return not val.get("sanitizers")
    if t == "construction":
        return (f.get("pattern") or {}).get("construction") in (v if isinstance(v, list) else [v])
    if t == "symbol_contains":
        return v.lower() in (f.get("symbol") or "").lower()
    if t == "snippet_contains":
        return any(x in (f.get("snippet") or "") for x in (v if isinstance(v, list) else [v]))
    if t == "evidence_contains":
        return any(v.lower() in e.lower() for e in f.get("evidence") or [])
    if t == "reachability_level":
        return (f.get("reachability") or {}).get("level") in (v if isinstance(v, list) else [v])
    return False


def historical_similarity(pattern: dict, finding: dict) -> tuple[float, list[str]]:
    """Similarity between an imported historical record and a finding.

    0.6 for the same weakness class (rule / CWE), plus up to 0.4 for the fraction of the record's
    characteristic signals (taken from its evidence summary) that the finding also shows.
    """
    if pattern.get("rule_id") != finding.get("rule_id"):
        return 0.0, []
    sigs = pattern.get("signals") or []
    hit = [s.get("label", s.get("type")) for s in sigs if _signal(s, finding)]
    frac = len(hit) / len(sigs) if sigs else 1.0
    return round(0.6 + 0.4 * frac, 3), hit


def _check_claim(claim: dict, f: dict) -> tuple[bool, str]:
    t, v = claim.get("type"), claim.get("value")
    if t == "sanitizer":
        have = (f.get("validation") or {}).get("sanitizers", [])
        return v in have, f"sanitiser {v}() {'still applied' if v in have else 'not found on the input path (now: ' + str(have) + ')'}"
    if t == "not_reachable_from_user_input":
        lvl = (f.get("reachability") or {}).get("level")
        return lvl != "user-input", f"reachability is '{lvl}'" + (f" ({f['reachability'].get('summary')})" if lvl == "user-input" else "")
    if t == "reachability_level":
        lvl = (f.get("reachability") or {}).get("level")
        return lvl in (v if isinstance(v, list) else [v]), f"reachability '{lvl}' (recorded: {v})"
    if t == "path_glob":
        return fnmatch.fnmatch(f["file"], v), f"file {f['file']} {'matches' if fnmatch.fnmatch(f['file'], v) else 'does not match'} {v}"
    if t == "max_severity":
        order = ["info", "low", "medium", "high", "critical"]
        ok = order.index(f["severity"]) <= order.index(v)
        return ok, f"severity {f['severity']} vs recorded maximum {v}"
    return True, f"unchecked claim {t}"


def _suggest(d: dict, state: str) -> str:
    if state == "applicable":
        return f"Prior decision '{d['disposition']}' appears applicable - confirm or reject it (engineer confirmation required)"
    if state == "expired":
        return "Prior decision expired - re-review the finding and record a new decision"
    if state == "not_approved":
        return "Prior decision was never approved (pending engineer confirmation) - review independently and confirm"
    if state == "out_of_scope":
        if (d.get("pattern") or {}).get("kind") == "historical":
            return f"Precedent from another system ({d.get('external_id')}) - review here and adopt or reject it for this repo"
        return "Prior decision was made for a different scope - review independently"
    return "Prior decision conflicts with current evidence - human review required"


def suggested_claims(finding: dict) -> list[dict]:
    """Evidence claims an engineer can attach so future matches can be machine-checked."""
    claims = []
    for s in (finding.get("validation") or {}).get("sanitizers", []):
        claims.append({"type": "sanitizer", "value": s})
    lvl = (finding.get("reachability") or {}).get("level")
    if lvl and lvl != "user-input" and finding["rule_id"].startswith("PY-"):
        claims.append({"type": "not_reachable_from_user_input"})
    if "/test" in f"/{finding['file']}":
        claims.append({"type": "path_glob", "value": finding["file"].split("/")[0] + "/*"})
    return claims
