"""SQLite persistence for scans and the audit trail (traceability).

The audit log is append-only (triggers forbid UPDATE and DELETE) and hash-chained: every entry stores the hash of
the previous entry and a SHA-256 over its own content plus that previous hash. verify_audit_chain() recomputes the
chain, so an entry edited, removed or re-ordered outside the application (e.g. by editing the database file with
the triggers dropped) is detected. The latest hash (the chain head) can be recorded elsewhere, e.g. in a CI log or
a deployment receipt, to also detect truncation of the newest entries.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY, mode TEXT NOT NULL, repo TEXT NOT NULL, label TEXT, created_at TEXT NOT NULL,
    gate_passed INTEGER, result_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    scan_id TEXT, fingerprint TEXT, details_json TEXT, prev_hash TEXT, hash TEXT
);
CREATE TRIGGER IF NOT EXISTS audit_append_only_u BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_append_only_d BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


GENESIS = "0" * 64


def entry_hash(prev_hash: str, ts: str, actor: str, action: str, scan_id, fingerprint, details_json) -> str:
    body = json.dumps([prev_hash, ts, actor, action, scan_id, fingerprint, details_json], separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str):
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(audit_log)")}
        for col in ("prev_hash", "hash"):  # databases created before the hash chain: entries stay, unchained
            if col not in cols:
                self.conn.execute(f"ALTER TABLE audit_log ADD COLUMN {col} TEXT")
        self.conn.commit()

    def save_scan(self, result: dict) -> None:
        with self._lock:
            self.conn.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?)",
                              (result["id"], result["mode"], result["repo"], result.get("label"), result["created_at"],
                               int(result["gate"]["passed"]), json.dumps(result, default=str)))
            self.conn.commit()

    def get_scan(self, scan_id: str) -> dict | None:
        r = self.conn.execute("SELECT result_json FROM scans WHERE id=?", (scan_id,)).fetchone()
        return json.loads(r[0]) if r else None

    def list_scans(self, limit: int = 50, mode: str | None = None) -> list[dict]:
        if mode:
            rows = self.conn.execute("SELECT id, mode, repo, label, created_at, gate_passed, result_json FROM scans WHERE mode=? "
                                     "ORDER BY created_at DESC LIMIT ?", (mode, limit))
        else:
            rows = self.conn.execute("SELECT id, mode, repo, label, created_at, gate_passed, result_json FROM scans "
                                     "ORDER BY created_at DESC LIMIT ?", (limit,))
        out = []
        for r in rows:
            res = json.loads(r["result_json"])
            out.append({"id": r["id"], "mode": r["mode"], "repo": r["repo"], "label": r["label"], "created_at": r["created_at"],
                        "gate_passed": bool(r["gate_passed"]), "summary": res.get("summary", {})})
        return out

    def audit(self, actor: str, action: str, scan_id: str | None = None, fingerprint: str | None = None, **details) -> str:
        details_json = json.dumps(details, default=str)
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")  # serialise writers (also across processes) while extending the chain
            try:
                last = self.conn.execute("SELECT hash FROM audit_log WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
                prev = last["hash"] if last else GENESIS
                ts = now()
                h = entry_hash(prev, ts, actor, action, scan_id, fingerprint, details_json)
                self.conn.execute("INSERT INTO audit_log (ts, actor, action, scan_id, fingerprint, details_json, prev_hash, hash) "
                                  "VALUES (?,?,?,?,?,?,?,?)", (ts, actor, action, scan_id, fingerprint, details_json, prev, h))
                self.conn.commit()
            except BaseException:
                self.conn.rollback()
                raise
        return h

    def verify_audit_chain(self) -> dict:
        """Recompute every hash. ok=False names the first entry whose content or link does not match."""
        rows = self.conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
        prev, checked, legacy = GENESIS, 0, 0
        for r in rows:
            if r["hash"] is None:
                if checked:
                    return {"ok": False, "entries": len(rows), "checked": checked, "legacy_unchained": legacy,
                            "first_bad_id": r["id"], "reason": "unchained entry after the chain started", "head": prev}
                legacy += 1
                continue
            if r["prev_hash"] != prev:
                return {"ok": False, "entries": len(rows), "checked": checked, "legacy_unchained": legacy, "first_bad_id": r["id"],
                        "reason": "link to the previous entry is broken (an entry was removed, inserted or re-ordered)", "head": prev}
            h = entry_hash(prev, r["ts"], r["actor"], r["action"], r["scan_id"], r["fingerprint"], r["details_json"])
            if h != r["hash"]:
                return {"ok": False, "entries": len(rows), "checked": checked, "legacy_unchained": legacy, "first_bad_id": r["id"],
                        "reason": "entry content does not match its hash (the entry was modified)", "head": prev}
            prev, checked = h, checked + 1
        return {"ok": True, "entries": len(rows), "checked": checked, "legacy_unchained": legacy, "first_bad_id": None,
                "reason": "", "head": prev}

    def audit_log(self, limit: int = 200, fingerprint: str | None = None) -> list[dict]:
        q = "SELECT * FROM audit_log" + (" WHERE fingerprint=?" if fingerprint else "") + " ORDER BY id DESC LIMIT ?"
        args = (fingerprint, limit) if fingerprint else (limit,)
        return [{**dict(r), "details": json.loads(r["details_json"] or "{}")} for r in self.conn.execute(q, args)]
