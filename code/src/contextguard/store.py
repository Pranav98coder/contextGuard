"""SQLite persistence for scans and the audit trail (traceability)."""
from __future__ import annotations

import datetime as dt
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
    scan_id TEXT, fingerprint TEXT, details_json TEXT
);
CREATE TRIGGER IF NOT EXISTS audit_append_only_u BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_append_only_d BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str):
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def save_scan(self, result: dict) -> None:
        with self._lock:
            self.conn.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?)",
                              (result["id"], result["mode"], result["repo"], result.get("label"), result["created_at"],
                               int(result["gate"]["passed"]), json.dumps(result, default=str)))
            self.conn.commit()

    def get_scan(self, scan_id: str) -> dict | None:
        r = self.conn.execute("SELECT result_json FROM scans WHERE id=?", (scan_id,)).fetchone()
        return json.loads(r[0]) if r else None

    def list_scans(self, limit: int = 50) -> list[dict]:
        rows = self.conn.execute("SELECT id, mode, repo, label, created_at, gate_passed, result_json FROM scans ORDER BY created_at DESC LIMIT ?", (limit,))
        out = []
        for r in rows:
            res = json.loads(r["result_json"])
            out.append({"id": r["id"], "mode": r["mode"], "repo": r["repo"], "label": r["label"], "created_at": r["created_at"],
                        "gate_passed": bool(r["gate_passed"]), "summary": res.get("summary", {})})
        return out

    def audit(self, actor: str, action: str, scan_id: str | None = None, fingerprint: str | None = None, **details) -> None:
        with self._lock:
            self.conn.execute("INSERT INTO audit_log (ts, actor, action, scan_id, fingerprint, details_json) VALUES (?,?,?,?,?,?)",
                              (now(), actor, action, scan_id, fingerprint, json.dumps(details, default=str)))
            self.conn.commit()

    def audit_log(self, limit: int = 200, fingerprint: str | None = None) -> list[dict]:
        q = "SELECT * FROM audit_log" + (" WHERE fingerprint=?" if fingerprint else "") + " ORDER BY id DESC LIMIT ?"
        args = (fingerprint, limit) if fingerprint else (limit,)
        return [{**dict(r), "details": json.loads(r["details_json"] or "{}")} for r in self.conn.execute(q, args)]
