"""The audit log is append-only and hash-chained: tampering outside the application is detected."""
import sqlite3

import pytest

from contextguard.store import Store


@pytest.fixture()
def store(tmp_path):
    s = Store(str(tmp_path / "cg.db"))
    for i in range(5):
        s.audit("alice", f"action.{i}", "scan-1", f"fp{i}", summary=f"entry {i}")
    return s


def _raw(store):
    """A second connection with the append-only triggers dropped: what someone editing the file could do."""
    c = sqlite3.connect(store.conn.execute("PRAGMA database_list").fetchone()[2])
    c.execute("DROP TRIGGER audit_append_only_u")
    c.execute("DROP TRIGGER audit_append_only_d")
    return c


def test_chain_links_every_entry(store):
    rows = store.conn.execute("SELECT prev_hash, hash FROM audit_log ORDER BY id").fetchall()
    assert rows[0][0] == "0" * 64
    assert all(rows[i][0] == rows[i - 1][1] for i in range(1, len(rows)))
    v = store.verify_audit_chain()
    assert v["ok"] and v["checked"] == 5 and v["head"] == rows[-1][1]


def test_triggers_still_block_update_and_delete(store):
    with pytest.raises(sqlite3.DatabaseError):
        store.conn.execute("UPDATE audit_log SET actor='mallory' WHERE id=2")
    with pytest.raises(sqlite3.DatabaseError):
        store.conn.execute("DELETE FROM audit_log WHERE id=2")


def test_modified_entry_is_detected(store):
    c = _raw(store)
    c.execute("""UPDATE audit_log SET details_json='{"summary": "nothing to see"}' WHERE id=3""")
    c.commit()
    v = store.verify_audit_chain()
    assert not v["ok"] and v["first_bad_id"] == 3 and "modified" in v["reason"]


def test_removed_entry_is_detected(store):
    c = _raw(store)
    c.execute("DELETE FROM audit_log WHERE id=2")
    c.commit()
    v = store.verify_audit_chain()
    assert not v["ok"] and v["first_bad_id"] == 3 and "link" in v["reason"]


def test_rehashing_one_entry_breaks_the_next_link(store):
    """Recomputing the hash of an edited entry is not enough: the next entry still points at the old hash."""
    from contextguard.store import entry_hash
    c = _raw(store)
    r = c.execute("SELECT ts, actor, scan_id, fingerprint, details_json, prev_hash FROM audit_log WHERE id=3").fetchone()
    h = entry_hash(r[5], r[0], "mallory", "action.2", r[2], r[3], r[4])
    c.execute("UPDATE audit_log SET actor='mallory', hash=? WHERE id=3", (h,))
    c.commit()
    v = store.verify_audit_chain()
    assert not v["ok"] and v["first_bad_id"] == 4


def test_database_from_before_the_chain_is_migrated(tmp_path):
    p = str(tmp_path / "old.db")
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, "
              "action TEXT NOT NULL, scan_id TEXT, fingerprint TEXT, details_json TEXT)")
    c.execute("INSERT INTO audit_log (ts, actor, action) VALUES ('2026-01-01T00:00:00+00:00', 'old', 'scan.full')")
    c.commit()
    c.close()
    s = Store(p)
    s.audit("new", "scan.diff")
    v = s.verify_audit_chain()
    assert v["ok"] and v["legacy_unchained"] == 1 and v["checked"] == 1


def test_service_actions_are_chained_and_exposed(svc):
    from fastapi.testclient import TestClient
    import contextguard.api as api
    svc.scan_full("acme-orders")
    api.set_service(svc)
    client = TestClient(api.app)
    r = client.get("/api/v1/audit/verify")
    assert r.status_code == 200 and r.json()["ok"] and r.json()["checked"] >= 2
