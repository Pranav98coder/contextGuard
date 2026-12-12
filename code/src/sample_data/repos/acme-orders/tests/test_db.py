import pytest

import db
from config import Config

TEST_DB_PASSWORD = "test-password-123"


@pytest.fixture()
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(Config, "DB_PATH", str(tmp_path / "test.db"))
    c = db.get_connection()
    db.init_schema(c)
    c.executemany(
        "INSERT INTO orders (customer, item, total) VALUES (?, ?, ?)",
        [("alice", "widget", 10.0), ("bob", "gadget", 25.5), ("carol", "widget pro", 99.0)],
    )
    c.execute("INSERT INTO users (email, role) VALUES (?, ?)", ("admin@acme.test", "admin"))
    c.commit()
    return c


def test_search_orders_matches_items(conn):
    rows = db.search_orders("widget")
    assert {r["customer"] for r in rows} == {"alice", "carol"}


def test_get_order(conn):
    assert db.get_order("2")["customer"] == "bob"


def test_list_users(conn):
    assert db.list_users()[0]["role"] == "admin"
