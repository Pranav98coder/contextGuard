import sqlite3

from config import Config


def get_connection():
    conn = sqlite3.connect(Config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_schema(conn):
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, customer TEXT, item TEXT, total REAL);
        CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT, role TEXT, password_hash TEXT);
        CREATE TABLE IF NOT EXISTS invoices (id INTEGER PRIMARY KEY, order_id INTEGER, amount REAL);
        """
    )


def get_order(order_id):
    conn = get_connection()
    cur = conn.cursor()
    # order_id is cast to int before it reaches the query
    cur.execute(f"SELECT id, customer, item, total FROM orders WHERE id = {int(order_id)}")
    row = cur.fetchone()
    return dict(row) if row else None


def search_orders(term):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(f"SELECT id, customer, item, total FROM orders WHERE item LIKE '%{term}%'")
    return [dict(r) for r in cur.fetchall()]


def list_users():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, email, role FROM users")
    return [dict(r) for r in cur.fetchall()]
