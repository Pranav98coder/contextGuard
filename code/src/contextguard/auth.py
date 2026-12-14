"""Accounts, sessions and roles for the dashboard and REST API.

Who can do what (each role includes the ones above it):

    viewer     read scans, findings, decisions, reports and the audit log
    developer  run scans and the pipeline, propose / verify / apply fixes, record decisions
    approver   approve or reject someone else's decision (maker != checker)
    admin      add repositories (zip or Git URL), manage users and API tokens

With login on (CG_AUTH=on, the default) every identity the app records - the reviewer of a decision, the approver,
the actor in the audit log - is the signed-in user, never a typed-in name. Automation (the CI security gate) uses an
API token instead of a password: an admin creates it for an account, it is shown once, only its SHA-256 hash is stored,
it expires, can be revoked, and it can act at most as a developer - a token can never approve or administer. CG_AUTH=off is a local single-user mode
for a laptop: no login, names are typed in, and the dashboard says so.

Passwords are stored as PBKDF2-HMAC-SHA256 hashes with a random salt. Sessions are random tokens of which only a
SHA-256 hash is stored; they expire (CG_SESSION_HOURS, default 8) and end on logout, on a password change and when a
user is disabled. Repeated wrong passwords lock the account for a while.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading

ROLES = ("viewer", "developer", "approver", "admin")
RANK = {r: i for i, r in enumerate(ROLES)}
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
MIN_PASSWORD = 10
PBKDF2_ROUNDS = 310_000
TOKEN_PREFIX = "cgt_"
TOKEN_ROLES = ("viewer", "developer")   # automation reads and reports; it never approves or administers
TOKEN_MAX_DAYS = 365
MAX_FAILURES = 5
LOCK_MINUTES = 15

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    display_name  TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('viewer','developer','approver','admin')),
    password_hash TEXT NOT NULL,
    disabled      INTEGER NOT NULL DEFAULT 0,
    failed        INTEGER NOT NULL DEFAULT 0,
    locked_until  TEXT,
    created_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL REFERENCES users(username),
    name         TEXT NOT NULL,
    role         TEXT NOT NULL CHECK (role IN ('viewer','developer')),
    token_hash   TEXT NOT NULL UNIQUE,
    prefix       TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at   TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username   TEXT NOT NULL REFERENCES users(username),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
"""


def enabled() -> bool:
    """Login is on unless CG_AUTH is explicitly off (read on every call, so tests and the CLI can switch it)."""
    return (os.environ.get("CG_AUTH") or "on").strip().lower() not in ("off", "0", "false", "no")


def session_hours() -> float:
    return float(os.environ.get("CG_SESSION_HOURS") or "8")


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(t: dt.datetime) -> str:
    return t.isoformat(timespec="seconds")


def hash_password(password: str, salt: bytes | None = None, rounds: int = PBKDF2_ROUNDS) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return f"pbkdf2_sha256${rounds}${salt.hex()}${digest.hex()}"


def check_password(password: str, stored: str) -> bool:
    try:
        algo, rounds, salt, digest = stored.split("$")
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(rounds))
    return hmac.compare_digest(calc.hex(), digest)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def allows(role: str | None, needed: str) -> bool:
    return role in RANK and RANK[role] >= RANK[needed]


class AuthError(Exception):
    """Wrong credentials, locked or disabled account (the message never says which part was wrong)."""


class Accounts:
    def __init__(self, db_path: str):
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        # a dummy hash so a login for an unknown user costs the same time as a real one
        self._dummy = hash_password(secrets.token_hex(8))

    # ------------------------------------------------------------- users
    @staticmethod
    def _public(r: sqlite3.Row | None) -> dict | None:
        if r is None:
            return None
        return {"username": r["username"], "display_name": r["display_name"], "role": r["role"],
                "disabled": bool(r["disabled"]), "created_at": r["created_at"],
                "locked": bool(r["locked_until"] and r["locked_until"] > _iso(_now()))}

    def count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def get(self, username: str) -> dict | None:
        return self._public(self.conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone())

    def list(self) -> list[dict]:
        return [self._public(r) for r in self.conn.execute("SELECT * FROM users ORDER BY username")]

    @staticmethod
    def validate_password(password: str) -> None:
        if not isinstance(password, str) or len(password) < MIN_PASSWORD:
            raise ValueError(f"password must be at least {MIN_PASSWORD} characters")
        if len(password) > 256:
            raise ValueError("password is too long")

    def create(self, username: str, password: str, role: str, display_name: str | None = None) -> dict:
        username = (username or "").strip().lower()
        if not USERNAME_RE.match(username):
            raise ValueError("username: 2-32 characters, lowercase letters, digits, '.', '_' or '-'")
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        self.validate_password(password)
        with self._lock:
            if self.conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                raise ValueError(f"user '{username}' already exists")
            self.conn.execute("INSERT INTO users (username, display_name, role, password_hash, created_at) VALUES (?,?,?,?,?)",
                              (username, (display_name or username).strip()[:80] or username, role,
                               hash_password(password), _iso(_now())))
            self.conn.commit()
        return self.get(username)

    def _require(self, username: str) -> None:
        if not self.get(username):
            raise LookupError(f"user '{username}' not found")

    def _active_admins(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0").fetchone()[0]

    def set_role(self, username: str, role: str) -> dict:
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        self._require(username)
        with self._lock:
            u = self.get(username)
            if u["role"] == "admin" and role != "admin" and not u["disabled"] and self._active_admins() <= 1:
                raise ValueError("the last active admin cannot lose the admin role")
            self.conn.execute("UPDATE users SET role=? WHERE username=?", (role, username))
            self.conn.commit()
        return self.get(username)

    def set_disabled(self, username: str, disabled: bool) -> dict:
        self._require(username)
        with self._lock:
            u = self.get(username)
            if disabled and u["role"] == "admin" and not u["disabled"] and self._active_admins() <= 1:
                raise ValueError("the last active admin cannot be disabled")
            self.conn.execute("UPDATE users SET disabled=?, failed=0, locked_until=NULL WHERE username=?",
                              (1 if disabled else 0, username))
            if disabled:
                self.conn.execute("DELETE FROM sessions WHERE username=?", (username,))
            self.conn.commit()
        return self.get(username)

    def set_password(self, username: str, password: str) -> dict:
        self._require(username)
        self.validate_password(password)
        with self._lock:
            self.conn.execute("UPDATE users SET password_hash=?, failed=0, locked_until=NULL WHERE username=?",
                              (hash_password(password), username))
            self.conn.execute("DELETE FROM sessions WHERE username=?", (username,))  # sign out everywhere
            self.conn.commit()
        return self.get(username)

    # ---------------------------------------------------------- sessions
    def login(self, username: str, password: str) -> tuple[str, dict]:
        """Return (session token, user). Raises AuthError with one generic message for every failure."""
        username = (username or "").strip().lower()
        now = _now()
        with self._lock:
            r = self.conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            ok = check_password(password or "", r["password_hash"] if r else self._dummy)
            if r is None or r["disabled"]:
                raise AuthError("invalid username or password")
            if r["locked_until"] and r["locked_until"] > _iso(now):
                raise AuthError("too many failed attempts; try again later")
            if not ok:
                failed = r["failed"] + 1
                locked = _iso(now + dt.timedelta(minutes=LOCK_MINUTES)) if failed >= MAX_FAILURES else None
                self.conn.execute("UPDATE users SET failed=?, locked_until=? WHERE username=?",
                                  (0 if locked else failed, locked, username))
                self.conn.commit()
                raise AuthError("too many failed attempts; try again later" if locked else "invalid username or password")
            token = secrets.token_urlsafe(32)
            self.conn.execute("UPDATE users SET failed=0, locked_until=NULL WHERE username=?", (username,))
            self.conn.execute("DELETE FROM sessions WHERE expires_at < ?", (_iso(now),))
            self.conn.execute("INSERT INTO sessions VALUES (?,?,?,?)",
                              (_token_hash(token), username, _iso(now), _iso(now + dt.timedelta(hours=session_hours()))))
            self.conn.commit()
        return token, self.get(username)

    def user_for(self, token: str | None) -> dict | None:
        if not token:
            return None
        r = self.conn.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.username = s.username WHERE s.token_hash=? AND s.expires_at > ?",
            (_token_hash(token), _iso(_now()))).fetchone()
        if r is None or r["disabled"]:
            return None
        return self._public(r)

    def logout(self, token: str | None) -> None:
        if token:
            with self._lock:
                self.conn.execute("DELETE FROM sessions WHERE token_hash=?", (_token_hash(token),))
                self.conn.commit()

    # -------------------------------------------------------- API tokens
    @staticmethod
    def _token_public(r: sqlite3.Row) -> dict:
        now = _iso(_now())
        state = "revoked" if r["revoked_at"] else ("expired" if r["expires_at"] <= now else "active")
        return {"id": r["id"], "username": r["username"], "name": r["name"], "role": r["role"], "prefix": r["prefix"],
                "created_by": r["created_by"], "created_at": r["created_at"], "expires_at": r["expires_at"],
                "last_used_at": r["last_used_at"], "revoked_at": r["revoked_at"], "state": state}

    def create_token(self, username: str, name: str, role: str = "developer", days: int = 90,
                     created_by: str = "admin") -> tuple[str, dict]:
        """Return (token, record). The token is shown once; only its hash is kept."""
        u = self.get(username)
        if not u:
            raise LookupError(f"user '{username}' not found")
        if u["disabled"]:
            raise ValueError(f"user '{username}' is disabled")
        name = (name or "").strip()
        if not re.match(r"^[\w .:/-]{2,60}$", name):
            raise ValueError("token name: 2-60 letters, digits, spaces or . : / - _")
        if role not in TOKEN_ROLES:
            raise ValueError(f"a token can have the role {' or '.join(TOKEN_ROLES)} (automation never approves or administers)")
        if not allows(u["role"], role):
            raise ValueError(f"'{username}' is a {u['role']}; a token cannot have more rights than its account")
        if not isinstance(days, int) or not 1 <= days <= TOKEN_MAX_DAYS:
            raise ValueError(f"validity must be 1-{TOKEN_MAX_DAYS} days")
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        now = _now()
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO api_tokens (username, name, role, token_hash, prefix, created_by, created_at, expires_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (username, name, role, _token_hash(token), token[:len(TOKEN_PREFIX) + 4], created_by, _iso(now),
                 _iso(now + dt.timedelta(days=days))))
            self.conn.commit()
            r = self.conn.execute("SELECT * FROM api_tokens WHERE id=?", (cur.lastrowid,)).fetchone()
        return token, self._token_public(r)

    def list_tokens(self) -> list[dict]:
        return [self._token_public(r) for r in self.conn.execute("SELECT * FROM api_tokens ORDER BY id DESC")]

    def revoke_token(self, token_id: int) -> dict:
        with self._lock:
            r = self.conn.execute("SELECT * FROM api_tokens WHERE id=?", (token_id,)).fetchone()
            if r is None:
                raise LookupError(f"token {token_id} not found")
            if not r["revoked_at"]:
                self.conn.execute("UPDATE api_tokens SET revoked_at=? WHERE id=?", (_iso(_now()), token_id))
                self.conn.commit()
            r = self.conn.execute("SELECT * FROM api_tokens WHERE id=?", (token_id,)).fetchone()
        return self._token_public(r)

    def user_for_api_token(self, token: str | None) -> dict | None:
        """The account behind a valid token, with the token's role (never more than the account's current role)."""
        if not token or not token.startswith(TOKEN_PREFIX):
            return None
        now = _iso(_now())
        r = self.conn.execute(
            "SELECT t.id AS tid, t.name AS tname, t.role AS trole, t.last_used_at AS tused, u.* FROM api_tokens t "
            "JOIN users u ON u.username = t.username WHERE t.token_hash=? AND t.revoked_at IS NULL AND t.expires_at > ?",
            (_token_hash(token), now)).fetchone()
        if r is None or r["disabled"]:
            return None
        user = self._public(r)
        user["role"] = r["trole"] if RANK[r["trole"]] <= RANK[r["role"]] else r["role"]
        user["via_token"] = r["tname"]
        if not r["tused"] or r["tused"][:16] != now[:16]:  # at most one write a minute
            with self._lock:
                self.conn.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (now, r["tid"]))
                self.conn.commit()
        return user


def bootstrap_admin(accounts: Accounts, data_dir: str) -> str | None:
    """Make sure the first start with login on has an admin. Returns a message for the log, or None.

    CG_ADMIN_USER / CG_ADMIN_PASSWORD create it with a password you choose. Otherwise a random password is written to
    <data dir>/initial-admin-password (readable by the owner only) - read it once, sign in, change it, delete the file.
    """
    if accounts.count():
        return None
    username = (os.environ.get("CG_ADMIN_USER") or "admin").strip().lower()
    password = os.environ.get("CG_ADMIN_PASSWORD") or ""
    if password:
        accounts.create(username, password, "admin", "Administrator")
        return f"ContextGuard: created admin user '{username}' from CG_ADMIN_PASSWORD."
    password = secrets.token_urlsafe(15)
    accounts.create(username, password, "admin", "Administrator")
    path = os.path.join(data_dir, "initial-admin-password")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(f"{username}\n{password}\n")
    return (f"ContextGuard: created admin user '{username}'. Its one-time password is in {path} "
            "- sign in, change it under Users, then delete that file.")
