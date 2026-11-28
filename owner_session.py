"""Short-lived owner browser sessions; strict CSRF and bounded login attempts."""
import hashlib
import hmac
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

COOKIE_NAME = "lunex_owner_session"
CSRF_COOKIE_NAME = "lunex_owner_csrf"
SESSION_TTL = 15 * 60
MAX_SESSIONS = 12
MAX_FAILURES = 5
FAILURE_WINDOW = 600


def _digest(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


class OwnerSessionStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.executescript(
                """CREATE TABLE IF NOT EXISTS owner_sessions(
                       session_hash TEXT PRIMARY KEY, csrf_hash TEXT NOT NULL,
                       created INTEGER NOT NULL, expires INTEGER NOT NULL);
                   CREATE TABLE IF NOT EXISTS login_attempts(
                       bucket_hash TEXT NOT NULL, occurred INTEGER NOT NULL);
                   CREATE INDEX IF NOT EXISTS login_attempts_idx
                     ON login_attempts(bucket_hash,occurred);"""
            )

    @contextmanager
    def _connect(self):
        con = sqlite3.connect(str(self.path), timeout=10)
        try:
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA busy_timeout=10000")
            con.execute("BEGIN IMMEDIATE")
            yield con
            con.commit()
        except BaseException:
            con.rollback()
            raise
        finally:
            con.close()

    def login_allowed(self, ip: str) -> bool:
        # Remote IP is supplied by the reverse proxy TCP transport, never X-Forwarded-For.
        identity = _digest("owner-login:" + ip)
        with self._connect() as con:
            now = int(time.time())
            con.execute("DELETE FROM login_attempts WHERE occurred<?", (now - FAILURE_WINDOW,))
            count = con.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE bucket_hash=? AND occurred>=?",
                (identity, now - FAILURE_WINDOW)
            ).fetchone()[0]
            return count < MAX_FAILURES

    def failed_login(self, ip: str):
        identity = _digest("owner-login:" + ip)
        with self._connect() as con:
            now = int(time.time())
            con.execute("DELETE FROM login_attempts WHERE occurred<?", (now - FAILURE_WINDOW,))
            con.execute("INSERT INTO login_attempts(bucket_hash,occurred) VALUES(?,?)", (identity, now))

    def successful_login(self, ip: str) -> tuple[str, str]:
        identity = _digest("owner-login:" + ip)
        now = int(time.time())
        token = secrets.token_urlsafe(36)
        csrf = secrets.token_urlsafe(36)
        with self._connect() as con:
            con.execute("DELETE FROM login_attempts WHERE bucket_hash=?", (identity,))
            con.execute("DELETE FROM owner_sessions WHERE expires<?", (now,))
            if con.execute("SELECT COUNT(*) FROM owner_sessions").fetchone()[0] >= MAX_SESSIONS:
                oldest = con.execute("SELECT session_hash FROM owner_sessions ORDER BY created ASC LIMIT 1").fetchone()
                con.execute("DELETE FROM owner_sessions WHERE session_hash=?", (oldest["session_hash"],))
            con.execute(
                "INSERT INTO owner_sessions(session_hash,csrf_hash,created,expires) VALUES(?,?,?,?)",
                (_digest(token), _digest(csrf), now, now + SESSION_TTL)
            )
        return token, csrf

    def validate(self, token: str, csrf: str | None = None) -> bool:
        if not isinstance(token, str) or not (36 <= len(token) <= 128):
            return False
        if csrf is not None and (not isinstance(csrf, str) or not 36 <= len(csrf) <= 128):
            return False
        with self._connect() as con:
            row = con.execute(
                "SELECT csrf_hash FROM owner_sessions WHERE session_hash=? AND expires>=?",
                (_digest(token), int(time.time()))
            ).fetchone()
            if row is None:
                return False
            return csrf is None or hmac.compare_digest(row["csrf_hash"], _digest(csrf))

    def revoke(self, token: str) -> bool:
        if not isinstance(token, str) or not (36 <= len(token) <= 128):
            return False
        with self._connect() as con:
            deleted = con.execute("DELETE FROM owner_sessions WHERE session_hash=?", (_digest(token),))
            return deleted.rowcount == 1
