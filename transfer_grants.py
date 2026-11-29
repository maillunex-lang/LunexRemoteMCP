"""M6.1 file-only owner grants.

An owner grant is a *ceiling*, not an instruction to transfer. Actual bytes
require a separately initiated, exact-path job. No shell, desktop or deletion
permission is created by this module. This module is not a public route.
"""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from security_policy import validate_device

MAX_FILE_BYTES = 2 * 1024**3
MAX_GRANT_DAYS = 30
MAX_GRANTS = 64
GRANT_RE = re.compile(r"[A-Za-z0-9_-]{20,100}\Z")
WINDOWS_ABS = re.compile(r"[A-Za-z]:\\(?:[^<>:\"/\\|?*\x00-\x1f]+\\)*[^<>:\"/\\|?*\x00-\x1f]*\Z")
LINUX_ABS = re.compile(r"/(?:[^/\x00-\x1f]+/)*[^/\x00-\x1f]*\Z")


class TransferGrantError(ValueError):
    pass


def normalized_scope(path: str, kind: str) -> str:
    """Reject ambiguous paths, UNC, ADS, dot segments; no filesystem access."""
    if not isinstance(path, str) or not (3 <= len(path) <= 512):
        raise TransferGrantError("Invalid path length")
    if kind == "windows":
        if not WINDOWS_ABS.fullmatch(path) or not path.startswith(path[:2] + "\\"):
            raise TransferGrantError("Drive-rooted Windows path required")
        import ntpath
        if ntpath.normpath(path) != path.rstrip("\\") and not (
            len(path) == 3 and path[1:3] == ":\\"
        ):
            raise TransferGrantError("Non-normal Windows path")
        parts = path[3:].split("\\")
        reserved = {"con", "prn", "aux", "nul", *[f"com{i}" for i in range(1,10)],
                    *[f"lpt{i}" for i in range(1,10)]}
        if any(part in (".", "..") or part.endswith((".", " ")) or
               part.split(".",1)[0].lower() in reserved for part in parts if part):
            raise TransferGrantError("Unsafe path segment")
        return path.rstrip("\\") if len(path) > 3 else path
    if kind == "linux":
        import posixpath
        if not LINUX_ABS.fullmatch(path) or "//" in path or posixpath.normpath(path) != path:
            raise TransferGrantError("Normal absolute POSIX path required")
        if any(part in (".", "..") for part in path.split("/")):
            raise TransferGrantError("Unsafe path segment")
        return path
    if kind == "android":
        # Until the user selects a SAF tree, private inbox is the only destination.
        if path != "app-private:relay-inbox":
            raise TransferGrantError("Android SAF tree not yet supported")
        return path
    raise TransferGrantError("Unsupported operating system")


def inside_scope(scope: str, exact_path: str, kind: str) -> bool:
    try:
        scope = normalized_scope(scope, kind)
        exact_path = normalized_scope(exact_path, kind)
    except TransferGrantError:
        return False
    if kind == "android":
        return scope == exact_path
    if kind == "windows":
        a, b = scope.lower(), exact_path.lower()
        prefix = a if a.endswith("\\") else a + "\\"
        return b == a or b.startswith(prefix)
    prefix = scope if scope.endswith("/") else scope + "/"
    return exact_path == scope or exact_path.startswith(prefix)


class TransferGrants:
    """SQLite file-scope approvals, always requires explicit per-file task."""

    def __init__(self, path: str | Path, registry: Any):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.registry = registry
        with self._db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS file_grants(
                grant_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, kind TEXT NOT NULL,
                direction TEXT NOT NULL CHECK(direction IN ('send','receive')),
                scope TEXT NOT NULL, max_bytes INTEGER NOT NULL,
                created INTEGER NOT NULL, expires INTEGER NOT NULL, revoked INTEGER,
                created_by TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_file_grants_device ON file_grants(device_id,expires);
            CREATE TABLE IF NOT EXISTS file_grant_events(
                event_id INTEGER PRIMARY KEY AUTOINCREMENT, grant_id TEXT NOT NULL,
                event TEXT NOT NULL, at INTEGER NOT NULL
            );
            """)

    def _db(self):
        class DB:
            def __init__(self, path):
                self.path = path
            def __enter__(self):
                self.db = sqlite3.connect(str(self.path), timeout=10)
                self.db.row_factory = sqlite3.Row
                self.db.execute("PRAGMA busy_timeout=10000")
                self.db.execute("BEGIN IMMEDIATE")
                return self.db
            def __exit__(self, exc_type, exc, tb):
                try:
                    if exc_type is None:
                        self.db.commit()
                    else:
                        self.db.rollback()
                finally:
                    self.db.close()
        return DB(self.path)

    def _device(self, device_id: str, kind: str) -> bool:
        validate_device(device_id)
        return any(d["id"] == device_id and d["status"] == "active"
                   and d["platform"] == kind for d in self.registry.list_devices())

    def grant(self, device_id: str, kind: str, direction: str, scope: str,
              max_bytes: int, duration_seconds: int, *, owner_confirmed: bool = False) -> dict:
        if owner_confirmed is not True:
            raise TransferGrantError("Owner confirmation required")
        if direction not in ("send", "receive"):
            raise TransferGrantError("Invalid transfer direction")
        if type(max_bytes) is not int or not (1 <= max_bytes <= MAX_FILE_BYTES):
            raise TransferGrantError("Invalid maximum size")
        if type(duration_seconds) is not int or not (60 <= duration_seconds <= MAX_GRANT_DAYS*86400):
            raise TransferGrantError("Invalid grant lifetime")
        if not self._device(device_id, kind):
            raise TransferGrantError("Paired active device required")
        scope = normalized_scope(scope, kind)
        if kind == "android" and direction != "receive":
            raise TransferGrantError("Android file sources require SAF implementation")
        if kind == "windows" and scope.lower().startswith(("c:" + chr(92) + "windows", "c:" + chr(92) + "program files")):
            raise TransferGrantError("System directories require an explicit future elevated policy")
        if kind == "linux" and scope in ("/", "/etc", "/root", "/proc", "/sys", "/dev"):
            raise TransferGrantError("System directories excluded")
        now = int(time.time())
        identifier = secrets.token_urlsafe(27)
        with self._db() as db:
            active = db.execute(
                "SELECT COUNT(*) FROM file_grants WHERE revoked IS NULL AND expires>?", (now,)
            ).fetchone()[0]
            if active >= MAX_GRANTS:
                raise TransferGrantError("Too many active file grants")
            db.execute("INSERT INTO file_grants VALUES(?,?,?,?,?,?,?,?,NULL,?)",
                       (identifier,device_id,kind,direction,scope,max_bytes,now,
                        now+duration_seconds,"owner"))
            db.execute("INSERT INTO file_grant_events(grant_id,event,at) VALUES(?,?,?)",
                       (identifier,"grant",now))
        return {"grant_id":identifier,"device_id":device_id,"kind":kind,
                "direction":direction,"scope":scope,"max_bytes":max_bytes,
                "expires":now+duration_seconds}

    def permits(self, grant_id: str, device_id: str, direction: str,
                exact_path: str, size: int) -> bool:
        if not isinstance(grant_id, str) or not GRANT_RE.fullmatch(grant_id):
            return False
        if type(size) is not int or size < 0:
            return False
        try:
            validate_device(device_id)
        except ValueError:
            return False
        with self._db() as db:
            row = db.execute(
                "SELECT * FROM file_grants WHERE grant_id=? AND device_id=? AND "
                "direction=? AND revoked IS NULL AND expires>?",
                (grant_id,device_id,direction,int(time.time()))
            ).fetchone()
        return bool(row and self._device(device_id,row["kind"]) and
                    size <= row["max_bytes"] and
                    inside_scope(row["scope"],exact_path,row["kind"]))

    def revoke(self, grant_id: str, *, owner_confirmed: bool = False) -> bool:
        if owner_confirmed is not True or not isinstance(grant_id,str) or not GRANT_RE.fullmatch(grant_id):
            return False
        with self._db() as db:
            now = int(time.time())
            cursor = db.execute(
                "UPDATE file_grants SET revoked=? WHERE grant_id=? AND revoked IS NULL",
                (now,grant_id))
            if cursor.rowcount:
                db.execute("INSERT INTO file_grant_events(grant_id,event,at) VALUES(?,?,?)",
                           (grant_id,"revoke",now))
            return cursor.rowcount == 1

    def list_grants(self, *, owner_confirmed: bool = False) -> list[dict]:
        if owner_confirmed is not True:
            return []
        now=int(time.time())
        with self._db() as db:
            return [dict(row) for row in db.execute(
                "SELECT grant_id,device_id,kind,direction,scope,max_bytes,created,expires "
                "FROM file_grants WHERE revoked IS NULL AND expires>? ORDER BY created DESC",
                (now,))]
