"""M3 next phase: durable, owner-gated task intent queue (no remote execution).

A queued intent is deliberately NOT executable. It binds a device, finite
action from a fixed catalog, and a one-time owner approval to a request.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from security_policy import SecurityPolicy, PolicyError, validate_device, validate_action

TASK_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")
IDEMPOTENCY_RE = re.compile(r"^[a-zA-Z0-9_-]{8,80}$")
MAX_PENDING_PER_DEVICE = 10
TASK_TTL = 300

# Explicit action names, not shell text or file paths.
ACTIONS = frozenset({"host.info", "files.list", "command.execute", "files.write", "desktop.control"})


class TaskError(ValueError):
    pass


class TaskQueue:
    def __init__(self, path: str | Path, security: SecurityPolicy):
        self.path = Path(path)
        self.security = security
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as con:
            con.executescript(
                """CREATE TABLE IF NOT EXISTS task_intents(
                    id TEXT PRIMARY KEY, device_id TEXT NOT NULL, action TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL, state TEXT NOT NULL CHECK(
                        state IN ('awaiting_owner','approved','denied','cancelled','expired')),
                    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL, approved_at INTEGER,
                    UNIQUE(device_id,idempotency_key)
                );
                CREATE INDEX IF NOT EXISTS task_intents_active ON task_intents(device_id,state,expires_at);
                """
            )

    @contextmanager
    def _db(self):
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

    def _expire(self, con, now: int):
        con.execute(
            "UPDATE task_intents SET state='expired',updated_at=? "
            "WHERE expires_at < ? AND state IN ('awaiting_owner','approved')",
            (now, now)
        )

    @staticmethod
    def _row(row):
        return {key: row[key] for key in ("id", "device_id", "action", "state",
                                          "created_at", "expires_at", "updated_at")} if row else None

    def request(self, device_id: str, action: str, idempotency_key: str) -> dict:
        validate_device(device_id)
        if action not in ACTIONS:
            raise TaskError("Unsupported task action")
        if not isinstance(idempotency_key, str) or not IDEMPOTENCY_RE.fullmatch(idempotency_key):
            raise TaskError("Invalid idempotency key")
        # No client may request actions unless the current device policy permits them.
        policy = self.security.evaluate(device_id, action)
        if policy["reason"] == "policy_denied":
            raise TaskError("Device policy denies action")
        now = int(time.time())
        with self._db() as con:
            self._expire(con, now)
            current = con.execute(
                "SELECT * FROM task_intents WHERE device_id=? AND idempotency_key=?",
                (device_id, idempotency_key)
            ).fetchone()
            if current is not None:
                if current["action"] != action:
                    raise TaskError("Idempotency key already used for a different action")
                return {**self._row(current), "reused": True}
            amount = con.execute(
                "SELECT COUNT(*) FROM task_intents WHERE device_id=? AND state='awaiting_owner'",
                (device_id,)
            ).fetchone()[0]
            if amount >= MAX_PENDING_PER_DEVICE:
                raise TaskError("Too many pending tasks for device")
            task_id = secrets.token_urlsafe(27)
            con.execute(
                "INSERT INTO task_intents(id,device_id,action,idempotency_key,state,created_at,"
                "expires_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                (task_id, device_id, action, idempotency_key,
                 "awaiting_owner", now, now + TASK_TTL, now)
            )
            return {**self._row(con.execute("SELECT * FROM task_intents WHERE id=?",
                                           (task_id,)).fetchone()), "reused": False}

    def decide(self, task_id: str, *, approved: bool) -> bool:
        if not isinstance(task_id, str) or not TASK_RE.fullmatch(task_id):
            return False
        now = int(time.time())
        with self._db() as con:
            self._expire(con, now)
            pending = con.execute(
                "SELECT device_id,action FROM task_intents "
                "WHERE id=? AND state='awaiting_owner' AND expires_at>=?",
                (task_id, now)
            ).fetchone()
            if pending is None:
                return False
            if approved and self.security.evaluate(
                pending["device_id"], pending["action"], owner_approved=True
            )["reason"] != "allowed":
                # Rights could be revoked after the request was created.
                return False
            con.execute(
                "UPDATE task_intents SET state=?,approved_at=?,updated_at=? WHERE id=?",
                ("approved" if approved else "denied", now if approved else None, now, task_id)
            )
            return True

    def cancel(self, task_id: str) -> bool:
        if not isinstance(task_id, str) or not TASK_RE.fullmatch(task_id):
            return False
        with self._db() as con:
            now = int(time.time())
            self._expire(con, now)
            row = con.execute(
                "UPDATE task_intents SET state='cancelled',updated_at=? "
                "WHERE id=? AND state IN ('awaiting_owner','approved')",
                (now, task_id)
            )
            return row.rowcount == 1

    def get(self, task_id: str) -> dict | None:
        if not isinstance(task_id, str) or not TASK_RE.fullmatch(task_id):
            return None
        with self._db() as con:
            self._expire(con, int(time.time()))
            return self._row(con.execute("SELECT * FROM task_intents WHERE id=?",
                                         (task_id,)).fetchone())

    def list(self, device_id: str, limit: int = 20) -> list[dict]:
        validate_device(device_id)
        if not isinstance(limit, int) or not (1 <= limit <= 100):
            raise TaskError("Invalid limit")
        with self._db() as con:
            self._expire(con, int(time.time()))
            return [self._row(row) for row in con.execute(
                "SELECT * FROM task_intents WHERE device_id=? "
                "ORDER BY created_at DESC,id DESC LIMIT ?", (device_id, limit)
            )]

    def list_pending(self, *, limit: int = 20) -> list[dict]:
        if not isinstance(limit, int) or not (1 <= limit <= 100):
            raise TaskError("Invalid limit")
        with self._db() as con:
            self._expire(con, int(time.time()))
            return [self._row(row) for row in con.execute(
                "SELECT * FROM task_intents WHERE state='awaiting_owner' "
                "ORDER BY created_at DESC,id DESC LIMIT ?", (limit,)
            )]
