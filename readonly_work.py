"""M3.8 read-only, strict allowlist job queue for paired outbound agents.

Security properties:
- No shell, paths, files, arguments, or code are transported.
- Only host.info is executable; readonly policy required for both request and dispatch.
- Work leases are bound to authenticated device and are never duplicated while leased.
- Agent results are strictly typed, bounded and delivered once with lease nonce.
- Old intents of task_queue.py remain inert and are not executable here.
"""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from security_policy import SecurityPolicy, validate_device

WORK_ID_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,80}$")
ACTION = "host.info"
REQUEST_TTL = 300
LEASE_TTL = 60
MAX_PENDING = 8
RESULT_LIMIT = 1024
ALLOWED_PLATFORMS = {"linux", "windows", "android"}


class WorkError(ValueError):
    pass


def validate_report(obj: dict) -> dict:
    if not isinstance(obj, dict) or set(obj) != {"platform", "system", "release", "cpu_count"}:
        raise WorkError("Invalid report fields")
    if obj["platform"] not in ALLOWED_PLATFORMS:
        raise WorkError("Invalid platform")
    if not isinstance(obj["system"], str) or not re.fullmatch(r"[A-Za-z0-9 _.-]{1,48}", obj["system"]):
        raise WorkError("Invalid system name")
    if not isinstance(obj["release"], str) or not re.fullmatch(r"[A-Za-z0-9 _.-]{1,64}", obj["release"]):
        raise WorkError("Invalid release string")
    if type(obj["cpu_count"]) is not int or not (1 <= obj["cpu_count"] <= 512):
        raise WorkError("Invalid processor count")
    result = {"platform": obj["platform"], "system": obj["system"],
              "release": obj["release"], "cpu_count": obj["cpu_count"]}
    if len(json.dumps(result, separators=(",", ":")).encode()) > RESULT_LIMIT:
        raise WorkError("Report too large")
    return result


class ReadonlyWorkQueue:
    def __init__(self, path: str | Path, security: SecurityPolicy):
        self.path = Path(path)
        self.security = security
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.executescript(
                """CREATE TABLE IF NOT EXISTS readonly_work (
                       id TEXT PRIMARY KEY, device_id TEXT NOT NULL, action TEXT NOT NULL,
                       idempotency_key TEXT NOT NULL,
                       status TEXT NOT NULL CHECK(status IN (
                           'queued','leased','completed','cancelled','expired')),
                       created INTEGER NOT NULL, expires INTEGER NOT NULL,
                       leased_until INTEGER, lease_hash TEXT,
                       result_json TEXT, completed INTEGER,
                       UNIQUE(device_id,idempotency_key));
                   CREATE INDEX IF NOT EXISTS readonly_work_pending
                       ON readonly_work(device_id,status,expires);"""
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

    def _prune(self, con, now):
        con.execute(
            "UPDATE readonly_work SET status='expired',lease_hash=NULL WHERE expires < ? "
            "AND status IN ('queued','leased')", (now,)
        )
        con.execute(
            "UPDATE readonly_work SET status='expired',lease_hash=NULL,leased_until=NULL "
            "WHERE status='leased' AND leased_until < ? AND expires>=?",
            (now, now)
        )
        # Lease expiry intentionally invalidates the job instead of retrying.
        # This gives at-most-once dispatch and no automatic replay.

    @staticmethod
    def _visible(row, include_result=False):
        if row is None:
            return None
        result = {key: row[key] for key in ("id", "device_id", "action", "status",
                                           "created", "expires", "completed")}
        if include_result:
            result["result"] = json.loads(row["result_json"]) if row["result_json"] else None
        return result

    def request(self, device_id: str, action: str, idempotency_key: str) -> dict:
        validate_device(device_id)
        if action != ACTION:
            raise WorkError("Only fixed host.info action is supported")
        if not isinstance(idempotency_key, str) or not KEY_RE.fullmatch(idempotency_key):
            raise WorkError("Invalid idempotency key")
        if not self.security.evaluate(device_id, action)["allowed"]:
            raise WorkError("Device policy denies host.info")
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            current = con.execute(
                "SELECT * FROM readonly_work WHERE device_id=? AND idempotency_key=?",
                (device_id, idempotency_key)
            ).fetchone()
            if current:
                if current["action"] != action:
                    raise WorkError("Idempotency key reused for different action")
                return {**self._visible(current, include_result=True), "reused": True}
            amount = con.execute(
                "SELECT COUNT(*) FROM readonly_work WHERE device_id=? AND status IN ('queued','leased')",
                (device_id,)
            ).fetchone()[0]
            if amount >= MAX_PENDING:
                raise WorkError("Too many pending requests")
            identifier = secrets.token_urlsafe(27)
            con.execute(
                "INSERT INTO readonly_work(id,device_id,action,idempotency_key,status,created,expires) "
                "VALUES(?,?,?,?,?,?,?)",
                (identifier, device_id, action, idempotency_key, "queued", now, now + REQUEST_TTL)
            )
            row = con.execute("SELECT * FROM readonly_work WHERE id=?", (identifier,)).fetchone()
            return {**self._visible(row), "reused": False}

    def lease(self, device_id: str) -> dict | None:
        validate_device(device_id)
        if not self.security.evaluate(device_id, ACTION)["allowed"]:
            return None
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            row = con.execute(
                "SELECT * FROM readonly_work WHERE device_id=? AND status='queued' AND expires>=? "
                "ORDER BY created,id LIMIT 1", (device_id, now)
            ).fetchone()
            if row is None:
                return None
            lease = secrets.token_urlsafe(36)
            con.execute(
                "UPDATE readonly_work SET status='leased',lease_hash=?,leased_until=? "
                "WHERE id=? AND status='queued'",
                (_digest(lease), now + LEASE_TTL, row["id"])
            )
            return {"id": row["id"], "action": ACTION, "lease": lease,
                    "deadline_epoch": min(row["expires"], now + LEASE_TTL)}

    def complete(self, device_id: str, job_id: str, lease: str, result: dict) -> bool:
        validate_device(device_id)
        if not isinstance(job_id, str) or not WORK_ID_RE.fullmatch(job_id):
            return False
        if not isinstance(lease, str) or not 36 <= len(lease) <= 128:
            return False
        if not self.security.evaluate(device_id, ACTION)["allowed"]:
            return False
        data = validate_report(result)
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            row = con.execute(
                "SELECT id,lease_hash FROM readonly_work WHERE id=? AND device_id=? "
                "AND action=? AND status='leased' AND expires>=? AND leased_until>=?",
                (job_id, device_id, ACTION, now, now)
            ).fetchone()
            if row is None or not secrets.compare_digest(row["lease_hash"], _digest(lease)):
                return False
            con.execute(
                "UPDATE readonly_work SET status='completed',lease_hash=NULL,leased_until=NULL,"
                "result_json=?,completed=? WHERE id=? AND status='leased'",
                (json.dumps(data, separators=(",", ":")), now, job_id)
            )
            return True

    def cancel(self, device_id: str, job_id: str) -> bool:
        validate_device(device_id)
        if not isinstance(job_id, str) or not WORK_ID_RE.fullmatch(job_id):
            return False
        with self._connect() as con:
            result = con.execute(
                "UPDATE readonly_work SET status='cancelled',lease_hash=NULL,leased_until=NULL "
                "WHERE device_id=? AND id=? AND status IN ('queued','leased')",
                (device_id, job_id)
            )
            return result.rowcount == 1

    def get(self, device_id: str, job_id: str) -> dict | None:
        validate_device(device_id)
        if not isinstance(job_id, str) or not WORK_ID_RE.fullmatch(job_id):
            return None
        with self._connect() as con:
            self._prune(con, int(time.time()))
            return self._visible(con.execute(
                "SELECT * FROM readonly_work WHERE id=? AND device_id=?",
                (job_id, device_id)
            ).fetchone(), include_result=True)


def _digest(token: str) -> str:
    import hashlib
    return hashlib.sha256(token.encode()).hexdigest()
