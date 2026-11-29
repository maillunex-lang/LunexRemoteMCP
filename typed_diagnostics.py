"""M4.4 Gate A: typed remote diagnostics with fixed operation IDs only.

No shell, command text, interpreters, scripts or arbitrary argv over the network.
Requires device readonly (or fuller) policy. Durable SQLite leases, anti-replay,
bounded typed results. Android is out of scope for this gate.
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

from security_policy import SecurityPolicy, validate_device

WORK_ID_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,80}$")
ACTION = "host.diagnostics"
REQUEST_TTL = 300
LEASE_TTL = 60
EXEC_TIMEOUT_SEC = 20
MAX_PENDING = 8
RESULT_LIMIT = 16 * 1024

# Fixed operation catalog — never free-form text.
OPERATIONS = frozenset({"os.identity", "host.uptime", "disk.free"})
ALLOWED_PLATFORMS = frozenset({"linux", "windows"})


class DiagError(ValueError):
    pass


def validate_operation(operation_id: str) -> str:
    if not isinstance(operation_id, str) or operation_id not in OPERATIONS:
        raise DiagError("Unknown diagnostics operation")
    return operation_id


def validate_diag_result(obj: dict) -> dict:
    """Strict typed result; never accepts raw stdout dumps or secrets."""
    if not isinstance(obj, dict):
        raise DiagError("Invalid result")
    op = obj.get("operation")
    if op not in OPERATIONS:
        raise DiagError("Invalid result operation")
    platform = obj.get("platform")
    if platform not in ALLOWED_PLATFORMS:
        raise DiagError("Invalid platform")
    if op == "os.identity":
        required = {"operation", "platform", "system", "release", "machine", "cpu_count"}
        if set(obj) != required:
            raise DiagError("Invalid os.identity fields")
        for key in ("system", "release", "machine"):
            if not isinstance(obj[key], str) or not re.fullmatch(r"[A-Za-z0-9 _.\-]{1,64}", obj[key]):
                raise DiagError(f"Invalid {key}")
        if type(obj["cpu_count"]) is not int or not (1 <= obj["cpu_count"] <= 512):
            raise DiagError("Invalid cpu_count")
    elif op == "host.uptime":
        if set(obj) != {"operation", "platform", "uptime_seconds"}:
            raise DiagError("Invalid host.uptime fields")
        if type(obj["uptime_seconds"]) is not int or not (0 <= obj["uptime_seconds"] <= 10**10):
            raise DiagError("Invalid uptime")
    else:  # disk.free
        if set(obj) != {"operation", "platform", "path", "total_bytes", "free_bytes"}:
            raise DiagError("Invalid disk.free fields")
        if not isinstance(obj["path"], str) or not re.fullmatch(r"[A-Za-z0-9:/\\._\-]{1,64}", obj["path"]):
            raise DiagError("Invalid disk path label")
        for key in ("total_bytes", "free_bytes"):
            if type(obj[key]) is not int or not (0 <= obj[key] <= 2**63):
                raise DiagError(f"Invalid {key}")
            if obj["free_bytes"] > obj["total_bytes"]:
                raise DiagError("free exceeds total")
    encoded = json.dumps(obj, separators=(",", ":")).encode()
    if len(encoded) > RESULT_LIMIT:
        raise DiagError("Result too large")
    return obj


class TypedDiagnosticsQueue:
    def __init__(self, path: str | Path, security: SecurityPolicy):
        self.path = Path(path)
        self.security = security
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.executescript(
                """CREATE TABLE IF NOT EXISTS typed_diag (
                       id TEXT PRIMARY KEY, device_id TEXT NOT NULL,
                       operation TEXT NOT NULL, idempotency_key TEXT NOT NULL,
                       status TEXT NOT NULL CHECK(status IN (
                           'queued','leased','completed','cancelled','expired')),
                       created INTEGER NOT NULL, expires INTEGER NOT NULL,
                       leased_until INTEGER, lease_hash TEXT,
                       result_json TEXT, completed INTEGER,
                       UNIQUE(device_id,idempotency_key));
                   CREATE INDEX IF NOT EXISTS typed_diag_pending
                       ON typed_diag(device_id,status,expires);"""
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

    def _prune(self, con, now: int) -> None:
        con.execute(
            "UPDATE typed_diag SET status='expired',lease_hash=NULL WHERE expires < ? "
            "AND status IN ('queued','leased')", (now,)
        )
        con.execute(
            "UPDATE typed_diag SET status='expired',lease_hash=NULL,leased_until=NULL "
            "WHERE status='leased' AND leased_until < ? AND expires>=?",
            (now, now)
        )

    def _policy_ok(self, device_id: str) -> bool:
        return bool(self.security.evaluate(device_id, ACTION)["allowed"])

    @staticmethod
    def _visible(row, include_result=False):
        if row is None:
            return None
        result = {key: row[key] for key in ("id", "device_id", "operation", "status",
                                           "created", "expires", "completed")}
        if include_result:
            result["result"] = json.loads(row["result_json"]) if row["result_json"] else None
        return result

    def request(self, device_id: str, operation_id: str, idempotency_key: str) -> dict:
        validate_device(device_id)
        operation_id = validate_operation(operation_id)
        if not isinstance(idempotency_key, str) or not KEY_RE.fullmatch(idempotency_key):
            raise DiagError("Invalid idempotency key")
        if not self._policy_ok(device_id):
            raise DiagError("Device policy denies typed diagnostics")
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            current = con.execute(
                "SELECT * FROM typed_diag WHERE device_id=? AND idempotency_key=?",
                (device_id, idempotency_key)
            ).fetchone()
            if current:
                if current["operation"] != operation_id:
                    raise DiagError("Idempotency key reused for different operation")
                return {**self._visible(current, include_result=True), "reused": True}
            amount = con.execute(
                "SELECT COUNT(*) FROM typed_diag WHERE device_id=? AND status IN ('queued','leased')",
                (device_id,)
            ).fetchone()[0]
            if amount >= MAX_PENDING:
                raise DiagError("Too many pending diagnostics")
            identifier = secrets.token_urlsafe(27)
            con.execute(
                "INSERT INTO typed_diag(id,device_id,operation,idempotency_key,status,created,expires) "
                "VALUES(?,?,?,?,?,?,?)",
                (identifier, device_id, operation_id, idempotency_key, "queued",
                 now, now + REQUEST_TTL)
            )
            row = con.execute("SELECT * FROM typed_diag WHERE id=?", (identifier,)).fetchone()
            return {**self._visible(row), "reused": False}

    def lease(self, device_id: str) -> dict | None:
        validate_device(device_id)
        if not self._policy_ok(device_id):
            return None
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            row = con.execute(
                "SELECT * FROM typed_diag WHERE device_id=? AND status='queued' AND expires>=? "
                "ORDER BY created,id LIMIT 1", (device_id, now)
            ).fetchone()
            if row is None:
                return None
            lease = secrets.token_urlsafe(36)
            con.execute(
                "UPDATE typed_diag SET status='leased',lease_hash=?,leased_until=? "
                "WHERE id=? AND status='queued'",
                (_digest(lease), now + LEASE_TTL, row["id"])
            )
            # Network payload: fixed operation ID only — never command text.
            return {
                "id": row["id"],
                "action": ACTION,
                "operation": row["operation"],
                "lease": lease,
                "timeout_sec": EXEC_TIMEOUT_SEC,
                "deadline_epoch": min(row["expires"], now + LEASE_TTL),
            }

    def complete(self, device_id: str, job_id: str, lease: str, result: dict) -> bool:
        validate_device(device_id)
        if not isinstance(job_id, str) or not WORK_ID_RE.fullmatch(job_id):
            return False
        if not isinstance(lease, str) or not 36 <= len(lease) <= 128:
            return False
        if not self._policy_ok(device_id):
            return False
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            row = con.execute(
                "SELECT id,lease_hash,operation FROM typed_diag WHERE id=? AND device_id=? "
                "AND status='leased' AND expires>=? AND leased_until>=?",
                (job_id, device_id, now, now)
            ).fetchone()
            if row is None or not secrets.compare_digest(row["lease_hash"], _digest(lease)):
                return False
            if not isinstance(result, dict) or result.get("operation") != row["operation"]:
                return False
            data = validate_diag_result(result)
            con.execute(
                "UPDATE typed_diag SET status='completed',lease_hash=NULL,leased_until=NULL,"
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
                "UPDATE typed_diag SET status='cancelled',lease_hash=NULL,leased_until=NULL "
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
                "SELECT * FROM typed_diag WHERE id=? AND device_id=?",
                (job_id, device_id)
            ).fetchone(), include_result=True)


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
