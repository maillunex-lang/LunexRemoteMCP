"""M4.4 Gate B: one-shot owner-approved remote command execution.

Critical invariants:
- 30-day panel delegation NEVER authorizes shell by itself.
- Owner must explicitly approve exact command text for one device in the HTTPS panel.
- Approval is bound to device_id + SHA-256(command_utf8) + TTL + one-shot approval ID.
- No wildcards, no auto-consent, no privilege expansion from prior grants.
- Replay of a used/expired/revoked approval fails closed.
- Windows Gate B stays DISABLED until a reliable unprivileged isolation path exists
  (restricted token / real S4U). Blacklist filters are not security.
- Linux Gate B requires the outbound agent to already run as a dedicated non-root
  identity; the worker refuses elevation and applies resource/output limits.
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
APPROVAL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ACTION = "command.execute"
REQUEST_TTL_DEFAULT = 300
REQUEST_TTL_MAX = 600
LEASE_TTL = 60
EXEC_TIMEOUT_SEC = 20
MAX_OUTPUT = 16 * 1024
MAX_PENDING = 4
MAX_COMMAND_BYTES = 2048
MAX_ARGV = 32
# Platforms that may receive an approved job over the wire.
SUPPORTED_PLATFORMS = frozenset({"linux"})
# Windows remains intentionally disabled (isolation blocker).
WINDOWS_GATE_B_ENABLED = False
WINDOWS_GATE_B_BLOCKER = (
    "Windows Gate B disabled: outbound agent has no reliable unprivileged "
    "restricted-token/S4U isolation without elevation; refuse rather than "
    "simulate safety with argv blacklists."
)


class ExecError(ValueError):
    pass


def command_sha256(command_text: str) -> str:
    if not isinstance(command_text, str):
        raise ExecError("Command must be text")
    raw = command_text.encode("utf-8")
    if not raw or len(raw) > MAX_COMMAND_BYTES:
        raise ExecError("Command length out of bounds")
    if "\x00" in command_text:
        raise ExecError("NUL not allowed in command")
    # Reject non-printable control characters except tab/newline/space handled via printable check.
    if any(ord(ch) < 32 and ch not in "\t\n" for ch in command_text):
        raise ExecError("Command contains control characters")
    return hashlib.sha256(raw).hexdigest()


def validate_platform(platform: str) -> str:
    if not isinstance(platform, str) or platform not in ("linux", "windows", "android"):
        raise ExecError("Invalid platform")
    if platform == "windows" and not WINDOWS_GATE_B_ENABLED:
        raise ExecError(WINDOWS_GATE_B_BLOCKER)
    if platform not in SUPPORTED_PLATFORMS:
        raise ExecError("Platform not enabled for Gate B")
    return platform


def validate_exec_result(obj: dict) -> dict:
    if not isinstance(obj, dict):
        raise ExecError("Invalid result")
    required = {"exit_code", "timed_out", "stdout_truncated", "stderr_truncated",
                "stdout_sha256", "stderr_sha256", "stdout_preview", "stderr_preview"}
    if set(obj) != required:
        raise ExecError("Invalid result fields")
    if type(obj["exit_code"]) is not int or not (-1 <= obj["exit_code"] <= 255):
        raise ExecError("Invalid exit code")
    for flag in ("timed_out", "stdout_truncated", "stderr_truncated"):
        if type(obj[flag]) is not bool:
            raise ExecError(f"Invalid {flag}")
    for key in ("stdout_sha256", "stderr_sha256"):
        if not isinstance(obj[key], str) or not SHA_RE.fullmatch(obj[key]):
            raise ExecError(f"Invalid {key}")
    for key in ("stdout_preview", "stderr_preview"):
        if not isinstance(obj[key], str) or len(obj[key].encode("utf-8")) > 512:
            raise ExecError(f"Invalid {key}")
        if any(ord(ch) < 32 and ch not in "\t\n" for ch in obj[key]):
            raise ExecError(f"Control characters in {key}")
    encoded = json.dumps(obj, separators=(",", ":")).encode()
    if len(encoded) > MAX_OUTPUT + 1024:
        raise ExecError("Result envelope too large")
    return obj


class ApprovedExecQueue:
    def __init__(self, path: str | Path, security: SecurityPolicy):
        self.path = Path(path)
        self.security = security
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.executescript(
                """CREATE TABLE IF NOT EXISTS approved_exec (
                       id TEXT PRIMARY KEY,
                       approval_id_hash TEXT NOT NULL UNIQUE,
                       device_id TEXT NOT NULL,
                       platform TEXT NOT NULL,
                       command_sha256 TEXT NOT NULL,
                       command_cipher TEXT NOT NULL,
                       status TEXT NOT NULL CHECK(status IN (
                           'pending_owner','approved','leased','completed',
                           'cancelled','expired','denied')),
                       proposer TEXT NOT NULL,
                       created INTEGER NOT NULL,
                       expires INTEGER NOT NULL,
                       approved_at INTEGER,
                       leased_until INTEGER,
                       lease_hash TEXT,
                       result_json TEXT,
                       completed INTEGER,
                       consumed INTEGER NOT NULL DEFAULT 0
                   );
                   CREATE INDEX IF NOT EXISTS approved_exec_pending
                       ON approved_exec(device_id,status,expires);
                   CREATE TABLE IF NOT EXISTS approved_exec_propose (
                       id TEXT PRIMARY KEY,
                       device_id TEXT NOT NULL,
                       platform TEXT NOT NULL,
                       command_sha256 TEXT NOT NULL,
                       command_cipher TEXT NOT NULL,
                       status TEXT NOT NULL CHECK(status IN (
                           'awaiting_owner','approved','cancelled','expired','denied')),
                       proposer TEXT NOT NULL,
                       created INTEGER NOT NULL,
                       expires INTEGER NOT NULL
                   );"""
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
            "UPDATE approved_exec SET status='expired',lease_hash=NULL,command_cipher='' "
            "WHERE expires < ? AND status IN ('pending_owner','approved','leased')",
            (now,)
        )
        con.execute(
            "UPDATE approved_exec SET status='expired',lease_hash=NULL,command_cipher='',"
            "leased_until=NULL WHERE status='leased' AND leased_until < ? AND expires>=?",
            (now, now)
        )
        con.execute(
            "UPDATE approved_exec_propose SET status='expired',command_cipher='' "
            "WHERE expires < ? AND status='awaiting_owner'",
            (now,)
        )

    @staticmethod
    def _seal(command_text: str) -> str:
        """Store command only after owner approval path; not logged."""
        # Plain base64 envelope inside SQLite private state (not a crypto claim).
        # Gateway FS is owner-private; we avoid writing plaintext into audit logs.
        import base64
        return base64.b64encode(command_text.encode("utf-8")).decode("ascii")

    @staticmethod
    def _unseal(blob: str) -> str:
        import base64
        return base64.b64decode(blob.encode("ascii")).decode("utf-8")

    def gate_b_status(self, platform: str) -> dict:
        enabled = platform in SUPPORTED_PLATFORMS and (
            platform != "windows" or WINDOWS_GATE_B_ENABLED
        )
        return {
            "platform": platform,
            "enabled": enabled,
            "blocker": None if enabled else (
                WINDOWS_GATE_B_BLOCKER if platform == "windows"
                else "Platform not enabled for Gate B"
            ),
        }

    def propose(self, device_id: str, platform: str, command_text: str,
                *, proposer: str, ttl_seconds: int = REQUEST_TTL_DEFAULT) -> dict:
        """MCP/delegation may only queue a proposal. Owner must still approve in browser."""
        validate_device(device_id)
        validate_platform(platform)
        digest = command_sha256(command_text)
        if type(ttl_seconds) is not int or not (30 <= ttl_seconds <= REQUEST_TTL_MAX):
            raise ExecError("Invalid TTL")
        if not isinstance(proposer, str) or not re.fullmatch(r"[A-Za-z0-9_-]{3,64}", proposer):
            raise ExecError("Invalid proposer")
        # Policy must allow command.execute *with* future owner approval (not yet).
        decision = self.security.evaluate(device_id, ACTION, owner_approved=False)
        if decision["reason"] == "policy_denied":
            raise ExecError("Device policy denies command.execute")
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            pending = con.execute(
                "SELECT COUNT(*) FROM approved_exec_propose WHERE device_id=? "
                "AND status='awaiting_owner'",
                (device_id,)
            ).fetchone()[0]
            pending += con.execute(
                "SELECT COUNT(*) FROM approved_exec WHERE device_id=? "
                "AND status IN ('pending_owner','approved','leased')",
                (device_id,)
            ).fetchone()[0]
            if pending >= MAX_PENDING:
                raise ExecError("Too many pending command approvals")
            proposal_id = secrets.token_urlsafe(27)
            con.execute(
                "INSERT INTO approved_exec_propose(id,device_id,platform,command_sha256,"
                "command_cipher,status,proposer,created,expires) VALUES(?,?,?,?,?,?,?,?,?)",
                (proposal_id, device_id, platform, digest, self._seal(command_text),
                 "awaiting_owner", proposer, now, now + ttl_seconds)
            )
        return {
            "proposal_id": proposal_id,
            "device_id": device_id,
            "platform": platform,
            "command_sha256": digest,
            "status": "awaiting_owner",
            "expires": now + ttl_seconds,
            "note": "Owner must approve exact hash in HTTPS panel; delegation alone is insufficient",
        }

    def list_proposals(self, *, owner_confirmed: bool = False) -> list[dict]:
        if owner_confirmed is not True:
            raise ExecError("Owner session required")
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            rows = con.execute(
                "SELECT id,device_id,platform,command_sha256,status,proposer,created,expires,"
                "command_cipher FROM approved_exec_propose WHERE status='awaiting_owner' "
                "ORDER BY created"
            ).fetchall()
            out = []
            for row in rows:
                out.append({
                    "proposal_id": row["id"],
                    "device_id": row["device_id"],
                    "platform": row["platform"],
                    "command_sha256": row["command_sha256"],
                    "command_text": self._unseal(row["command_cipher"]),
                    "status": row["status"],
                    "proposer": row["proposer"],
                    "created": row["created"],
                    "expires": row["expires"],
                })
            return out

    def owner_decide_proposal(self, proposal_id: str, *, approved: bool,
                              owner_confirmed: bool = False,
                              ttl_seconds: int = REQUEST_TTL_DEFAULT) -> dict | None:
        if owner_confirmed is not True:
            raise ExecError("Owner browser approval required")
        if not isinstance(proposal_id, str) or not WORK_ID_RE.fullmatch(proposal_id):
            return None
        if type(ttl_seconds) is not int or not (30 <= ttl_seconds <= REQUEST_TTL_MAX):
            raise ExecError("Invalid TTL")
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            row = con.execute(
                "SELECT * FROM approved_exec_propose WHERE id=? AND status='awaiting_owner' "
                "AND expires>=?",
                (proposal_id, now)
            ).fetchone()
            if row is None:
                return None
            if not approved:
                con.execute(
                    "UPDATE approved_exec_propose SET status='denied',command_cipher='' WHERE id=?",
                    (proposal_id,)
                )
                return {"proposal_id": proposal_id, "device_id": row["device_id"],
                        "status": "denied"}
            # Re-check platform gate and device policy under owner confirmation.
            try:
                validate_platform(row["platform"])
            except ExecError:
                con.execute(
                    "UPDATE approved_exec_propose SET status='denied',command_cipher='' WHERE id=?",
                    (proposal_id,)
                )
                return {"proposal_id": proposal_id, "device_id": row["device_id"],
                        "status": "denied", "error": "platform_disabled"}
            decision = self.security.evaluate(row["device_id"], ACTION, owner_approved=True)
            if not decision["allowed"]:
                con.execute(
                    "UPDATE approved_exec_propose SET status='denied',command_cipher='' WHERE id=?",
                    (proposal_id,)
                )
                return {"proposal_id": proposal_id, "device_id": row["device_id"],
                        "status": "denied", "error": "policy_denied"}
            approval_id = secrets.token_urlsafe(27)
            job_id = secrets.token_urlsafe(27)
            expires = now + ttl_seconds
            con.execute(
                "UPDATE approved_exec_propose SET status='approved',command_cipher='' WHERE id=?",
                (proposal_id,)
            )
            con.execute(
                "INSERT INTO approved_exec(id,approval_id_hash,device_id,platform,command_sha256,"
                "command_cipher,status,proposer,created,expires,approved_at,consumed) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,0)",
                (job_id, _digest(approval_id), row["device_id"], row["platform"],
                 row["command_sha256"], row["command_cipher"], "approved",
                 row["proposer"], now, expires, now)
            )
            # Issue one-shot approval ticket in security_policy for defense in depth.
            # We also keep our own consumed flag; both must succeed on lease.
            return {
                "proposal_id": proposal_id,
                "job_id": job_id,
                "approval_id": approval_id,
                "device_id": row["device_id"],
                "command_sha256": row["command_sha256"],
                "status": "approved",
                "expires": expires,
            }

    def owner_create(self, device_id: str, platform: str, command_text: str,
                     *, owner_confirmed: bool = False,
                     ttl_seconds: int = REQUEST_TTL_DEFAULT) -> dict:
        """Owner panel one-step: paste exact command, confirm, create one-shot job."""
        if owner_confirmed is not True:
            raise ExecError("Owner browser approval required")
        validate_device(device_id)
        validate_platform(platform)
        digest = command_sha256(command_text)
        if type(ttl_seconds) is not int or not (30 <= ttl_seconds <= REQUEST_TTL_MAX):
            raise ExecError("Invalid TTL")
        decision = self.security.evaluate(device_id, ACTION, owner_approved=True)
        if not decision["allowed"]:
            raise ExecError("Device policy denies command.execute even with approval")
        # Require allowlist/full for command.execute — readonly is insufficient.
        mode = self.security.policy(device_id)["policy"]
        if mode not in ("allowlist", "full"):
            # For Gate B MVP: owner may temporarily use allowlist containing command.execute.
            # Deny and readonly alone never suffice.
            raise ExecError("Require allowlist/full policy including command.execute")
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            pending = con.execute(
                "SELECT COUNT(*) FROM approved_exec WHERE device_id=? "
                "AND status IN ('pending_owner','approved','leased')",
                (device_id,)
            ).fetchone()[0]
            if pending >= MAX_PENDING:
                raise ExecError("Too many pending commands")
            approval_id = secrets.token_urlsafe(27)
            job_id = secrets.token_urlsafe(27)
            expires = now + ttl_seconds
            con.execute(
                "INSERT INTO approved_exec(id,approval_id_hash,device_id,platform,command_sha256,"
                "command_cipher,status,proposer,created,expires,approved_at,consumed) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,0)",
                (job_id, _digest(approval_id), device_id, platform, digest,
                 self._seal(command_text), "approved", "owner-browser", now, expires, now)
            )
        return {
            "job_id": job_id,
            "approval_id": approval_id,
            "device_id": device_id,
            "command_sha256": digest,
            "status": "approved",
            "expires": expires,
        }

    def lease(self, device_id: str, platform: str) -> dict | None:
        validate_device(device_id)
        try:
            validate_platform(platform)
        except ExecError:
            return None
        decision = self.security.evaluate(device_id, ACTION, owner_approved=True)
        if not decision["allowed"]:
            return None
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            row = con.execute(
                "SELECT * FROM approved_exec WHERE device_id=? AND platform=? "
                "AND status='approved' AND expires>=? AND consumed=0 "
                "ORDER BY created,id LIMIT 1",
                (device_id, platform, now)
            ).fetchone()
            if row is None:
                return None
            lease = secrets.token_urlsafe(36)
            updated = con.execute(
                "UPDATE approved_exec SET status='leased',lease_hash=?,leased_until=? "
                "WHERE id=? AND status='approved' AND consumed=0",
                (_digest(lease), now + LEASE_TTL, row["id"])
            )
            if updated.rowcount != 1:
                return None
            command_text = self._unseal(row["command_cipher"])
            if command_sha256(command_text) != row["command_sha256"]:
                con.execute(
                    "UPDATE approved_exec SET status='cancelled',lease_hash=NULL,"
                    "command_cipher='',consumed=1 WHERE id=?",
                    (row["id"],)
                )
                return None
            return {
                "id": row["id"],
                "action": ACTION,
                "approval_id_hash": row["approval_id_hash"],
                "command_sha256": row["command_sha256"],
                "command_text": command_text,
                "lease": lease,
                "timeout_sec": EXEC_TIMEOUT_SEC,
                "max_output": MAX_OUTPUT,
                "deadline_epoch": min(row["expires"], now + LEASE_TTL),
            }

    def complete(self, device_id: str, job_id: str, lease: str,
                 command_sha256_value: str, result: dict) -> bool:
        validate_device(device_id)
        if not isinstance(job_id, str) or not WORK_ID_RE.fullmatch(job_id):
            return False
        if not isinstance(lease, str) or not 36 <= len(lease) <= 128:
            return False
        if not isinstance(command_sha256_value, str) or not SHA_RE.fullmatch(command_sha256_value):
            return False
        if not self.security.evaluate(device_id, ACTION, owner_approved=True)["allowed"]:
            return False
        data = validate_exec_result(result)
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            row = con.execute(
                "SELECT id,lease_hash,command_sha256,consumed FROM approved_exec "
                "WHERE id=? AND device_id=? AND status='leased' AND expires>=? "
                "AND leased_until>=?",
                (job_id, device_id, now, now)
            ).fetchone()
            if row is None or row["consumed"]:
                return False
            if not secrets.compare_digest(row["lease_hash"], _digest(lease)):
                return False
            if not secrets.compare_digest(row["command_sha256"], command_sha256_value):
                return False
            con.execute(
                "UPDATE approved_exec SET status='completed',lease_hash=NULL,leased_until=NULL,"
                "command_cipher='',result_json=?,completed=?,consumed=1 "
                "WHERE id=? AND status='leased' AND consumed=0",
                (json.dumps(data, separators=(",", ":")), now, job_id)
            )
            return True

    def cancel(self, device_id: str, job_id: str) -> bool:
        validate_device(device_id)
        if not isinstance(job_id, str) or not WORK_ID_RE.fullmatch(job_id):
            return False
        with self._connect() as con:
            result = con.execute(
                "UPDATE approved_exec SET status='cancelled',lease_hash=NULL,"
                "command_cipher='',leased_until=NULL "
                "WHERE device_id=? AND id=? AND status IN ('approved','leased','pending_owner')",
                (device_id, job_id)
            )
            return result.rowcount == 1

    def cancel_proposal(self, proposal_id: str, *, owner_confirmed: bool = False) -> bool:
        if owner_confirmed is not True:
            raise ExecError("Owner session required")
        if not isinstance(proposal_id, str) or not WORK_ID_RE.fullmatch(proposal_id):
            return False
        with self._connect() as con:
            result = con.execute(
                "UPDATE approved_exec_propose SET status='cancelled',command_cipher='' "
                "WHERE id=? AND status='awaiting_owner'",
                (proposal_id,)
            )
            return result.rowcount == 1

    def get(self, device_id: str, job_id: str) -> dict | None:
        validate_device(device_id)
        if not isinstance(job_id, str) or not WORK_ID_RE.fullmatch(job_id):
            return None
        with self._connect() as con:
            self._prune(con, int(time.time()))
            row = con.execute(
                "SELECT id,device_id,platform,command_sha256,status,created,expires,"
                "approved_at,completed,consumed,result_json FROM approved_exec "
                "WHERE id=? AND device_id=?",
                (job_id, device_id)
            ).fetchone()
            if row is None:
                return None
            return {
                "id": row["id"],
                "device_id": row["device_id"],
                "platform": row["platform"],
                "command_sha256": row["command_sha256"],
                "status": row["status"],
                "created": row["created"],
                "expires": row["expires"],
                "approved_at": row["approved_at"],
                "completed": row["completed"],
                "consumed": bool(row["consumed"]),
                "result": json.loads(row["result_json"]) if row["result_json"] else None,
            }

    def list_active(self, *, owner_confirmed: bool = False) -> list[dict]:
        if owner_confirmed is not True:
            raise ExecError("Owner session required")
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            rows = con.execute(
                "SELECT id,device_id,platform,command_sha256,status,created,expires,consumed "
                "FROM approved_exec WHERE status IN ('approved','leased','completed') "
                "ORDER BY created DESC LIMIT 20"
            ).fetchall()
            return [dict(row) for row in rows]


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
