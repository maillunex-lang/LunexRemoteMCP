"""M4.4 Gate B: one-shot owner-approved remote command execution (R4).

Critical invariants:
- 30-day panel delegation NEVER authorizes shell by itself.
- Owner must explicitly approve exact command text for one device in the HTTPS panel.
- Approval is bound to device_id + SHA-256(command_utf8) + TTL + one-shot approval ID.
- Owner Ed25519 attestation is required; HMAC is transport-only (gateway↔agent).
- SecurityPolicy one-shot ticket is consumed at lease (defense in depth).
- started_at means process spawned (agent calls mark_started via on_spawned).
- Replay / cancel / revoke fail closed; mid-flight cancel via still_active().
- Windows Gate B DISABLED.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from exec_grant import (
    GrantError, load_secret, sign_grant, sign_owner_attestation,
    resolve_owner_pubkey_from_env, resolve_owner_signing_key_from_env,
)
from security_policy import SecurityPolicy, validate_device

WORK_ID_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ACTION = "command.execute"
REQUEST_TTL_DEFAULT = 300
REQUEST_TTL_MAX = 600
LEASE_TTL = 60
EXEC_TIMEOUT_SEC = 20
MAX_OUTPUT = 16 * 1024
MAX_PENDING = 4
MAX_COMMAND_BYTES = 2048
SUPPORTED_PLATFORMS = frozenset({"linux"})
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
    required = {
        "exit_code", "timed_out", "cancelled", "stdout_truncated", "stderr_truncated",
        "stdout_sha256", "stderr_sha256", "stdout_preview", "stderr_preview", "outcome",
    }
    if set(obj) != required:
        raise ExecError("Invalid result fields")
    if type(obj["exit_code"]) is not int or not (-1 <= obj["exit_code"] <= 255):
        raise ExecError("Invalid exit code")
    for flag in ("timed_out", "cancelled", "stdout_truncated", "stderr_truncated"):
        if type(obj[flag]) is not bool:
            raise ExecError(f"Invalid {flag}")
    if obj["outcome"] not in ("completed", "timeout", "cancelled", "unknown"):
        raise ExecError("Invalid outcome")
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


def metadata_only_result(obj: dict) -> dict:
    """Strip previews for MCP / non-owner consumers (MEDIUM-02)."""
    data = validate_exec_result(obj)
    return {**data, "stdout_preview": "", "stderr_preview": data["outcome"]}


class ApprovedExecQueue:
    def __init__(self, path: str | Path, security: SecurityPolicy,
                 grant_secret: bytes | None = None,
                 owner_pubkey: bytes | None = None,
                 owner_signing_key: Ed25519PrivateKey | None = None):
        self.path = Path(path)
        self.security = security
        self.grant_secret = grant_secret
        self.owner_pubkey = owner_pubkey
        self.owner_signing_key = owner_signing_key
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.executescript(
                """CREATE TABLE IF NOT EXISTS approved_exec (
                       id TEXT PRIMARY KEY,
                       approval_id_hash TEXT NOT NULL UNIQUE,
                       approval_cipher TEXT NOT NULL DEFAULT '',
                       device_id TEXT NOT NULL,
                       platform TEXT NOT NULL,
                       command_sha256 TEXT NOT NULL,
                       command_cipher TEXT NOT NULL,
                       status TEXT NOT NULL CHECK(status IN (
                           'pending_owner','approved','leased','completed',
                           'cancelled','expired','denied','unknown')),
                       proposer TEXT NOT NULL,
                       created INTEGER NOT NULL,
                       expires INTEGER NOT NULL,
                       approved_at INTEGER,
                       leased_until INTEGER,
                       lease_hash TEXT,
                       started_at INTEGER,
                       result_json TEXT,
                       completed INTEGER,
                       consumed INTEGER NOT NULL DEFAULT 0,
                       owner_signature TEXT NOT NULL DEFAULT '',
                       attestation_nonce TEXT NOT NULL DEFAULT '',
                       expires_epoch INTEGER NOT NULL DEFAULT 0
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
            cols = {r[1] for r in con.execute("PRAGMA table_info(approved_exec)")}
            if "approval_cipher" not in cols:
                con.execute(
                    "ALTER TABLE approved_exec ADD COLUMN approval_cipher TEXT NOT NULL DEFAULT ''")
            if "started_at" not in cols:
                con.execute("ALTER TABLE approved_exec ADD COLUMN started_at INTEGER")
            if "owner_signature" not in cols:
                con.execute(
                    "ALTER TABLE approved_exec ADD COLUMN owner_signature TEXT NOT NULL DEFAULT ''")
            if "attestation_nonce" not in cols:
                con.execute(
                    "ALTER TABLE approved_exec ADD COLUMN attestation_nonce TEXT NOT NULL DEFAULT ''")
            if "expires_epoch" not in cols:
                con.execute(
                    "ALTER TABLE approved_exec ADD COLUMN expires_epoch INTEGER NOT NULL DEFAULT 0")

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
            "UPDATE approved_exec SET status='expired',lease_hash=NULL,command_cipher='',"
            "approval_cipher='' WHERE expires < ? AND status IN "
            "('pending_owner','approved','leased')",
            (now,)
        )
        con.execute(
            "UPDATE approved_exec SET status='unknown',lease_hash=NULL,command_cipher='',"
            "approval_cipher='',leased_until=NULL WHERE status='leased' "
            "AND leased_until < ? AND expires>=? AND started_at IS NOT NULL",
            (now, now)
        )
        con.execute(
            "UPDATE approved_exec SET status='expired',lease_hash=NULL,command_cipher='',"
            "approval_cipher='',leased_until=NULL WHERE status='leased' "
            "AND leased_until < ? AND expires>=? AND started_at IS NULL",
            (now, now)
        )
        con.execute(
            "UPDATE approved_exec_propose SET status='expired',command_cipher='' "
            "WHERE expires < ? AND status='awaiting_owner'",
            (now,)
        )

    @staticmethod
    def _seal(value: str) -> str:
        import base64
        return base64.b64encode(value.encode("utf-8")).decode("ascii")

    @staticmethod
    def _unseal(blob: str) -> str:
        import base64
        return base64.b64decode(blob.encode("ascii")).decode("utf-8")

    def _require_secret(self) -> bytes:
        if not self.grant_secret:
            raise ExecError(
                "LUNEX_EXEC_GRANT_SECRET required for Gate B (fail closed)")
        return self.grant_secret

    def _require_owner_crypto(self) -> None:
        if not self.owner_pubkey:
            raise ExecError(
                "LUNEX_OWNER_EXEC_PUBKEY required for Gate B (fail closed)")

    def _sign_owner_attestation(self, fields: dict,
                                owner_signature: str | None = None) -> str:
        """Prefer external owner signature; escrow signing key is optional."""
        if isinstance(owner_signature, str) and len(owner_signature) == 128:
            return owner_signature.lower()
        if self.owner_signing_key is None:
            raise ExecError(
                "Owner Ed25519 signature required (provide signature or "
                "configure LUNEX_OWNER_EXEC_SIGNING_KEY_FILE escrow)")
        return sign_owner_attestation(self.owner_signing_key, fields)

    def _issue_policy_ticket(self, device_id: str) -> str:
        ticket = self.security.new_approval(device_id, ACTION, actor="owner-browser")
        if not self.security.decide(ticket["request_id"], True, actor="owner-browser"):
            raise ExecError("Failed to approve security ticket")
        return ticket["request_id"]

    def gate_b_status(self, platform: str) -> dict:
        enabled = (
            platform in SUPPORTED_PLATFORMS
            and (platform != "windows" or WINDOWS_GATE_B_ENABLED)
            and bool(self.grant_secret)
            and bool(self.owner_pubkey)
        )
        blocker = None
        if platform == "windows":
            blocker = WINDOWS_GATE_B_BLOCKER
        elif platform not in SUPPORTED_PLATFORMS:
            blocker = "Platform not enabled for Gate B"
        elif not self.grant_secret:
            blocker = "Grant signing secret not configured"
        elif not self.owner_pubkey:
            blocker = "Owner Ed25519 public key not configured"
        mode = "disabled"
        if self.owner_pubkey and self.owner_signing_key is not None:
            mode = "escrow-ed25519+hmac-transport"
        elif self.owner_pubkey:
            mode = "independent-ed25519+hmac-transport"
        return {
            "platform": platform,
            "enabled": enabled,
            "blocker": blocker,
            "trust_model": mode,
            "signing_escrow": self.owner_signing_key is not None,
        }

    def propose(self, device_id: str, platform: str, command_text: str,
                *, proposer: str, ttl_seconds: int = REQUEST_TTL_DEFAULT) -> dict:
        validate_device(device_id)
        validate_platform(platform)
        digest = command_sha256(command_text)
        if type(ttl_seconds) is not int or not (30 <= ttl_seconds <= REQUEST_TTL_MAX):
            raise ExecError("Invalid TTL")
        if not isinstance(proposer, str) or not re.fullmatch(r"[A-Za-z0-9_-]{3,64}", proposer):
            raise ExecError("Invalid proposer")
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
            return [{
                "proposal_id": row["id"],
                "device_id": row["device_id"],
                "platform": row["platform"],
                "command_sha256": row["command_sha256"],
                "command_text": self._unseal(row["command_cipher"]),
                "status": row["status"],
                "proposer": row["proposer"],
                "created": row["created"],
                "expires": row["expires"],
            } for row in rows]

    def owner_decide_proposal(self, proposal_id: str, *, approved: bool,
                              owner_confirmed: bool = False,
                              ttl_seconds: int = REQUEST_TTL_DEFAULT,
                              expected_sha256: str | None = None,
                              owner_signature: str | None = None) -> dict | None:
        if owner_confirmed is not True:
            raise ExecError("Owner browser approval required")
        self._require_owner_crypto()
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
            if not isinstance(expected_sha256, str) or not SHA_RE.fullmatch(expected_sha256):
                raise ExecError("Owner must confirm full command SHA-256")
            if not secrets.compare_digest(expected_sha256, row["command_sha256"]):
                raise ExecError("Confirmed SHA-256 does not match proposal")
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
            ticket = self._issue_policy_ticket(row["device_id"])
            job_id = secrets.token_urlsafe(27)
            expires = now + ttl_seconds
            attestation_nonce = secrets.token_urlsafe(27)
            owner_fields = {
                "device_id": row["device_id"],
                "job_id": job_id,
                "command_sha256": row["command_sha256"],
                "approval_id_hash": _digest(ticket),
                "expires_epoch": expires,
                "attestation_nonce": attestation_nonce,
            }
            signature = self._sign_owner_attestation(owner_fields, owner_signature)
            con.execute(
                "UPDATE approved_exec_propose SET status='approved',command_cipher='' WHERE id=?",
                (proposal_id,)
            )
            con.execute(
                "INSERT INTO approved_exec(id,approval_id_hash,approval_cipher,device_id,platform,"
                "command_sha256,command_cipher,status,proposer,created,expires,approved_at,consumed,"
                "owner_signature,attestation_nonce,expires_epoch) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0,?,?,?)",
                (job_id, _digest(ticket), self._seal(ticket), row["device_id"], row["platform"],
                 row["command_sha256"], row["command_cipher"], "approved",
                 row["proposer"], now, expires, now, signature, attestation_nonce, expires)
            )
            return {
                "proposal_id": proposal_id,
                "job_id": job_id,
                "approval_id": ticket,
                "device_id": row["device_id"],
                "command_sha256": row["command_sha256"],
                "status": "approved",
                "expires": expires,
            }

    def owner_create(self, device_id: str, platform: str, command_text: str,
                     *, owner_confirmed: bool = False,
                     ttl_seconds: int = REQUEST_TTL_DEFAULT,
                     expected_sha256: str | None = None,
                     owner_signature: str | None = None) -> dict:
        if owner_confirmed is not True:
            raise ExecError("Owner browser approval required")
        self._require_owner_crypto()
        validate_device(device_id)
        validate_platform(platform)
        digest = command_sha256(command_text)
        if expected_sha256 is not None:
            if not isinstance(expected_sha256, str) or not SHA_RE.fullmatch(expected_sha256):
                raise ExecError("Invalid confirmation hash")
            if not secrets.compare_digest(expected_sha256, digest):
                raise ExecError("Confirmed SHA-256 does not match command text")
        if type(ttl_seconds) is not int or not (30 <= ttl_seconds <= REQUEST_TTL_MAX):
            raise ExecError("Invalid TTL")
        decision = self.security.evaluate(device_id, ACTION, owner_approved=True)
        if not decision["allowed"]:
            raise ExecError("Device policy denies command.execute even with approval")
        mode = self.security.policy(device_id)["policy"]
        if mode not in ("allowlist", "full"):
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
            ticket = self._issue_policy_ticket(device_id)
            job_id = secrets.token_urlsafe(27)
            expires = now + ttl_seconds
            attestation_nonce = secrets.token_urlsafe(27)
            owner_fields = {
                "device_id": device_id,
                "job_id": job_id,
                "command_sha256": digest,
                "approval_id_hash": _digest(ticket),
                "expires_epoch": expires,
                "attestation_nonce": attestation_nonce,
            }
            signature = self._sign_owner_attestation(owner_fields, owner_signature)
            con.execute(
                "INSERT INTO approved_exec(id,approval_id_hash,approval_cipher,device_id,platform,"
                "command_sha256,command_cipher,status,proposer,created,expires,approved_at,consumed,"
                "owner_signature,attestation_nonce,expires_epoch) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0,?,?,?)",
                (job_id, _digest(ticket), self._seal(ticket), device_id, platform, digest,
                 self._seal(command_text), "approved", "owner-browser", now, expires, now,
                 signature, attestation_nonce, expires)
            )
        return {
            "job_id": job_id,
            "approval_id": ticket,
            "device_id": device_id,
            "command_sha256": digest,
            "status": "approved",
            "expires": expires,
        }

    def lease(self, device_id: str, platform: str) -> dict | None:
        validate_device(device_id)
        try:
            validate_platform(platform)
            secret = self._require_secret()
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
            ticket = self._unseal(row["approval_cipher"]) if row["approval_cipher"] else ""
            if not ticket or not self.security.consume(ticket, device_id, ACTION):
                con.execute(
                    "UPDATE approved_exec SET status='cancelled',lease_hash=NULL,"
                    "command_cipher='',approval_cipher='',consumed=1 WHERE id=?",
                    (row["id"],)
                )
                return None
            lease = secrets.token_urlsafe(36)
            deadline = min(row["expires"], now + LEASE_TTL)
            nonce = secrets.token_urlsafe(27)
            updated = con.execute(
                "UPDATE approved_exec SET status='leased',lease_hash=?,leased_until=?,"
                "approval_cipher='' WHERE id=? AND status='approved' AND consumed=0",
                (_digest(lease), deadline, row["id"])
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
            if not row["owner_signature"] or not row["attestation_nonce"]:
                con.execute(
                    "UPDATE approved_exec SET status='cancelled',lease_hash=NULL,"
                    "command_cipher='',consumed=1 WHERE id=?",
                    (row["id"],)
                )
                return None
            fields = {
                "device_id": device_id,
                "job_id": row["id"],
                "command_sha256": row["command_sha256"],
                "approval_id_hash": row["approval_id_hash"],
                "deadline_epoch": deadline,
                "nonce": nonce,
            }
            signature = sign_grant(secret, fields)
            return {
                "id": row["id"],
                "device_id": device_id,
                "action": ACTION,
                "approval_id_hash": row["approval_id_hash"],
                "command_sha256": row["command_sha256"],
                "command_text": command_text,
                "lease": lease,
                "timeout_sec": EXEC_TIMEOUT_SEC,
                "max_output": MAX_OUTPUT,
                "deadline_epoch": deadline,
                "grant_nonce": nonce,
                "grant_signature": signature,
                "owner_signature": row["owner_signature"],
                "attestation_nonce": row["attestation_nonce"],
                "expires_epoch": int(row["expires_epoch"] or row["expires"]),
            }

    def mark_started(self, device_id: str, job_id: str, lease: str) -> bool:
        """Durable spawn receipt — agent must call only after successful Popen."""
        validate_device(device_id)
        if not isinstance(job_id, str) or not WORK_ID_RE.fullmatch(job_id):
            return False
        if not isinstance(lease, str) or not 36 <= len(lease) <= 128:
            return False
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            row = con.execute(
                "SELECT lease_hash FROM approved_exec WHERE id=? AND device_id=? "
                "AND status='leased' AND expires>=? AND leased_until>=?",
                (job_id, device_id, now, now)
            ).fetchone()
            if row is None or not secrets.compare_digest(row["lease_hash"], _digest(lease)):
                return False
            con.execute(
                "UPDATE approved_exec SET started_at=? WHERE id=? AND status='leased' "
                "AND started_at IS NULL",
                (now, job_id)
            )
            return True

    def still_active(self, device_id: str, job_id: str, lease: str) -> bool:
        """Agent cancel poll: False means stop process tree immediately."""
        validate_device(device_id)
        if not isinstance(job_id, str) or not WORK_ID_RE.fullmatch(job_id):
            return False
        if not isinstance(lease, str) or not 36 <= len(lease) <= 128:
            return False
        if not self.security.evaluate(device_id, ACTION, owner_approved=True)["allowed"]:
            return False
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            row = con.execute(
                "SELECT lease_hash,status FROM approved_exec WHERE id=? AND device_id=?",
                (job_id, device_id)
            ).fetchone()
            if row is None or row["status"] != "leased":
                return False
            if not secrets.compare_digest(row["lease_hash"], _digest(lease)):
                return False
            return True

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
            # completed | cancelled | unknown (timeout / indeterminate host effect)
            if data["outcome"] == "completed":
                status = "completed"
            elif data["outcome"] == "cancelled":
                status = "cancelled"
            else:
                status = "unknown"
            con.execute(
                "UPDATE approved_exec SET status=?,lease_hash=NULL,leased_until=NULL,"
                "command_cipher='',result_json=?,completed=?,consumed=1 "
                "WHERE id=? AND status='leased' AND consumed=0",
                (status, json.dumps(data, separators=(",", ":")), now, job_id)
            )
            return True

    def cancel(self, device_id: str, job_id: str) -> bool:
        validate_device(device_id)
        if not isinstance(job_id, str) or not WORK_ID_RE.fullmatch(job_id):
            return False
        with self._connect() as con:
            result = con.execute(
                "UPDATE approved_exec SET status='cancelled',lease_hash=NULL,"
                "command_cipher='',approval_cipher='',leased_until=NULL "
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

    def get(self, device_id: str, job_id: str, *, include_previews: bool = False) -> dict | None:
        validate_device(device_id)
        if not isinstance(job_id, str) or not WORK_ID_RE.fullmatch(job_id):
            return None
        with self._connect() as con:
            self._prune(con, int(time.time()))
            row = con.execute(
                "SELECT id,device_id,platform,command_sha256,status,created,expires,"
                "approved_at,completed,consumed,result_json,started_at FROM approved_exec "
                "WHERE id=? AND device_id=?",
                (job_id, device_id)
            ).fetchone()
            if row is None:
                return None
            result = json.loads(row["result_json"]) if row["result_json"] else None
            if result is not None and not include_previews:
                result = metadata_only_result(result)
            return {
                "id": row["id"],
                "device_id": row["device_id"],
                "platform": row["platform"],
                "command_sha256": row["command_sha256"],
                "status": row["status"],
                "created": row["created"],
                "expires": row["expires"],
                "approved_at": row["approved_at"],
                "started_at": row["started_at"],
                "completed": row["completed"],
                "consumed": bool(row["consumed"]),
                "result": result,
            }

    def list_active(self, *, owner_confirmed: bool = False) -> list[dict]:
        if owner_confirmed is not True:
            raise ExecError("Owner session required")
        now = int(time.time())
        with self._connect() as con:
            self._prune(con, now)
            rows = con.execute(
                "SELECT id,device_id,platform,command_sha256,status,created,expires,consumed,"
                "started_at FROM approved_exec WHERE status IN "
                "('approved','leased','completed','unknown','cancelled') "
                "ORDER BY created DESC LIMIT 20"
            ).fetchall()
            return [dict(row) for row in rows]


def resolve_grant_secret_from_env() -> bytes | None:
    path = os.environ.get("LUNEX_EXEC_GRANT_SECRET_FILE", "").strip()
    value = os.environ.get("LUNEX_EXEC_GRANT_SECRET", "").strip()
    try:
        if path:
            return load_secret(path=path)
        if value:
            return load_secret(value=value)
    except GrantError:
        return None
    return None


def resolve_owner_keys_from_env() -> tuple[bytes | None, Ed25519PrivateKey | None]:
    return resolve_owner_pubkey_from_env(), resolve_owner_signing_key_from_env()


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
