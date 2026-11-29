"""HMAC-signed one-shot exec grants for M4.4 Gate B.

Gateway and agent share LUNEX_EXEC_GRANT_SECRET (operator-provisioned).
The worker refuses unsigned or forged jobs; used grant nonces are logged
locally for anti-replay.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{64}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")
DEVICE_RE = re.compile(r"^[0-9a-f]{32}$")
JOB_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")


class GrantError(ValueError):
    pass


def load_secret(value: str | None = None, path: str | Path | None = None) -> bytes:
    if path is not None:
        text = Path(path).read_text(encoding="utf-8").strip()
        if len(text) < 32:
            raise GrantError("Grant secret file too short")
        return text.encode("utf-8")
    if not isinstance(value, str) or len(value.strip()) < 32:
        raise GrantError("Grant secret missing or too short")
    return value.strip().encode("utf-8")


def canonical_payload(fields: dict) -> bytes:
    required = ("device_id", "job_id", "command_sha256", "approval_id_hash",
                "deadline_epoch", "nonce")
    if set(fields) != set(required):
        raise GrantError("Invalid grant field set")
    if not DEVICE_RE.fullmatch(fields["device_id"]):
        raise GrantError("Invalid device")
    if not JOB_RE.fullmatch(fields["job_id"]):
        raise GrantError("Invalid job")
    if not SHA_RE.fullmatch(fields["command_sha256"]):
        raise GrantError("Invalid command hash")
    if not SHA_RE.fullmatch(fields["approval_id_hash"]):
        raise GrantError("Invalid approval hash")
    if type(fields["deadline_epoch"]) is not int or fields["deadline_epoch"] < 1:
        raise GrantError("Invalid deadline")
    if not NONCE_RE.fullmatch(fields["nonce"]):
        raise GrantError("Invalid nonce")
    return json.dumps(
        [fields[k] for k in required],
        separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def sign_grant(secret: bytes, fields: dict) -> str:
    body = canonical_payload(fields)
    return hmac.new(secret, body, hashlib.sha256).hexdigest()


def verify_grant(secret: bytes, fields: dict, signature: str, *, now: int | None = None) -> dict:
    if not isinstance(signature, str) or not SHA_RE.fullmatch(signature):
        raise GrantError("Invalid signature")
    expected = sign_grant(secret, fields)
    if not hmac.compare_digest(expected, signature):
        raise GrantError("Grant signature mismatch")
    stamp = int(time.time()) if now is None else now
    if stamp >= fields["deadline_epoch"]:
        raise GrantError("Grant expired")
    return fields


class LocalGrantReplayLog:
    """Durable agent-side anti-replay for verified grant nonces."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        import sqlite3
        self._sqlite3 = sqlite3
        with self._connect() as con:
            con.execute(
                """CREATE TABLE IF NOT EXISTS used_grants(
                       nonce_hash TEXT PRIMARY KEY,
                       job_id TEXT NOT NULL,
                       used_at INTEGER NOT NULL
                   )"""
            )

    def _connect(self):
        class DB:
            def __init__(self, path, sqlite3):
                self.path = path
                self.sqlite3 = sqlite3

            def __enter__(self):
                self.db = self.sqlite3.connect(str(self.path), timeout=10)
                self.db.execute("PRAGMA busy_timeout=10000")
                self.db.execute("BEGIN IMMEDIATE")
                return self.db

            def __exit__(self, typ, val, tb):
                try:
                    if typ is None:
                        self.db.commit()
                    else:
                        self.db.rollback()
                finally:
                    self.db.close()

        return DB(self.path, self._sqlite3)

    @staticmethod
    def _hash(nonce: str) -> str:
        return hashlib.sha256(nonce.encode()).hexdigest()

    def claim(self, nonce: str, job_id: str) -> bool:
        if not NONCE_RE.fullmatch(nonce) or not JOB_RE.fullmatch(job_id):
            return False
        with self._connect() as con:
            try:
                con.execute(
                    "INSERT INTO used_grants(nonce_hash,job_id,used_at) VALUES(?,?,?)",
                    (self._hash(nonce), job_id, int(time.time()))
                )
                return True
            except self._sqlite3.IntegrityError:
                return False
