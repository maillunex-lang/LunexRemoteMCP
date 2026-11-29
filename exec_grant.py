"""Exec grants for M4.4 Gate B (R4).

Two independent layers:
1. Owner Ed25519 attestation — private key is NOT the gateway↔agent HMAC secret.
   Agent verifies with the owner public key; a compromised HMAC secret alone cannot
   mint a valid owner approval.
2. HMAC transport grant — binds lease/nonce for gateway↔agent integrity.

Threat model (honest):
- Independent mode: owner signs offline / out-of-band; gateway stores only the
  public key and never the signing key → gateway cannot forge approvals.
- Escrow mode: ``LUNEX_OWNER_EXEC_SIGNING_KEY_FILE`` on the gateway host lets the
  authenticated owner session sign. Gateway *host* compromise then equals owner
  forge capability; document and prefer independent mode for production.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

SHA_RE = re.compile(r"^[0-9a-f]{64}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")
DEVICE_RE = re.compile(r"^[0-9a-f]{32}$")
JOB_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")
OWNER_SIG_RE = re.compile(r"^[0-9a-f]{128}$")
PUBKEY_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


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


def generate_owner_keypair() -> tuple[Ed25519PrivateKey, bytes]:
    """Return (private_key, public_raw_32)."""
    private = Ed25519PrivateKey.generate()
    pub = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, pub


def owner_private_key_hex(private: Ed25519PrivateKey) -> str:
    raw = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return raw.hex()


def load_owner_private_key(path: str | Path | None = None,
                           hex_value: str | None = None) -> Ed25519PrivateKey:
    raw: bytes | None = None
    if path is not None:
        text = Path(path).read_text(encoding="utf-8").strip()
        if len(text) == 64 and PUBKEY_HEX_RE.fullmatch(text):
            raw = bytes.fromhex(text)
        else:
            raw = Path(path).read_bytes()
            if len(raw) != 32:
                # allow hex file with newline already stripped above; else raw seed file
                raise GrantError("Owner signing key must be 32 raw bytes or 64 hex chars")
    elif isinstance(hex_value, str) and PUBKEY_HEX_RE.fullmatch(hex_value.strip()):
        raw = bytes.fromhex(hex_value.strip())
    if raw is None or len(raw) != 32:
        raise GrantError("Owner signing key missing")
    return Ed25519PrivateKey.from_private_bytes(raw)


def load_owner_public_key(path: str | Path | None = None,
                          hex_value: str | None = None) -> bytes:
    if path is not None:
        text = Path(path).read_text(encoding="utf-8").strip()
        if not PUBKEY_HEX_RE.fullmatch(text):
            raise GrantError("Owner public key file must be 64 hex chars")
        return bytes.fromhex(text)
    if isinstance(hex_value, str) and PUBKEY_HEX_RE.fullmatch(hex_value.strip()):
        return bytes.fromhex(hex_value.strip())
    raise GrantError("Owner public key missing")


def resolve_owner_pubkey_from_env() -> bytes | None:
    path = os.environ.get("LUNEX_OWNER_EXEC_PUBKEY_FILE", "").strip()
    value = os.environ.get("LUNEX_OWNER_EXEC_PUBKEY", "").strip()
    try:
        if path:
            return load_owner_public_key(path=path)
        if value:
            return load_owner_public_key(hex_value=value)
    except GrantError:
        return None
    return None


def resolve_owner_signing_key_from_env() -> Ed25519PrivateKey | None:
    path = os.environ.get("LUNEX_OWNER_EXEC_SIGNING_KEY_FILE", "").strip()
    value = os.environ.get("LUNEX_OWNER_EXEC_SIGNING_KEY", "").strip()
    try:
        if path:
            return load_owner_private_key(path=path)
        if value:
            return load_owner_private_key(hex_value=value)
    except GrantError:
        return None
    return None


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


def owner_attestation_payload(fields: dict) -> bytes:
    """Canonical owner approval: device + command + approval + TTL + nonce (+ job)."""
    required = ("device_id", "job_id", "command_sha256", "approval_id_hash",
                "expires_epoch", "attestation_nonce")
    if set(fields) != set(required):
        raise GrantError("Invalid owner attestation field set")
    if not DEVICE_RE.fullmatch(fields["device_id"]):
        raise GrantError("Invalid device")
    if not JOB_RE.fullmatch(fields["job_id"]):
        raise GrantError("Invalid job")
    if not SHA_RE.fullmatch(fields["command_sha256"]):
        raise GrantError("Invalid command hash")
    if not SHA_RE.fullmatch(fields["approval_id_hash"]):
        raise GrantError("Invalid approval hash")
    if type(fields["expires_epoch"]) is not int or fields["expires_epoch"] < 1:
        raise GrantError("Invalid expires")
    if not NONCE_RE.fullmatch(fields["attestation_nonce"]):
        raise GrantError("Invalid attestation nonce")
    return json.dumps(
        [fields[k] for k in required],
        separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def sign_owner_attestation(private_key: Ed25519PrivateKey, fields: dict) -> str:
    body = owner_attestation_payload(fields)
    return private_key.sign(body).hex()


def verify_owner_attestation(public_key_raw: bytes, fields: dict, signature_hex: str,
                             *, now: int | None = None) -> dict:
    if not isinstance(public_key_raw, (bytes, bytearray)) or len(public_key_raw) != 32:
        raise GrantError("Invalid owner public key")
    if not isinstance(signature_hex, str) or not OWNER_SIG_RE.fullmatch(signature_hex):
        raise GrantError("Invalid owner signature")
    body = owner_attestation_payload(fields)
    pub = Ed25519PublicKey.from_public_bytes(bytes(public_key_raw))
    try:
        pub.verify(bytes.fromhex(signature_hex), body)
    except InvalidSignature as exc:
        raise GrantError("Owner attestation mismatch") from exc
    stamp = int(time.time()) if now is None else now
    if stamp >= fields["expires_epoch"]:
        raise GrantError("Owner attestation expired")
    return fields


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
