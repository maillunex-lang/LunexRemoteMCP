"""A per-device read-only inventory registry for outbound HTTPS agents.

Pairing is owner-approved. No commands or file access travel over this channel.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from pathlib import Path

DEVICE_TYPES = frozenset({"windows", "linux", "android"})
LABEL_RE = re.compile(r"^[A-Za-z0-9 _.-]{2,64}$")
PENDING_TTL = 600
MAX_DEVICES = 30
MAX_PENDING = 20


class DeviceError(ValueError):
    pass


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


class DeviceRegistry:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.executescript(
                """CREATE TABLE IF NOT EXISTS pending_devices (
                     request_id TEXT PRIMARY KEY, code_hash TEXT NOT NULL,
                     client_nonce_hash TEXT NOT NULL, label TEXT NOT NULL,
                     device_type TEXT NOT NULL, created INTEGER NOT NULL,
                     expires INTEGER NOT NULL, approved INTEGER NOT NULL DEFAULT 0,
                     attempts INTEGER NOT NULL DEFAULT 0);
                   CREATE TABLE IF NOT EXISTS devices (
                     id TEXT PRIMARY KEY, credential_hash TEXT NOT NULL UNIQUE,
                     label TEXT NOT NULL, device_type TEXT NOT NULL,
                     created INTEGER NOT NULL, last_seen INTEGER,
                     status TEXT NOT NULL DEFAULT 'active');
                   CREATE INDEX IF NOT EXISTS pending_expiry ON pending_devices(expires);
                   CREATE INDEX IF NOT EXISTS device_activity ON devices(last_seen);
                """
            )
            columns = {row[1] for row in con.execute("PRAGMA table_info(pending_devices)")}
            if "attempts" not in columns:
                con.execute("ALTER TABLE pending_devices ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")

    def _connect(self):
        class Managed:
            def __enter__(self_inner):
                self_inner.con = sqlite3.connect(str(self.path), timeout=10)
                self_inner.con.row_factory = sqlite3.Row
                self_inner.con.execute("PRAGMA busy_timeout=10000")
                self_inner.con.execute("BEGIN IMMEDIATE")
                return self_inner.con
            def __exit__(self_inner, et, ev, tb):
                try:
                    if et:
                        self_inner.con.rollback()
                    else:
                        self_inner.con.commit()
                finally:
                    self_inner.con.close()
        return Managed()

    def request_pairing(self, label: str, device_type: str, client_nonce: str) -> dict:
        if not isinstance(label, str) or not LABEL_RE.fullmatch(label):
            raise DeviceError("Invalid device label")
        if device_type not in DEVICE_TYPES:
            raise DeviceError("Unsupported device type")
        if not isinstance(client_nonce, str) or len(client_nonce) < 32 or len(client_nonce) > 160:
            raise DeviceError("Invalid pairing nonce")
        request_id = secrets.token_urlsafe(24)
        # 9-digit one-time owner code only; never valid as device credential.
        code = str(secrets.randbelow(900_000_000) + 100_000_000)
        now = int(time.time())
        with self._connect() as con:
            con.execute("DELETE FROM pending_devices WHERE expires < ?", (now,))
            if con.execute("SELECT COUNT(*) FROM pending_devices").fetchone()[0] >= MAX_PENDING:
                raise DeviceError("Too many pending pairing requests")
            if con.execute("SELECT COUNT(*) FROM devices WHERE status='active'").fetchone()[0] >= MAX_DEVICES:
                raise DeviceError("Device quota exhausted")
            con.execute(
                "INSERT INTO pending_devices(request_id,code_hash,client_nonce_hash,label,device_type,created,expires) "
                "VALUES(?,?,?,?,?,?,?)",
                (request_id, digest(code), digest(client_nonce), label, device_type, now, now + PENDING_TTL)
            )
        return {"request_id": request_id, "pairing_code": code, "expires_in": PENDING_TTL}

    def approve(self, request_id: str, code: str) -> bool:
        if not isinstance(request_id, str) or len(request_id) > 100 or not isinstance(code, str) or not re.fullmatch(r"[0-9]{9}", code):
            return False
        with self._connect() as con:
            record = con.execute(
                "SELECT code_hash FROM pending_devices WHERE request_id=? AND approved=0 AND attempts<5 AND expires>=?",
                (request_id, int(time.time()))
            ).fetchone()
            if record is None:
                return False
            if not hmac.compare_digest(record["code_hash"], digest(code)):
                con.execute("UPDATE pending_devices SET attempts=attempts+1 WHERE request_id=?", (request_id,))
                return False
            con.execute("UPDATE pending_devices SET approved=1 WHERE request_id=?", (request_id,))
            return True

    def exchange(self, request_id: str, client_nonce: str) -> dict | None:
        if not isinstance(request_id, str) or len(request_id) > 100 or not isinstance(client_nonce, str) or len(client_nonce) > 160:
            return None
        with self._connect() as con:
            record = con.execute(
                "SELECT * FROM pending_devices WHERE request_id=? AND approved=1 AND expires>=?",
                (request_id, int(time.time()))
            ).fetchone()
            if record is None or not hmac.compare_digest(record["client_nonce_hash"], digest(client_nonce)):
                return None
            device_id = secrets.token_hex(16)
            credential = secrets.token_urlsafe(40)
            con.execute(
                "INSERT INTO devices(id,credential_hash,label,device_type,created) VALUES(?,?,?,?,?)",
                (device_id, digest(credential), record["label"], record["device_type"], int(time.time()))
            )
            con.execute("DELETE FROM pending_devices WHERE request_id=?", (request_id,))
        return {"device_id": device_id, "credential": credential}

    def authenticate(self, device_id: str, credential: str) -> dict | None:
        if not isinstance(device_id, str) or not re.fullmatch(r"[0-9a-f]{32}", device_id):
            return None
        if not isinstance(credential, str) or len(credential) > 160:
            return None
        with self._connect() as con:
            row = con.execute("SELECT id,credential_hash,label,device_type,status,created,last_seen "
                              "FROM devices WHERE id=? AND status='active'", (device_id,)).fetchone()
            if row is None or not hmac.compare_digest(row["credential_hash"], digest(credential)):
                return None
            return {k: row[k] for k in ("id", "label", "device_type", "created", "last_seen")}

    def heartbeat(self, device_id: str, credential: str) -> bool:
        if self.authenticate(device_id, credential) is None:
            return False
        with self._connect() as con:
            con.execute("UPDATE devices SET last_seen=? WHERE id=? AND status='active'",
                        (int(time.time()), device_id))
        return True

    def list_pending(self) -> list[dict]:
        with self._connect() as con:
            return [{"request_id": row["request_id"], "label": row["label"],
                     "platform": row["device_type"], "expires": row["expires"],
                     "approved": bool(row["approved"])}
                    for row in con.execute(
                        "SELECT request_id,label,device_type,expires,approved FROM pending_devices "
                        "WHERE expires>=? ORDER BY created DESC LIMIT 20", (int(time.time()),))]

    def list_devices(self) -> list[dict]:
        with self._connect() as con:
            return [
                {"id": row["id"], "name": row["label"], "platform": row["device_type"],
                 "status": row["status"], "last_seen": row["last_seen"]}
                for row in con.execute("SELECT id,label,device_type,status,last_seen FROM devices ORDER BY created")
            ]

    def revoke(self, device_id: str) -> bool:
        if not isinstance(device_id, str) or not re.fullmatch(r"[0-9a-f]{32}", device_id):
            return False
        with self._connect() as con:
            result = con.execute("UPDATE devices SET status='revoked' WHERE id=? AND status='active'", (device_id,))
            return result.rowcount == 1
