"""M4.2A local-only ephemeral text file relay, NOT registered as a remote route.

Owner-created tickets only. Endpoints and agent client integration are separately
gated. No filesystem reads/writes happen in this module.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any

from security_policy import SecurityPolicy, validate_device

MAX_BYTES = 4096
MAX_TRANSFERS = 8
TTL_SECONDS = 180
LEASE_SECONDS = 45
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.(?:txt|md|json)\Z")
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{36,100}\Z")
RESERVED = frozenset({"con", "prn", "aux", "nul", *[f"com{i}" for i in range(1,10)],
                       *[f"lpt{i}" for i in range(1,10)]})


class FileRelayError(ValueError):
    pass


def check_basename(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise FileRelayError("Invalid sandbox filename")
    if name.split(".", 1)[0].lower() in RESERVED:
        raise FileRelayError("Reserved device name")
    return name


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


@dataclass
class _Ticket:
    id: str
    source: str
    destination: str
    filename: str
    created: int
    expires: int
    src_grant: int
    dst_grant: int
    state: str = "queued"
    lease_digest: str | None = None
    lease_until: int = 0
    data: str | None = None
    digest: str | None = None
    delivered: bool = False


class EphemeralFileRelay:
    """Small UTF-8 transfers via owner-approved ephemeral tickets.

    In-memory only; reboot destroys pending payloads. No bearer credentials,
    file paths, passwords or filesystem objects are retained.
    """

    def __init__(self, security: SecurityPolicy, registry: Any):
        self.security = security
        self.registry = registry
        self._lock = threading.RLock()
        self._tickets: dict[str, _Ticket] = {}

    def _grant(self, device_id: str) -> int:
        validate_device(device_id)
        # A monotonic audit event ID prevents old tickets from reviving if the
        # owner changes deny -> readonly, even several times in one second.
        with sqlite3.connect(f"file:{self.security.path}?mode=ro", uri=True) as db:
            row = db.execute(
                "SELECT id FROM audit_events WHERE device_id=? AND event='policy.change' "
                "ORDER BY id DESC LIMIT 1", (device_id,)
            ).fetchone()
        return int(row[0]) if row else 0

    def _permit(self, device_id: str) -> bool:
        records = self.registry.list_devices()
        if not any(d["id"] == device_id and d["status"] == "active" for d in records):
            return False
        # This pilot is restricted to devices with explicit readonly policy.
        return (self.security.policy(device_id)["policy"] == "readonly" and
                self.security.evaluate(device_id, "files.read")["allowed"])

    def _prune(self, now: int) -> None:
        for ticket in list(self._tickets.values()):
            if ticket.state not in ("cancelled", "delivered", "expired") and now >= ticket.expires:
                ticket.state = "expired"
                ticket.data = None
                ticket.lease_digest = None
        # Keep a bounded number of terminal receipts in memory, not content.
        finished = [i for i,t in self._tickets.items() if t.state in ("cancelled","delivered","expired")]
        for identifier in finished[:-16]:
            self._tickets.pop(identifier, None)

    def _current(self, ticket: _Ticket) -> bool:
        return (self._permit(ticket.source) and self._permit(ticket.destination) and
                self._grant(ticket.source) == ticket.src_grant and
                self._grant(ticket.destination) == ticket.dst_grant)

    def create(self, source: str, destination: str, filename: str,
               *, owner_authenticated: bool = False) -> dict:
        validate_device(source)
        validate_device(destination)
        check_basename(filename)
        if source == destination or owner_authenticated is not True:
            raise FileRelayError("Owner approval and two different devices required")
        with self._lock:
            now = int(time.time())
            self._prune(now)
            active = sum(t.state in ("queued","source_leased","available","dest_leased")
                         for t in self._tickets.values())
            if active >= MAX_TRANSFERS:
                raise FileRelayError("Too many active transfers")
            if not self._permit(source) or not self._permit(destination):
                raise FileRelayError("Device policy or pairing denies file transfer")
            identifier = secrets.token_urlsafe(27)
            self._tickets[identifier] = _Ticket(
                identifier, source, destination, filename, now, now + TTL_SECONDS,
                self._grant(source), self._grant(destination))
            return {"id": identifier, "filename": filename, "expires": now + TTL_SECONDS,
                    "state": "queued"}

    def claim_source(self, source: str) -> dict | None:
        validate_device(source)
        with self._lock:
            now = int(time.time())
            self._prune(now)
            for ticket in self._tickets.values():
                if ticket.source != source or ticket.state != "queued":
                    continue
                if not self._current(ticket):
                    ticket.state = "cancelled"
                    continue
                lease = secrets.token_urlsafe(36)
                ticket.lease_digest = _hash(lease)
                ticket.lease_until = now + LEASE_SECONDS
                ticket.state = "source_leased"
                return {"id": ticket.id, "filename": ticket.filename, "lease": lease,
                        "deadline_epoch": min(ticket.expires, ticket.lease_until)}
            return None

    def submit_text(self, source: str, transfer_id: str, lease: str, value: str) -> bool:
        validate_device(source)
        if not isinstance(value, str) or not isinstance(transfer_id, str):
            return False
        if not isinstance(lease, str) or not TOKEN_RE.fullmatch(lease):
            return False
        try:
            raw = value.encode("utf-8", errors="strict")
        except UnicodeError:
            return False
        if len(raw) > MAX_BYTES or any(ch < 32 and ch not in (9,10,13) for ch in raw):
            return False
        with self._lock:
            now = int(time.time())
            self._prune(now)
            ticket = self._tickets.get(transfer_id)
            if (ticket is None or ticket.source != source or ticket.state != "source_leased"
                    or now >= ticket.lease_until or not ticket.lease_digest
                    or not secrets.compare_digest(ticket.lease_digest, _hash(lease))):
                return False
            if not self._current(ticket):
                ticket.state = "cancelled"
                return False
            ticket.data = value
            ticket.digest = hashlib.sha256(raw).hexdigest()
            ticket.lease_digest = None
            ticket.state = "available"
            return True

    def claim_destination(self, destination: str) -> dict | None:
        validate_device(destination)
        with self._lock:
            now = int(time.time())
            self._prune(now)
            for ticket in self._tickets.values():
                if ticket.destination != destination or ticket.state != "available":
                    continue
                if not self._current(ticket):
                    ticket.state = "cancelled"
                    ticket.data = None
                    continue
                lease = secrets.token_urlsafe(36)
                ticket.lease_digest = _hash(lease)
                ticket.lease_until = now + LEASE_SECONDS
                ticket.state = "dest_leased"
                return {"id": ticket.id, "filename": ticket.filename, "text": ticket.data,
                        "source": ticket.source,
                        "sha256": ticket.digest, "lease": lease,
                        "deadline_epoch": min(ticket.expires,ticket.lease_until)}
            return None

    def acknowledge(self, destination: str, transfer_id: str, lease: str,
                    sha256: str) -> bool:
        validate_device(destination)
        if not isinstance(lease, str) or not TOKEN_RE.fullmatch(lease):
            return False
        if not isinstance(transfer_id, str):
            return False
        if not isinstance(sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", sha256):
            return False
        with self._lock:
            now = int(time.time())
            self._prune(now)
            ticket = self._tickets.get(transfer_id)
            if (not ticket or ticket.destination != destination or ticket.state != "dest_leased"
                    or now >= ticket.lease_until or not ticket.lease_digest
                    or not secrets.compare_digest(ticket.lease_digest, _hash(lease))
                    or not secrets.compare_digest(ticket.digest or "", sha256)):
                return False
            if not self._current(ticket):
                ticket.state = "cancelled"
                ticket.data = None
                return False
            ticket.state = "delivered"
            ticket.data = None
            ticket.lease_digest = None
            ticket.delivered = True
            return True

    def cancel(self, transfer_id: str, *, owner_authenticated: bool = False) -> bool:
        if owner_authenticated is not True or not isinstance(transfer_id, str):
            return False
        with self._lock:
            ticket = self._tickets.get(transfer_id)
            if not ticket or ticket.state in ("delivered","cancelled","expired"):
                return False
            ticket.data = None
            ticket.lease_digest = None
            ticket.state = "cancelled"
            return True

    def list_receipts(self, *, owner_authenticated: bool = False) -> list[dict]:
        if owner_authenticated is not True:
            return []
        with self._lock:
            self._prune(int(time.time()))
            return [{"id": job.id, "filename": job.filename,
                     "state": job.state, "delivered": job.delivered}
                    for job in list(self._tickets.values())[-16:]]

    def receipt(self, transfer_id: str, *, owner_authenticated: bool = False) -> dict | None:
        if owner_authenticated is not True or not isinstance(transfer_id, str):
            return None
        with self._lock:
            self._prune(int(time.time()))
            ticket = self._tickets.get(transfer_id)
            if ticket is None:
                return None
            return {"id": ticket.id, "filename": ticket.filename, "state": ticket.state,
                    "source": ticket.source, "destination": ticket.destination,
                    "expires": ticket.expires, "delivered": ticket.delivered}
