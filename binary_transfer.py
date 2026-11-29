"""M6.2 constant-memory, capability-bound binary chunk relay protocol.

Local core only. Never opens user paths or executes commands. In-memory chunk
slot and metadata mean progress can survive transient HTTP retry but NOT
a gateway restart. Server/agent endpoints are separate milestones.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from transfer_grants import TransferGrants

CHUNK_BYTES = 64 * 1024
MAX_JOBS = 4
TRANSFER_TTL = 3600
LEASE_TTL = 60
MAX_FILE_BYTES = 2 * 1024**3
SAFE_FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,120}\Z")
SAFE_HASH = re.compile(r"[a-f0-9]{64}\Z")
SAFE_TOKEN = re.compile(r"[A-Za-z0-9_-]{20,100}\Z")
RESERVED = frozenset({"con","prn","aux","nul",*[f"com{i}" for i in range(1,10)],
                       *[f"lpt{i}" for i in range(1,10)]})


class ChunkRelayError(ValueError):
    pass


def check_filename(value: str) -> str:
    if (not isinstance(value,str) or not SAFE_FILENAME.fullmatch(value) or
        value.startswith(".") or value.endswith((".", " ")) or
        value.split(".",1)[0].lower() in RESERVED):
        raise ChunkRelayError("Invalid transfer filename")
    return value


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


@dataclass
class Transfer:
    id: str
    source: str
    destination: str
    source_grant: str
    destination_grant: str
    source_path: str
    destination_path: str
    filename: str
    total_bytes: int
    sha256: str
    created: int
    expires: int
    offset: int = 0
    state: str = "queued"
    lease_digest: str | None = None
    lease_expires: int = 0
    chunk: bytes | None = None
    chunk_digest: str | None = None
    chunk_offset: int = 0
    completed_at: int | None = None


class BinaryChunkRelay:
    """One bounded binary chunk in RAM per owner-authorized transfer.

    Every state transition rechecks the owner-granted path scopes. Revoking a
    grant stops subsequent operations, including acknowledgement.
    """

    def __init__(self, grants: TransferGrants):
        self.grants = grants
        self._lock = threading.RLock()
        self._jobs: dict[str,Transfer] = {}

    def _permit(self, transfer: Transfer) -> bool:
        return (self.grants.permits(transfer.source_grant, transfer.source,
                                   "send", transfer.source_path, transfer.total_bytes)
                and self.grants.permits(transfer.destination_grant, transfer.destination,
                                        "receive", transfer.destination_path, transfer.total_bytes))

    def _clean(self, now: int):
        for job in self._jobs.values():
            if now >= job.expires and job.state not in ("cancelled","delivered","expired","failed"):
                job.state="expired"
                job.chunk=None
                job.lease_digest=None
        terminal=[key for key,job in self._jobs.items()
                  if job.state in ("cancelled","delivered","expired","failed")]
        for key in terminal[:-16]:
            self._jobs.pop(key,None)

    def create(self, *, source: str, destination: str, source_grant: str,
               destination_grant: str, source_path: str, destination_path: str,
               filename: str, total_bytes: int, sha256: str,
               owner_confirmed: bool = False) -> dict:
        if owner_confirmed is not True or source == destination:
            raise ChunkRelayError("Owner request for two devices required")
        check_filename(filename)
        if type(total_bytes) is not int or not (1 <= total_bytes <= MAX_FILE_BYTES):
            raise ChunkRelayError("Invalid file length")
        if not isinstance(sha256,str) or not SAFE_HASH.fullmatch(sha256):
            raise ChunkRelayError("Invalid complete-file hash")
        if not (self.grants.permits(source_grant,source,"send",source_path,total_bytes)
                and self.grants.permits(destination_grant,destination,"receive",
                                        destination_path,total_bytes)):
            raise ChunkRelayError("File grant missing or denied")
        with self._lock:
            now=int(time.time())
            self._clean(now)
            if sum(t.state not in ("cancelled","delivered","expired","failed")
                   for t in self._jobs.values()) >= MAX_JOBS:
                raise ChunkRelayError("Too many active file jobs")
            job_id=secrets.token_urlsafe(27)
            self._jobs[job_id]=Transfer(
                job_id,source,destination,source_grant,destination_grant,
                source_path,destination_path,filename,total_bytes,sha256,now,
                now+TRANSFER_TTL)
            return self.receipt(job_id,owner_confirmed=True)

    def source_claim(self, source: str) -> dict | None:
        with self._lock:
            now=int(time.time())
            self._clean(now)
            for job in self._jobs.values():
                if job.source!=source or (job.state not in ("queued","source_leased")):
                    continue
                if not self._permit(job):
                    job.state="cancelled"
                    job.chunk=None
                    job.lease_digest=None
                    continue
                if job.state=="source_leased" and now<job.lease_expires:
                    continue
                token=secrets.token_urlsafe(36)
                job.lease_digest=hash_token(token)
                job.lease_expires=now+LEASE_TTL
                job.state="source_leased"
                return {"id":job.id, "lease":token,"offset":job.offset,
                        "max_bytes":min(CHUNK_BYTES,job.total_bytes-job.offset),
                        "total_bytes":job.total_bytes,
                        "file_sha256":job.sha256,
                        "source_path":job.source_path,
                        "deadline_epoch":min(job.expires,job.lease_expires)}
            return None

    def source_submit(self, source: str, job_id: str, lease: str,
                      offset: int, data: bytes) -> bool:
        if (not isinstance(source,str) or not isinstance(job_id,str) or
            not isinstance(lease,str) or not SAFE_TOKEN.fullmatch(lease) or
            type(offset) is not int or not isinstance(data,bytes) or
            not (1 <= len(data) <= CHUNK_BYTES)):
            return False
        with self._lock:
            now=int(time.time())
            self._clean(now)
            job=self._jobs.get(job_id)
            if not job or job.source!=source or job.state!="source_leased":
                return False
            if (not job.lease_digest or now>=job.lease_expires or
                offset!=job.offset or
                len(data)>job.total_bytes-job.offset or
                not secrets.compare_digest(job.lease_digest,hash_token(lease))):
                return False
            if not self._permit(job):
                job.state="cancelled"
                job.lease_digest=None
                return False
            job.chunk=data
            job.chunk_offset=offset
            job.chunk_digest=hashlib.sha256(data).hexdigest()
            job.lease_digest=None
            job.state="available"
            return True

    def destination_claim(self, destination: str) -> dict | None:
        with self._lock:
            now=int(time.time())
            self._clean(now)
            for job in self._jobs.values():
                if job.destination!=destination or job.state not in ("available","dest_leased"):
                    continue
                if not self._permit(job):
                    job.state="cancelled"
                    job.chunk=None
                    job.lease_digest=None
                    continue
                if job.state=="dest_leased" and now<job.lease_expires:
                    continue
                token=secrets.token_urlsafe(36)
                job.lease_digest=hash_token(token)
                job.lease_expires=now+LEASE_TTL
                job.state="dest_leased"
                return {"id":job.id,"lease":token,"offset":job.chunk_offset,
                        "data":job.chunk,"chunk_sha256":job.chunk_digest,
                        "total_bytes":job.total_bytes,
                        "file_sha256":job.sha256,"filename":job.filename,
                        "destination_path":job.destination_path,
                        "deadline_epoch":min(job.expires,job.lease_expires)}
            return None

    def destination_ack(self,destination: str,job_id: str,lease: str,
                        offset: int,chunk_sha256: str,
                        *,final_sha256: str | None = None) -> bool:
        if (not isinstance(job_id,str) or not isinstance(lease,str) or
            not SAFE_TOKEN.fullmatch(lease) or type(offset) is not int or
            not isinstance(chunk_sha256,str) or not SAFE_HASH.fullmatch(chunk_sha256)):
            return False
        with self._lock:
            now=int(time.time())
            self._clean(now)
            job=self._jobs.get(job_id)
            if not job or job.destination!=destination or job.state!="dest_leased":
                return False
            if (not job.lease_digest or now>=job.lease_expires or
                not secrets.compare_digest(job.lease_digest,hash_token(lease))
                or offset!=job.chunk_offset or not job.chunk or
                not secrets.compare_digest(job.chunk_digest or "",chunk_sha256)):
                return False
            final=(job.offset+len(job.chunk)==job.total_bytes)
            if final:
                if not isinstance(final_sha256,str) or not secrets.compare_digest(
                    final_sha256,job.sha256):
                    return False
            elif final_sha256 is not None:
                return False
            if not self._permit(job):
                job.state="cancelled"
                job.chunk=None
                job.lease_digest=None
                return False
            job.offset+=len(job.chunk)
            job.chunk=None
            job.chunk_digest=None
            job.lease_digest=None
            if final:
                job.state="delivered"
                job.completed_at=now
            else:
                job.state="queued"
            return True

    def list_receipts(self, *, owner_confirmed: bool=False) -> list[dict]:
        if owner_confirmed is not True:
            return []
        with self._lock:
            self._clean(int(time.time()))
            return [self.receipt(key,owner_confirmed=True)
                    for key in list(self._jobs)[-12:]]

    def cancel(self,job_id: str,*,owner_confirmed: bool=False) -> bool:
        if owner_confirmed is not True or not isinstance(job_id,str):
            return False
        with self._lock:
            job=self._jobs.get(job_id)
            if not job or job.state in ("delivered","expired","failed","cancelled"):
                return False
            job.state="cancelled"
            job.chunk=None
            job.lease_digest=None
            return True

    def receipt(self,job_id: str,*,owner_confirmed: bool=False) -> dict | None:
        if owner_confirmed is not True or not isinstance(job_id,str):
            return None
        with self._lock:
            self._clean(int(time.time()))
            job=self._jobs.get(job_id)
            if not job:
                return None
            return {"id":job.id,"source":job.source,"destination":job.destination,
                    "filename":job.filename,"total_bytes":job.total_bytes,
                    "sent_bytes":job.offset,"state":job.state,
                    "expires":job.expires,"completed":job.completed_at is not None}
