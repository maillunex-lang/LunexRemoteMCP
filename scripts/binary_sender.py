"""M6 source-only binary file reader for an owner-granted exact path.

No remote directory enumeration, writes, shell, deletion or commands.
Additional LOCAL gate: ~/.lunex-agent/file-roots.json lists path roots allowed
by this machine's operator. Server grant + explicit job + local roots all needed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path
from typing import Any

MAX_CHUNK = 64 * 1024
MAX_FILE = 2 * 1024**3
PATH_LIMIT = 512
SHA = re.compile(r"[0-9a-f]{64}\Z")
ID = re.compile(r"[A-Za-z0-9_-]{20,100}\Z")
REPARSE = getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400)
# One verification per immutable job/file identity, not a 2 GiB rehash per 64 KiB.
_VERIFIED: dict[str, tuple] = {}


class UnsafeBinarySource(ValueError):
    pass


def default_roots_config() -> Path:
    return Path.home()/".lunex-agent"/"file-roots.json"


def load_roots(path: Path | None = None) -> list[Path]:
    cfg=default_roots_config() if path is None else path
    if not cfg.is_file() or cfg.is_symlink() or cfg.stat().st_size>4096:
        return []
    try:
        roots=json.loads(cfg.read_text(encoding="utf-8"))
    except (ValueError, UnicodeError, OSError):
        return []
    if not isinstance(roots,list) or len(roots)>16:
        return []
    parsed=[]
    for root in roots:
        if not isinstance(root,str) or len(root)>PATH_LIMIT:
            return []
        r=Path(root)
        if not r.is_absolute() or os.path.normpath(str(r))!=str(r):
            return []
        parsed.append(r)
    return parsed


def _safe_components(path: Path) -> bool:
    if not path.is_absolute():
        return False
    for part in (path,*path.parents):
        try:
            meta=part.lstat()
        except OSError:
            return False
        if stat.S_ISLNK(meta.st_mode) or bool(getattr(meta,"st_file_attributes",0)&REPARSE):
            return False
    return True


def _within(base: Path, candidate: Path) -> bool:
    try:
        b=os.path.normcase(os.path.abspath(str(base)))
        c=os.path.normcase(os.path.abspath(str(candidate)))
        return os.path.commonpath((b,c))==b
    except (ValueError, OSError):
        return False


def safe_open_exact(exact_path: str, roots: list[Path], expected_size: int):
    if (not isinstance(exact_path,str) or len(exact_path)>PATH_LIMIT or
        not isinstance(expected_size,int) or isinstance(expected_size,bool) or
        not (1<=expected_size<=MAX_FILE)):
        raise UnsafeBinarySource("Invalid source request")
    source=Path(exact_path)
    if (not source.is_absolute() or os.path.normpath(exact_path)!=exact_path or
        ".." in source.parts or not roots or
        not any(_within(root,source) and _safe_components(root) for root in roots)):
        raise UnsafeBinarySource("Source outside locally approved directories")
    if not _safe_components(source):
        raise UnsafeBinarySource("Source redirects are disallowed")
    try:
        before=source.lstat()
    except OSError as exc:
        raise UnsafeBinarySource("Source unavailable") from exc
    if not stat.S_ISREG(before.st_mode) or before.st_size != expected_size:
        raise UnsafeBinarySource("Unexpected source metadata")
    if os.name!="nt" and before.st_nlink!=1:
        raise UnsafeBinarySource("Hardlinked source disallowed")
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)
    try:
        fd=os.open(str(source),flags)
    except OSError as exc:
        raise UnsafeBinarySource("Unable to open source") from exc
    after=os.fstat(fd)
    if (not stat.S_ISREG(after.st_mode) or
        (after.st_ino,after.st_dev)!=(before.st_ino,before.st_dev) or
        after.st_size!=expected_size or
        (os.name!="nt" and after.st_nlink!=1)):
        os.close(fd)
        raise UnsafeBinarySource("Source changed during open")
    return fd,after


def check_file_hash(fd: int, expected_sha: str, size: int) -> None:
    if not isinstance(expected_sha,str) or not SHA.fullmatch(expected_sha):
        raise UnsafeBinarySource("Invalid expected SHA-256")
    sha=hashlib.sha256()
    remaining=size
    os.lseek(fd,0,os.SEEK_SET)
    while remaining>0:
        data=os.read(fd,min(MAX_CHUNK,remaining))
        if not data:
            raise UnsafeBinarySource("Source truncated")
        sha.update(data)
        remaining-=len(data)
    if not __import__("hmac").compare_digest(sha.hexdigest(),expected_sha):
        raise UnsafeBinarySource("Source hash does not match the approved job")


def binary_source_once(client: Any, device_id: str, credential: str,
                       *, roots: list[Path] | None = None) -> bool:
    """One bounded source job poll and a single 64 KiB chunk upload."""
    headers={"Authorization":"Bearer "+credential}
    status,response=client.request("POST","/agent/binary/source",
                json_data={"device_id":device_id},headers=headers)
    if status in (401,403):
        raise PermissionError("Binary source device authorization denied")
    if status in (404,405):  # Gateway may still be on an older release.
        return False
    if status==429 or status>=500:
        raise ConnectionError("Temporary binary gateway failure")
    if status!=200:
        raise UnsafeBinarySource("Binary transfer source refused")
    job=response.get("job")
    if job is None:
        return False
    expected={"id","lease","offset","max_bytes","total_bytes","file_sha256",
              "source_path","deadline_epoch"}
    if not isinstance(job,dict) or set(job)!=expected:
        raise UnsafeBinarySource("Unexpected binary transfer job")
    if (not isinstance(job["id"],str) or not ID.fullmatch(job["id"]) or
        not isinstance(job["lease"],str) or not ID.fullmatch(job["lease"]) or
        type(job["offset"]) is not int or
        type(job["max_bytes"]) is not int or
        type(job["total_bytes"]) is not int or
        type(job["deadline_epoch"]) is not int or
        job["max_bytes"]<1 or job["max_bytes"]>MAX_CHUNK or
        job["offset"]<0 or job["offset"]>=job["total_bytes"] or
        job["offset"]+job["max_bytes"]>job["total_bytes"] or
        time.time()>=job["deadline_epoch"]):
        raise UnsafeBinarySource("Invalid binary transfer lease")
    allowed=load_roots() if roots is None else roots
    try:
        fd,meta=safe_open_exact(job["source_path"],allowed,job["total_bytes"])
        try:
            identity=(job["source_path"],meta.st_ino,meta.st_dev,meta.st_mtime_ns,
                      meta.st_size,job["file_sha256"])
            if _VERIFIED.get(job["id"]) != identity:
                check_file_hash(fd,job["file_sha256"],job["total_bytes"])
                if len(_VERIFIED)>=8:
                    _VERIFIED.clear()
                _VERIFIED[job["id"]]=identity
            os.lseek(fd,job["offset"],os.SEEK_SET)
            data=os.read(fd,job["max_bytes"])
            if len(data)!=job["max_bytes"] or os.fstat(fd).st_mtime_ns!=meta.st_mtime_ns:
                _VERIFIED.pop(job["id"],None)
                raise UnsafeBinarySource("Source changed during binary transfer")
        finally:
            os.close(fd)
    except (UnsafeBinarySource, OSError):
        # Never disclose a file path or other sensitive server error in logs.
        print("Owner-approved binary source unavailable; job will expire",flush=True)
        return False
    uploaded,_=client.request("POST","/agent/binary/submit",json_data={
        "device_id":device_id,"id":job["id"],"lease":job["lease"],
        "offset":job["offset"],"data_base64":base64.b64encode(data).decode("ascii")
    },headers=headers)
    if uploaded==200:
        print("Owner-approved binary chunk accepted",flush=True)
        return True
    if uploaded==409:
        return False
    if uploaded in (401,403):
        raise PermissionError("Binary source transfer authorization revoked")
    raise ConnectionError("Binary chunk upload failed")
