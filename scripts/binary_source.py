"""M6.3 non-executable, scoped binary file reader. Never opens directories for listing.

Agent validates a locally configured root before opening any owner-issued exact
path. A byte-range is read only after validating identity, no-follow link checks,
size/cap and whole-file SHA-256. No command execution or arbitrary URL calls.
"""
from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import Iterator

from binary_transfer import CHUNK_BYTES, SAFE_HASH
from transfer_grants import inside_scope, normalized_scope, TransferGrantError


class BinarySourceError(ValueError):
    pass


def _safe_components(root: Path, candidate: Path) -> None:
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        raise BinarySourceError("Requested file outside approved local root") from exc
    if not relative.parts or any(p in (".","..") for p in relative.parts):
        raise BinarySourceError("Invalid relative file path")
    for folder in (root, *root.parents):
        try:
            meta = folder.lstat()
        except OSError as exc:
            raise BinarySourceError("Approved root unavailable") from exc
        if stat.S_ISLNK(meta.st_mode) or bool(getattr(meta, "st_file_attributes", 0) & 0x400):
            raise BinarySourceError("Approved root redirects elsewhere")
    current = root
    for component in relative.parts[:-1]:
        current = current / component
        try:
            meta = current.lstat()
        except OSError as exc:
            raise BinarySourceError("Unreachable source directory") from exc
        if not stat.S_ISDIR(meta.st_mode) or stat.S_ISLNK(meta.st_mode) or bool(
                getattr(meta, "st_file_attributes", 0) & 0x400):
            raise BinarySourceError("Unsafe path component")


def _safe_open(root: Path, candidate: Path):
    _safe_components(root, candidate)
    try:
        before = candidate.lstat()
        if not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode) or bool(
                getattr(before, "st_file_attributes", 0) & 0x400):
            raise BinarySourceError("Source file is not regular")
        if getattr(before, "st_nlink", 1) != 1:
            raise BinarySourceError("Hardlinked source refused")
        flags = os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0)
        fd = os.open(candidate, flags)
    except OSError as exc:
        raise BinarySourceError("Source unavailable") from exc
    try:
        after = os.fstat(fd)
        if not stat.S_ISREG(after.st_mode) or bool(
                getattr(after, "st_file_attributes",0) & 0x400):
            raise BinarySourceError("Unsafe open file")
        if (before.st_dev,before.st_ino,before.st_size) != (
                after.st_dev,after.st_ino,after.st_size):
            raise BinarySourceError("Source changed during opening")
        if getattr(after, "st_nlink", 1) != 1:
            raise BinarySourceError("Hardlinked source refused")
        return fd, after
    except BaseException:
        os.close(fd)
        raise


def read_bounded_chunk(*, configured_root: Path, exact_path: str,
                       offset: int, max_bytes: int, expected_size: int,
                       expected_sha256: str, kind: str | None = None) -> bytes:
    """Fail closed on path redirection, changed sizes, checksum or offset.

    Whole-file digest is recomputed per lease to bind the remote request to
    exactly one local file without tracking persistent handles across restarts.
    This costs I/O for large files and is a pilot, not final 2GiB performance.
    """
    if type(offset) is not int or type(max_bytes) is not int or type(expected_size) is not int:
        raise BinarySourceError("Invalid requested range")
    if not (0 <= offset < expected_size <= 2*1024**3 and
            1 <= max_bytes <= CHUNK_BYTES and offset+max_bytes <= expected_size):
        raise BinarySourceError("Requested range invalid")
    if not isinstance(expected_sha256,str) or not SAFE_HASH.fullmatch(expected_sha256):
        raise BinarySourceError("Invalid expected SHA-256")
    if not isinstance(configured_root,Path) or not configured_root.is_absolute():
        raise BinarySourceError("Operator root must be absolute")
    kind = kind or ("windows" if os.name == "nt" else "linux")
    try:
        normalized = normalized_scope(exact_path,kind)
        normalized_root = normalized_scope(
            str(configured_root) if kind != "windows" else str(configured_root).replace("/",chr(92)),kind)
    except TransferGrantError as exc:
        raise BinarySourceError("Invalid configured source") from exc
    if not inside_scope(normalized_root,normalized,kind):
        raise BinarySourceError("Owner file outside operator-approved root")
    candidate = Path(exact_path)
    root = configured_root
    fd, metadata = _safe_open(root,candidate)
    try:
        if metadata.st_size != expected_size:
            raise BinarySourceError("Source size changed")
        digest = hashlib.sha256()
        while True:
            block = os.read(fd,1024*1024)
            if not block: break
            digest.update(block)
        if digest.hexdigest() != expected_sha256:
            raise BinarySourceError("Source content changed")
        os.lseek(fd,offset,os.SEEK_SET)
        output = os.read(fd,max_bytes)
        if len(output) != max_bytes:
            raise BinarySourceError("Short read")
        return output
    finally:
        os.close(fd)
