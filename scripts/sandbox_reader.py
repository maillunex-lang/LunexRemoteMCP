"""M4.1 local-only, fixed-directory, read-only text sandbox.

Not wired to the public MCP or device transport. Only the operator can choose
the sandbox root; a remote requester cannot supply an arbitrary filesystem path.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

MAX_LIST = 64
MAX_FILE_BYTES = 32 * 1024
MAX_READ_BYTES = 4096
ALLOWED_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.(?:txt|md|json)\Z")
# Prevent case-insensitive collisions with Windows virtual device names.
RESERVED_STEMS = frozenset({"con", "prn", "aux", "nul", *[f"com{i}" for i in range(1,10)],
                            *[f"lpt{i}" for i in range(1,10)]})
REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class SandboxError(ValueError):
    """Refused by fixed-directory sandbox policy."""


def default_root() -> Path:
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA")
        if not local:
            raise SandboxError("No Windows LOCALAPPDATA")
        return Path(local) / "LunexRemoteMCP" / "read-sandbox"
    return Path.home() / ".local" / "share" / "lunex-agent" / "read-sandbox"


def _filename(name: str) -> str:
    if not isinstance(name, str) or not ALLOWED_NAME.fullmatch(name):
        raise SandboxError("Unsafe sandbox filename")
    if name.split(".", 1)[0].lower() in RESERVED_STEMS:
        raise SandboxError("Reserved Windows filename")
    return name


def _is_reparse(meta: os.stat_result) -> bool:
    return bool(getattr(meta, "st_file_attributes", 0) & REPARSE_FLAG)


def _root(folder: Path) -> Path:
    if not isinstance(folder, Path) or not folder.is_absolute():
        raise SandboxError("Fixed absolute sandbox root required")
    if not folder.is_dir():
        raise SandboxError("Sandbox directory absent")
    # Reject any symlink/reparse point in the root itself and its ancestors.
    for part in (folder, *folder.parents):
        try:
            meta = part.lstat()
        except OSError as exc:
            raise SandboxError("Invalid sandbox root") from exc
        if stat.S_ISLNK(meta.st_mode) or _is_reparse(meta):
            raise SandboxError("Sandbox root contains a redirect")
    return folder


def _candidate(folder: Path, name: str) -> tuple[Path, os.stat_result]:
    path = folder / _filename(name)
    try:
        meta = path.lstat()
    except OSError as exc:
        raise SandboxError("File unavailable") from exc
    if not stat.S_ISREG(meta.st_mode) or _is_reparse(meta):
        raise SandboxError("Non-regular or redirected file")
    if meta.st_size < 0 or meta.st_size > MAX_FILE_BYTES:
        raise SandboxError("File exceeds sandbox size limit")
    if os.name != "nt" and meta.st_nlink != 1:
        raise SandboxError("Hardlinked files are disallowed")
    return path, meta


def list_text_files(folder: Path) -> list[dict]:
    folder = _root(folder)
    results = []
    try:
        with os.scandir(folder) as entries:
            for entry in entries:
                if not ALLOWED_NAME.fullmatch(entry.name):
                    continue
                try:
                    path, meta = _candidate(folder, entry.name)
                except SandboxError:
                    continue
                results.append({"name": path.name, "size": meta.st_size})
                if len(results) > MAX_LIST:
                    raise SandboxError("Too many sandbox files")
    except OSError as exc:
        raise SandboxError("Unable to list sandbox") from exc
    return sorted(results, key=lambda x: x["name"])


def read_text_file(folder: Path, name: str) -> dict:
    folder = _root(folder)
    path, before = _candidate(folder, name)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise SandboxError("Unable to open sandbox file") from exc
    try:
        after = os.fstat(descriptor)
        if not stat.S_ISREG(after.st_mode) or _is_reparse(after):
            raise SandboxError("Unsafe open file")
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise SandboxError("File was replaced while opening")
        if after.st_size > MAX_FILE_BYTES:
            raise SandboxError("File exceeds sandbox size limit")
        if os.name != "nt" and after.st_nlink != 1:
            raise SandboxError("Hardlinked files are disallowed")
        # Must never follow a path supplied by a remote client.
        data = os.read(descriptor, MAX_READ_BYTES + 1)
    finally:
        os.close(descriptor)
    try:
        content = data[:MAX_READ_BYTES].decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SandboxError("Text must be UTF-8") from exc
    return {"name": name, "text": content, "truncated": len(data) > MAX_READ_BYTES}
