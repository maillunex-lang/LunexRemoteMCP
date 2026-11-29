"""M4.5-F1 typed scoped file operations; no subprocess or command execution.

Agent opt-in is mandatory. The configured root is locally chosen, never supplied
by MCP. All paths are relative within the root, and no reparse traversal is
allowed. Mutations are restricted to that root with optimistic digests, atomic
replace and bounded on-root backups. Windows production acceptance additionally
requires an independent ACL/TOCTOU audit; this module is NOT enabled by default.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import stat
import tempfile
import time
from pathlib import Path

READ_OPERATIONS = frozenset({
    "drives", "list", "stat", "search", "read", "read_lines", "sha256",
})
WRITE_OPERATIONS = frozenset({
    "create_file", "mkdir", "edit", "copy", "move", "delete",
})
OPERATIONS = READ_OPERATIONS | WRITE_OPERATIONS
MAX_TEXT = 32768
MAX_RESULT_ITEMS = 100
MAX_FILE = 8 * 1024 * 1024
MAX_HASH_FILE = 256 * 1024 * 1024
MAX_SEARCH_VISITS = 400
MAX_SEARCH_DEPTH = 3
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
SAFE_SHA = re.compile(r"^[0-9a-f]{64}$")
RESERVED = {"con", "prn", "aux", "nul", *[f"com{i}" for i in range(1, 10)],
            *[f"lpt{i}" for i in range(1, 10)]}
INTERNAL = {".lunex-backups", ".lunex-trash"}

class BrokerError(ValueError):
    pass

def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def _safe_relative(name: str, *, empty: bool = False) -> tuple[str, ...]:
    if not isinstance(name, str) or len(name) > 512:
        raise BrokerError("Invalid relative path")
    if not name:
        if empty:
            return ()
        raise BrokerError("Empty path")
    if name.startswith(("/", "\\")) or "\\" in name or ":" in name or "\x00" in name:
        raise BrokerError("Absolute or device path denied")
    parts = name.split("/")
    if len(parts) > 12:
        raise BrokerError("Path too deep")
    for part in parts:
        if (not part or part in (".", "..") or part.casefold().startswith(".lunex-")
                or part.casefold() in INTERNAL or part.endswith((".", " "))
                or part.split(".")[0].lower() in RESERVED
                or any(ord(x) < 32 or x in '<>"|?*' for x in part)):
            raise BrokerError("Unsafe path component")
    return tuple(parts)

def _reject_redirect(path: Path, *, allow_absent: bool = False) -> None:
    for item in (path, *path.parents):
        if not item.exists() and not item.is_symlink():
            if item == path and allow_absent:
                continue
            raise BrokerError("Path component missing")
        meta = item.lstat()
        if stat.S_ISLNK(meta.st_mode) or bool(getattr(meta, "st_file_attributes", 0) & REPARSE):
            raise BrokerError("Symlink or reparse point denied")
        if getattr(meta, "st_nlink", 1) > 1 and item == path and path.is_file():
            raise BrokerError("Hardlinked file denied")

def _win_read_handle(path: Path, root: Path):
    """Open by Win32 handle, reject reparse and escape after OS resolution."""
    import ctypes
    import msvcrt
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                       wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    handle = create(str(path), 0x80 | 0x1, 1, None, 3, 0x00200000, None)
    invalid = ctypes.c_void_p(-1).value
    if handle in (None, invalid):
        raise BrokerError("Windows secure handle open failed")
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    try:
        get_path = kernel.GetFinalPathNameByHandleW
        get_path.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
        get_path.restype = wintypes.DWORD
        buf = ctypes.create_unicode_buffer(32768)
        length = get_path(handle, buf, len(buf), 0)
        if not length or length >= len(buf):
            raise BrokerError("Cannot verify final Win32 path")
        final = buf.value
        if final.startswith("\\\\?\\"):
            final = final[4:]
        origin = str(root.resolve(strict=True))
        if os.path.normcase(final) != os.path.normcase(origin) and not os.path.normcase(
                final).startswith(os.path.normcase(origin.rstrip("\\") + "\\")):
            raise BrokerError("Resolved handle escaped local root")
        class FileInfo(ctypes.Structure):
            _fields_ = [("dwFileAttributes", wintypes.DWORD),
                        ("ftCreationTime", wintypes.FILETIME), ("ftLastAccessTime", wintypes.FILETIME),
                        ("ftLastWriteTime", wintypes.FILETIME), ("dwVolumeSerialNumber", wintypes.DWORD),
                        ("nFileSizeHigh", wintypes.DWORD), ("nFileSizeLow", wintypes.DWORD),
                        ("nNumberOfLinks", wintypes.DWORD), ("nFileIndexHigh", wintypes.DWORD),
                        ("nFileIndexLow", wintypes.DWORD)]
        info = FileInfo()
        get_info = kernel.GetFileInformationByHandle
        get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(FileInfo)]
        if not get_info(handle, ctypes.byref(info)):
            raise BrokerError("Cannot inspect Win32 file handle")
        if info.dwFileAttributes & REPARSE or info.nNumberOfLinks != 1:
            raise BrokerError("Reparse or hardlink refused")
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        handle = None
        return fd
    finally:
        if handle is not None:
            close(handle)

class ScopedFileBroker:
    def __init__(self, configured_root: Path):
        if not isinstance(configured_root, Path) or not configured_root.is_absolute():
            raise BrokerError("Local absolute owner-configured root required")
        _reject_redirect(configured_root)
        if not configured_root.is_dir() or configured_root.parent == configured_root:
            raise BrokerError("Invalid root")
        if os.name == "nt" and len(configured_root.parts) < 3:
            raise BrokerError("Drive roots forbidden")
        self.root = configured_root.resolve(strict=True)
        self.identity = self._identity(self.root)

    @staticmethod
    def _identity(path: Path) -> tuple[int, int]:
        st = path.stat()
        return (st.st_dev, st.st_ino)

    def _check_root(self) -> None:
        _reject_redirect(self.root)
        if self._identity(self.root) != self.identity:
            raise BrokerError("Local root changed")

    def _path(self, name: str, *, empty: bool = False, create: bool = False) -> Path:
        self._check_root()
        parts = _safe_relative(name, empty=empty)
        current = self.root
        for i, part in enumerate(parts):
            current = current / part
            is_last = i == len(parts) - 1
            _reject_redirect(current, allow_absent=create and is_last)
            if not is_last and not current.is_dir():
                raise BrokerError("Parent is not a directory")
        if not parts:
            return self.root
        if not create and not current.exists():
            raise BrokerError("Path unavailable")
        return current

    def _read_bytes(self, path: Path, limit: int) -> bytes:
        self._check_root()
        if not path.is_file():
            raise BrokerError("Expected ordinary file")
        before = path.stat()
        if before.st_size > limit:
            raise BrokerError("File exceeds read quota")
        if os.name == "nt":
            fd = _win_read_handle(path, self.root)
        else:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or (
                    before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                raise BrokerError("File replaced during opening")
            chunks = []
            left = limit + 1
            while left:
                part = os.read(fd, min(65536, left))
                if not part:
                    break
                chunks.append(part)
                left -= len(part)
            data = b"".join(chunks)
            if len(data) > limit:
                raise BrokerError("Read overflow")
            after = os.fstat(fd)
            if (after.st_size, after.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns):
                raise BrokerError("File changed during reading")
            self._check_root()
            return data
        finally:
            os.close(fd)

    def _read_digest(self, path: Path, limit: int = MAX_HASH_FILE) -> str:
        return digest(self._read_bytes(path, limit))

    def _snapshot(self, path: Path) -> dict:
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & REPARSE):
            raise BrokerError("Unsafe filesystem entry")
        return {"kind": "directory" if stat.S_ISDIR(st.st_mode) else
                "file" if stat.S_ISREG(st.st_mode) else "other",
                "size": st.st_size, "modified_ns": st.st_mtime_ns}

    def _backup(self, target: Path, data: bytes) -> None:
        store = self.root / ".lunex-backups"
        if not store.exists():
            store.mkdir(mode=0o700)
        _reject_redirect(store)
        files = list(store.iterdir())
        if len(files) >= 128:
            raise BrokerError("Backup quota exhausted")
        if any(not p.is_file() or p.is_symlink() for p in files) or (
                sum(p.stat().st_size for p in files) + len(data) > 32 * 1024 * 1024):
            raise BrokerError("Backup storage quota exceeded")
        name = time.strftime("%Y%m%d%H%M%S") + "-" + os.urandom(6).hex() + ".bak"
        dest = store / name
        with dest.open("xb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())

    def _atomic_write(self, target: Path, raw: bytes, expected: str, *, limit: int = MAX_TEXT) -> dict:
        if len(raw) > limit:
            raise BrokerError("Write size exceeded")
        if expected != "missing" and not SAFE_SHA.fullmatch(expected):
            raise BrokerError("Expected SHA-256 required")
        old = None
        if target.exists():
            old = self._read_bytes(target, MAX_FILE)
            if expected == "missing" or digest(old) != expected:
                raise BrokerError("Concurrent target modification")
        elif expected != "missing":
            raise BrokerError("Expected existing file")
        self._check_root()
        fd, tmp = tempfile.mkstemp(prefix=".lunex-stage-", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as file:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
            if old is not None:
                self._backup(target, old)
                if self._read_digest(target, MAX_FILE) != expected:
                    raise BrokerError("Concurrent write detected")
            elif target.exists():
                raise BrokerError("Target created concurrently")
            self._check_root()
            _reject_redirect(target, allow_absent=True)
            if expected == "missing":
                os.link(tmp, target)
                os.unlink(tmp)
            else:
                os.replace(tmp, target)
            self._check_root()
            return {"sha256": digest(raw), "bytes": len(raw), "backed_up": old is not None}
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def perform(self, operation: str, args: dict, *, budget: int = MAX_HASH_FILE) -> dict:
        if type(budget) is not int or not 1 <= budget <= 2 * 1024**3:
            raise BrokerError("Invalid owner byte quota")
        if operation not in OPERATIONS or not isinstance(args, dict):
            raise BrokerError("Unknown typed operation")
        allowed = {"path", "start", "count", "pattern", "text", "expected_sha256",
                   "destination", "destination_expected_sha256"}
        if set(args) - allowed:
            raise BrokerError("Unexpected argument")
        name = args.get("path", "")
        if operation == "drives":
            self._check_root()
            return {"drives": [self.root.drive] if self.root.drive else ["/"],
                    "note": "Only operator-enabled drive is visible"}
        if operation == "list":
            folder = self._path(name, empty=True)
            if not folder.is_dir():
                raise BrokerError("Not a directory")
            entries = []
            for child in sorted(folder.iterdir(), key=lambda item: item.name.casefold()):
                if child.name.startswith(".lunex-"):
                    continue
                try:
                    _safe_relative(child.name)
                    _reject_redirect(child)
                    data = self._snapshot(child)
                except (BrokerError, OSError):
                    continue
                entries.append({"name": child.name, **data})
                if len(entries) > MAX_RESULT_ITEMS:
                    raise BrokerError("Too many entries")
            return {"entries": entries}
        if operation == "stat":
            return self._snapshot(self._path(name))
        if operation == "search":
            folder = self._path(name, empty=True)
            pattern = args.get("pattern", "*")
            if not isinstance(pattern, str) or not (1 <= len(pattern) <= 80) or "/" in pattern or "\\" in pattern:
                raise BrokerError("Invalid pattern")
            found = []
            pending = [(folder, 0)]
            visited = 0
            while pending:
                base, depth = pending.pop()
                _reject_redirect(base)
                for item in base.iterdir():
                    visited += 1
                    if visited > MAX_SEARCH_VISITS:
                        raise BrokerError("Search quota exceeded")
                    if item.name.startswith(".lunex-"):
                        continue
                    try:
                        _safe_relative(item.name)
                        _reject_redirect(item)
                    except (BrokerError, OSError):
                        continue
                    if fnmatch.fnmatchcase(item.name.casefold(), pattern.casefold()):
                        found.append(str(item.relative_to(self.root)).replace("\\", "/"))
                        if len(found) >= MAX_RESULT_ITEMS:
                            return {"matches": sorted(found), "truncated": True}
                    if item.is_dir() and depth < MAX_SEARCH_DEPTH:
                        pending.append((item, depth + 1))
            return {"matches": sorted(found), "truncated": False}
        if operation in {"read", "read_lines"}:
            path = self._path(name)
            text = self._read_bytes(path, min(MAX_TEXT, budget)).decode("utf-8", errors="strict")
            if operation == "read":
                return {"text": text, "sha256": digest(text.encode("utf-8"))}
            start, count = args.get("start", 1), args.get("count", 100)
            if type(start) is not int or type(count) is not int or not 1 <= start <= 1000000 or not 1 <= count <= 200:
                raise BrokerError("Invalid line range")
            lines = text.splitlines(keepends=True)
            return {"start": start, "total_lines": len(lines),
                    "text": "".join(lines[start - 1:start - 1 + count]),
                    "sha256": digest(text.encode("utf-8"))}
        if operation == "sha256":
            return {"sha256": self._read_digest(self._path(name), min(MAX_HASH_FILE, budget))}
        if operation == "mkdir":
            target = self._path(name, create=True)
            if target.exists():
                raise BrokerError("Directory exists")
            target.mkdir(mode=0o700)
            self._check_root()
            return {"created": True}
        if operation in {"create_file", "edit"}:
            target = self._path(name, create=operation == "create_file")
            value = args.get("text")
            if not isinstance(value, str):
                raise BrokerError("Text required")
            raw = value.encode("utf-8")
            expected = args.get("expected_sha256", "missing" if operation == "create_file" else "")
            if len(raw) > budget:
                raise BrokerError("Owner write quota exceeded")
            return self._atomic_write(target, raw, expected)
        if operation in {"copy", "move"}:
            src = self._path(name)
            dst = self._path(args.get("destination", ""), create=True)
            if not src.is_file() or dst.exists():
                raise BrokerError("Source missing or destination occupied")
            raw = self._read_bytes(src, min(MAX_FILE, budget))
            expected = args.get("expected_sha256", "")
            if not isinstance(expected, str) or digest(raw) != expected:
                raise BrokerError("Source changed")
            self._atomic_write(dst, raw, "missing", limit=min(MAX_FILE, budget))
            if operation == "move":
                if self._read_digest(src, min(MAX_FILE, budget)) != expected:
                    raise BrokerError("Source modified before move")
                src.unlink()
            return {"sha256": digest(raw), "bytes": len(raw), "moved": operation == "move"}
        if operation == "delete":
            src = self._path(name)
            if not src.is_file():
                raise BrokerError("Only regular files may be deleted")
            raw = self._read_bytes(src, min(MAX_FILE, budget))
            expected = args.get("expected_sha256", "")
            if digest(raw) != expected:
                raise BrokerError("Delete hash mismatch")
            store = self.root / ".lunex-trash"
            if not store.exists():
                store.mkdir(mode=0o700)
            _reject_redirect(store)
            files = list(store.iterdir())
            if len(files) >= 128:
                raise BrokerError("Trash quota exhausted")
            if any(not p.is_file() or p.is_symlink() for p in files) or (
                    sum(p.stat().st_size for p in files) + len(raw) > 32 * 1024 * 1024):
                raise BrokerError("Trash storage quota exceeded")
            if self._read_digest(src, min(MAX_FILE, budget)) != expected:
                raise BrokerError("Concurrent change before delete")
            token = os.urandom(12).hex()
            src.replace(store / (token + ".trash"))
            return {"trashed": True, "receipt": token}
        raise BrokerError("Operation denied")
