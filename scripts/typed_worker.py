"""M4.4 Gate A agent worker: fixed diagnostics via stdlib / fixed argv only.

Never uses shell=True. Never accepts command text, scripts or free-form args
from the network — only a fixed operation ID from the allowlist.
"""
from __future__ import annotations

import os
import platform
import re
import shutil
import time
from typing import Any

OPERATIONS = frozenset({"os.identity", "host.uptime", "disk.free"})


def _platform_kind() -> str:
    if os.environ.get("ANDROID_ROOT"):
        return "android"
    return "windows" if os.name == "nt" else "linux"


def _clean(value: str, limit: int = 64) -> str:
    return re.sub(r"[^A-Za-z0-9 _.\-]", "_", value)[:limit] or "Unknown"


def run_os_identity() -> dict[str, Any]:
    kind = _platform_kind()
    if kind == "android":
        raise ValueError("Android diagnostics out of scope for M4.4")
    return {
        "operation": "os.identity",
        "platform": kind,
        "system": _clean(platform.system(), 48),
        "release": _clean(platform.release(), 64),
        "machine": _clean(platform.machine() or "unknown", 64),
        "cpu_count": min(512, max(1, int(os.cpu_count() or 1))),
    }


def run_host_uptime() -> dict[str, Any]:
    kind = _platform_kind()
    if kind == "android":
        raise ValueError("Android diagnostics out of scope for M4.4")
    if kind == "linux":
        # /proc/uptime is a kernel interface, not a shell.
        with open("/proc/uptime", "r", encoding="ascii") as handle:
            seconds = int(float(handle.read().split()[0]))
    else:
        # Windows: GetTickCount64 via ctypes — no PowerShell.
        import ctypes
        GetTickCount64 = ctypes.windll.kernel32.GetTickCount64
        GetTickCount64.restype = ctypes.c_ulonglong
        seconds = int(GetTickCount64() // 1000)
    return {"operation": "host.uptime", "platform": kind, "uptime_seconds": max(0, seconds)}


def run_disk_free() -> dict[str, Any]:
    kind = _platform_kind()
    if kind == "android":
        raise ValueError("Android diagnostics out of scope for M4.4")
    path = "C:\\" if kind == "windows" else "/"
    usage = shutil.disk_usage(path)
    label = "C:" if kind == "windows" else "/"
    return {
        "operation": "disk.free",
        "platform": kind,
        "path": label,
        "total_bytes": int(usage.total),
        "free_bytes": int(usage.free),
    }


_HANDLERS = {
    "os.identity": run_os_identity,
    "host.uptime": run_host_uptime,
    "disk.free": run_disk_free,
}


def run_typed_job(job: dict) -> dict:
    required = {"id", "action", "operation", "lease", "timeout_sec", "deadline_epoch"}
    if not isinstance(job, dict) or set(job) != required:
        raise ValueError("Invalid typed diagnostics job")
    if job["action"] != "host.diagnostics":
        raise ValueError("Action not allowed")
    if job["operation"] not in OPERATIONS:
        raise ValueError("Operation not allowed")
    if not isinstance(job["lease"], str) or not 36 <= len(job["lease"]) <= 128:
        raise ValueError("Invalid lease")
    if type(job["timeout_sec"]) is not int or not (1 <= job["timeout_sec"] <= 20):
        raise ValueError("Invalid timeout")
    if type(job["deadline_epoch"]) is not int or int(time.time()) >= job["deadline_epoch"]:
        raise ValueError("Job expired")
    # No subprocess for Gate A — pure stdlib / kernel interfaces.
    return _HANDLERS[job["operation"]]()
