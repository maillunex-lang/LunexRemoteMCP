"""M3.8 read-only worker. No subprocess, paths, files or OS commands."""
from __future__ import annotations

import platform
import os
import re
from typing import Any


def host_info() -> dict[str, Any]:
    system = re.sub(r"[^A-Za-z0-9 _.-]", "_", platform.system())[:48] or "Unknown"
    release = re.sub(r"[^A-Za-z0-9 _.-]", "_", platform.release())[:64] or "Unknown"
    kind = "windows" if os.name == "nt" else ("android" if os.environ.get("ANDROID_ROOT") else "linux")
    cpu_count = os.cpu_count() or 1
    return {"platform": kind, "system": system, "release": release,
            "cpu_count": min(512, max(1, int(cpu_count)))}


def run_readonly_job(job: dict) -> dict:
    if not isinstance(job, dict) or set(job) != {"id","action","lease","deadline_epoch"}:
        raise ValueError("Invalid job")
    if job["action"] != "host.info":
        raise ValueError("Action not allowed")
    if not isinstance(job["lease"],str) or not 36 <= len(job["lease"]) <= 128:
        raise ValueError("Invalid lease")
    return host_info()
