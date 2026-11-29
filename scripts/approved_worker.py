"""M4.4 Gate B agent worker: one-shot owner-approved command on Linux only.

Security model:
- shell=False always; argv from shlex.split of the exact approved text.
- Agent must already run as a dedicated non-root OS identity (no sudo/runas).
- Resource limits + output caps; never elevates.
- Windows path intentionally raises Blocker — do not fake isolation.
"""
from __future__ import annotations

import hashlib
import os
import re
import resource
import shlex
import subprocess
import sys
import time
from typing import Any

MAX_ARGV = 32
MAX_COMMAND_BYTES = 2048
MAX_OUTPUT = 16 * 1024
WINDOWS_GATE_B_BLOCKER = (
    "Windows Gate B disabled: outbound agent has no reliable unprivileged "
    "restricted-token/S4U isolation without elevation; refuse rather than "
    "simulate safety with argv blacklists."
)
SAFE_ENV_KEYS = frozenset({"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM"})
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class ApprovedWorkerError(ValueError):
    pass


def command_sha256(command_text: str) -> str:
    if not isinstance(command_text, str):
        raise ApprovedWorkerError("Command must be text")
    raw = command_text.encode("utf-8")
    if not raw or len(raw) > MAX_COMMAND_BYTES:
        raise ApprovedWorkerError("Command length out of bounds")
    if "\x00" in command_text:
        raise ApprovedWorkerError("NUL not allowed")
    if any(ord(ch) < 32 and ch not in "\t\n" for ch in command_text):
        raise ApprovedWorkerError("Control characters")
    return hashlib.sha256(raw).hexdigest()


def _preview(data: bytes, limit: int = 512) -> tuple[str, str, bool]:
    truncated = len(data) > MAX_OUTPUT
    digest = hashlib.sha256(data[:MAX_OUTPUT]).hexdigest()
    text = data[:limit].decode("utf-8", errors="replace")
    text = "".join(ch if (ch.isprintable() or ch in "\t\n") else "?" for ch in text)
    encoded = text.encode("utf-8")
    if len(encoded) > limit:
        text = encoded[:limit].decode("utf-8", errors="ignore")
    return text, digest, truncated


def _require_linux_identity() -> None:
    if sys.platform == "win32" or os.name == "nt":
        raise ApprovedWorkerError(WINDOWS_GATE_B_BLOCKER)
    if os.environ.get("ANDROID_ROOT"):
        raise ApprovedWorkerError("Android Gate B is not enabled")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise ApprovedWorkerError("Refuse to execute Gate B as root")
    if hasattr(os, "getuid") and os.getuid() == 0:
        raise ApprovedWorkerError("Refuse to execute Gate B as root")


def _apply_rlimits() -> None:
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    except (ValueError, OSError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except (ValueError, OSError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    except (ValueError, OSError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_NPROC, (32, 32))
    except (ValueError, OSError):
        pass


def _safe_env() -> dict[str, str]:
    env = {}
    for key in SAFE_ENV_KEYS:
        value = os.environ.get(key)
        if isinstance(value, str) and value and len(value) < 512:
            env[key] = value
    env.setdefault("PATH", "/usr/bin:/bin")
    env.setdefault("LANG", "C.UTF-8")
    return env


def build_argv(command_text: str) -> list[str]:
    raw = command_text.encode("utf-8")
    if not raw or len(raw) > MAX_COMMAND_BYTES:
        raise ApprovedWorkerError("Command length out of bounds")
    try:
        argv = shlex.split(command_text, posix=True)
    except ValueError as exc:
        raise ApprovedWorkerError("Command parse failed") from exc
    if not argv or len(argv) > MAX_ARGV:
        raise ApprovedWorkerError("Invalid argv length")
    for part in argv:
        if not part or "\x00" in part:
            raise ApprovedWorkerError("Invalid argv element")
        if len(part.encode("utf-8")) > MAX_COMMAND_BYTES:
            raise ApprovedWorkerError("Argv element too large")
    return argv


def run_approved_job(job: dict) -> dict[str, Any]:
    required = {
        "id", "action", "approval_id_hash", "command_sha256", "command_text",
        "lease", "timeout_sec", "max_output", "deadline_epoch",
    }
    if not isinstance(job, dict) or set(job) != required:
        raise ApprovedWorkerError("Invalid approved job shape")
    if job["action"] != "command.execute":
        raise ApprovedWorkerError("Action not allowed")
    if not isinstance(job["lease"], str) or not 36 <= len(job["lease"]) <= 128:
        raise ApprovedWorkerError("Invalid lease")
    if not isinstance(job["command_sha256"], str) or not SHA_RE.fullmatch(job["command_sha256"]):
        raise ApprovedWorkerError("Invalid command hash")
    if type(job["timeout_sec"]) is not int or not (1 <= job["timeout_sec"] <= 20):
        raise ApprovedWorkerError("Invalid timeout")
    if type(job["max_output"]) is not int or job["max_output"] != MAX_OUTPUT:
        raise ApprovedWorkerError("Invalid output cap")
    if type(job["deadline_epoch"]) is not int or int(time.time()) >= job["deadline_epoch"]:
        raise ApprovedWorkerError("Job expired")
    text = job["command_text"]
    if command_sha256(text) != job["command_sha256"]:
        raise ApprovedWorkerError("Command hash mismatch")
    _require_linux_identity()
    argv = build_argv(text)
    timeout = job["timeout_sec"]
    try:
        completed = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            timeout=timeout,
            env=_safe_env(),
            cwd="/tmp",
            start_new_session=True,
            preexec_fn=_apply_rlimits,
            check=False,
        )
        timed_out = False
        exit_code = int(completed.returncode) & 0xFF
        stdout = completed.stdout or b""
        stderr = completed.stderr or b""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = -1
        stdout = exc.stdout or b""
        stderr = exc.stderr or b""
    except OSError:
        return {
            "exit_code": 127,
            "timed_out": False,
            "stdout_truncated": False,
            "stderr_truncated": False,
            "stdout_sha256": hashlib.sha256(b"").hexdigest(),
            "stderr_sha256": hashlib.sha256(b"").hexdigest(),
            "stdout_preview": "",
            "stderr_preview": "exec_failed",
        }
    out_preview, out_hash, out_trunc = _preview(stdout)
    err_preview, err_hash, err_trunc = _preview(stderr)
    return {
        "exit_code": exit_code,
        "timed_out": timed_out,
        "stdout_truncated": out_trunc,
        "stderr_truncated": err_trunc,
        "stdout_sha256": out_hash,
        "stderr_sha256": err_hash,
        "stdout_preview": out_preview,
        "stderr_preview": err_preview,
    }
