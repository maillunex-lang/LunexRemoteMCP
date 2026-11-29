"""M4.4 Gate B hardened Linux worker (post M4.4-R1 remediation).

CRITICAL/HIGH remediations:
- Stream stdout/stderr with hard memory caps (no unbounded capture_output).
- Fail-closed sandbox via bubblewrap (bwrap) when available; refuse otherwise.
- Process-group / bwrap --die-with-parent kill on timeout and cancel.
- HMAC-signed owner grant verification + durable local anti-replay.
- Fixed env, absolute allowlisted binaries, no_new_privs, enforced rlimits.

Windows Gate B remains disabled.
"""
from __future__ import annotations

import errno
import hashlib
import os
import re
import resource
import select
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

MAX_ARGV = 32
MAX_COMMAND_BYTES = 2048
MAX_OUTPUT = 16 * 1024
PREVIEW_LIMIT = 512
READ_CHUNK = 4096
ALLOWED_BIN_PREFIXES = ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/")
# Resolved symlink targets may land in libexec/coreutils helpers on some distros.
ALLOWED_RESOLVED_PREFIXES = ALLOWED_BIN_PREFIXES + (
    "/usr/lib/", "/usr/libexec/", "/usr/lib64/", "/lib/", "/lib64/",
)
FIXED_PATH = "/usr/bin:/bin"
FIXED_LANG = "C.UTF-8"
WINDOWS_GATE_B_BLOCKER = (
    "Windows Gate B disabled: outbound agent has no reliable unprivileged "
    "restricted-token/S4U isolation without elevation; refuse rather than "
    "simulate safety with argv blacklists."
)
SHA_RE = re.compile(r"^[0-9a-f]{64}$")

# Optional import of grant helpers from repo root or scripts sibling.
try:
    from exec_grant import (  # type: ignore
        GrantError, LocalGrantReplayLog, load_secret, verify_grant,
    )
except ImportError:  # pragma: no cover - path fallback for agent install layout
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from exec_grant import (  # type: ignore
        GrantError, LocalGrantReplayLog, load_secret, verify_grant,
    )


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


def _preview(data: bytes, limit: int = PREVIEW_LIMIT) -> tuple[str, str, bool]:
    truncated = len(data) >= MAX_OUTPUT  # capped buffer already
    # Hash only retained bounded bytes.
    digest = hashlib.sha256(data[:MAX_OUTPUT]).hexdigest()
    text = data[:limit].decode("utf-8", errors="replace")
    text = "".join(ch if (ch.isprintable() or ch in "\t\n") else "?" for ch in text)
    # Strip common secret-looking tokens from previews (not a substitute for metadata-only).
    text = re.sub(r"(?i)(password|passwd|secret|token|api[_-]?key|bearer)\s*[=:]\s*\S+",
                  r"\1=***", text)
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


def _set_no_new_privs() -> None:
    # PR_SET_NO_NEW_PRIVS = 38
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(38, 1, 0, 0, 0) != 0:
            err = ctypes.get_errno()
            raise ApprovedWorkerError(f"prctl no_new_privs failed errno={err}")
    except ApprovedWorkerError:
        raise
    except Exception as exc:  # noqa: BLE001 — fail closed
        raise ApprovedWorkerError("no_new_privs unavailable") from exc


def _apply_rlimits_strict() -> None:
    """Fail closed if critical resource limits cannot be applied."""
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
        resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
        # NPROC must stay high enough for bwrap's helper threads/pids.
        resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT * 4, MAX_OUTPUT * 4))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError) as exc:
        raise ApprovedWorkerError("Required rlimits unavailable") from exc


def _child_preexec() -> None:
    # start_new_session=True already creates a new session/process group;
    # do not call os.setsid() again (fails when already session leader).
    _set_no_new_privs()
    _apply_rlimits_strict()


def _fixed_env() -> dict[str, str]:
    # MEDIUM-01: never inherit agent PATH/locale.
    return {
        "PATH": FIXED_PATH,
        "LANG": FIXED_LANG,
        "LC_ALL": FIXED_LANG,
        "TZ": "UTC",
        "HOME": "/nonexistent",
    }


def _resolve_sandbox_cwd() -> Path:
    raw = os.environ.get("LUNEX_SAFE_EXEC_CWD", "").strip()
    if not raw:
        raise ApprovedWorkerError(
            "LUNEX_SAFE_EXEC_CWD required (dedicated 0700 work directory)")
    path = Path(raw)
    if not path.is_absolute() or path.is_symlink() or not path.is_dir():
        raise ApprovedWorkerError("Unsafe or missing SAFE_EXEC_CWD")
    st = path.stat()
    if st.st_uid != os.getuid():
        raise ApprovedWorkerError("SAFE_EXEC_CWD not owned by agent uid")
    if st.st_mode & 0o077:
        raise ApprovedWorkerError("SAFE_EXEC_CWD must be mode 0700")
    return path


def _find_bwrap() -> Path:
    for candidate in ("/usr/bin/bwrap", "/bin/bwrap"):
        path = Path(candidate)
        if path.is_file() and os.access(path, os.X_OK):
            return path
    raise ApprovedWorkerError(
        "bubblewrap (bwrap) required for Gate B isolation; refuse without it")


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
    exe = argv[0]
    if "/" not in exe:
        # Relative names resolved only against fixed PATH prefixes.
        for prefix in ALLOWED_BIN_PREFIXES:
            candidate = Path(prefix) / exe
            if candidate.is_file() and os.access(candidate, os.X_OK):
                argv[0] = str(candidate)
                break
        else:
            raise ApprovedWorkerError("Executable not in allowlisted bin dirs")
    else:
        resolved = Path(exe)
        if not resolved.is_absolute():
            raise ApprovedWorkerError("Executable path must be absolute")
        if not str(resolved).startswith(ALLOWED_BIN_PREFIXES):
            raise ApprovedWorkerError("Executable outside allowlisted prefixes")
        # Keep the owner-approved path as argv[0]; only audit where the symlink lands.
        final = resolved.resolve(strict=False)
        if not str(final).startswith(ALLOWED_RESOLVED_PREFIXES):
            raise ApprovedWorkerError("Symlinked executable escapes allowlist")
        if not resolved.exists() or not os.access(resolved, os.X_OK):
            raise ApprovedWorkerError("Executable not runnable")
        argv[0] = str(resolved)
    return argv


def _bwrap_command(bwrap: Path, cwd: Path, argv: list[str]) -> list[str]:
    # Minimal FS: read-only host bins/libs, private /tmp and cwd, no network, die with parent.
    return [
        str(bwrap),
        "--die-with-parent",
        "--new-session",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-ipc",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--ro-bind-try", "/etc/ld.so.conf", "/etc/ld.so.conf",
        "--ro-bind-try", "/etc/ld.so.conf.d", "/etc/ld.so.conf.d",
        "--tmpfs", "/tmp",
        "--bind", str(cwd), str(cwd),
        "--chdir", str(cwd),
        "--dev", "/dev",
        "--proc", "/proc",
        "--clearenv",
        "--setenv", "PATH", FIXED_PATH,
        "--setenv", "LANG", FIXED_LANG,
        "--setenv", "LC_ALL", FIXED_LANG,
        "--setenv", "TZ", "UTC",
        "--setenv", "HOME", "/nonexistent",
        "--",
        *argv,
    ]


def _kill_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except Exception:  # noqa: BLE001
            pass
    deadline = time.time() + 1.0
    while time.time() < deadline and proc.poll() is None:
        time.sleep(0.05)
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
        try:
            proc.wait(timeout=2)
        except Exception:  # noqa: BLE001
            pass


def _read_capped(proc: subprocess.Popen, timeout: int,
                 cancel_check: Callable[[], bool] | None):
    """Stream pipes into capped buffers; kill tree on timeout/cancel."""
    assert proc.stdout is not None and proc.stderr is not None
    out = bytearray()
    err = bytearray()
    out_trunc = False
    err_trunc = False
    cancelled = False
    timed_out = False
    start = time.time()
    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno()
    open_fds = {stdout_fd, stderr_fd}

    def ingest(fd: int, chunk: bytes) -> None:
        nonlocal out_trunc, err_trunc
        target = out if fd == stdout_fd else err
        room = MAX_OUTPUT - len(target)
        if room <= 0:
            if fd == stdout_fd:
                out_trunc = True
            else:
                err_trunc = True
            return
        if len(chunk) > room:
            target.extend(chunk[:room])
            if fd == stdout_fd:
                out_trunc = True
            else:
                err_trunc = True
        else:
            target.extend(chunk)

    while open_fds and proc.poll() is None:
        if cancel_check is not None and cancel_check():
            cancelled = True
            _kill_tree(proc)
            break
        if time.time() - start >= timeout:
            timed_out = True
            _kill_tree(proc)
            break
        ready, _, _ = select.select(list(open_fds), [], [], 0.2)
        for fd in ready:
            try:
                chunk = os.read(fd, READ_CHUNK)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    chunk = b""
                else:
                    raise
            if not chunk:
                open_fds.discard(fd)
                continue
            ingest(fd, chunk)

    while open_fds:
        ready, _, _ = select.select(list(open_fds), [], [], 0.05)
        if not ready:
            break
        for fd in ready:
            try:
                chunk = os.read(fd, READ_CHUNK)
            except OSError:
                open_fds.discard(fd)
                continue
            if not chunk:
                open_fds.discard(fd)
                continue
            ingest(fd, chunk)

    try:
        proc.wait(timeout=1)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        timed_out = True
    code = proc.returncode if proc.returncode is not None else -1
    if cancelled or timed_out:
        code = -1
    elif code < 0:
        code = -1
    else:
        code = int(code) & 0xFF
    return bytes(out), bytes(err), timed_out, cancelled, code, out_trunc, err_trunc


def run_approved_job(
    job: dict,
    *,
    grant_secret: bytes | None = None,
    replay_log: LocalGrantReplayLog | None = None,
    cancel_check: Callable[[], bool] | None = None,
    metadata_only: bool = True,
) -> dict[str, Any]:
    required = {
        "id", "action", "approval_id_hash", "command_sha256", "command_text",
        "lease", "timeout_sec", "max_output", "deadline_epoch",
        "grant_nonce", "grant_signature", "device_id",
    }
    if not isinstance(job, dict) or not required.issubset(set(job)):
        raise ApprovedWorkerError("Invalid approved job shape")
    extras = set(job) - required
    if extras - {"grant_payload"}:
        raise ApprovedWorkerError("Unexpected job fields")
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
    if grant_secret is None:
        raise ApprovedWorkerError("Grant secret required (fail closed)")
    if replay_log is None:
        raise ApprovedWorkerError("Replay log required (fail closed)")

    fields = {
        "device_id": job["device_id"],
        "job_id": job["id"],
        "command_sha256": job["command_sha256"],
        "approval_id_hash": job["approval_id_hash"],
        "deadline_epoch": job["deadline_epoch"],
        "nonce": job["grant_nonce"],
    }
    try:
        verify_grant(grant_secret, fields, job["grant_signature"])
    except GrantError as exc:
        raise ApprovedWorkerError("Grant verification failed") from exc
    if not replay_log.claim(job["grant_nonce"], job["id"]):
        raise ApprovedWorkerError("Grant nonce replay rejected")

    text = job["command_text"]
    if command_sha256(text) != job["command_sha256"]:
        raise ApprovedWorkerError("Command hash mismatch")
    _require_linux_identity()
    cwd = _resolve_sandbox_cwd()
    bwrap = _find_bwrap()
    argv = build_argv(text)
    launch = _bwrap_command(bwrap, cwd, argv)
    timeout = job["timeout_sec"]

    try:
        proc = subprocess.Popen(
            launch,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            env=_fixed_env(),
            cwd=str(cwd),
            start_new_session=True,
            preexec_fn=_child_preexec,
            close_fds=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ApprovedWorkerError("Sandbox launch failed") from exc

    try:
        stdout, stderr, timed_out, cancelled, exit_code, out_trunc, err_trunc = _read_capped(
            proc, timeout, cancel_check)
    except Exception:
        _kill_tree(proc)
        raise
    finally:
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:  # noqa: BLE001
                pass

    stopped = timed_out
    out_preview, out_hash, _ = _preview(stdout)
    err_preview, err_hash, _ = _preview(stderr)
    if metadata_only:
        out_preview = ""
        err_preview = "cancelled" if cancelled else ("timed_out" if stopped and exit_code == -1 else "")
        if not cancelled and not stopped and exit_code not in (0, -1):
            err_preview = "exec_nonzero"
        elif not cancelled and not stopped and exit_code == 0:
            err_preview = ""
    result = {
        "exit_code": exit_code,
        "timed_out": bool(stopped and not cancelled),
        "cancelled": bool(cancelled),
        "stdout_truncated": bool(out_trunc),
        "stderr_truncated": bool(err_trunc),
        "stdout_sha256": out_hash,
        "stderr_sha256": err_hash,
        "stdout_preview": out_preview,
        "stderr_preview": err_preview,
        "outcome": (
            "cancelled" if cancelled else
            "timeout" if stopped else
            "unknown" if exit_code == -1 else
            "completed"
        ),
    }
    return result


# Back-compat helper used by unit tests for argv parsing alone.
__all__ = [
    "ApprovedWorkerError",
    "WINDOWS_GATE_B_BLOCKER",
    "MAX_OUTPUT",
    "build_argv",
    "command_sha256",
    "run_approved_job",
    "load_secret",
]
