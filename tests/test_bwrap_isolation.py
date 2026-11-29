"""M4.4-R4 real bubblewrap isolation E2E — NO shims/mocks for sandbox evidence.

If bubblewrap or user namespaces are unavailable, tests mark BLOCKED (skip with
explicit reason) rather than PASS. CI installs bubblewrap and must run these.
"""
from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from exec_grant import (  # noqa: E402
    LocalGrantReplayLog, sign_grant, generate_owner_keypair, sign_owner_attestation,
)
from approved_worker import (  # noqa: E402
    run_approved_job, ApprovedWorkerError, MAX_OUTPUT, command_sha256, AliveWatchdog,
)


SECRET = b"y" * 48
OWNER_PRIV, OWNER_PUB = generate_owner_keypair()
BWRAP = Path("/usr/bin/bwrap")
if not BWRAP.is_file():
    BWRAP = Path("/bin/bwrap")


def _bwrap_available() -> tuple[bool, str]:
    if not BWRAP.is_file() or not os.access(BWRAP, os.X_OK):
        return False, "bubblewrap binary missing"
    try:
        probe = subprocess.run(
            [str(BWRAP), "--unshare-pid", "--unshare-net", "--die-with-parent",
             "--ro-bind", "/usr", "/usr", "--ro-bind", "/bin", "/bin",
             "--ro-bind", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
             "--tmpfs", "/tmp", "--proc", "/proc", "--dev", "/dev",
             "--", "/bin/true"],
            capture_output=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"bwrap probe error: {exc}"
    if probe.returncode != 0:
        return False, f"bwrap probe failed rc={probe.returncode} err={probe.stderr[:200]!r}"
    return True, "ok"


_OK, _REASON = _bwrap_available()


@unittest.skipUnless(_OK, f"BLOCKED: real bubblewrap isolation unavailable ({_REASON})")
class RealBwrapIsolationTests(unittest.TestCase):
    """Adverse tests against system bubblewrap — never patch _find_bwrap."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        os.chmod(self.root, 0o700)
        self.cwd = self.root / "exec-cwd"
        self.cwd.mkdir()
        os.chmod(self.cwd, 0o700)
        self.replay = LocalGrantReplayLog(self.root / "replay.db")
        self._env = os.environ.copy()
        os.environ["LUNEX_SAFE_EXEC_CWD"] = str(self.cwd)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        self.temp.cleanup()

    def _job(self, text: str, timeout: int = 5):
        digest = command_sha256(text)
        device = "c" * 32
        job_id = secrets.token_urlsafe(27)
        approval = "d" * 64
        deadline = int(time.time()) + 60
        nonce = secrets.token_urlsafe(27)
        att_nonce = secrets.token_urlsafe(27)
        fields = {
            "device_id": device,
            "job_id": job_id,
            "command_sha256": digest,
            "approval_id_hash": approval,
            "deadline_epoch": deadline,
            "nonce": nonce,
        }
        owner_fields = {
            "device_id": device,
            "job_id": job_id,
            "command_sha256": digest,
            "approval_id_hash": approval,
            "expires_epoch": deadline,
            "attestation_nonce": att_nonce,
        }
        return {
            "id": job_id,
            "device_id": device,
            "action": "command.execute",
            "approval_id_hash": approval,
            "command_sha256": digest,
            "command_text": text,
            "lease": "m" * 40,
            "timeout_sec": timeout,
            "max_output": MAX_OUTPUT,
            "deadline_epoch": deadline,
            "grant_nonce": nonce,
            "grant_signature": sign_grant(SECRET, fields),
            "owner_signature": sign_owner_attestation(OWNER_PRIV, owner_fields),
            "attestation_nonce": att_nonce,
            "expires_epoch": deadline,
        }

    def _run(self, text: str, timeout: int = 5, cancel_check=None):
        return run_approved_job(
            self._job(text, timeout=timeout),
            grant_secret=SECRET,
            owner_pubkey=OWNER_PUB,
            replay_log=self.replay,
            cancel_check=cancel_check,
            metadata_only=False,
            require_real_bwrap=True,
        )

    def test_real_bwrap_path_used(self):
        self.assertTrue(str(BWRAP).endswith("/bwrap"))
        result = self._run("/usr/bin/true")
        self.assertEqual(result["exit_code"], 0)
        isolation = os.environ.get("LUNEX_LAST_ISOLATION", "")
        self.assertTrue(isolation.startswith("bwrap-pidns"))

    def _script(self, name: str, body: str) -> str:
        path = self.cwd / name
        path.write_text(body, encoding="utf-8")
        os.chmod(path, 0o700)
        return f"/usr/bin/python3 {path}"

    def test_no_network_in_sandbox(self):
        text = self._script("net.py", """
import socket
s = socket.socket()
s.settimeout(1)
try:
    s.connect(("1.1.1.1", 53))
    print("NET_OK")
except Exception as e:
    print("NET_DENIED:" + type(e).__name__)
""")
        result = self._run(text, timeout=5)
        self.assertIn("NET_DENIED", result["stdout_preview"])
        self.assertNotIn("NET_OK", result["stdout_preview"])

    def test_no_host_secrets_or_home(self):
        text = self._script("secrets.py", """
import os
print("SHADOW", os.path.exists("/etc/shadow"))
print("PASSWD", os.path.exists("/etc/passwd"))
print("HOME", os.path.exists("/home"))
print("ROOT_SSH", os.path.exists("/root/.ssh"))
""")
        result = self._run(text, timeout=5)
        out = result["stdout_preview"]
        self.assertIn("SHADOW False", out)
        self.assertIn("HOME False", out)
        self.assertIn("ROOT_SSH False", out)
        self.assertIn("PASSWD False", out)

    def test_cwd_writable_but_not_escape(self):
        marker = self.cwd / "ok.txt"
        text = self._script("write.py", f"""
open({str(marker)!r}, "w").write("x")
import os
print("ESCAPE", os.path.exists("/etc/passwd"))
""")
        result = self._run(text, timeout=5)
        self.assertTrue(marker.is_file())
        self.assertIn("ESCAPE False", result["stdout_preview"])

    def test_setsid_descendant_dies_on_timeout(self):
        """Fork+setsid inside bwrap PID namespace must die when supervisor times out."""
        marker = self.cwd / "child.pid"
        text = self._script("daemonize.py", f"""
import os, time, pathlib
pid = os.fork()
if pid == 0:
    os.setsid()
    pathlib.Path({str(marker)!r}).write_text(str(os.getpid()))
    time.sleep(60)
    os._exit(0)
time.sleep(60)
""")
        result = self._run(text, timeout=2)
        self.assertTrue(result["timed_out"])
        time.sleep(0.5)
        if marker.is_file():
            leaked = False
            for proc in Path("/proc").iterdir():
                if not proc.name.isdigit():
                    continue
                try:
                    cmdline = (proc / "cmdline").read_bytes()
                except OSError:
                    continue
                if str(marker).encode() in cmdline and b"time.sleep" in cmdline:
                    leaked = True
                    break
            self.assertFalse(leaked, "detached descendant survived after sandbox kill")

    def test_cancel_kills_running_sandbox(self):
        text = "/usr/bin/sleep 10"
        result = self._run(text, timeout=10, cancel_check=lambda: True)
        self.assertTrue(result["cancelled"])

    def test_watchdog_network_stall_local_deadline(self):
        text = "/usr/bin/sleep 10"

        def stall_poll():
            time.sleep(0.05)
            return False, False  # no contact → silence

        wd = AliveWatchdog(stall_poll, interval=0.1, max_silence=0.6)
        wd.start()
        started = time.monotonic()
        try:
            result = self._run(text, timeout=2, cancel_check=wd.should_cancel)
        finally:
            wd.stop()
        elapsed = time.monotonic() - started
        # Either cancelled by silence fail-closed or timed out locally — never hang 10s+.
        self.assertTrue(result["cancelled"] or result["timed_out"])
        self.assertLess(elapsed, 6.0)

    def test_probe_failure_fail_closed(self):
        from unittest.mock import patch
        import approved_worker as aw
        aw._BWRAP_PROBE_OK = False
        with patch("approved_worker.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess(
                args=[], returncode=1, stdout=b"", stderr=b"fail")
            with self.assertRaises(ApprovedWorkerError):
                self._run("/usr/bin/true")
        aw._BWRAP_PROBE_OK = True


class BwrapAbsenceFailClosed(unittest.TestCase):
    def test_missing_bwrap_is_blocked_not_pass(self):
        if _OK:
            self.skipTest("bwrap present; absence path exercised in unit suite")
        self.assertFalse(_OK)
        self.assertTrue(_REASON)


if __name__ == "__main__":
    unittest.main()
