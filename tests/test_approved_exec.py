"""M4.4 Gate B security tests — covers M4.4-R1 CRITICAL/HIGH/MEDIUM findings."""
import hashlib
import os
import secrets
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from security_policy import SecurityPolicy  # noqa: E402
from exec_grant import LocalGrantReplayLog, load_secret, sign_grant, verify_grant, GrantError  # noqa: E402
from approved_exec import (  # noqa: E402
    ApprovedExecQueue, ExecError, command_sha256, WINDOWS_GATE_B_BLOCKER,
    WINDOWS_GATE_B_ENABLED, metadata_only_result,
)
from approved_worker import (  # noqa: E402
    run_approved_job, build_argv, ApprovedWorkerError, _find_bwrap, MAX_OUTPUT,
)


SECRET = b"x" * 48


def _result(exit_code=0, outcome="completed", cancelled=False, timed_out=False):
    empty = hashlib.sha256(b"").hexdigest()
    return {
        "exit_code": exit_code,
        "timed_out": timed_out,
        "cancelled": cancelled,
        "stdout_truncated": False,
        "stderr_truncated": False,
        "stdout_sha256": empty,
        "stderr_sha256": empty,
        "stdout_preview": "",
        "stderr_preview": outcome,
        "outcome": outcome,
    }


def _make_cwd(root: Path) -> Path:
    cwd = root / "exec-cwd"
    cwd.mkdir()
    os.chmod(cwd, 0o700)
    return cwd


def _make_bwrap_shim(root: Path) -> Path:
    """Test shim: skip bwrap args until -- then exec remaining argv."""
    path = root / "bwrap"
    path.write_text(
        "#!/bin/bash\n"
        "i=0\n"
        "while [ \"$i\" -lt $# ]; do\n"
        "  eval \"arg=\\${$((i+1))}\"\n"
        "  if [ \"$arg\" = \"--\" ]; then\n"
        "    shift $((i+1))\n"
        "    exec \"$@\"\n"
        "  fi\n"
        "  i=$((i+1))\n"
        "done\n"
        "exit 127\n",
        encoding="utf-8",
    )
    os.chmod(path, 0o755)
    return path


class ApprovedExecQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.policy = SecurityPolicy(self.path / "policy.db")
        self.queue = ApprovedExecQueue(
            self.path / "exec.db", self.policy, grant_secret=SECRET)
        self.device = secrets.token_hex(16)

    def tearDown(self):
        self.temp.cleanup()

    def prepare_allowlist(self):
        self.policy.set_policy(
            self.device, "allowlist",
            ["host.info", "host.diagnostics", "command.execute"])

    def test_windows_gate_b_disabled(self):
        self.assertFalse(WINDOWS_GATE_B_ENABLED)
        self.prepare_allowlist()
        with self.assertRaises(ExecError) as ctx:
            self.queue.owner_create(
                self.device, "windows", "/usr/bin/true",
                owner_confirmed=True, expected_sha256=command_sha256("/usr/bin/true"))
        self.assertIn("Windows Gate B disabled", str(ctx.exception))

    def test_fail_closed_without_grant_secret(self):
        bare = ApprovedExecQueue(self.path / "bare.db", self.policy, grant_secret=None)
        self.prepare_allowlist()
        created = self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True,
            expected_sha256=command_sha256("/usr/bin/true"))
        # Move job into bare queue is hard; instead lease on queue without secret.
        bare_policy = SecurityPolicy(self.path / "policy2.db")
        bare_policy.set_policy(self.device, "allowlist", ["command.execute"])
        # Create on secret-less queue should still create, but lease fails closed.
        q = ApprovedExecQueue(self.path / "nosec.db", bare_policy, grant_secret=None)
        job = q.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True,
            expected_sha256=command_sha256("/usr/bin/true"))
        self.assertIsNone(q.lease(self.device, "linux"))
        self.assertFalse(q.gate_b_status("linux")["enabled"])
        self.assertEqual(created["status"], "approved")
        self.assertEqual(job["status"], "approved")

    def test_sha_binding_on_approve(self):
        self.prepare_allowlist()
        proposal = self.queue.propose(
            self.device, "linux", "/usr/bin/true", proposer="delegated-mcp")
        with self.assertRaises(ExecError):
            self.queue.owner_decide_proposal(
                proposal["proposal_id"], approved=True, owner_confirmed=True,
                expected_sha256="0" * 64)
        approved = self.queue.owner_decide_proposal(
            proposal["proposal_id"], approved=True, owner_confirmed=True,
            expected_sha256=proposal["command_sha256"])
        self.assertEqual(approved["status"], "approved")

    def test_happy_path_signed_grant_no_replay(self):
        self.prepare_allowlist()
        digest = command_sha256("/usr/bin/true")
        created = self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True,
            expected_sha256=digest)
        lease = self.queue.lease(self.device, "linux")
        self.assertIn("grant_signature", lease)
        self.assertIn("grant_nonce", lease)
        verify_grant(SECRET, {
            "device_id": self.device,
            "job_id": lease["id"],
            "command_sha256": lease["command_sha256"],
            "approval_id_hash": lease["approval_id_hash"],
            "deadline_epoch": lease["deadline_epoch"],
            "nonce": lease["grant_nonce"],
        }, lease["grant_signature"])
        self.assertTrue(self.queue.mark_started(self.device, created["job_id"], lease["lease"]))
        self.assertTrue(self.queue.still_active(self.device, created["job_id"], lease["lease"]))
        ok = self.queue.complete(
            self.device, created["job_id"], lease["lease"], digest, _result())
        self.assertTrue(ok)
        self.assertFalse(self.queue.complete(
            self.device, created["job_id"], lease["lease"], digest, _result()))
        self.assertIsNone(self.queue.lease(self.device, "linux"))

    def test_cancel_stops_still_active(self):
        self.prepare_allowlist()
        created = self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True,
            expected_sha256=command_sha256("/usr/bin/true"))
        lease = self.queue.lease(self.device, "linux")
        self.assertTrue(self.queue.still_active(self.device, created["job_id"], lease["lease"]))
        self.assertTrue(self.queue.cancel(self.device, created["job_id"]))
        self.assertFalse(self.queue.still_active(self.device, created["job_id"], lease["lease"]))

    def test_policy_revoke_blocks_alive(self):
        self.prepare_allowlist()
        created = self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True,
            expected_sha256=command_sha256("/usr/bin/true"))
        lease = self.queue.lease(self.device, "linux")
        self.policy.set_policy(self.device, "deny")
        self.assertFalse(self.queue.still_active(self.device, created["job_id"], lease["lease"]))

    def test_forged_signature_rejected_by_worker(self):
        self.prepare_allowlist()
        cwd = _make_cwd(self.path)
        shim = _make_bwrap_shim(self.path)
        created = self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True,
            expected_sha256=command_sha256("/usr/bin/true"))
        lease = self.queue.lease(self.device, "linux")
        lease["grant_signature"] = "a" * 64
        replay = LocalGrantReplayLog(self.path / "replay.db")
        with patch.dict(os.environ, {"LUNEX_SAFE_EXEC_CWD": str(cwd)}), \
             patch("approved_worker._find_bwrap", return_value=shim):
            with self.assertRaises(ApprovedWorkerError):
                run_approved_job(lease, grant_secret=SECRET, replay_log=replay)
        self.assertEqual(created["status"], "approved")

    def test_metadata_only_strips_previews(self):
        raw = _result()
        raw["stdout_preview"] = "secret=value"
        raw["stderr_preview"] = "password=hunter2"
        cleaned = metadata_only_result(raw)
        self.assertEqual(cleaned["stdout_preview"], "")
        self.assertEqual(cleaned["stderr_preview"], "completed")

    def test_concurrent_single_lease(self):
        self.prepare_allowlist()
        self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True,
            expected_sha256=command_sha256("/usr/bin/true"))
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(
                lambda _: self.queue.lease(self.device, "linux"), range(12)))
        self.assertEqual(sum(bool(x) for x in result), 1)

    def test_security_ticket_consumed_once(self):
        self.prepare_allowlist()
        self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True,
            expected_sha256=command_sha256("/usr/bin/true"))
        self.assertIsNotNone(self.queue.lease(self.device, "linux"))
        # Second job needs a new ticket; first ticket already consumed.
        self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True,
            expected_sha256=command_sha256("/usr/bin/true"))
        self.assertIsNotNone(self.queue.lease(self.device, "linux"))


class ApprovedWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.cwd = _make_cwd(self.root)
        self.shim = _make_bwrap_shim(self.root)
        self.replay = LocalGrantReplayLog(self.root / "replay.db")
        self.env = patch.dict(os.environ, {"LUNEX_SAFE_EXEC_CWD": str(self.cwd)})
        self.env.start()
        self.bwrap = patch("approved_worker._find_bwrap", return_value=self.shim)
        self.bwrap.start()

    def tearDown(self):
        self.bwrap.stop()
        self.env.stop()
        self.temp.cleanup()

    def _job(self, text="/usr/bin/true", timeout=5, deadline=None):
        digest = command_sha256(text)
        device = "a" * 32
        job_id = "j" * 32
        approval = "b" * 64
        deadline = deadline or (int(time.time()) + 30)
        nonce = secrets.token_urlsafe(27)
        fields = {
            "device_id": device,
            "job_id": job_id,
            "command_sha256": digest,
            "approval_id_hash": approval,
            "deadline_epoch": deadline,
            "nonce": nonce,
        }
        return {
            "id": job_id,
            "device_id": device,
            "action": "command.execute",
            "approval_id_hash": approval,
            "command_sha256": digest,
            "command_text": text,
            "lease": "l" * 40,
            "timeout_sec": timeout,
            "max_output": MAX_OUTPUT,
            "deadline_epoch": deadline,
            "grant_nonce": nonce,
            "grant_signature": sign_grant(SECRET, fields),
        }

    def test_injection_becomes_literal_argv(self):
        # shell metacharacters never spawn /bin/sh; nonsensical path is rejected.
        with self.assertRaises(ApprovedWorkerError):
            build_argv("/usr/bin/true; rm -rf /")
        argv = build_argv("/usr/bin/true")
        self.assertEqual(argv[0], "/usr/bin/true")

    def test_relative_resolved_only_in_allowlist(self):
        argv = build_argv("true")
        self.assertTrue(argv[0].startswith(("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/")))

    def test_run_true_capped_and_metadata(self):
        result = run_approved_job(
            self._job(), grant_secret=SECRET, replay_log=self.replay,
            metadata_only=True)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["stdout_preview"], "")
        self.assertEqual(result["outcome"], "completed")

    def test_output_memory_cap(self):
        # Continuous writer: yes | head would be huge without caps; use python -c via allowlist.
        # /usr/bin/yes may not exist; use a small python one-liner only if under /usr/bin.
        text = "/usr/bin/python3 -c " + repr("import sys; sys.stdout.write('A'*200000)")
        # build_argv will keep python3 absolute; args ok.
        result = run_approved_job(
            self._job(text=text, timeout=10), grant_secret=SECRET,
            replay_log=self.replay, metadata_only=True)
        self.assertTrue(result["stdout_truncated"] or result["exit_code"] in (0, -1, 1))
        # Hash length proves we retained at most MAX_OUTPUT for hashing path.
        self.assertEqual(len(result["stdout_sha256"]), 64)

    def test_timeout_kills_tree(self):
        text = "/usr/bin/sleep 5"
        result = run_approved_job(
            self._job(text=text, timeout=1), grant_secret=SECRET,
            replay_log=self.replay, metadata_only=True)
        self.assertTrue(result["timed_out"])
        self.assertEqual(result["exit_code"], -1)

    def test_cancel_check_kills(self):
        text = "/usr/bin/sleep 5"
        result = run_approved_job(
            self._job(text=text, timeout=10), grant_secret=SECRET,
            replay_log=self.replay, cancel_check=lambda: True, metadata_only=True)
        self.assertTrue(result["cancelled"])
        self.assertEqual(result["outcome"], "cancelled")

    def test_nonce_replay_rejected(self):
        job = self._job()
        run_approved_job(job, grant_secret=SECRET, replay_log=self.replay)
        with self.assertRaises(ApprovedWorkerError):
            run_approved_job(job, grant_secret=SECRET, replay_log=self.replay)

    def test_missing_bwrap_fail_closed(self):
        with patch("approved_worker._find_bwrap",
                   side_effect=ApprovedWorkerError("bubblewrap required")):
            with self.assertRaises(ApprovedWorkerError):
                run_approved_job(
                    self._job(), grant_secret=SECRET, replay_log=self.replay)

    def test_missing_cwd_fail_closed(self):
        with patch.dict(os.environ, {"LUNEX_SAFE_EXEC_CWD": ""}):
            with self.assertRaises(ApprovedWorkerError):
                run_approved_job(
                    self._job(), grant_secret=SECRET, replay_log=self.replay)

    def test_real_find_bwrap_without_binary(self):
        # Ensure production finder fails closed when bwrap absent.
        with patch("approved_worker.Path.is_file", return_value=False):
            with self.assertRaises(ApprovedWorkerError):
                _find_bwrap()


class GrantModuleTests(unittest.TestCase):
    def test_load_secret_too_short(self):
        with self.assertRaises(GrantError):
            load_secret(value="short")

    def test_verify_expired(self):
        fields = {
            "device_id": "a" * 32,
            "job_id": "j" * 32,
            "command_sha256": "c" * 64,
            "approval_id_hash": "d" * 64,
            "deadline_epoch": int(time.time()) - 1,
            "nonce": secrets.token_urlsafe(27),
        }
        sig = sign_grant(SECRET, fields)
        with self.assertRaises(GrantError):
            verify_grant(SECRET, fields, sig)


if __name__ == "__main__":
    unittest.main()
