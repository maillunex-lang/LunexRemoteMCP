"""M4.4 Gate B: one-shot owner-approved command security tests."""
import hashlib
import secrets
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from security_policy import SecurityPolicy  # noqa: E402
from approved_exec import (  # noqa: E402
    ApprovedExecQueue, ExecError, command_sha256, WINDOWS_GATE_B_BLOCKER,
    WINDOWS_GATE_B_ENABLED,
)
from approved_worker import (  # noqa: E402
    run_approved_job, build_argv, ApprovedWorkerError,
)


def _result(exit_code=0):
    empty = hashlib.sha256(b"").hexdigest()
    return {
        "exit_code": exit_code,
        "timed_out": False,
        "stdout_truncated": False,
        "stderr_truncated": False,
        "stdout_sha256": empty,
        "stderr_sha256": empty,
        "stdout_preview": "ok",
        "stderr_preview": "",
    }


class ApprovedExecQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.policy = SecurityPolicy(self.path / "policy.db")
        self.queue = ApprovedExecQueue(self.path / "exec.db", self.policy)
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
                owner_confirmed=True)
        self.assertIn("Windows Gate B disabled", str(ctx.exception))
        status = self.queue.gate_b_status("windows")
        self.assertFalse(status["enabled"])
        self.assertIn("disabled", status["blocker"])

    def test_readonly_and_deny_cannot_create(self):
        self.policy.set_policy(self.device, "readonly")
        with self.assertRaises(ExecError):
            self.queue.owner_create(
                self.device, "linux", "/usr/bin/true", owner_confirmed=True)
        self.policy.set_policy(self.device, "deny")
        with self.assertRaises(ExecError):
            self.queue.owner_create(
                self.device, "linux", "/usr/bin/true", owner_confirmed=True)

    def test_owner_confirmation_required(self):
        self.prepare_allowlist()
        with self.assertRaises(ExecError):
            self.queue.owner_create(self.device, "linux", "/usr/bin/true")

    def test_happy_path_one_shot_no_replay(self):
        self.prepare_allowlist()
        created = self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True)
        digest = command_sha256("/usr/bin/true")
        self.assertEqual(created["command_sha256"], digest)
        lease = self.queue.lease(self.device, "linux")
        self.assertEqual(lease["command_sha256"], digest)
        self.assertEqual(lease["command_text"], "/usr/bin/true")
        self.assertLessEqual(lease["timeout_sec"], 20)
        self.assertEqual(lease["max_output"], 16 * 1024)
        ok = self.queue.complete(
            self.device, created["job_id"], lease["lease"], digest, _result())
        self.assertTrue(ok)
        # Replay lease / second complete fails closed.
        self.assertFalse(self.queue.complete(
            self.device, created["job_id"], lease["lease"], digest, _result()))
        self.assertIsNone(self.queue.lease(self.device, "linux"))
        job = self.queue.get(self.device, created["job_id"])
        self.assertEqual(job["status"], "completed")
        self.assertTrue(job["consumed"])

    def test_hash_mismatch_and_forged_lease(self):
        self.prepare_allowlist()
        created = self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True)
        lease = self.queue.lease(self.device, "linux")
        wrong = command_sha256("/usr/bin/false")
        self.assertFalse(self.queue.complete(
            self.device, created["job_id"], lease["lease"], wrong, _result()))
        self.assertFalse(self.queue.complete(
            self.device, created["job_id"], secrets.token_urlsafe(36),
            created["command_sha256"], _result()))

    def test_propose_then_owner_approve(self):
        self.prepare_allowlist()
        proposal = self.queue.propose(
            self.device, "linux", "uname -s", proposer="delegated-mcp")
        self.assertEqual(proposal["status"], "awaiting_owner")
        listed = self.queue.list_proposals(owner_confirmed=True)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["command_text"], "uname -s")
        approved = self.queue.owner_decide_proposal(
            proposal["proposal_id"], approved=True, owner_confirmed=True)
        self.assertEqual(approved["status"], "approved")
        lease = self.queue.lease(self.device, "linux")
        self.assertEqual(lease["command_text"], "uname -s")

    def test_propose_denied_and_cancel(self):
        self.prepare_allowlist()
        proposal = self.queue.propose(
            self.device, "linux", "id", proposer="delegated-mcp")
        denied = self.queue.owner_decide_proposal(
            proposal["proposal_id"], approved=False, owner_confirmed=True)
        self.assertEqual(denied["status"], "denied")
        self.assertIsNone(self.queue.lease(self.device, "linux"))
        proposal2 = self.queue.propose(
            self.device, "linux", "id -u", proposer="delegated-mcp")
        self.assertTrue(self.queue.cancel_proposal(
            proposal2["proposal_id"], owner_confirmed=True))

    def test_policy_revoke_blocks_lease_and_complete(self):
        self.prepare_allowlist()
        created = self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True)
        self.policy.set_policy(self.device, "deny")
        self.assertIsNone(self.queue.lease(self.device, "linux"))
        self.policy.set_policy(
            self.device, "allowlist", ["command.execute"])
        lease = self.queue.lease(self.device, "linux")
        self.policy.set_policy(self.device, "deny")
        self.assertFalse(self.queue.complete(
            self.device, created["job_id"], lease["lease"],
            created["command_sha256"], _result()))

    def test_expiry(self):
        self.prepare_allowlist()
        created = self.queue.owner_create(
            self.device, "linux", "/usr/bin/true",
            owner_confirmed=True, ttl_seconds=30)
        with patch("approved_exec.time.time", return_value=time.time() + 31):
            self.assertIsNone(self.queue.lease(self.device, "linux"))
            self.assertEqual(
                self.queue.get(self.device, created["job_id"])["status"], "expired")

    def test_concurrent_single_lease(self):
        self.prepare_allowlist()
        self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True)
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(
                lambda _: self.queue.lease(self.device, "linux"), range(12)))
        self.assertEqual(sum(bool(x) for x in result), 1)

    def test_cancel_before_lease(self):
        self.prepare_allowlist()
        created = self.queue.owner_create(
            self.device, "linux", "/usr/bin/true", owner_confirmed=True)
        self.assertTrue(self.queue.cancel(self.device, created["job_id"]))
        self.assertIsNone(self.queue.lease(self.device, "linux"))


class ApprovedWorkerTests(unittest.TestCase):
    def test_injection_becomes_literal_argv(self):
        argv = build_argv("/usr/bin/true; rm -rf /")
        # shell=False: executable becomes the literal first token, not /bin/sh -c.
        self.assertEqual(argv[0], "/usr/bin/true;")
        self.assertNotEqual(argv[0], "/bin/sh")

    def test_shell_metacharacters_do_not_spawn_shell(self):
        for text in (
            "echo hi | cat",
            "uname && id",
            "echo $(whoami)",
            "echo `id`",
        ):
            argv = build_argv(text)
            self.assertNotEqual(argv[0], "/bin/sh")
            self.assertNotEqual(argv[0], "sh")
            self.assertNotIn("-c", argv[:2])

    def test_run_true(self):
        digest = command_sha256("/usr/bin/true")
        job = {
            "id": "j" * 32,
            "action": "command.execute",
            "approval_id_hash": "a" * 64,
            "command_sha256": digest,
            "command_text": "/usr/bin/true",
            "lease": "l" * 40,
            "timeout_sec": 5,
            "max_output": 16 * 1024,
            "deadline_epoch": int(time.time()) + 30,
        }
        result = run_approved_job(job)
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(result["timed_out"])
        self.assertLessEqual(len(result["stdout_preview"].encode()), 512)

    def test_timeout(self):
        text = "/usr/bin/sleep 5"
        digest = command_sha256(text)
        job = {
            "id": "j" * 32,
            "action": "command.execute",
            "approval_id_hash": "a" * 64,
            "command_sha256": digest,
            "command_text": text,
            "lease": "l" * 40,
            "timeout_sec": 1,
            "max_output": 16 * 1024,
            "deadline_epoch": int(time.time()) + 30,
        }
        result = run_approved_job(job)
        self.assertTrue(result["timed_out"])
        self.assertEqual(result["exit_code"], -1)

    def test_hash_mismatch_rejected(self):
        job = {
            "id": "j" * 32,
            "action": "command.execute",
            "approval_id_hash": "a" * 64,
            "command_sha256": "0" * 64,
            "command_text": "/usr/bin/true",
            "lease": "l" * 40,
            "timeout_sec": 5,
            "max_output": 16 * 1024,
            "deadline_epoch": int(time.time()) + 30,
        }
        with self.assertRaises(ApprovedWorkerError):
            run_approved_job(job)

    def test_windows_blocker_constant(self):
        self.assertIn("Windows Gate B disabled", WINDOWS_GATE_B_BLOCKER)


if __name__ == "__main__":
    unittest.main()
