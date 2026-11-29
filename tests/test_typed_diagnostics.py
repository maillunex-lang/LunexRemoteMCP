"""M4.4 Gate A: typed diagnostics queue and worker security tests."""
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
from typed_diagnostics import (  # noqa: E402
    TypedDiagnosticsQueue, DiagError, validate_diag_result, OPERATIONS,
)
from typed_worker import (  # noqa: E402
    run_typed_job, run_os_identity, run_host_uptime, run_disk_free,
)


class TypedDiagnosticsQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.policy = SecurityPolicy(self.path / "policy.db")
        self.queue = TypedDiagnosticsQueue(self.path / "diag.db", self.policy)
        self.device = secrets.token_hex(16)

    def tearDown(self):
        self.temp.cleanup()

    def prepare(self):
        self.policy.set_policy(self.device, "readonly")

    def test_denied_by_default(self):
        with self.assertRaises(DiagError):
            self.queue.request(self.device, "os.identity", "diag-0001")
        self.assertIsNone(self.queue.lease(self.device))

    def test_rejects_unknown_and_shellish_operations(self):
        self.prepare()
        for bad in ["command.execute", "os.identity;rm", "bash", "", "disk.free "]:
            with self.assertRaises(DiagError):
                self.queue.request(self.device, bad, "diag-0001")

    def test_lease_contains_operation_not_command(self):
        self.prepare()
        job = self.queue.request(self.device, "host.uptime", "diag-0001")
        lease = self.queue.lease(self.device)
        self.assertEqual(lease["id"], job["id"])
        self.assertEqual(lease["operation"], "host.uptime")
        self.assertEqual(lease["action"], "host.diagnostics")
        self.assertNotIn("command", lease)
        self.assertNotIn("argv", lease)
        self.assertNotIn("script", lease)
        self.assertLessEqual(lease["timeout_sec"], 20)

    def test_complete_and_replay_rejected(self):
        self.prepare()
        job = self.queue.request(self.device, "os.identity", "diag-0001")
        lease = self.queue.lease(self.device)
        result = {
            "operation": "os.identity", "platform": "linux",
            "system": "Linux", "release": "6.8.0", "machine": "x86_64",
            "cpu_count": 4,
        }
        self.assertTrue(self.queue.complete(self.device, job["id"], lease["lease"], result))
        self.assertFalse(self.queue.complete(self.device, job["id"], lease["lease"], result))
        self.assertEqual(self.queue.get(self.device, job["id"])["result"], result)

    def test_mismatched_operation_in_result(self):
        self.prepare()
        job = self.queue.request(self.device, "disk.free", "diag-0001")
        lease = self.queue.lease(self.device)
        bad = {
            "operation": "os.identity", "platform": "linux",
            "system": "Linux", "release": "6.8.0", "machine": "x86_64",
            "cpu_count": 2,
        }
        self.assertFalse(self.queue.complete(self.device, job["id"], lease["lease"], bad))

    def test_forged_lease_and_wrong_device(self):
        self.prepare()
        job = self.queue.request(self.device, "os.identity", "diag-0001")
        lease = self.queue.lease(self.device)
        other = secrets.token_hex(16)
        self.policy.set_policy(other, "readonly")
        result = {
            "operation": "os.identity", "platform": "windows",
            "system": "Windows", "release": "10.0", "machine": "AMD64",
            "cpu_count": 8,
        }
        self.assertFalse(self.queue.complete(other, job["id"], lease["lease"], result))
        self.assertFalse(self.queue.complete(
            self.device, job["id"], secrets.token_urlsafe(36), result))
        self.assertTrue(self.queue.complete(self.device, job["id"], lease["lease"], result))

    def test_cancel_and_policy_downgrade(self):
        self.prepare()
        a = self.queue.request(self.device, "os.identity", "diag-0001")
        self.assertTrue(self.queue.cancel(self.device, a["id"]))
        self.assertIsNone(self.queue.lease(self.device))
        b = self.queue.request(self.device, "disk.free", "diag-0002")
        lease = self.queue.lease(self.device)
        self.policy.set_policy(self.device, "deny")
        result = {
            "operation": "disk.free", "platform": "linux",
            "path": "/", "total_bytes": 1000, "free_bytes": 400,
        }
        self.assertFalse(self.queue.complete(self.device, b["id"], lease["lease"], result))

    def test_expired_lease_terminal(self):
        self.prepare()
        job = self.queue.request(self.device, "os.identity", "diag-0001")
        lease = self.queue.lease(self.device)
        result = {
            "operation": "os.identity", "platform": "linux",
            "system": "Linux", "release": "6.1", "machine": "x86_64",
            "cpu_count": 2,
        }
        with patch("typed_diagnostics.time.time", return_value=time.time() + 61):
            self.assertFalse(self.queue.complete(
                self.device, job["id"], lease["lease"], result))
            self.assertEqual(self.queue.get(self.device, job["id"])["status"], "expired")

    def test_concurrent_single_lease(self):
        self.prepare()
        self.queue.request(self.device, "os.identity", "diag-0001")
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(lambda _: self.queue.lease(self.device), range(12)))
        self.assertEqual(sum(bool(x) for x in result), 1)

    def test_all_operations_accepted(self):
        self.prepare()
        self.assertEqual(OPERATIONS, {"os.identity", "host.uptime", "disk.free"})
        for i, op in enumerate(sorted(OPERATIONS)):
            job = self.queue.request(self.device, op, f"diag-{i:04d}")
            self.assertEqual(job["operation"], op)

    def test_validate_result_bounds(self):
        valid = {
            "operation": "host.uptime", "platform": "linux", "uptime_seconds": 12,
        }
        self.assertEqual(validate_diag_result(valid), valid)
        with self.assertRaises(DiagError):
            validate_diag_result({**valid, "extra": 1})
        with self.assertRaises(DiagError):
            validate_diag_result({
                "operation": "disk.free", "platform": "linux",
                "path": "/", "total_bytes": 10, "free_bytes": 20,
            })


class TypedWorkerTests(unittest.TestCase):
    def test_worker_runs_without_shell(self):
        identity = run_os_identity()
        self.assertEqual(identity["operation"], "os.identity")
        self.assertIn(identity["platform"], ("linux", "windows"))
        uptime = run_host_uptime()
        self.assertGreaterEqual(uptime["uptime_seconds"], 0)
        disk = run_disk_free()
        self.assertGreaterEqual(disk["total_bytes"], disk["free_bytes"])

    def test_job_shape_enforced(self):
        with self.assertRaises(ValueError):
            run_typed_job({"id": "x", "action": "host.diagnostics"})
        job = {
            "id": "a" * 32,
            "action": "host.diagnostics",
            "operation": "os.identity",
            "lease": "b" * 40,
            "timeout_sec": 20,
            "deadline_epoch": int(time.time()) + 30,
        }
        result = run_typed_job(job)
        self.assertEqual(result["operation"], "os.identity")


if __name__ == "__main__":
    unittest.main()
