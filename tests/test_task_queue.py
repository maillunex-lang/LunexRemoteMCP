"""M3 owner-gated intent queue. Tests do not execute any commands."""
import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from security_policy import SecurityPolicy
from task_queue import TaskError, TaskQueue


class IntentQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.policy = SecurityPolicy(self.path / "security.sqlite3")
        self.tasks = TaskQueue(self.path / "tasks.sqlite3", self.policy)
        self.host = secrets.token_hex(16)

    def tearDown(self):
        self.temp.cleanup()

    def request(self, action="host.info", key="stable-key-01"):
        return self.tasks.request(self.host, action, key)

    def test_denies_by_default(self):
        with self.assertRaises(TaskError):
            self.request()
        self.assertEqual(self.tasks.list(self.host), [])

    def test_readonly_request_is_not_executed(self):
        self.policy.set_policy(self.host, "readonly")
        task = self.request()
        self.assertEqual(task["state"], "awaiting_owner")
        self.assertEqual(len(self.tasks.list_pending()), 1)
        self.assertIsNone(self.tasks.get("invalid"))

    def test_identity_and_restart_persist(self):
        self.policy.set_policy(self.host, "readonly")
        original = self.request()
        restarted = TaskQueue(self.path / "tasks.sqlite3", SecurityPolicy(self.path / "security.sqlite3"))
        self.assertEqual(restarted.get(original["id"])["state"], "awaiting_owner")

    def test_idempotent_request(self):
        self.policy.set_policy(self.host, "readonly")
        first = self.request()
        retry = self.request()
        self.assertTrue(retry["reused"])
        self.assertEqual(first["id"], retry["id"])
        with self.assertRaises(TaskError):
            self.tasks.request(self.host, "files.list", "stable-key-01")

    def test_unrelated_device_cannot_read_tasks(self):
        self.policy.set_policy(self.host, "readonly")
        task = self.request()
        self.assertEqual(self.tasks.list(secrets.token_hex(16)), [])
        self.assertEqual(self.tasks.get(task["id"])["device_id"], self.host)

    def test_high_risk_needs_policy_and_owner(self):
        self.policy.set_policy(self.host, "full")
        task = self.request("command.execute")
        self.assertEqual(task["state"], "awaiting_owner")
        self.assertTrue(self.tasks.decide(task["id"], approved=True))
        self.assertEqual(self.tasks.get(task["id"])["state"], "approved")
        # No worker or transport exists: approved intent is not executable.

    def test_policy_revocation_blocks_approval(self):
        self.policy.set_policy(self.host, "full")
        task = self.request("command.execute")
        self.policy.set_policy(self.host, "readonly")
        self.assertFalse(self.tasks.decide(task["id"], approved=True))
        self.assertEqual(self.tasks.get(task["id"])["state"], "awaiting_owner")
        self.assertTrue(self.tasks.decide(task["id"], approved=False))

    def test_denied_approval_is_terminal(self):
        self.policy.set_policy(self.host, "readonly")
        task = self.request()
        self.assertTrue(self.tasks.decide(task["id"], approved=False))
        self.assertFalse(self.tasks.decide(task["id"], approved=True))
        self.assertEqual(self.tasks.get(task["id"])["state"], "denied")

    def test_cancel_after_approval(self):
        self.policy.set_policy(self.host, "full")
        task = self.request("files.write")
        self.assertTrue(self.tasks.decide(task["id"], approved=True))
        self.assertTrue(self.tasks.cancel(task["id"]))
        self.assertFalse(self.tasks.cancel(task["id"]))
        self.assertEqual(self.tasks.get(task["id"])["state"], "cancelled")

    def test_expired_task_not_approved(self):
        self.policy.set_policy(self.host, "full")
        task = self.request("command.execute")
        from time import time
        with patch("task_queue.time.time", return_value=time() + 301):
            self.assertFalse(self.tasks.decide(task["id"], approved=True))
            self.assertEqual(self.tasks.get(task["id"])["state"], "expired")

    def test_concurrent_idempotency(self):
        self.policy.set_policy(self.host, "readonly")
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(lambda _: self.request(), range(16)))
        self.assertEqual(len({t["id"] for t in result}), 1)

    def test_concurrent_approval_one_winner(self):
        self.policy.set_policy(self.host, "full")
        task = self.request("command.execute")
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(lambda _: self.tasks.decide(task["id"], approved=True), range(12)))
        self.assertEqual(sum(bool(x) for x in result), 1)

    def test_request_limits(self):
        self.policy.set_policy(self.host, "readonly")
        for idx in range(10):
            self.tasks.request(self.host, "host.info", f"stable-key-{idx:03d}")
        with self.assertRaises(TaskError):
            self.tasks.request(self.host, "host.info", "stable-key-99")

    def test_invalid_args(self):
        self.policy.set_policy(self.host, "readonly")
        with self.assertRaises(TaskError):
            self.tasks.request(self.host, "host.info", "short")
        with self.assertRaises(TaskError):
            self.tasks.request(self.host, "dangerous-shell", "stable-key-01")
        with self.assertRaises(TaskError):
            self.tasks.list(self.host, limit=9999)

    def test_no_remote_worker_or_payload(self):
        self.policy.set_policy(self.host, "full")
        task = self.request("command.execute")
        self.assertEqual(sorted(self.tasks.get(task["id"]).keys()),
                         ["action", "created_at", "device_id", "expires_at", "id", "state", "updated_at"])
        with sqlite3.connect(self.path / "tasks.sqlite3") as db:
            cols = [col[1] for col in db.execute("PRAGMA table_info(task_intents)")]
        self.assertNotIn("command", cols)
        self.assertNotIn("payload", cols)


if __name__ == "__main__":
    unittest.main()
