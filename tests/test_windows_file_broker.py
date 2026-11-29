"""M4.5-F1 tests: typed filesystem operations, Windows real temporary root, grants."""
from __future__ import annotations
import hashlib
import os
import secrets
import stat
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

from scripts.windows_file_broker import ScopedFileBroker, BrokerError
from file_broker_queue import WindowsFileQueue
from security_policy import SecurityPolicy
from transfer_grants import TransferGrants

def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

class ScopedBrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="m45-f1-")
        self.root = Path(self.temp.name) / "isolated"
        self.root.mkdir()
        self.broker = ScopedFileBroker(self.root)

    def tearDown(self):
        self.temp.cleanup()

    def test_all_read_and_write_operations(self):
        w = self.broker
        self.assertIn("drives", w.perform("drives", {}))
        self.assertEqual(w.perform("mkdir", {"path": "docs"})["created"], True)
        first = w.perform("create_file", {"path": "docs/a.txt", "text": "one\ntwo\nthree\n"})
        self.assertEqual(first["sha256"], sha("one\ntwo\nthree\n"))
        self.assertIn("docs", [x["name"] for x in w.perform("list", {})["entries"]])
        self.assertEqual(w.perform("stat", {"path": "docs/a.txt"})["size"], 14)
        self.assertEqual(w.perform("read", {"path": "docs/a.txt"})["text"], "one\ntwo\nthree\n")
        self.assertEqual(w.perform("read_lines", {"path": "docs/a.txt", "start": 2,
                                                   "count": 1})["text"], "two\n")
        self.assertEqual(w.perform("sha256", {"path": "docs/a.txt"})["sha256"],
                         first["sha256"])
        self.assertIn("docs/a.txt", w.perform("search", {"path": "", "pattern": "*.txt"})["matches"])
        copied = w.perform("copy", {"path": "docs/a.txt", "destination": "docs/b.txt",
                                    "expected_sha256": first["sha256"]})
        self.assertEqual(copied["bytes"], 14)
        w.perform("move", {"path": "docs/b.txt", "destination": "docs/c.txt",
                           "expected_sha256": first["sha256"]})
        self.assertFalse((self.root / "docs" / "b.txt").exists())
        updated = w.perform("edit", {"path": "docs/a.txt", "text": "new",
                                     "expected_sha256": first["sha256"]})
        self.assertTrue(updated["backed_up"])
        self.assertTrue(list((self.root / ".lunex-backups").iterdir()))
        self.assertEqual(w.perform("read", {"path": "docs/a.txt"})["text"], "new")
        deleted = w.perform("delete", {"path": "docs/a.txt",
                                      "expected_sha256": updated["sha256"]})
        self.assertTrue(deleted["trashed"])
        self.assertFalse((self.root / "docs" / "a.txt").exists())
        self.assertTrue(list((self.root / ".lunex-trash").iterdir()))

    def test_fail_closed_paths_and_symlinks(self):
        w = self.broker
        for name in ("../secret", "/etc/passwd", "C:/Windows", "C:\\Windows",
                     "\\\\server\\share", "a/../b", "a//b", "CON.txt", "data:stream",
                     "hello.", ".lunex-trash/file", "secret\\name", "x?.txt"):
            with self.subTest(path=name), self.assertRaises(BrokerError):
                w.perform("stat", {"path": name})
        outside = Path(self.temp.name) / "outside.txt"
        outside.write_text("secret")
        link = self.root / "link.txt"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError):
            pass
        else:
            with self.assertRaises(BrokerError):
                w.perform("read", {"path": "link.txt"})

    def test_optimistic_lock_no_overwrite(self):
        w = self.broker
        w.perform("create_file", {"path": "test.txt", "text": "v1"})
        with self.assertRaises(BrokerError):
            w.perform("create_file", {"path": "test.txt", "text": "overwritten"})
        with self.assertRaises(BrokerError):
            w.perform("edit", {"path": "test.txt", "text": "bad",
                               "expected_sha256": "0" * 64})
        self.assertEqual((self.root / "test.txt").read_text(), "v1")
        with self.assertRaises(BrokerError):
            w.perform("delete", {"path": "test.txt", "expected_sha256": "0" * 64})

    def test_grant_budget_and_hardlink_denied(self):
        w = self.broker
        w.perform("create_file", {"path": "budget.txt", "text": "0123456789"})
        with self.assertRaises(BrokerError):
            w.perform("read", {"path": "budget.txt"}, budget=4)
        with self.assertRaises(BrokerError):
            w.perform("copy", {"path": "budget.txt", "destination": "copy.txt",
                               "expected_sha256": sha("0123456789")}, budget=4)
        with self.assertRaises(BrokerError):
            w.perform("edit", {"path": "budget.txt", "text": "long",
                               "expected_sha256": sha("0123456789")}, budget=2)
        self.assertEqual((self.root / "budget.txt").read_text(), "0123456789")
        try:
            os.link(self.root / "budget.txt", self.root / "hardlink.txt")
        except (OSError, NotImplementedError):
            return
        with self.assertRaises(BrokerError):
            w.perform("read", {"path": "hardlink.txt"})

    def test_bounds_and_invalid_operations(self):
        w = self.broker
        with self.assertRaises(BrokerError):
            w.perform("shell", {"command": "cmd.exe"})
        with self.assertRaises(BrokerError):
            w.perform("read", {"path": "missing.txt"})
        with self.assertRaises(BrokerError):
            w.perform("create_file", {"path": "huge.txt", "text": "A" * 33000})
        (self.root / "file.txt").write_text("x" * 33000)
        with self.assertRaises(BrokerError):
            w.perform("read", {"path": "file.txt"})
        with self.assertRaises(BrokerError):
            w.perform("read_lines", {"path": "file.txt", "start": 0, "count": 1})
        with self.assertRaises(BrokerError):
            w.perform("list", {"unexpected": "value"})

    def test_revoked_root_identity_and_windows_real_handle(self):
        w = self.broker
        w.perform("create_file", {"path": "probe.txt", "text": "sandbox-only"})
        self.assertEqual(w.perform("read", {"path": "probe.txt"})["text"], "sandbox-only")
        if os.name == "nt":
            # This executes the actual CreateFileW / GetFinalPathNameByHandleW path
            self.assertEqual(w.perform("sha256", {"path": "probe.txt"})["sha256"],
                             sha("sandbox-only"))
        else:
            renamed = self.root.with_name("old")
            self.root.rename(renamed)
            self.root.mkdir()
            with self.assertRaises(BrokerError):
                w.perform("read", {"path": "probe.txt"})

class FakeRegistry:
    def __init__(self, device):
        self.device = device
    def list_devices(self):
        return [{"id": self.device, "platform": "windows", "status": "active"}]

class FileQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="m45-queue-")
        base = Path(self.temp.name)
        self.device = secrets.token_hex(16)
        self.policy = SecurityPolicy(base / "security.db")
        self.grants = TransferGrants(base / "grants.db", FakeRegistry(self.device))
        self.queue = WindowsFileQueue(base / "queue.db", self.grants, self.policy)
        self.read = self.grants.grant(self.device, "windows", "send",
                                      r"C:\Safe\FileBroker", 1048576, 86400,
                                      owner_confirmed=True)["grant_id"]
        self.write = self.grants.grant(self.device, "windows", "receive",
                                       r"C:\Safe\FileBroker", 1048576, 86400,
                                       owner_confirmed=True)["grant_id"]
        self.policy.set_policy(self.device, "allowlist",
                               ["host.info", "files.list", "files.read", "files.write"])
    def tearDown(self):
        self.temp.cleanup()

    def test_policy_grants_revoke_and_result(self):
        a = self.queue.propose(self.device, self.read, "list", {"path": ""})
        self.assertEqual(a["status"], "approved")
        lease = self.queue.lease(self.device)
        self.assertEqual(lease["operation"], "list")
        self.assertTrue(self.queue.still_active(self.device, lease["id"], lease["lease"]))
        self.assertTrue(self.queue.mark_started(self.device, lease["id"], lease["lease"]))
        self.assertTrue(self.queue.complete(self.device, lease["id"], lease["lease"],
                                            {"ok": True, "data": {"entries": []}}))
        self.assertEqual(self.queue.get(self.device, lease["id"])["status"], "completed")
        self.assertIsNone(self.queue.lease(self.device))
        self.grants.revoke(self.read, owner_confirmed=True)
        self.assertEqual(self.queue.get(self.device, lease["id"])["status"], "denied")
        with self.assertRaises(ValueError):
            self.queue.propose(self.device, self.read, "list", {"path": ""})
        self.policy.set_policy(self.device, "deny")
        with self.assertRaises(ValueError):
            self.queue.propose(self.device, self.write, "mkdir", {"path": "docs"})

    def test_owner_exact_delete_confirmation(self):
        job = self.queue.propose(self.device, self.write, "delete",
                                 {"path": "a.txt", "expected_sha256": "f" * 64})
        self.assertEqual(job["status"], "awaiting_owner")
        self.assertIsNone(self.queue.lease(self.device))
        self.assertFalse(self.queue.approve_delete(job["job_id"], "f" * 64))
        self.assertFalse(self.queue.approve_delete(job["job_id"], job["request_sha256"]))
        self.assertTrue(self.queue.approve_delete(
            job["job_id"], job["request_sha256"], owner_confirmed=True))
        leased = self.queue.lease(self.device)
        self.assertEqual(leased["operation"], "delete")
        self.assertTrue(self.queue.cancel(self.device, leased["id"]))
        self.assertFalse(self.queue.still_active(self.device, leased["id"], leased["lease"]))

    def test_prevent_cross_grant_path_and_duplicate_lease(self):
        with self.assertRaises(ValueError):
            self.queue.propose(self.device, self.read, "list", {"path": "../secret"})
        with self.assertRaises(ValueError):
            self.queue.propose(self.device, self.read, "mkdir", {"path": "test"})
        with self.assertRaises(ValueError):
            self.queue.propose(self.device, self.write, "copy",
                               {"path": "ok", "destination": "../outside"})
        self.queue.propose(self.device, self.read, "read", {"path": "hello.txt"})
        with ThreadPoolExecutor(max_workers=8) as pool:
            leases = list(pool.map(lambda _: self.queue.lease(self.device), range(12)))
        self.assertEqual(sum(bool(v) for v in leases), 1)

if __name__ == "__main__":
    unittest.main()
