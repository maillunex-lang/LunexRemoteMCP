"""M4.2A local-only ephemeral UTF-8 transfer protocol tests. No network routes."""
import concurrent.futures
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import file_relay
from file_relay import EphemeralFileRelay, FileRelayError, MAX_BYTES, MAX_TRANSFERS
from security_policy import SecurityPolicy


class Registry:
    def __init__(self, source, destination):
        self.items = [
            {"id":source,"status":"active"},
            {"id":destination,"status":"active"}
        ]
    def list_devices(self):
        return list(self.items)


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.source = "a"*32
        self.destination = "b"*32
        self.other = "c"*32
        self.security = SecurityPolicy(Path(self.tmp.name) / "security.sqlite3")
        self.registry = Registry(self.source, self.destination)
        self.relay = EphemeralFileRelay(self.security, self.registry)
        self.security.set_policy(self.source, "readonly")
        self.security.set_policy(self.destination, "readonly")

    def tearDown(self):
        self.tmp.cleanup()

    def create(self, name="test.txt"):
        return self.relay.create(self.source, self.destination, name,
                                 owner_authenticated=True)

    def test_owner_auth_required_and_distinct_devices(self):
        with self.assertRaises(FileRelayError):
            self.relay.create(self.source, self.destination, "test.txt")
        with self.assertRaises(FileRelayError):
            self.relay.create(self.source, self.source, "test.txt", owner_authenticated=True)

    def test_allowed_sandbox_filenames_only(self):
        for name in ("../secret.txt", "..\\secret.txt", "/etc/passwd", "C:\\Windows\\win.ini",
                     "a/b.txt", ".hidden.txt", "nul.md", "CON.txt", "LPT9.txt",
                     "x.txt:secret", "a.txt/..", "no-extension", "large.apk",
                     "💾.txt", "foo..txt"):
            with self.subTest(name=name), self.assertRaises(FileRelayError):
                self.create(name)
        for name in ("OK.md","report_001.json","notes.txt"):
            self.assertEqual(self.create(name)["filename"], name)

    def test_deny_default_and_revoked_device(self):
        self.security.set_policy(self.source, "deny")
        with self.assertRaises(FileRelayError):
            self.create()
        self.security.set_policy(self.source, "readonly")
        self.registry.items[1]["status"] = "revoked"
        with self.assertRaises(FileRelayError):
            self.create()

    def test_successful_one_time_transfer(self):
        transfer = self.create("report.md")
        assert self.relay.claim_destination(self.destination) is None
        lease = self.relay.claim_source(self.source)
        self.assertEqual(lease["filename"], "report.md")
        self.assertTrue(self.relay.submit_text(self.source, lease["id"],
                                               lease["lease"], "Привет! ✓\n"))
        self.assertFalse(self.relay.submit_text(self.source, lease["id"],
                                                lease["lease"], "duplicate"))
        self.assertIsNone(self.relay.claim_source(self.source))
        self.assertIsNone(self.relay.claim_destination(self.other))
        incoming = self.relay.claim_destination(self.destination)
        self.assertEqual(incoming["text"], "Привет! ✓\n")
        self.assertEqual(incoming["source"], self.source)
        digest = hashlib.sha256(incoming["text"].encode()).hexdigest()
        self.assertEqual(incoming["sha256"], digest)
        self.assertIsNone(self.relay.claim_destination(self.destination))
        self.assertFalse(self.relay.acknowledge(self.destination, incoming["id"],
                                                incoming["lease"], "0"*64))
        self.assertTrue(self.relay.acknowledge(self.destination, incoming["id"],
                                               incoming["lease"], digest))
        self.assertFalse(self.relay.acknowledge(self.destination, incoming["id"],
                                                incoming["lease"], digest))
        receipt = self.relay.receipt(transfer["id"], owner_authenticated=True)
        self.assertEqual(receipt["state"], "delivered")
        self.assertTrue(receipt["delivered"])
        self.assertNotIn("text", receipt)
        self.assertIsNone(self.relay._tickets[transfer["id"]].data)

    def test_foreign_source_or_destination_denied(self):
        self.create()
        self.assertIsNone(self.relay.claim_source(self.other))
        lease = self.relay.claim_source(self.source)
        self.assertFalse(self.relay.submit_text(self.other, lease["id"], lease["lease"], "bad"))
        self.assertFalse(self.relay.submit_text(self.source, lease["id"], "fake", "bad"))
        self.assertTrue(self.relay.submit_text(self.source, lease["id"], lease["lease"], "ok"))
        self.assertIsNone(self.relay.claim_destination(self.other))
        incoming = self.relay.claim_destination(self.destination)
        self.assertFalse(self.relay.acknowledge(self.other, incoming["id"],
                                                incoming["lease"], incoming["sha256"]))

    def test_policy_flip_revokes_ticket_even_in_same_second(self):
        self.create()
        self.security.set_policy(self.source, "deny")
        self.security.set_policy(self.source, "readonly")
        self.assertIsNone(self.relay.claim_source(self.source))
        self.assertTrue(any(t.state == "cancelled" for t in self.relay._tickets.values()))

    def test_policy_change_between_source_and_destination(self):
        self.create()
        lease = self.relay.claim_source(self.source)
        self.assertTrue(self.relay.submit_text(self.source, lease["id"], lease["lease"], "foo"))
        self.security.set_policy(self.destination, "deny")
        self.security.set_policy(self.destination, "readonly")
        self.assertIsNone(self.relay.claim_destination(self.destination))
        self.assertTrue(all(t.data is None for t in self.relay._tickets.values()))

    def test_payload_limits_and_control_bytes(self):
        self.create()
        lease = self.relay.claim_source(self.source)
        for bad in ("A"*(MAX_BYTES+1), "\0", "test\x1b", "\ud800", None):
            with self.subTest(bad=str(bad)[:8]):
                self.assertFalse(self.relay.submit_text(self.source, lease["id"],
                                                        lease["lease"], bad))
        self.assertTrue(self.relay.submit_text(self.source, lease["id"],
                                               lease["lease"], "x"*MAX_BYTES))

    def test_source_lease_expiry_is_at_most_once(self):
        self.create()
        t = 5000000000
        with patch.object(file_relay.time, "time", return_value=t):
            self.assertIsNone(self.relay.claim_source(self.source))
        # Expired transfers cannot restart or leak payload.
        self.assertTrue(all(x.state == "expired" for x in self.relay._tickets.values()))

    def test_cancel_erases_payload_and_denies_anonymous_status(self):
        transfer = self.create()
        lease = self.relay.claim_source(self.source)
        self.assertTrue(self.relay.submit_text(self.source, lease["id"],lease["lease"],"important"))
        self.assertIsNone(self.relay.receipt(transfer["id"]))
        self.assertFalse(self.relay.cancel(transfer["id"]))
        self.assertTrue(self.relay.cancel(transfer["id"], owner_authenticated=True))
        self.assertFalse(self.relay.cancel(transfer["id"], owner_authenticated=True))
        self.assertIsNone(self.relay.claim_destination(self.destination))
        self.assertIsNone(self.relay._tickets[transfer["id"]].data)

    def test_bounded_queue(self):
        for _ in range(MAX_TRANSFERS):
            self.create()
        with self.assertRaises(FileRelayError):
            self.create()

    def test_owner_flag_must_be_boolean_true_and_ids_bounded(self):
        with self.assertRaises(FileRelayError):
            self.relay.create(self.source, self.destination, "test.txt",
                              owner_authenticated="true")
        obj = self.create()
        self.assertFalse(self.relay.cancel([], owner_authenticated=True))
        self.assertIsNone(self.relay.receipt([], owner_authenticated=True))
        self.assertFalse(self.relay.acknowledge(self.destination, [], "a"*48, "0"*64))
        self.assertFalse(self.relay.cancel(obj["id"], owner_authenticated="true"))
        self.assertIsNone(self.relay.receipt(obj["id"], owner_authenticated="true"))

    def test_concurrent_claim_at_most_once(self):
        self.create()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(lambda _: self.relay.claim_source(self.source), range(8)))
        self.assertEqual(sum(x is not None for x in outcomes), 1)


if __name__ == "__main__":
    unittest.main()
