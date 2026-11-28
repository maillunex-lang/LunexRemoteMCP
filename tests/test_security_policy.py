"""M3 policies: deny-by-default, per-device scope and audit integrity."""
import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from security_policy import PolicyError, SecurityPolicy


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "policy.db"
        self.store = SecurityPolicy(self.path)
        self.device = secrets.token_hex(16)

    def tearDown(self):
        self.temp.cleanup()

    def test_denies_unknown_devices_and_unknown_actions(self):
        response = self.store.evaluate(self.device, "host.info")
        self.assertFalse(response["allowed"])
        self.assertEqual(response["policy"], "deny")
        with self.assertRaises(PolicyError):
            self.store.evaluate(self.device, "some.made.up.tool")
        with self.assertRaises(PolicyError):
            self.store.policy("../etc/passwd")

    def test_readonly_cannot_grant_writes(self):
        self.store.set_policy(self.device, "readonly")
        for action in ("device.inventory", "host.info", "files.list", "files.read"):
            self.assertTrue(self.store.evaluate(self.device, action)["allowed"])
        for action in ("command.execute", "files.write", "desktop.control"):
            self.assertFalse(self.store.evaluate(self.device, action, owner_approved=True)["allowed"])

    def test_allowlist_is_exact(self):
        self.store.set_policy(self.device, "allowlist", ["host.info"])
        self.assertTrue(self.store.evaluate(self.device, "host.info")["allowed"])
        self.assertFalse(self.store.evaluate(self.device, "files.list")["allowed"])
        self.assertFalse(self.store.evaluate(self.device, "command.execute", owner_approved=True)["allowed"])

    def test_full_writes_still_need_owner_approval(self):
        self.store.set_policy(self.device, "full")
        self.assertFalse(self.store.evaluate(self.device, "command.execute")["allowed"])
        self.assertEqual(self.store.evaluate(self.device, "command.execute")["reason"], "owner_approval_required")
        self.assertTrue(self.store.evaluate(self.device, "command.execute", owner_approved=True)["allowed"])

    def test_policy_persistence_and_device_isolation(self):
        other = secrets.token_hex(16)
        self.store.set_policy(self.device, "readonly")
        reload_store = SecurityPolicy(self.path)
        self.assertTrue(reload_store.evaluate(self.device, "host.info")["allowed"])
        self.assertFalse(reload_store.evaluate(other, "host.info")["allowed"])

    def test_invalid_policy_rejected_without_state_change(self):
        for mode in ("admin", "TRUE", "", None):
            with self.assertRaises(PolicyError):
                self.store.set_policy(self.device, mode)
        with self.assertRaises(PolicyError):
            self.store.set_policy(self.device, "readonly", ["host.info"])
        with self.assertRaises(PolicyError):
            self.store.set_policy(self.device, "allowlist", ["host.info", "host.info"])
        self.assertEqual(self.store.policy(self.device)["policy"], "deny")

    def test_approval_is_short_lived_and_single_use(self):
        self.store.set_policy(self.device, "full")
        request = self.store.new_approval(self.device, "command.execute")
        self.assertFalse(self.store.consume(request["request_id"], self.device, "command.execute"))
        self.assertTrue(self.store.decide(request["request_id"], approved=True))
        self.assertTrue(self.store.consume(request["request_id"], self.device, "command.execute"))
        self.assertFalse(self.store.consume(request["request_id"], self.device, "command.execute"))
        self.assertFalse(self.store.decide(request["request_id"], approved=True))
        self.assertTrue(self.store.verify_audit())

    def test_approval_bound_to_device_and_action(self):
        self.store.set_policy(self.device, "full")
        request = self.store.new_approval(self.device, "files.write")
        self.assertTrue(self.store.decide(request["request_id"], approved=True))
        self.assertFalse(self.store.consume(request["request_id"], secrets.token_hex(16), "files.write"))
        self.assertFalse(self.store.consume(request["request_id"], self.device, "command.execute"))
        self.assertTrue(self.store.consume(request["request_id"], self.device, "files.write"))

    def test_expired_request_never_accepted(self):
        self.store.set_policy(self.device, "full")
        request = self.store.new_approval(self.device, "command.execute")
        from time import time
        with patch("security_policy.time.time", return_value=time() + 320):
            self.assertFalse(self.store.decide(request["request_id"], approved=True))
            self.assertFalse(self.store.consume(request["request_id"], self.device, "command.execute"))

    def test_policy_change_invalidates_prior_approval(self):
        self.store.set_policy(self.device, "full")
        ticket = self.store.new_approval(self.device, "files.write")
        self.assertTrue(self.store.decide(ticket["request_id"], approved=True))
        self.store.set_policy(self.device, "readonly")
        self.assertFalse(self.store.consume(ticket["request_id"], self.device, "files.write"))
        self.assertTrue(self.store.verify_audit())

    def test_readonly_and_allowlist_cannot_approve_unpermitted_writes(self):
        self.store.set_policy(self.device, "readonly")
        with self.assertRaises(PolicyError):
            self.store.new_approval(self.device, "command.execute")
        self.store.set_policy(self.device, "allowlist", ["host.info"])
        with self.assertRaises(PolicyError):
            self.store.new_approval(self.device, "command.execute")

    def test_fixed_owner_audit_events(self):
        self.store.record_owner_event("device.pair.approved")
        self.store.record_owner_event("device.revoked", device_id=self.device)
        self.assertEqual(len(self.store.audit()), 2)
        self.assertTrue(self.store.verify_audit())
        with self.assertRaises(PolicyError):
            self.store.record_owner_event("authorization=Bearer secret")

    def test_denied_approval_cannot_be_used(self):
        self.store.set_policy(self.device, "full")
        request = self.store.new_approval(self.device, "command.execute")
        self.assertTrue(self.store.decide(request["request_id"], approved=False))
        self.assertFalse(self.store.consume(request["request_id"], self.device, "command.execute"))

    def test_concurrent_consume_only_once(self):
        self.store.set_policy(self.device, "full")
        request = self.store.new_approval(self.device, "command.execute")
        self.store.decide(request["request_id"], approved=True)
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(lambda _: self.store.consume(request["request_id"], self.device, "command.execute"), range(12)))
        self.assertEqual(sum(bool(x) for x in result), 1)
        self.assertTrue(self.store.verify_audit())

    def test_audit_tamper_detected(self):
        self.store.set_policy(self.device, "readonly")
        self.store.set_policy(self.device, "deny")
        self.assertTrue(self.store.verify_audit())
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE audit_events SET outcome='fake' WHERE id=1")
        self.assertFalse(self.store.verify_audit())

    def test_invalid_audit_limits(self):
        with self.assertRaises(PolicyError):
            self.store.audit(limit=1001)
        with self.assertRaises(PolicyError):
            self.store.audit(limit=-1)

    def test_approval_denied_by_default(self):
        with self.assertRaises(PolicyError):
            self.store.new_approval(self.device, "command.execute")
        with self.assertRaises(PolicyError):
            self.store.new_approval(self.device, "host.info")

    def test_sensitive_payload_not_logged(self):
        self.store.set_policy(self.device, "full")
        self.store.new_approval(self.device, "command.execute")
        log_repr = repr(self.store.audit())
        self.assertNotIn("owner_secret", log_repr)
        self.assertNotIn("access_token", log_repr)
        self.assertNotIn("bearer", log_repr)


if __name__ == "__main__":
    unittest.main()
