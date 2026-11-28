"""Security and persistence tests for M3 read-only device registry."""
import secrets
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from device_registry import DeviceError, DeviceRegistry


class DeviceRegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "devices.db"
        self.registry = DeviceRegistry(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def request(self, device_type="windows"):
        nonce = secrets.token_urlsafe(32)
        values = self.registry.request_pairing("My Computer", device_type, nonce)
        return values, nonce

    def paired(self, device_type="windows"):
        values, nonce = self.request(device_type)
        self.assertTrue(self.registry.approve(values["request_id"], values["pairing_code"]))
        result = self.registry.exchange(values["request_id"], nonce)
        self.assertIsNotNone(result)
        return result

    def test_pairing_requires_explicit_owner_approval(self):
        values, nonce = self.request()
        self.assertIsNone(self.registry.exchange(values["request_id"], nonce))
        self.assertFalse(self.registry.approve(values["request_id"], "000000000"))
        self.assertTrue(self.registry.approve(values["request_id"], values["pairing_code"]))
        result = self.registry.exchange(values["request_id"], nonce)
        self.assertIsNotNone(result)
        self.assertIsNone(self.registry.exchange(values["request_id"], nonce))

    def test_client_nonce_binding(self):
        values, nonce = self.request()
        self.assertTrue(self.registry.approve(values["request_id"], values["pairing_code"]))
        self.assertIsNone(self.registry.exchange(values["request_id"], secrets.token_urlsafe(32)))
        self.assertIsNotNone(self.registry.exchange(values["request_id"], nonce))

    def test_credentials_not_leaked_in_inventory(self):
        values = self.paired()
        inventory = str(self.registry.list_devices())
        self.assertNotIn(values["credential"], inventory)
        self.assertNotIn("credential_hash", inventory)
        self.assertNotIn("pairing_code", inventory)

    def test_pairing_windows_linux_android(self):
        for kind in ("windows", "linux", "android"):
            with self.subTest(kind=kind):
                result = self.paired(kind)
                self.assertIsNotNone(self.registry.authenticate(result["device_id"], result["credential"]))
        self.assertEqual(len(self.registry.list_devices()), 3)

    def test_revocation_immediately_denies_heartbeat(self):
        out = self.paired()
        self.assertTrue(self.registry.heartbeat(out["device_id"], out["credential"]))
        self.assertTrue(self.registry.revoke(out["device_id"]))
        self.assertFalse(self.registry.heartbeat(out["device_id"], out["credential"]))
        self.assertFalse(self.registry.revoke(out["device_id"]))

    def test_reopen_persists_paired_devices(self):
        out = self.paired()
        reopened = DeviceRegistry(self.path)
        self.assertTrue(reopened.heartbeat(out["device_id"], out["credential"]))
        self.assertEqual(reopened.list_devices()[0]["status"], "active")

    def test_device_input_limits(self):
        for label in ("", "evil\nname", "../evil", "x" * 100):
            with self.assertRaises(DeviceError):
                self.registry.request_pairing(label, "windows", secrets.token_urlsafe(32))
        for kind in ("other", "", None):
            with self.assertRaises(DeviceError):
                self.registry.request_pairing("Phone", kind, secrets.token_urlsafe(32))
        with self.assertRaises(DeviceError):
            self.registry.request_pairing("Phone", "android", "weak")

    def test_wrong_device_or_credential(self):
        out = self.paired()
        self.assertIsNone(self.registry.authenticate("a" * 32, out["credential"]))
        self.assertIsNone(self.registry.authenticate(out["device_id"], "bad"))
        self.assertFalse(self.registry.heartbeat(out["device_id"], "bad"))

    def test_pairing_expiry(self):
        values, nonce = self.request()
        from time import time
        with patch("device_registry.time.time", return_value=time() + 601):
            self.assertFalse(self.registry.approve(values["request_id"], values["pairing_code"]))
            self.assertIsNone(self.registry.exchange(values["request_id"], nonce))

    def test_parallel_exchange_at_most_once(self):
        values, nonce = self.request()
        self.registry.approve(values["request_id"], values["pairing_code"])
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(lambda _: self.registry.exchange(values["request_id"], nonce), range(8)))
        self.assertEqual(sum(r is not None for r in result), 1)


if __name__ == "__main__":
    unittest.main()
