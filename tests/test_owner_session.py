"""M3.7 tests: cookie sessions, rate limits and approval page safety."""
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from owner_session import OwnerSessionStore


class OwnerSessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "owner.sqlite3"
        self.store = OwnerSessionStore(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def test_create_expire_and_reopen(self):
        token, csrf = self.store.successful_login("test-client")
        reopened = OwnerSessionStore(self.path)
        self.assertTrue(reopened.validate(token))
        self.assertTrue(reopened.validate(token, csrf))
        self.assertFalse(reopened.validate(token, "bad"))
        import time
        with patch("owner_session.time.time", return_value=time.time() + 901):
            self.assertFalse(reopened.validate(token))
            self.assertFalse(reopened.validate(token, csrf))

    def test_revoke(self):
        token, csrf = self.store.successful_login("test-client")
        self.assertTrue(self.store.revoke(token))
        self.assertFalse(self.store.validate(token, csrf))
        self.assertFalse(self.store.revoke(token))

    def test_randomness(self):
        one, csrf1 = self.store.successful_login("test-client")
        two, csrf2 = self.store.successful_login("test-client")
        self.assertNotEqual(one, two)
        self.assertNotEqual(csrf1, csrf2)
        self.assertFalse(self.store.validate(one, csrf2))
        self.assertFalse(self.store.validate(two, csrf1))

    def test_rate_limit(self):
        for i in range(5):
            self.assertTrue(self.store.login_allowed("192.0.2.1"))
            self.store.failed_login("192.0.2.1")
        self.assertFalse(self.store.login_allowed("192.0.2.1"))
        self.assertTrue(self.store.login_allowed("192.0.2.2"))
        self.store.successful_login("192.0.2.1")
        self.assertTrue(self.store.login_allowed("192.0.2.1"))

    def test_successful_login_rotates_limit(self):
        for i in range(5):
            self.store.failed_login("localhost")
        self.assertFalse(self.store.login_allowed("localhost"))
        import time
        with patch("owner_session.time.time", return_value=time.time() + 601):
            self.assertTrue(self.store.login_allowed("localhost"))

    def test_session_limit_and_no_tokens_in_db(self):
        pair = None
        for i in range(14):
            pair = self.store.successful_login("test-client")
        with self.store._connect() as con:
            rows = con.execute("SELECT session_hash,csrf_hash FROM owner_sessions").fetchall()
        self.assertLessEqual(len(rows), 12)
        self.assertNotIn(pair[0], repr(rows))
        self.assertNotIn(pair[1], repr(rows))


if __name__ == "__main__":
    unittest.main()
