"""OAuth 2.1 / PKCE owner-approval tests. No network or real secrets."""
import asyncio
import base64
import hashlib
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from mcp.server.auth.provider import AuthorizationParams, TokenError
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from oauth_provider import SQLiteOAuthProvider, allowed_redirect
from owner_auth import make_password_hash


class OAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.secret_file = root / "owner"
        self.secret_file.write_text(make_password_hash("owner-only-test-secret"))
        self.resource = "http://127.0.0.1:18820/mcp"
        self.issuer = "http://127.0.0.1:18820"
        self.provider = SQLiteOAuthProvider(root / "state" / "oauth.sqlite3", self.secret_file, self.issuer, self.resource)
        self.client = OAuthClientInformationFull(
            client_id="test-client",
            client_name="Test ChatGPT",
            redirect_uris=[AnyUrl("http://127.0.0.1:3000/callback")],
            token_endpoint_auth_method="none",
            scope="remote:read offline_access",
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
        )
        self.verifier = "test-verifier-" + ("a" * 50)
        self.challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).decode().rstrip("=")
        asyncio.run(self.provider.register_client(self.client))

    def tearDown(self):
        self.temp.cleanup()

    def authorize(self):
        params = AuthorizationParams(
            state="test-state", scopes=["remote:read", "offline_access"],
            code_challenge=self.challenge, redirect_uri=AnyUrl("http://127.0.0.1:3000/callback"),
            redirect_uri_provided_explicitly=True, resource=self.resource,
        )
        url = asyncio.run(self.provider.authorize(self.client, params))
        return parse_qs(urlsplit(url).query)["ticket"][0]

    def test_allowed_redirects(self):
        self.assertTrue(allowed_redirect("https://chatgpt.com/connector_platform_oauth_redirect"))
        self.assertTrue(allowed_redirect("http://127.0.0.1:3000/callback"))
        for uri in ("https://evil.example/redirect", "http://chatgpt.com/callback", "https://chatgpt.com.evil.example/a", "https://user@chatgpt.com/a", "https://chatgpt.com:9000/a"):
            self.assertFalse(allowed_redirect(uri), uri)

    def test_register_rejects_untrusted_redirects(self):
        from mcp.server.auth.provider import RegistrationError
        self.client.redirect_uris = [AnyUrl("https://evil.example/callback")]
        with self.assertRaises(RegistrationError):
            asyncio.run(self.provider.register_client(self.client))

    def test_explicit_approval_and_single_use(self):
        ticket = self.authorize()
        self.assertTrue(self.provider.pending_details(ticket))
        self.assertFalse(self.provider.check_owner_secret("wrong"))
        self.assertTrue(self.provider.check_owner_secret("owner-only-test-secret"))
        self.assertFalse(self.provider.authenticate_owner(ticket, "wrong"))
        self.assertTrue(self.provider.authenticate_owner(ticket, "owner-only-test-secret"))
        redirect = self.provider.complete_authorization(ticket, approved=True)
        self.assertIsNone(self.provider.complete_authorization(ticket, approved=True))
        parsed = parse_qs(urlsplit(redirect).query)
        self.assertEqual(parsed["state"], ["test-state"])
        self.assertEqual(parsed["iss"], [self.issuer])
        self.assertIn("/?ticket=", self.provider.issuer_url + "/?ticket=test")
        code = parsed["code"][0]
        record = asyncio.run(self.provider.load_authorization_code(self.client, code))
        self.assertEqual(record.code_challenge, self.challenge)
        self.assertEqual(record.resource, self.resource)
        oauth_token = asyncio.run(self.provider.exchange_authorization_code(self.client, record))
        self.assertIsNotNone(asyncio.run(self.provider.load_access_token(oauth_token.access_token)))
        self.assertIsNone(asyncio.run(self.provider.load_access_token("fake")))
        self.assertIsNone(asyncio.run(self.provider.load_authorization_code(self.client, code)))
        with self.assertRaises(TokenError):
            asyncio.run(self.provider.exchange_authorization_code(self.client, record))

    def test_duplicate_approval_reuses_same_code_until_exchange(self):
        ticket = self.authorize()
        self.assertTrue(self.provider.authenticate_owner(ticket, "owner-only-test-secret"))
        initial = self.provider.complete_authorization(ticket, approved=True)
        retry = self.provider.replay_redirect(ticket)
        self.assertEqual(retry, initial)
        self.assertEqual(retry, self.provider.replay_redirect(ticket))
        self.assertFalse(self.provider.pending_details(ticket))
        code = parse_qs(urlsplit(initial).query)["code"][0]
        record = asyncio.run(self.provider.load_authorization_code(self.client, code))
        asyncio.run(self.provider.exchange_authorization_code(self.client, record))
        self.assertIsNone(self.provider.replay_redirect(ticket))
        self.assertIsNone(self.provider.complete_authorization(ticket, approved=True))
        self.assertIsNone(asyncio.run(self.provider.load_authorization_code(self.client, code)))

    def test_duplicate_approval_concurrent_single_code(self):
        from concurrent.futures import ThreadPoolExecutor
        ticket = self.authorize()
        with ThreadPoolExecutor(max_workers=2) as pool:
            redirects = list(pool.map(lambda unused: self.provider.complete_authorization(ticket, approved=True), range(2)))
        self.assertEqual(len([redirect for redirect in redirects if redirect is not None]), 1)
        self.assertEqual(self.provider.replay_redirect(ticket), next(r for r in redirects if r is not None))

    def test_retry_expiry(self):
        from unittest.mock import patch
        ticket = self.authorize()
        redirect = self.provider.complete_authorization(ticket, approved=True)
        self.assertEqual(self.provider.replay_redirect(ticket), redirect)
        with patch("oauth_provider.time.time", return_value=__import__("time").time() + 120):
            self.assertIsNone(self.provider.replay_redirect(ticket))

    def test_denial_never_replayable(self):
        ticket = self.authorize()
        self.provider.complete_authorization(ticket, approved=False)
        self.assertIsNone(self.provider.replay_redirect(ticket))

    def test_redirect_retry_survives_restart(self):
        ticket = self.authorize()
        approved = self.provider.complete_authorization(ticket, approved=True)
        second = SQLiteOAuthProvider(self.provider.path, self.secret_file, self.issuer, self.resource)
        self.assertEqual(second.replay_redirect(ticket), approved)
        self.secret_file.write_text(make_password_hash("changed-owner-password"))
        self.assertIsNone(second.replay_redirect(ticket))

    def test_owner_password_attempt_limit(self):
        ticket = self.authorize()
        for _ in range(5):
            self.assertFalse(self.provider.authenticate_owner(ticket, "wrong"))
        self.assertFalse(self.provider.authenticate_owner(ticket, "owner-only-test-secret"))

    def test_denial(self):
        ticket = self.authorize()
        redirect = self.provider.complete_authorization(ticket, approved=False)
        self.assertEqual(parse_qs(urlsplit(redirect).query)["error"], ["access_denied"])

    def test_refresh_rotates_and_revoke(self):
        ticket = self.authorize()
        code = parse_qs(urlsplit(self.provider.complete_authorization(ticket, approved=True)).query)["code"][0]
        auth_code = asyncio.run(self.provider.load_authorization_code(self.client, code))
        first = asyncio.run(self.provider.exchange_authorization_code(self.client, auth_code))
        refresh_record = asyncio.run(self.provider.load_refresh_token(self.client, first.refresh_token))
        second = asyncio.run(self.provider.exchange_refresh_token(self.client, refresh_record, ["remote:read"]))
        self.assertIsNone(asyncio.run(self.provider.load_access_token(first.access_token)))
        self.assertIsNone(asyncio.run(self.provider.load_refresh_token(self.client, first.refresh_token)))
        self.assertIsNotNone(asyncio.run(self.provider.load_access_token(second.access_token)))
        access = asyncio.run(self.provider.load_access_token(second.access_token))
        asyncio.run(self.provider.revoke_token(access))
        self.assertIsNone(asyncio.run(self.provider.load_access_token(second.access_token)))
        self.assertIsNone(asyncio.run(self.provider.load_refresh_token(self.client, second.refresh_token)))

    def test_persistence_restart(self):
        ticket = self.authorize()
        second = SQLiteOAuthProvider(self.provider.path, self.secret_file, self.issuer, self.resource)
        self.assertTrue(second.pending_details(ticket))
        self.assertEqual(asyncio.run(second.get_client(self.client.client_id)).client_name, "Test ChatGPT")


if __name__ == "__main__":
    unittest.main()
