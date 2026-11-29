"""M4.4 ASGI checks: auth, delegation, typed diag, command propose-only."""
import asyncio
import hashlib
import importlib
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from mcp.server.auth.provider import AccessToken
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from owner_auth import make_password_hash
from exec_grant import generate_owner_keypair, owner_private_key_hex


class M44HttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        path = Path(self.temp.name)
        owner = path / "owner-hash"
        owner.write_text(make_password_hash("synthetic-browser-only-owner"))
        secret = path / "exec-grant-secret"
        secret.write_text("ci-test-exec-grant-secret-value-32b-min")
        priv, pub = generate_owner_keypair()
        pubkey_file = path / "owner-exec-pubkey"
        sign_file = path / "owner-exec-signing-key"
        pubkey_file.write_text(pub.hex())
        sign_file.write_text(owner_private_key_hex(priv))
        self.env = patch.dict(os.environ, {
            "LUNEX_REMOTE_AUTH_MODE": "oauth",
            "LUNEX_REMOTE_OWNER_PASSWORD_FILE": str(owner),
            "LUNEX_REMOTE_OAUTH_DB": str(path / "oauth.sqlite3"),
            "LUNEX_REMOTE_DEVICE_DB": str(path / "devices.sqlite3"),
            "LUNEX_REMOTE_SECURITY_DB": str(path / "security.sqlite3"),
            "LUNEX_REMOTE_TASK_DB": str(path / "tasks.sqlite3"),
            "LUNEX_REMOTE_OWNER_SESSION_DB": str(path / "owner-sessions.sqlite3"),
            "LUNEX_REMOTE_READONLY_WORK_DB": str(path / "readonly-work.sqlite3"),
            "LUNEX_REMOTE_TYPED_DIAG_DB": str(path / "typed-diagnostics.sqlite3"),
            "LUNEX_REMOTE_APPROVED_EXEC_DB": str(path / "approved-exec.sqlite3"),
            "LUNEX_REMOTE_TRANSFER_GRANTS_DB": str(path / "transfer-grants.sqlite3"),
            "LUNEX_EXEC_GRANT_SECRET_FILE": str(secret),
            "LUNEX_OWNER_EXEC_PUBKEY_FILE": str(pubkey_file),
            "LUNEX_OWNER_EXEC_SIGNING_KEY_FILE": str(sign_file),
            "LUNEX_REMOTE_ALLOWED_HOSTS": "rikagro.ru,127.0.0.1:*",
            "LUNEX_REMOTE_ISSUER_URL": "https://rikagro.ru/mcplunex",
            "LUNEX_REMOTE_RESOURCE_URL": "https://rikagro.ru/mcplunex/mcp",
        })
        self.env.__enter__()
        import server
        self.server = importlib.reload(server)
        self.client_id = "chatgpt-owner-registered-123"
        self.other_client_id = "local-not-chatgpt-registered"
        for client_id, name, redirect in (
            (self.client_id, "ChatGPT", "https://chatgpt.com/connector/oauth/synthetic"),
            (self.other_client_id, "Local", "http://127.0.0.1:39191/callback"),
        ):
            c = OAuthClientInformationFull(
                client_id=client_id, client_name=name,
                redirect_uris=[AnyUrl(redirect)],
                token_endpoint_auth_method="none", scope="remote:read offline_access",
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"])
            asyncio.run(self.server.oauth_provider.register_client(c))
        registry = self.server.device_registry
        with registry._connect() as con:
            now = 1800000000
            con.execute(
                """INSERT INTO devices(id,credential_hash,label,device_type,status,created,last_seen)
                VALUES(?,?,?,?,?,?,?)""",
                ("a" * 32, "0" * 64, "LUNEX-Windows", "windows", "active", now, now))
            con.execute(
                """INSERT INTO devices(id,credential_hash,label,device_type,status,created,last_seen)
                VALUES(?,?,?,?,?,?,?)""",
                ("d" * 32, "3" * 64, "VPS-Linux", "linux", "active", now, now))
        # Synthetic agent credential matching hash "0"*64 is impossible; agent auth
        # tests use authenticate stubs where needed.

    def tearDown(self):
        self.env.__exit__(None, None, None)
        self.temp.cleanup()

    def token(self, client_id=None):
        return AccessToken(
            token="synthetic", client_id=client_id or self.client_id,
            scopes=["remote:read"], expires_at=1900000000)

    async def _login_and_enable(self, client):
        origin = {"Origin": "https://rikagro.ru"}
        login = await client.post(
            "/mcplunex/owner/devices/login",
            data={"owner_secret": "synthetic-browser-only-owner"}, headers=origin)
        assert login.status_code == 200, login.text
        csrf = client.cookies["lunex_owner_csrf"]
        enabled = await client.post(
            "/mcplunex/owner/devices/delegate-enable",
            data={"client_id": self.client_id, "csrf": csrf}, headers=origin)
        assert enabled.status_code == 200, enabled.text
        return csrf, origin

    async def execute(self):
        upstream = self.server.mcp.streamable_http_app()

        async def proxy(scope, receive, send):
            new_scope = scope.copy()
            new_scope["path"] = scope["path"][len("/mcplunex"):]
            new_scope["root_path"] = ""
            await upstream(new_scope, receive, send)

        async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=proxy),
                base_url="https://rikagro.ru") as client:
            # Unauthenticated agent diag lease denied.
            denied = await client.post(
                "/mcplunex/agent/diag/lease", json={"device_id": "a" * 32})
            assert denied.status_code == 401

            csrf, origin = await self._login_and_enable(client)
            page = await client.get("/mcplunex/owner/devices")
            assert "M4.4 Gate A" in page.text
            assert "M4.4 Gate B" in page.text
            assert "Windows Gate B отключён" in page.text

            # Other OAuth client cannot use panel tools.
            with patch.object(self.server, "get_access_token",
                              return_value=self.token(self.other_client_id)):
                assert "error" in self.server.panel_diag_request(
                    "VPS-Linux", "os.identity")
                assert "error" in self.server.panel_command_propose(
                    "VPS-Linux", "/usr/bin/true")

            with patch.object(self.server, "get_access_token",
                              return_value=self.token()):
                # Deny by default → diagnostics rejected.
                assert "error" in self.server.panel_diag_request(
                    "VPS-Linux", "os.identity")
                # Set readonly via owner form.
                pol = await client.post(
                    "/mcplunex/owner/devices/policy",
                    data={"device_id": "d" * 32, "policy": "readonly", "csrf": csrf},
                    headers=origin)
                assert pol.status_code == 200
                job = self.server.panel_diag_request("VPS-Linux", "os.identity")
                assert "job_id" in job, job
                assert job["operation"] == "os.identity"
                # Arbitrary operation rejected.
                assert "error" in self.server.panel_diag_request(
                    "VPS-Linux", "rm -rf /")
                assert self.server.panel_diag_cancel(
                    "VPS-Linux", job["job_id"])["cancelled"]

                # Gate B: Windows propose fails; Linux propose does not execute.
                win = self.server.panel_command_propose(
                    "LUNEX-Windows", "whoami")
                assert "error" in win
                assert "Windows" in win["error"] or "disabled" in win["error"].lower()
                # Linux still needs allowlist for propose when policy is readonly.
                blocked = self.server.panel_command_propose(
                    "VPS-Linux", "/usr/bin/true")
                assert "error" in blocked

            allow = await client.post(
                "/mcplunex/owner/devices/policy",
                data={"device_id": "d" * 32, "policy": "allowlist", "csrf": csrf},
                headers=origin)
            assert allow.status_code == 200
            with patch.object(self.server, "get_access_token",
                              return_value=self.token()):
                gate = self.server.panel_gate_b_status("VPS-Linux")
                assert gate["enabled"] is True
                proposed = self.server.panel_command_propose(
                    "VPS-Linux", "/usr/bin/true")
                assert "proposal_id" in proposed, proposed
                assert proposed["status"] == "awaiting_owner"
                # MCP cannot approve — still awaiting owner.
                assert self.server.approved_exec.lease("d" * 32, "linux") is None

            # Owner approves exact proposal with full SHA binding (MEDIUM-04).
            wrong = await client.post(
                "/mcplunex/owner/devices/exec-approve",
                data={"proposal_id": proposed["proposal_id"], "ttl": "300",
                      "command_sha256": "0" * 64, "csrf": csrf},
                headers=origin)
            assert wrong.status_code == 403
            approved = await client.post(
                "/mcplunex/owner/devices/exec-approve",
                data={"proposal_id": proposed["proposal_id"], "ttl": "300",
                      "command_sha256": proposed["command_sha256"], "csrf": csrf},
                headers=origin)
            assert approved.status_code == 200, approved.text
            assert "одобрена" in approved.text.lower() or "Job ID" in approved.text

            # Agent without auth cannot lease exec.
            bare = await client.post(
                "/mcplunex/agent/exec/lease",
                json={"device_id": "d" * 32, "platform": "linux"})
            assert bare.status_code == 401

            # Offline / missing agent: job stays approved until expiry/cancel.
            with patch.object(self.server, "get_access_token",
                              return_value=self.token()):
                # Extract job id from owner list
                active = self.server.approved_exec.list_active(owner_confirmed=True)
                assert active and active[0]["status"] == "approved"
                job_id = active[0]["id"]
                status = self.server.panel_command_status("VPS-Linux", job_id)
                assert status["status"] == "approved"
                assert status["result"] is None

            # Owner cancel fail-closed; delegation revoke alone does not delete
            # owner-browser allowlist, so explicit cancel is required.
            assert self.server.approved_exec.cancel("d" * 32, job_id)
            assert self.server.approved_exec.lease("d" * 32, "linux") is None
            denied_pol = await client.post(
                "/mcplunex/owner/devices/policy",
                data={"device_id": "d" * 32, "policy": "deny", "csrf": csrf},
                headers=origin)
            assert denied_pol.status_code == 200
            revoked = await client.post(
                "/mcplunex/owner/devices/delegate-revoke",
                data={"csrf": csrf}, headers=origin)
            assert revoked.status_code == 200
            with patch.object(self.server, "get_access_token",
                              return_value=self.token()):
                assert "error" in self.server.panel_diag_request(
                    "VPS-Linux", "os.identity")
                assert "error" in self.server.panel_command_propose(
                    "VPS-Linux", "/usr/bin/true")

    def test_m4_4_gates(self):
        asyncio.run(self.execute())


if __name__ == "__main__":
    unittest.main()
