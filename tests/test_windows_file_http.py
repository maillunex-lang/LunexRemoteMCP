"""M4.5-F1 ASGI integration: owner policy, OAuth delegation, agent auth and delete."""
import asyncio
import importlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from mcp.server.auth.provider import AccessToken
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from owner_auth import make_password_hash

class WindowsFileHttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        p = Path(self.temp.name)
        owner = p / "owner-hash"
        owner.write_text(make_password_hash("synthetic-window-file-owner-password"))
        values = {
            "LUNEX_REMOTE_AUTH_MODE": "oauth",
            "LUNEX_REMOTE_OWNER_PASSWORD_FILE": str(owner),
            "LUNEX_REMOTE_OAUTH_DB": str(p / "oauth.db"),
            "LUNEX_REMOTE_DEVICE_DB": str(p / "devices.db"),
            "LUNEX_REMOTE_SECURITY_DB": str(p / "security.db"),
            "LUNEX_REMOTE_TASK_DB": str(p / "tasks.db"),
            "LUNEX_REMOTE_OWNER_SESSION_DB": str(p / "sessions.db"),
            "LUNEX_REMOTE_READONLY_WORK_DB": str(p / "work.db"),
            "LUNEX_REMOTE_TRANSFER_GRANTS_DB": str(p / "grants.db"),
            "LUNEX_REMOTE_WINFILE_DB": str(p / "winfile.db"),
            "LUNEX_REMOTE_ALLOWED_HOSTS": "rikagro.ru,127.0.0.1:*",
            "LUNEX_REMOTE_ISSUER_URL": "https://rikagro.ru/mcplunex",
            "LUNEX_REMOTE_RESOURCE_URL": "https://rikagro.ru/mcplunex/mcp",
        }
        self.env = patch.dict(os.environ, values)
        self.env.__enter__()
        import server
        self.server = importlib.reload(server)
        self.client_id = "chatgpt-m45-f1-test-client"
        client = OAuthClientInformationFull(
            client_id=self.client_id, client_name="ChatGPT",
            redirect_uris=[AnyUrl("https://chatgpt.com/connector/oauth/test-file")],
            token_endpoint_auth_method="none", scope="remote:read files:transfer offline_access",
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"])
        asyncio.run(self.server.oauth_provider.register_client(client))
    def tearDown(self):
        self.env.__exit__(None, None, None)
        self.temp.cleanup()

    def token(self, elevated=True):
        return AccessToken(token="synthetic", client_id=self.client_id,
                           scopes=["remote:read", "files:transfer"] if elevated else ["remote:read"],
                           expires_at=1900000000)

    async def run_actions(self):
        upstream = self.server.mcp.streamable_http_app()
        async def proxy(scope, receive, send):
            clone = scope.copy()
            clone["path"] = scope["path"][len("/mcplunex"):]
            clone["root_path"] = ""
            await upstream(clone, receive, send)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=proxy),
                                    base_url="https://rikagro.ru") as client:
            pair = await client.post("/mcplunex/agent/pair/start",
                json={"label": "Synthetic Win", "device_type": "windows",
                      "client_nonce": "e" * 48})
            assert pair.status_code == 201
            data = pair.json()
            assert self.server.device_registry.approve(data["request_id"], data["pairing_code"])
            paired = await client.post("/mcplunex/agent/pair/exchange",
                json={"request_id": data["request_id"], "client_nonce": "e" * 48})
            assert paired.status_code == 200
            device = paired.json()["device_id"]
            credential = paired.json()["credential"]
            auth = {"Authorization": "Bearer " + credential}
            origin = {"Origin": "https://rikagro.ru"}
            denied = await client.post("/mcplunex/owner/devices/file-policy", data={
                "device_id": device, "confirm_file_only": "1", "csrf": "fake"}, headers=origin)
            assert denied.status_code == 403
            login = await client.post("/mcplunex/owner/devices/login",
                data={"owner_secret": "synthetic-window-file-owner-password"}, headers=origin)
            assert login.status_code == 200
            assert "Windows File Broker" in login.text
            csrf = client.cookies["lunex_owner_csrf"]
            approve_policy = await client.post("/mcplunex/owner/devices/file-policy",
                data={"device_id": device, "confirm_file_only": "1", "csrf": csrf}, headers=origin)
            assert approve_policy.status_code == 200, approve_policy.text
            assert self.server.security_policy.policy(device)["allow_actions"] == [
                "files.list", "files.read", "files.write", "host.info"]
            scope = r"C:\Safe\Isolated"
            for direction in ("send", "receive"):
                grant = await client.post("/mcplunex/owner/devices/file-grant", data={
                    "device_id": device, "direction": direction, "scope": scope,
                    "max_mb": "1", "days": "1", "csrf": csrf}, headers=origin)
                assert grant.status_code == 200
            grants = self.server.transfer_grants.list_grants(owner_confirmed=True)
            read = next(g for g in grants if g["direction"] == "send")
            write = next(g for g in grants if g["direction"] == "receive")
            with patch.object(self.server, "get_access_token", return_value=self.token()):
                assert "error" in self.server.panel_fs_list("Synthetic Win", read["grant_id"])
            enabled = await client.post("/mcplunex/owner/devices/delegate-enable",
                data={"client_id": self.client_id, "csrf": csrf}, headers=origin)
            assert enabled.status_code == 200
            with patch.object(self.server, "get_access_token", return_value=self.token(False)):
                assert "error" in self.server.panel_fs_list("Synthetic Win", read["grant_id"])
            with patch.object(self.server, "get_access_token", return_value=self.token()):
                job = self.server.panel_fs_list("Synthetic Win", read["grant_id"])
                assert job.get("status") == "approved", job
                assert "error" in self.server.panel_fs_mkdir("Synthetic Win",
                                                             read["grant_id"], "bad")
            without_auth = await client.post("/mcplunex/agent/file/lease", json={
                "device_id": device})
            assert without_auth.status_code == 401
            leased = await client.post("/mcplunex/agent/file/lease",
                json={"device_id": device}, headers=auth)
            assert leased.status_code == 200
            leased_job = leased.json()["job"]
            assert leased_job["operation"] == "list"
            assert leased_job["scope"] == scope
            alive = await client.post("/mcplunex/agent/file/alive",
                json={"device_id": device, "job_id": leased_job["id"],
                      "lease": leased_job["lease"]}, headers=auth)
            assert alive.json()["continue"] is True
            start = await client.post("/mcplunex/agent/file/started",
                json={"device_id": device, "job_id": leased_job["id"],
                      "lease": leased_job["lease"]}, headers=auth)
            assert start.status_code == 200, start.text
            done = await client.post("/mcplunex/agent/file/result",
                json={"device_id": device, "job_id": leased_job["id"],
                      "lease": leased_job["lease"], "result": {
                          "ok": True, "data": {"entries": []}}}, headers=auth)
            assert done.status_code == 200
            second = await client.post("/mcplunex/agent/file/result",
                json={"device_id": device, "job_id": leased_job["id"],
                      "lease": leased_job["lease"], "result": {"ok": True}}, headers=auth)
            assert second.status_code == 409
            with patch.object(self.server, "get_access_token", return_value=self.token()):
                status = self.server.panel_fs_status("Synthetic Win", job["job_id"])
                assert status["result"]["ok"] is True
                remove = self.server.panel_fs_delete("Synthetic Win", write["grant_id"],
                                                      "delete.txt", "f" * 64)
                assert remove["status"] == "awaiting_owner"
            assert (await client.post("/mcplunex/agent/file/lease",
                json={"device_id": device}, headers=auth)).json()["job"] is None
            fail = await client.post("/mcplunex/owner/devices/file-delete-approve",
                data={"job_id": remove["job_id"], "request_sha256": "0" * 64,
                      "csrf": csrf}, headers=origin)
            assert fail.status_code == 403
            yes = await client.post("/mcplunex/owner/devices/file-delete-approve",
                data={"job_id": remove["job_id"], "request_sha256": remove["request_sha256"],
                      "csrf": csrf}, headers=origin)
            assert yes.status_code == 200
            second_job = await client.post("/mcplunex/agent/file/lease",
                json={"device_id": device}, headers=auth)
            assert second_job.json()["job"]["operation"] == "delete"
            self.server.transfer_grants.revoke(write["grant_id"], owner_confirmed=True)
            revoked_alive = await client.post("/mcplunex/agent/file/alive",
                json={"device_id": device, "job_id": second_job.json()["job"]["id"],
                      "lease": second_job.json()["job"]["lease"]}, headers=auth)
            assert revoked_alive.json()["continue"] is False

    def test_owner_and_agent_gates(self):
        asyncio.run(self.run_actions())

if __name__ == "__main__":
    unittest.main()
