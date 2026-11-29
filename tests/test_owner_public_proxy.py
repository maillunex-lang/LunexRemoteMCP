"""Regression: public /mcplunex reverse proxy, browser Origin, cookie scope, csrf."""
import asyncio
import importlib
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from owner_auth import make_password_hash


class PublicOwnerProxyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        path = Path(self.temp.name)
        owner = path / "owner-hash"
        owner.write_text(make_password_hash("local-only-owner-test-password"))
        self.env = patch.dict(os.environ, {
            "LUNEX_REMOTE_AUTH_MODE": "oauth",
            "LUNEX_REMOTE_OWNER_PASSWORD_FILE": str(owner),
            "LUNEX_REMOTE_OAUTH_DB": str(path / "oauth.sqlite3"),
            "LUNEX_REMOTE_DEVICE_DB": str(path / "devices.sqlite3"),
            "LUNEX_REMOTE_SECURITY_DB": str(path / "security.sqlite3"),
            "LUNEX_REMOTE_TASK_DB": str(path / "tasks.sqlite3"),
            "LUNEX_REMOTE_OWNER_SESSION_DB": str(path / "owner-sessions.sqlite3"),
            "LUNEX_REMOTE_READONLY_WORK_DB": str(path / "readonly-work.sqlite3"),
            "LUNEX_REMOTE_TRANSFER_GRANTS_DB": str(path / "transfer-grants.sqlite3"),
            "LUNEX_REMOTE_ALLOWED_HOSTS": "rikagro.ru,127.0.0.1:*",
            "LUNEX_REMOTE_ISSUER_URL": "https://rikagro.ru/mcplunex",
            "LUNEX_REMOTE_RESOURCE_URL": "https://rikagro.ru/mcplunex/mcp",
        })
        self.env.__enter__()
        import server
        self.server = importlib.reload(server)

    def tearDown(self):
        self.env.__exit__(None, None, None)
        self.temp.cleanup()

    async def perform(self):
        upstream = self.server.mcp.streamable_http_app()

        async def public_proxy(scope, receive, send):
            new_scope = scope.copy()
            path = scope["path"]
            if not path.startswith("/mcplunex/"):
                response = httpx.Response(404)
                await send({"type": "http.response.start", "status": 404, "headers": []})
                await send({"type": "http.response.body", "body": b""})
                return
            new_scope["path"] = path[len("/mcplunex"):]
            new_scope["root_path"] = ""
            await upstream(new_scope, receive, send)

        assert self.server.OWNER_ORIGIN == "https://rikagro.ru"
        assert self.server.OWNER_PREFIX == "/mcplunex/owner/devices"
        assert self.server.OWNER_URL == "https://rikagro.ru/mcplunex/owner/devices"

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=public_proxy),
            base_url="https://rikagro.ru"
        ) as client:
            start = await client.post("/mcplunex/agent/pair/start", json={
                "label": "Android Test Device",
                "device_type": "android",
                "client_nonce": "a" * 48,
            })
            assert start.status_code == 201, (start.status_code, start.text)
            pairing = start.json()
            page = await client.get("/mcplunex/owner/devices")
            assert page.status_code == 200 and "Пароль владельца" in page.text
            assert page.headers["referrer-policy"] == "same-origin"
            assert 'action=\'https://rikagro.ru/mcplunex/owner/devices/login\'' in page.text

            for bad_origin in ("https://attacker.example", "https://rikagro.ru/mcplunex",
                               "http://rikagro.ru", "https://rikagro.ru.evil.example", ""):
                res = await client.post("/mcplunex/owner/devices/login",
                    data={"owner_secret": "local-only-owner-test-password"},
                    headers={"Origin": bad_origin} if bad_origin else {})
                assert res.status_code == 403, (bad_origin, res.status_code)

            origin = {"Origin": "https://rikagro.ru"}
            rejected = await client.post("/mcplunex/owner/devices/login",
                data={"owner_secret": "invalid"}, headers=origin)
            assert rejected.status_code == 403
            assert "Источник запроса отклонён" not in rejected.text
            login = await client.post("/mcplunex/owner/devices/login",
                data={"owner_secret": "local-only-owner-test-password"}, headers=origin)
            assert login.status_code == 200
            assert "Очередь запросов" in login.text
            cookies = login.headers.get_list("set-cookie")
            assert len(cookies) == 2, cookies
            for cookie in cookies:
                assert "path=/mcplunex/owner/devices" in cookie.lower(), cookie
                assert "secure" in cookie.lower()
                assert "httponly" in cookie.lower()
                assert "samesite=strict" in cookie.lower()
            csrf = client.cookies["lunex_owner_csrf"]
            owner_session = client.cookies["lunex_owner_session"]

            loaded = await client.get("/mcplunex/owner/devices")
            assert loaded.status_code == 200
            assert "Android Test Device" in loaded.text
            assert "Пароль владельца" not in loaded.text

            approved_bad_csrf = await client.post("/mcplunex/owner/devices/approve",
                data={"request_id": pairing["request_id"],
                      "pairing_code": pairing["pairing_code"], "csrf": "forged"},
                headers=origin)
            assert approved_bad_csrf.status_code == 403
            approved_bad_origin = await client.post("/mcplunex/owner/devices/approve",
                data={"request_id": pairing["request_id"],
                      "pairing_code": pairing["pairing_code"], "csrf": csrf},
                headers={"Origin": "https://attacker.example"})
            assert approved_bad_origin.status_code == 403

            approved = await client.post("/mcplunex/owner/devices/approve",
                data={"request_id": pairing["request_id"],
                      "pairing_code": pairing["pairing_code"], "csrf": csrf},
                headers=origin)
            assert approved.status_code == 200, (approved.status_code, approved.text)
            paired = await client.post("/mcplunex/agent/pair/exchange",
                json={"request_id": pairing["request_id"], "client_nonce": "a" * 48})
            assert paired.status_code == 200, paired.status_code
            assert "credential" in paired.json()
            assert owner_session not in loaded.text
            assert paired.json()["credential"] not in loaded.text

            logout = await client.post("/mcplunex/owner/devices/logout",
                data={"csrf": csrf}, headers=origin)
            assert logout.status_code == 200
            for cookie in logout.headers.get_list("set-cookie"):
                assert "path=/mcplunex/owner/devices" in cookie.lower()
            page_after = await client.get("/mcplunex/owner/devices")
            assert "Пароль владельца" in page_after.text

    def test_owner_public_reverse_proxy(self):
        asyncio.run(self.perform())


if __name__ == "__main__":
    unittest.main()
