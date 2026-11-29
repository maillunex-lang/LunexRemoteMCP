"""M6.1 file-only owner grant HTTP integration and CSRF negatives."""
import asyncio
import importlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from owner_auth import make_password_hash


class GrantHttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        path=Path(self.temp.name)
        owner=path/"owner-hash"
        owner.write_text(make_password_hash("grant-test-private-password"))
        self.env=patch.dict(os.environ,{
            "LUNEX_REMOTE_AUTH_MODE":"oauth",
            "LUNEX_REMOTE_OWNER_PASSWORD_FILE":str(owner),
            "LUNEX_REMOTE_OAUTH_DB":str(path/"oauth.sqlite3"),
            "LUNEX_REMOTE_DEVICE_DB":str(path/"devices.sqlite3"),
            "LUNEX_REMOTE_SECURITY_DB":str(path/"security.sqlite3"),
            "LUNEX_REMOTE_TASK_DB":str(path/"tasks.sqlite3"),
            "LUNEX_REMOTE_OWNER_SESSION_DB":str(path/"owner-sessions.sqlite3"),
            "LUNEX_REMOTE_READONLY_WORK_DB":str(path/"readonly-work.sqlite3"),
            "LUNEX_REMOTE_TRANSFER_GRANTS_DB":str(path/"transfer-grants.sqlite3"),
            "LUNEX_REMOTE_ALLOWED_HOSTS":"rikagro.ru,127.0.0.1:*",
            "LUNEX_REMOTE_ISSUER_URL":"https://rikagro.ru/mcplunex",
            "LUNEX_REMOTE_RESOURCE_URL":"https://rikagro.ru/mcplunex/mcp",
        })
        self.env.__enter__()
        import server
        self.server=importlib.reload(server)

    def tearDown(self):
        self.env.__exit__(None,None,None)
        self.temp.cleanup()

    async def perform(self):
        upstream=self.server.mcp.streamable_http_app()
        async def proxy(scope,receive,send):
            new_scope=scope.copy()
            new_scope["path"]=scope["path"][len("/mcplunex"):]
            new_scope["root_path"]=""
            await upstream(new_scope,receive,send)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=proxy),
            base_url="https://rikagro.ru",
        ) as client:
            response=await client.post("/mcplunex/agent/pair/start",json={
                "label":"Synthetic Laptop","device_type":"windows",
                "client_nonce":"f"*48})
            assert response.status_code==201
            pair=response.json()
            assert self.server.device_registry.approve(pair["request_id"],pair["pairing_code"])
            paired=await client.post("/mcplunex/agent/pair/exchange",json={
                "request_id":pair["request_id"],"client_nonce":"f"*48})
            assert paired.status_code==200
            id_=paired.json()["device_id"]

            origin={"Origin":"https://rikagro.ru"}
            unauth=await client.post("/mcplunex/owner/devices/file-grant",data={
                "device_id":id_,"direction":"send","scope":"C:\\LunexMMORPG\\Builds",
                "max_mb":"500","days":"7","csrf":"forged"},headers=origin)
            assert unauth.status_code==403
            page=await client.get("/mcplunex/owner/devices")
            assert "Пароль владельца" in page.text

            login=await client.post("/mcplunex/owner/devices/login",
                data={"owner_secret":"grant-test-private-password"},headers=origin)
            assert login.status_code==200
            assert "Файловые разрешения" in login.text
            assert "Synthetic Laptop" in login.text
            csrf=client.cookies["lunex_owner_csrf"]
            form={"device_id":id_,"direction":"send","scope":"C:\\LunexMMORPG\\Builds",
                  "max_mb":"500","days":"7","csrf":csrf}
            for hdr in ({},{"Origin":"null"},{"Origin":"https://evil.example"}):
                result=await client.post("/mcplunex/owner/devices/file-grant",
                                         data=form,headers=hdr)
                assert result.status_code==403,(hdr,result.status_code)
            invalid=await client.post("/mcplunex/owner/devices/file-grant",
                                      data={**form,"csrf":"fake"},headers=origin)
            assert invalid.status_code==403
            invalid=await client.post("/mcplunex/owner/devices/file-grant",
                                      data={**form,"path":"C:\\Windows"},headers=origin)
            assert invalid.status_code==403
            invalid=await client.post("/mcplunex/owner/devices/file-grant",
                                      data={**form,"scope":"C:\\Windows"},headers=origin)
            assert invalid.status_code==403

            approved=await client.post("/mcplunex/owner/devices/file-grant",
                                       data=form,headers=origin)
            assert approved.status_code==200,(approved.status_code,approved.text)
            grants=self.server.transfer_grants.list_grants(owner_confirmed=True)
            assert len(grants)==1,grants
            grant=grants[0]
            assert grant["device_id"]==id_
            assert grant["direction"]=="send"
            assert grant["scope"]=="C:\\LunexMMORPG\\Builds"
            assert self.server.security_policy.policy(id_)["policy"]=="deny"

            blocked=await client.post("/mcplunex/owner/devices/file-revoke",
                data={"grant_id":grant["grant_id"],"csrf":"bad"},headers=origin)
            assert blocked.status_code==403
            revoked=await client.post("/mcplunex/owner/devices/file-revoke",
                data={"grant_id":grant["grant_id"],"csrf":csrf},headers=origin)
            assert revoked.status_code==200
            assert self.server.transfer_grants.list_grants(owner_confirmed=True)==[]
            assert not self.server.transfer_grants.permits(
                grant["grant_id"],id_,"send","C:\\LunexMMORPG\\Builds\\a.apk",100)
            assert self.server.security_policy.verify_audit()

    def test_owner_file_grants(self):
        asyncio.run(self.perform())


if __name__=="__main__":
    unittest.main()
