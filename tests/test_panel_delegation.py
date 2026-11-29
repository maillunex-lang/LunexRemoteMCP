"""M6.4 owner-activated OAuth-client-bound panel delegation.

Isolated temp databases and fake devices, never real owner passwords or tokens.
"""
import asyncio
import hashlib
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
from panel_delegation import PanelDelegation, PanelDelegationError


class DelegationStoreTests(unittest.TestCase):
    def test_owner_gate_persistence_revoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            store=PanelDelegation(Path(tmp)/"delegation.sqlite3")
            client="chatgpt-test-12345"
            self.assertFalse(store.active(client))
            with self.assertRaises(PanelDelegationError):
                store.enable(client,30)
            with self.assertRaises(PanelDelegationError):
                store.enable(client,31,owner_confirmed=True)
            with self.assertRaises(PanelDelegationError):
                store.revoke_all()
            self.assertTrue(store.enable(client,30,owner_confirmed=True)["enabled"])
            self.assertTrue(PanelDelegation(Path(tmp)/"delegation.sqlite3").active(client))
            self.assertTrue(store.track_grant(client,"g"*32))
            self.assertTrue(store.track_job(client,"j"*32))
            self.assertTrue(store.track_policy(client,"a"*32))
            self.assertTrue(store.track_readonly_job(client,"a"*32,"r"*32))
            old=store.revoke_all(owner_confirmed=True)
            self.assertEqual(old["grants"],["g"*32])
            self.assertEqual(old["jobs"],["j"*32])
            self.assertEqual(old["policies"],["a"*32])
            self.assertEqual(old["readonly_jobs"],[("a"*32,"r"*32)])
            self.assertFalse(store.active(client))
            self.assertFalse(store.track_grant(client,"h"*32))
            self.assertEqual(store.collect_cleanup()["grants"],["g"*32])
            store.complete_cleanup()
            self.assertEqual(store.revoke_all(owner_confirmed=True)["grants"],[])
            store.enable(client,1,owner_confirmed=True)
            self.assertTrue(store.active(client))


    def test_expired_delegation_cleanup_survives_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"delegation.sqlite3"
            store=PanelDelegation(root)
            client="chatgpt-expiry-123"
            store.enable(client,1,owner_confirmed=True)
            self.assertTrue(store.track_grant(client,"g"*32))
            self.assertTrue(store.track_policy(client,"a"*32))
            with store._connect() as con:
                con.execute("UPDATE panel_delegations SET expires=1 WHERE client_id=?",
                            (client,))
            assert not store.active(client)
            pending=PanelDelegation(root).collect_cleanup()
            self.assertEqual(pending["expired_count"],1)
            self.assertEqual(pending["grants"],["g"*32])
            self.assertEqual(pending["policies"],["a"*32])
            self.assertEqual(store.collect_cleanup()["expired_count"],0)
            store.complete_cleanup()
            self.assertEqual(store.collect_cleanup()["grants"],[])


class DelegationHttpTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        path=Path(self.temp.name)
        owner=path/"owner-hash"
        owner.write_text(make_password_hash("synthetic-browser-only-owner"))
        self.env=patch.dict(os.environ,{
            "LUNEX_REMOTE_AUTH_MODE":"oauth",
            "LUNEX_REMOTE_OWNER_PASSWORD_FILE":str(owner),
            "LUNEX_REMOTE_OAUTH_DB":str(path/"oauth.sqlite3"),
            "LUNEX_REMOTE_DEVICE_DB":str(path/"devices.sqlite3"),
            "LUNEX_REMOTE_SECURITY_DB":str(path/"security.sqlite3"),
            "LUNEX_REMOTE_TASK_DB":str(path/"tasks.sqlite3"),
            "LUNEX_REMOTE_OWNER_SESSION_DB":str(path/"owner-sessions.sqlite3"),
            "LUNEX_REMOTE_READONLY_WORK_DB":str(path/"readonly-work.sqlite3"),
            "LUNEX_REMOTE_TYPED_DIAG_DB":str(path/"typed-diagnostics.sqlite3"),
            "LUNEX_REMOTE_APPROVED_EXEC_DB":str(path/"approved-exec.sqlite3"),
            "LUNEX_REMOTE_TRANSFER_GRANTS_DB":str(path/"transfer-grants.sqlite3"),
            "LUNEX_REMOTE_ALLOWED_HOSTS":"rikagro.ru,127.0.0.1:*",
            "LUNEX_REMOTE_ISSUER_URL":"https://rikagro.ru/mcplunex",
            "LUNEX_REMOTE_RESOURCE_URL":"https://rikagro.ru/mcplunex/mcp",
        })
        self.env.__enter__()
        import server
        self.server=importlib.reload(server)
        self.client_id="chatgpt-owner-registered-123"
        self.other_client_id="local-not-chatgpt-registered"
        for client_id,name,redirect in (
            (self.client_id,"ChatGPT","https://chatgpt.com/connector/oauth/synthetic"),
            (self.other_client_id,"Local", "http://127.0.0.1:39191/callback"),
        ):
            c=OAuthClientInformationFull(
                client_id=client_id,client_name=name,
                redirect_uris=[AnyUrl(redirect)],
                token_endpoint_auth_method="none",scope="remote:read offline_access",
                grant_types=["authorization_code","refresh_token"],
                response_types=["code"])
            asyncio.run(self.server.oauth_provider.register_client(c))
        assert self.server.oauth_provider.list_chatgpt_clients()==[
            {"client_id":self.client_id,"name":"ChatGPT"}]
        registry=self.server.device_registry
        with registry._connect() as con:
            now=1800000000
            con.execute("""INSERT INTO devices(id,credential_hash,label,device_type,status,created,last_seen)
                VALUES(?,?,?,?,?,?,?)""",
                ("a"*32,"0"*64,"LUNEX-Windows","windows","active",now,now))
            con.execute("""INSERT INTO devices(id,credential_hash,label,device_type,status,created,last_seen)
                VALUES(?,?,?,?,?,?,?)""",
                ("b"*32,"1"*64,"iQOO 15R","android","active",now,now))
            con.execute("""INSERT INTO devices(id,credential_hash,label,device_type,status,created,last_seen)
                VALUES(?,?,?,?,?,?,?)""",
                ("c"*32,"2"*64,"TEST-DISCONNECT","linux","active",now,now))

    def tearDown(self):
        self.env.__exit__(None,None,None)
        self.temp.cleanup()

    def token(self, client_id=None):
        return AccessToken(token="synthetic",client_id=client_id or self.client_id,
                           scopes=["remote:read"],expires_at=1900000000)

    async def execute(self):
        upstream=self.server.mcp.streamable_http_app()
        async def proxy(scope,receive,send):
            new_scope=scope.copy()
            new_scope["path"]=scope["path"][len("/mcplunex"):]
            new_scope["root_path"]=""
            await upstream(new_scope,receive,send)
        async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=proxy),
                base_url="https://rikagro.ru") as client:
            origin={"Origin":"https://rikagro.ru"}
            enable="/mcplunex/owner/devices/delegate-enable"
            revoke="/mcplunex/owner/devices/delegate-revoke"
            before=await client.get("/mcplunex/owner/devices")
            assert before.status_code==200
            assert "Пароль владельца" in before.text
            assert self.server.panel_delegation.current()==[]
            unauth=await client.post(enable,data={"client_id":self.client_id,
                                                    "csrf":"fake"},headers=origin)
            assert unauth.status_code==403
            login=await client.post("/mcplunex/owner/devices/login",
                                    data={"owner_secret":"synthetic-browser-only-owner"},
                                    headers=origin)
            assert login.status_code==200
            assert "Предоставить доступ ChatGPT" in login.text
            assert "Сейчас выключено" in login.text
            csrf=client.cookies["lunex_owner_csrf"]
            form={"client_id":self.client_id,"csrf":csrf}
            for h in ({},{"Origin":"null"},{"Origin":"https://evil.example"}):
                result=await client.post(enable,data=form,headers=h)
                assert result.status_code==403
            denied=await client.post(enable,data={**form,"csrf":"wrong"},headers=origin)
            assert denied.status_code==403
            denied=await client.post(enable,data={**form,"client_id":self.other_client_id},
                                     headers=origin)
            assert denied.status_code==403
            denied=await client.post(enable,data={**form,"unexpected":"bad"},headers=origin)
            assert denied.status_code==403
            assert self.server.panel_delegation.current()==[]
            with patch.object(self.server,"get_access_token",return_value=self.token()):
                assert not self.server.panel_status()["delegated"]
                assert "error" in self.server.panel_devices()
                assert "error" in self.server.panel_file_grant(
                    "LUNEX-Windows","send","C:\\Games\\Builds",1,1)

            approved=await client.post(enable,data=form,headers=origin)
            assert approved.status_code==200,(approved.status_code,approved.text)
            assert self.server.panel_delegation.active(self.client_id)
            active_page=await client.get("/mcplunex/owner/devices")
            assert "НЕМЕДЛЕННО ОТОЗВАТЬ" in active_page.text
            with patch.object(self.server,"get_access_token",
                              return_value=self.token(self.other_client_id)):
                assert not self.server.panel_status()["delegated"]
                assert "error" in self.server.panel_devices()
            with patch.object(self.server,"get_access_token",return_value=self.token()):
                assert self.server.panel_status()["delegated"]
                assert self.server.panel_devices()["available"]
                assert self.server.panel_pending_devices()["pending"]==[]
                assert self.server.panel_security_audit()["integrity_ok"]
                assert not self.server.panel_device_approve("nothere","000000000")["approved"]
                assert self.server.panel_device_revoke("TEST-DISCONNECT")["revoked"]
                assert not self.server.panel_device_revoke("TEST-DISCONNECT")["revoked"]
                for forbidden in (
                    "C:\\","C:\\Windows\\System32","C:\\Users\\maill\\Documents",
                    "C:\\Users\\maill\\.lunex-agent","C:\\Source\\secrets",
                    "C:\\Program Files\\Unity","C:\\ProgramData\\Runtime"):
                    with self.subTest(path=forbidden):
                        result=self.server.panel_file_grant(
                            "LUNEX-Windows","send",forbidden,1,1)
                        assert "error" in result,(forbidden,result)
                assert "error" in self.server.panel_file_grant(
                    "LUNEX-Windows","send","C:\\Games\\Builds",501,1)
                assert "error" in self.server.panel_device_policy(
                    "LUNEX-Windows","full")
                root="C:\\Users\\maill\\AppData\\Local\\LunexRemoteMCP\\binary-test"
                sending=self.server.panel_file_grant(
                    "LUNEX-Windows","send",root,1,1)
                receiving=self.server.panel_file_grant(
                    "iQOO 15R","receive","app-private:relay-inbox",1,1)
                assert "grant_id" in sending,sending
                assert "grant_id" in receiving,receiving
                assert len(self.server.panel_file_grants()["grants"])==2
                status=self.server.panel_device_policy("LUNEX-Windows","readonly")
                assert status["policy"]=="readonly",status
                job=self.server.panel_host_info_request("LUNEX-Windows")
                assert "job_id" in job,job
                assert job["state"]=="queued"
                secondary=self.server.panel_host_info_request("LUNEX-Windows")
                assert self.server.panel_host_info_cancel(
                    "LUNEX-Windows",secondary["job_id"])["cancelled"]
                assert self.server.readonly_work.get(
                    "a"*32,secondary["job_id"])["status"]=="cancelled"
                hashval=hashlib.sha256(b"synthetic").hexdigest()
                task=self.server.panel_transfer_request("LUNEX-Windows","iQOO 15R",
                    root+"\\probe-m63.bin",70000,hashval)
                assert "id" in task,task
                assert self.server.panel_transfer_status(task["id"])["state"]=="queued"
                assert self.server.security_policy.verify_audit()
            unauth_revoke=await client.post(revoke,data={"csrf":"wrong"},headers=origin)
            assert unauth_revoke.status_code==403
            assert self.server.panel_delegation.active(self.client_id)
            revoked=await client.post(revoke,data={"csrf":csrf},headers=origin)
            assert revoked.status_code==200
            assert not self.server.panel_delegation.active(self.client_id)
            assert self.server.transfer_grants.list_grants(owner_confirmed=True)==[]
            assert self.server.binary_relay.receipt(task["id"],owner_confirmed=True)["state"]=="cancelled"
            assert self.server.readonly_work.get("a"*32,job["job_id"])["status"]=="cancelled"
            assert self.server.security_policy.policy("a"*32)["policy"]=="deny"
            assert self.server.security_policy.verify_audit()
            with patch.object(self.server,"get_access_token",return_value=self.token()):
                assert not self.server.panel_status()["delegated"]
                assert "error" in self.server.panel_transfer_request(
                    "LUNEX-Windows","iQOO 15R",root+"\\probe-m63.bin",70000,
                    hashlib.sha256(b"a").hexdigest())
                assert "error" in self.server.panel_devices()
                assert "error" in self.server.panel_file_grants()
            final=await client.get("/mcplunex/owner/devices")
            assert "Сейчас выключено" in final.text

    def test_owner_browser_toggle_and_revoke_cleanup(self):
        asyncio.run(self.execute())

if __name__=="__main__":
    unittest.main()
