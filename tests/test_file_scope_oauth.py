"""M6.3 elevated OAuth permission and exact-scoped file tool checks."""
import asyncio
import hashlib
import importlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp.server.auth.provider import AccessToken, AuthorizationParams, RegistrationError
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl
from owner_auth import make_password_hash
from oauth_provider import SQLiteOAuthProvider


class FileScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        path=Path(self.temp.name)
        owner=path/"owner-hash"
        owner.write_text(make_password_hash("synthetic-oauth-approval"))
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

    def access(self,scopes):
        return AccessToken(token="synthetic",client_id="test",scopes=scopes)

    def grant_pair(self):
        registry=self.server.device_registry
        with registry._connect() as con:
            now=1800000000
            con.execute("""INSERT INTO devices(id,credential_hash,label,device_type,status,created,last_seen)
                VALUES(?,?,?,?,?,?,?)""",
                ("a"*32,"0"*64,"Windows LUNEX","windows","active",now,now))
            con.execute("""INSERT INTO devices(id,credential_hash,label,device_type,status,created,last_seen)
                VALUES(?,?,?,?,?,?,?)""",
                ("b"*32,"1"*64,"iQOO 15R","android","active",now,now))
        grants=self.server.transfer_grants
        a=grants.grant("a"*32,"windows","send","C:\\LunexMMORPG\\Builds",1048576,3600,
                       owner_confirmed=True)["grant_id"]
        b=grants.grant("b"*32,"android","receive","app-private:relay-inbox",1048576,3600,
                       owner_confirmed=True)["grant_id"]
        return a,b

    def request(self):
        return self.server.file_transfer_request("Windows LUNEX","iQOO 15R",
                    "C:\\LunexMMORPG\\Builds\\safe.apk",1000,hashlib.sha256(b"a").hexdigest())

    def test_denies_all_old_readonly_and_missing_tokens(self):
        self.grant_pair()
        with patch.object(self.server,"get_access_token",return_value=None):
            self.assertIn("error",self.request())
        with patch.object(self.server,"get_access_token",return_value=self.access(["remote:read"])):
            self.assertIn("error",self.request())
            self.assertIn("error",self.server.file_transfer_status("x"))
            self.assertIn("error",self.server.file_transfer_cancel("x"))
        self.assertEqual(self.server.binary_relay.list_receipts(owner_confirmed=True),[])

    def test_exact_owner_grants_and_elevated_scope(self):
        grants=self.grant_pair()
        with patch.object(self.server,"get_access_token",
                          return_value=self.access(["remote:read","files:transfer"])):
            result=self.request()
            self.assertNotIn("error",result)
            self.assertEqual(result["status"],"queued")
            job_id=result["id"]
            self.assertEqual(self.server.file_transfer_status(job_id)["state"],"queued")
            self.assertTrue(self.server.file_transfer_cancel(job_id)["cancelled"])
            self.assertEqual(self.server.file_transfer_status(job_id)["state"],"cancelled")
            self.assertFalse(self.server.file_transfer_cancel(job_id)["cancelled"])
            self.assertTrue(self.server.security_policy.verify_audit())

    def test_revoke_grant_blocks_request(self):
        a,b=self.grant_pair()
        self.server.transfer_grants.revoke(b,owner_confirmed=True)
        with patch.object(self.server,"get_access_token",
                          return_value=self.access(["files:transfer"])):
            self.assertIn("error",self.request())
            self.assertIn("error",self.server.file_transfer_request(
                "Windows LUNEX","iQOO 15R","C:\\Windows\\SAM",1000,"0"*64))
        self.assertFalse(self.server.binary_relay.list_receipts(owner_confirmed=True))

    def test_registration_supports_opt_in_scope_no_default_elevation(self):
        client=OAuthClientInformationFull(client_id="new-client",client_name="Test",
            redirect_uris=[AnyUrl("http://127.0.0.1:3000/callback")],
            token_endpoint_auth_method="none",scope="remote:read files:transfer",
            grant_types=["authorization_code"],response_types=["code"])
        asyncio.run(self.server.oauth_provider.register_client(client))
        params=AuthorizationParams(state="test",scopes=["remote:read","files:transfer"],
            code_challenge="Z"*43,redirect_uri=AnyUrl("http://127.0.0.1:3000/callback"),
            redirect_uri_provided_explicitly=True,resource=self.server.RESOURCE_URL)
        url=asyncio.run(self.server.oauth_provider.authorize(client,params))
        from urllib.parse import parse_qs,urlsplit
        ticket=parse_qs(urlsplit(url).query)["ticket"][0]
        self.assertIn("files:transfer",
                      self.server.oauth_provider.pending_details(ticket)["scopes"])
        from pathlib import Path
        content=Path(self.server.__file__).read_text()
        self.assertIn('default_scopes=["remote:read", "offline_access"]',content)


if __name__=="__main__":
    unittest.main()
