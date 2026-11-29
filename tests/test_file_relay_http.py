"""M4.3 real ASGI HTTP route integration with ephemeral paired device credentials.

No live accounts, filesystem or device operations. Covers owner approval,
CSRF, token substitution, HTTP size caps, one-time leases and revoke semantics.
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
from owner_auth import make_password_hash


class RelayHttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        path = Path(self.temp.name)
        owner = path/"owner-hash"
        owner.write_text(make_password_hash("synthetic-relay-owner-password"))
        self.env = patch.dict(os.environ, {
            "LUNEX_REMOTE_AUTH_MODE": "oauth",
            "LUNEX_REMOTE_OWNER_PASSWORD_FILE": str(owner),
            "LUNEX_REMOTE_OAUTH_DB": str(path/"oauth.sqlite3"),
            "LUNEX_REMOTE_DEVICE_DB": str(path/"devices.sqlite3"),
            "LUNEX_REMOTE_SECURITY_DB": str(path/"security.sqlite3"),
            "LUNEX_REMOTE_TASK_DB": str(path/"tasks.sqlite3"),
            "LUNEX_REMOTE_OWNER_SESSION_DB": str(path/"owner-sessions.sqlite3"),
            "LUNEX_REMOTE_READONLY_WORK_DB": str(path/"readonly-work.sqlite3"),
            "LUNEX_REMOTE_TRANSFER_GRANTS_DB": str(path / "transfer-grants.sqlite3"),
            "LUNEX_REMOTE_ALLOWED_HOSTS": "rikagro.ru,127.0.0.1:*",
            "LUNEX_REMOTE_ISSUER_URL": "https://rikagro.ru/mcplunex",
            "LUNEX_REMOTE_RESOURCE_URL": "https://rikagro.ru/mcplunex/mcp",
        })
        self.env.__enter__()
        import server
        self.server = importlib.reload(server)

    def tearDown(self):
        self.env.__exit__(None,None,None)
        self.temp.cleanup()

    async def perform(self):
        upstream = self.server.mcp.streamable_http_app()

        async def proxy(scope, receive, send):
            new_scope = scope.copy()
            if not scope["path"].startswith("/mcplunex/"):
                await send({"type":"http.response.start","status":404,"headers":[]})
                await send({"type":"http.response.body","body":b""})
                return
            new_scope["path"] = scope["path"][len("/mcplunex"):]
            new_scope["root_path"] = ""
            await upstream(new_scope,receive,send)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=proxy),
            base_url="https://rikagro.ru",
        ) as client:
            async def pair(kind, label, nonce):
                request = await client.post("/mcplunex/agent/pair/start", json={
                    "label":label,"device_type":kind,"client_nonce":nonce})
                assert request.status_code == 201
                code = request.json()
                assert self.server.device_registry.approve(code["request_id"],code["pairing_code"])
                exchange = await client.post("/mcplunex/agent/pair/exchange",json={
                    "request_id":code["request_id"],"client_nonce":nonce})
                assert exchange.status_code == 200
                return exchange.json()

            source = await pair("windows","Test Sender","a"*48)
            dest = await pair("android","Test Receiver","b"*48)
            other = await pair("linux","Test Stranger","c"*48)
            s,d,o = source["device_id"],dest["device_id"],other["device_id"]
            auth = lambda cred: {"Authorization":"Bearer "+cred}
            src_auth = auth(source["credential"])
            dst_auth = auth(dest["credential"])
            other_auth = auth(other["credential"])
            self.security = self.server.security_policy

            # Without owner authentication, the source->destination creation fails.
            form = {"source":s,"destination":d,"filename":"sample.txt","csrf":"fake"}
            unauth = await client.post("/mcplunex/owner/devices/relay-create",
                data=form,headers={"Origin":"https://rikagro.ru"})
            assert unauth.status_code == 403
            no_token = await client.post("/mcplunex/agent/relay/source",json={"device_id":s})
            assert no_token.status_code == 401
            foreign = await client.post("/mcplunex/agent/relay/source",
                json={"device_id":s},headers=other_auth)
            assert foreign.status_code == 401

            good_origin = {"Origin":"https://rikagro.ru"}
            signed_in = await client.post("/mcplunex/owner/devices/login",
                data={"owner_secret":"synthetic-relay-owner-password"},headers=good_origin)
            assert signed_in.status_code == 200
            csrf = client.cookies["lunex_owner_csrf"]
            form["csrf"] = csrf
            assert "Пробная передача" in signed_in.text

            for origin in ("https://attacker.example", "null", ""):
                res = await client.post("/mcplunex/owner/devices/relay-create",
                    data=form,headers={"Origin":origin} if origin else {})
                assert res.status_code == 403
            bad_csrf = await client.post("/mcplunex/owner/devices/relay-create",
                data={**form,"csrf":"fake"},headers=good_origin)
            assert bad_csrf.status_code == 403
            reject_policy = await client.post("/mcplunex/owner/devices/relay-create",
                data=form,headers=good_origin)
            assert reject_policy.status_code == 403

            self.security.set_policy(s,"readonly")
            self.security.set_policy(d,"readonly")
            good = await client.post("/mcplunex/owner/devices/relay-create",
                data=form,headers=good_origin)
            assert good.status_code == 200, (good.status_code, good.text)
            assert "Transfer ID" in good.text
            receipt_id = next(iter(self.server.file_relay._tickets))

            # A bounded JSON HTTP request cannot be used to smuggle arbitrary paths.
            bad_fields = await client.post("/mcplunex/agent/relay/source",
                json={"device_id":s,"path":"/etc/passwd"},headers=src_auth)
            assert bad_fields.status_code == 400
            oversize = await client.post("/mcplunex/agent/relay/submit",
                json={"device_id":s,"id":receipt_id,"lease":"x"*48,"text":"x"*20000},
                headers=src_auth)
            assert oversize.status_code == 400
            wrong_source = await client.post("/mcplunex/agent/relay/source",
                json={"device_id":s},headers=other_auth)
            assert wrong_source.status_code == 401

            source_claim = await client.post("/mcplunex/agent/relay/source",
                json={"device_id":s},headers=src_auth)
            assert source_claim.status_code == 200
            job = source_claim.json()["job"]
            assert job["filename"] == "sample.txt"
            assert source_claim.json()["job"]["id"] == receipt_id
            duplicate_source = await client.post("/mcplunex/agent/relay/source",
                json={"device_id":s},headers=src_auth)
            assert duplicate_source.json()["job"] is None

            wrong_lease = await client.post("/mcplunex/agent/relay/submit",
                json={"device_id":s,"id":job["id"],"lease":"x"*48,"text":"Hello"},
                headers=src_auth)
            assert wrong_lease.status_code == 409
            contents = "Привет от Windows! ✅"
            success = await client.post("/mcplunex/agent/relay/submit",
                json={"device_id":s,"id":job["id"],"lease":job["lease"],"text":contents},
                headers=src_auth)
            assert success.status_code == 200, (success.status_code, success.text)
            repeat = await client.post("/mcplunex/agent/relay/submit",
                json={"device_id":s,"id":job["id"],"lease":job["lease"],"text":contents},
                headers=src_auth)
            assert repeat.status_code == 409

            stolen = await client.post("/mcplunex/agent/relay/destination",
                json={"device_id":d},headers=other_auth)
            assert stolen.status_code == 401
            receive = await client.post("/mcplunex/agent/relay/destination",
                json={"device_id":d},headers=dst_auth)
            assert receive.status_code == 200
            transfer = receive.json()["job"]
            assert transfer["text"] == contents
            assert transfer["source"] == s
            assert transfer["sha256"] == hashlib.sha256(contents.encode()).hexdigest()
            second = await client.post("/mcplunex/agent/relay/destination",
                json={"device_id":d},headers=dst_auth)
            assert second.json()["job"] is None
            ack_wrong = await client.post("/mcplunex/agent/relay/ack",
                json={"device_id":d,"id":transfer["id"],"lease":transfer["lease"],
                      "sha256":"0"*64},headers=dst_auth)
            assert ack_wrong.status_code == 409
            ack = await client.post("/mcplunex/agent/relay/ack",
                json={"device_id":d,"id":transfer["id"],"lease":transfer["lease"],
                      "sha256":transfer["sha256"]},headers=dst_auth)
            assert ack.status_code == 200
            ack_double = await client.post("/mcplunex/agent/relay/ack",
                json={"device_id":d,"id":transfer["id"],"lease":transfer["lease"],
                      "sha256":transfer["sha256"]},headers=dst_auth)
            assert ack_double.status_code == 409

            status = await client.post("/mcplunex/owner/devices/relay-status",
                data={"csrf":csrf,"transfer_id":receipt_id},headers=good_origin)
            assert status.status_code == 200 and "delivered" in status.text
            assert contents not in status.text
            assert not self.server.file_relay._tickets[receipt_id].data

            # Flip a permission twice within one second, old ticket cannot revive.
            next_ = await client.post("/mcplunex/owner/devices/relay-create",
                data=form,headers=good_origin)
            assert next_.status_code == 200
            self.security.set_policy(s,"deny")
            self.security.set_policy(s,"readonly")
            late = await client.post("/mcplunex/agent/relay/source",
                json={"device_id":s},headers=src_auth)
            assert late.status_code == 200 and late.json()["job"] is None

            third = await client.post("/mcplunex/owner/devices/relay-create",
                data=form,headers=good_origin)
            assert third.status_code == 200
            pending = [key for key,transfer in self.server.file_relay._tickets.items()
                       if transfer.state == "queued"]
            assert len(pending) == 1
            aborted = await client.post("/mcplunex/owner/devices/relay-cancel",
                data={"csrf":csrf,"transfer_id":pending[0]},headers=good_origin)
            assert aborted.status_code == 200

            # Device revocation blocks pending tickets.
            another = await client.post("/mcplunex/owner/devices/relay-create",
                data=form,headers=good_origin)
            assert another.status_code == 200
            assert self.server.device_registry.revoke(d)
            denied = await client.post("/mcplunex/agent/relay/source",
                json={"device_id":s},headers=src_auth)
            assert denied.json()["job"] is None
            no_dest_auth = await client.post("/mcplunex/agent/relay/destination",
                json={"device_id":d},headers=dst_auth)
            assert no_dest_auth.status_code == 401
            assert self.security.verify_audit()

    def test_owner_agent_https_flow(self):
        asyncio.run(self.perform())


if __name__=="__main__":
    unittest.main()
