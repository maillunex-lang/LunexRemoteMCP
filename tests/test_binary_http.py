"""M6 outbound binary HTTPS relay with real ASGI routes and synthetic bearer grants."""
import asyncio
import base64
import hashlib
import importlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from owner_auth import make_password_hash
from binary_transfer import CHUNK_BYTES


class BinaryHttpTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        path=Path(self.temp.name)
        owner=path/"owner-hash"
        owner.write_text(make_password_hash("synthetic-not-a-real-password"))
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

        async def public_proxy(scope,receive,send):
            path=scope["path"]
            if not path.startswith("/mcplunex/"):
                await send({"type":"http.response.start","status":404,"headers":[]})
                await send({"type":"http.response.body","body":b""})
                return
            new=scope.copy()
            new["path"]=path[len("/mcplunex"):]
            new["root_path"]=""
            await upstream(new,receive,send)

        async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=public_proxy),
                base_url="https://rikagro.ru") as client:
            async def pair(name, kind, nonce):
                r=await client.post("/mcplunex/agent/pair/start",json={
                    "label":name,"device_type":kind,"client_nonce":nonce})
                assert r.status_code==201
                code=r.json()
                assert self.server.device_registry.approve(code["request_id"],code["pairing_code"])
                r=await client.post("/mcplunex/agent/pair/exchange",json={
                    "request_id":code["request_id"],"client_nonce":nonce})
                assert r.status_code==200
                return r.json()

            source=await pair("Synthetic LUNEX","windows","a"*48)
            dest=await pair("Synthetic iQOO","android","b"*48)
            other=await pair("Synthetic VPS","linux","c"*48)
            s,d,o=source["device_id"],dest["device_id"],other["device_id"]
            auth=lambda token: {"Authorization":"Bearer "+token}
            sa,da,oa=auth(source["credential"]),auth(dest["credential"]),auth(other["credential"])
            route="/mcplunex/agent/binary/"
            grants=self.server.transfer_grants
            sg=grants.grant(s,"windows","send","C:\\LunexMMORPG\\Builds",2*1024**3,1200,owner_confirmed=True)
            dg=grants.grant(d,"android","receive","app-private:relay-inbox",2*1024**3,1200,owner_confirmed=True)
            raw=(bytes(range(256))*257)[:CHUNK_BYTES+34]
            digest=hashlib.sha256(raw).hexdigest()
            job=self.server.binary_chunk_relay.create(
                source=s,destination=d,source_grant=sg["grant_id"],destination_grant=dg["grant_id"],
                source_path="C:\\LunexMMORPG\\Builds\\Build.apk",
                destination_path="app-private:relay-inbox",filename="Build.apk",
                total_bytes=len(raw),sha256=digest,owner_confirmed=True)
            tid=job["id"]

            noauth=await client.post(route+"source",json={"device_id":s})
            assert noauth.status_code==401
            mismatched=await client.post(route+"source",json={"device_id":s},headers=oa)
            assert mismatched.status_code==401
            forged=await client.post(route+"source",
                json={"device_id":s,"path":"C:\\Windows\\Secrets"},headers=sa)
            assert forged.status_code==400
            malformed=await client.post(route+"submit",content=b"x"*(100000),
                headers={**sa,"Content-Type":"application/json"})
            assert malformed.status_code==400
            missing_type=await client.post(route+"source",
                content='{"device_id":"'+s+'"}',headers=sa)
            assert missing_type.status_code==400
            extra_auth=await client.post(route+"source",
                json={"device_id":s},headers=sa)
            assert extra_auth.status_code==200
            source_work=extra_auth.json()["job"]
            assert source_work["id"]==tid and source_work["max_bytes"]==CHUNK_BYTES
            assert source_work["offset"]==0
            assert source_work["source_path"].endswith("Build.apk")
            assert source["credential"] not in extra_auth.text

            awaiting=await client.post(route+"destination",json={"device_id":d},headers=da)
            assert awaiting.json()["job"] is None
            first=raw[:CHUNK_BYTES]
            b64=base64.b64encode(first).decode()
            incorrect=await client.post(route+"submit",json={
                "device_id":s,"id":tid,"lease":"invalid","offset":0,"data_base64":b64
            },headers=sa)
            assert incorrect.status_code==409
            uploaded=await client.post(route+"submit",json={
                "device_id":s,"id":tid,"lease":source_work["lease"],
                "offset":0,"data_base64":b64
            },headers=sa)
            assert uploaded.status_code==200
            duplicate=await client.post(route+"submit",json={
                "device_id":s,"id":tid,"lease":source_work["lease"],
                "offset":0,"data_base64":b64
            },headers=sa)
            assert duplicate.status_code==409

            stranger=await client.post(route+"destination",json={"device_id":d},headers=oa)
            assert stranger.status_code==401
            receiver=await client.post(route+"destination",json={"device_id":d},headers=da)
            assert receiver.status_code==200
            item=receiver.json()["job"]
            assert item["id"]==tid
            assert item["destination_path"]=="app-private:relay-inbox"
            assert item["offset"]==0
            assert "data" not in item and "source_path" not in item
            assert base64.b64decode(item["data_base64"])==first
            assert len(receiver.content)<120000
            assert receiver.headers["cache-control"]=="no-store"
            assert "authorization" not in receiver.text.lower()
            double_receive=await client.post(route+"destination",json={"device_id":d},headers=da)
            assert double_receive.json()["job"] is None

            ack_data={"device_id":d,"id":tid,"lease":item["lease"],"offset":0,
                      "chunk_sha256":item["chunk_sha256"]}
            bad=await client.post(route+"ack",json={**ack_data,"chunk_sha256":"0"*64},headers=da)
            assert bad.status_code==409
            first_ack=await client.post(route+"ack",json=ack_data,headers=da)
            assert first_ack.status_code==200
            assert self.server.binary_chunk_relay.receipt(tid,owner_confirmed=True)["sent_bytes"]==CHUNK_BYTES

            again=await client.post(route+"source",json={"device_id":s},headers=sa)
            second=again.json()["job"]
            assert second["offset"]==CHUNK_BYTES
            tail=raw[CHUNK_BYTES:]
            sent=await client.post(route+"submit",json={
                "device_id":s,"id":tid,"lease":second["lease"],
                "offset":CHUNK_BYTES,"data_base64":base64.b64encode(tail).decode()
            },headers=sa)
            assert sent.status_code==200
            inbound=await client.post(route+"destination",json={"device_id":d},headers=da)
            last=inbound.json()["job"]
            assert base64.b64decode(last["data_base64"])==tail
            final={"device_id":d,"id":tid,"lease":last["lease"],"offset":CHUNK_BYTES,
                   "chunk_sha256":last["chunk_sha256"],"final_sha256":digest}
            wrong=await client.post(route+"ack",
                json={**final,"final_sha256":"0"*64},headers=da)
            assert wrong.status_code==409
            ok=await client.post(route+"ack",json=final,headers=da)
            assert ok.status_code==200
            assert self.server.binary_chunk_relay.receipt(tid,owner_confirmed=True)["state"]=="delivered"
            assert not any(t.chunk for t in self.server.binary_chunk_relay._jobs.values())

            # Grant revocation blocks the next operation even with valid bearer.
            second_job=self.server.binary_chunk_relay.create(
                source=s,destination=d,source_grant=sg["grant_id"],destination_grant=dg["grant_id"],
                source_path="C:\\LunexMMORPG\\Builds\\Build.apk",
                destination_path="app-private:relay-inbox",filename="Build.apk",
                total_bytes=len(raw),sha256=digest,owner_confirmed=True)
            assert grants.revoke(sg["grant_id"],owner_confirmed=True)
            revoked=await client.post(route+"source",json={"device_id":s},headers=sa)
            assert revoked.status_code==200 and revoked.json()["job"] is None
            assert self.server.binary_chunk_relay.receipt(second_job["id"],owner_confirmed=True)["state"]=="cancelled"

    def test_public_https_binary_protocol(self):
        asyncio.run(self.perform())


if __name__=="__main__":
    unittest.main()
