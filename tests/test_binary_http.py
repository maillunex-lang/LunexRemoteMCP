"""M6.3 HTTPS device-bound binary relay / owner form integration (synthetic data)."""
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
        owner.write_text(make_password_hash("synthetic-owner-authorization"))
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
                base_url="https://rikagro.ru") as client:
            async def pair(kind,nonce):
                req=await client.post("/mcplunex/agent/pair/start",json={
                    "label":kind+" synthetic","device_type":kind,"client_nonce":nonce})
                assert req.status_code==201
                pairing=req.json()
                assert self.server.device_registry.approve(pairing["request_id"],pairing["pairing_code"])
                exchange=await client.post("/mcplunex/agent/pair/exchange",json={
                    "request_id":pairing["request_id"],"client_nonce":nonce})
                assert exchange.status_code==200
                return exchange.json()

            source=await pair("windows","a"*48)
            dest=await pair("android","b"*48)
            stranger=await pair("linux","c"*48)
            s,d,o=source["device_id"],dest["device_id"],stranger["device_id"]
            auth=lambda data: {"Authorization":"Bearer "+data["credential"]}
            source_auth=auth(source)
            dest_auth=auth(dest)
            other_auth=auth(stranger)
            grants=self.server.transfer_grants
            sg=grants.grant(s,"windows","send","C:\\LunexMMORPG\\Builds",
                            1048576,3600,owner_confirmed=True)["grant_id"]
            dg=grants.grant(d,"android","receive","app-private:relay-inbox",
                            1048576,3600,owner_confirmed=True)["grant_id"]
            data=bytes(range(256))*300
            digest=hashlib.sha256(data).hexdigest()
            fields={"source":s,"destination":d,"source_grant":sg,"destination_grant":dg,
                    "source_path":"C:\\LunexMMORPG\\Builds\\safe.apk",
                    "destination_path":"app-private:relay-inbox","filename":"safe.apk",
                    "total_bytes":str(len(data)),"sha256":digest,"csrf":"fake"}
            origin={"Origin":"https://rikagro.ru"}
            unauth=await client.post("/mcplunex/owner/devices/binary-create",
                                     data=fields,headers=origin)
            assert unauth.status_code==403
            login=await client.post("/mcplunex/owner/devices/login",
                                    data={"owner_secret":"synthetic-owner-authorization"},
                                    headers=origin)
            assert login.status_code==200
            assert "Бинарные задания" in login.text
            fields["csrf"]=client.cookies["lunex_owner_csrf"]
            for headers in ({},{"Origin":"null"},{"Origin":"https://attacker.example"}):
                result=await client.post("/mcplunex/owner/devices/binary-create",
                                        data=fields,headers=headers)
                assert result.status_code==403
            forbidden=await client.post("/mcplunex/owner/devices/binary-create",
                data={**fields,"csrf":"not-this"},headers=origin)
            assert forbidden.status_code==403
            foreign=await client.post("/mcplunex/owner/devices/binary-create",
                data={**fields,"source_path":"C:\\Windows\\System32\\SAM"},headers=origin)
            assert foreign.status_code==403

            created=await client.post("/mcplunex/owner/devices/binary-create",
                                      data=fields,headers=origin)
            assert created.status_code==200,(created.status_code,created.text)
            jobs=self.server.binary_relay.list_receipts(owner_confirmed=True)
            assert len(jobs)==1
            id_=jobs[0]["id"]
            wrong=await client.post("/mcplunex/agent/binary/source",
                json={"device_id":s},headers=other_auth)
            assert wrong.status_code==401
            none=await client.post("/mcplunex/agent/binary/source",json={"device_id":s})
            assert none.status_code==401
            wrong_body=await client.post("/mcplunex/agent/binary/source",
                json={"device_id":s,"path":"C:\\Windows"},headers=source_auth)
            assert wrong_body.status_code==400
            oversized=await client.post("/mcplunex/agent/binary/submit",
                json={"device_id":s,"id":id_,"lease":"X"*48,"offset":0,
                      "data_base64":"A"*200000},headers=source_auth)
            assert oversized.status_code==400

            claim=await client.post("/mcplunex/agent/binary/source",
                json={"device_id":s},headers=source_auth)
            assert claim.status_code==200
            ticket=claim.json()["job"]
            assert ticket["max_bytes"]==CHUNK_BYTES
            assert ticket["source_path"]==fields["source_path"]
            assert ticket["offset"]==0
            assert ticket["total_bytes"]==len(data)
            assert ticket["file_sha256"]==digest
            assert (await client.post("/mcplunex/agent/binary/source",
                         json={"device_id":s},headers=source_auth)).json()["job"] is None

            raw=data[:CHUNK_BYTES]
            b64=base64.b64encode(raw).decode()
            wrong_token=await client.post("/mcplunex/agent/binary/submit",
                json={"device_id":s,"id":id_,"lease":"X"*48,"offset":0,
                      "data_base64":b64},headers=source_auth)
            assert wrong_token.status_code==409
            good=await client.post("/mcplunex/agent/binary/submit",
                json={"device_id":s,"id":id_,"lease":ticket["lease"],"offset":0,
                      "data_base64":b64},headers=source_auth)
            assert good.status_code==200,(good.status_code,good.text)
            wrong_destination=await client.post("/mcplunex/agent/binary/destination",
                json={"device_id":d},headers=other_auth)
            assert wrong_destination.status_code==401
            recipient=await client.post("/mcplunex/agent/binary/destination",
                json={"device_id":d},headers=dest_auth)
            assert recipient.status_code==200
            fragment=recipient.json()["job"]
            assert base64.b64decode(fragment["data_base64"],validate=True)==raw
            assert fragment["chunk_sha256"]==hashlib.sha256(raw).hexdigest()
            assert (await client.post("/mcplunex/agent/binary/destination",
                json={"device_id":d},headers=dest_auth)).json()["job"] is None
            wrong_ack=await client.post("/mcplunex/agent/binary/ack",json={
                "device_id":d,"id":id_,"lease":fragment["lease"],
                "offset":0,"chunk_sha256":"0"*64,"final_sha256":None},headers=dest_auth)
            assert wrong_ack.status_code==409
            ack=await client.post("/mcplunex/agent/binary/ack",json={
                "device_id":d,"id":id_,"lease":fragment["lease"],
                "offset":0,"chunk_sha256":fragment["chunk_sha256"],
                "final_sha256":None},headers=dest_auth)
            assert ack.status_code==200
            next_claim=await client.post("/mcplunex/agent/binary/source",
                json={"device_id":s},headers=source_auth)
            next_ticket=next_claim.json()["job"]
            assert next_ticket["offset"]==CHUNK_BYTES
            remaining=data[CHUNK_BYTES:]
            sent=await client.post("/mcplunex/agent/binary/submit",json={
                "device_id":s,"id":id_,"lease":next_ticket["lease"],
                "offset":CHUNK_BYTES,"data_base64":base64.b64encode(remaining).decode()
            },headers=source_auth)
            assert sent.status_code==200
            end=await client.post("/mcplunex/agent/binary/destination",
                json={"device_id":d},headers=dest_auth)
            job=end.json()["job"]
            assert base64.b64decode(job["data_base64"])==remaining
            invalid_final=await client.post("/mcplunex/agent/binary/ack",json={
                "device_id":d,"id":id_,"lease":job["lease"],
                "offset":CHUNK_BYTES,"chunk_sha256":job["chunk_sha256"],
                "final_sha256":"0"*64},headers=dest_auth)
            assert invalid_final.status_code==409
            end_ack=await client.post("/mcplunex/agent/binary/ack",json={
                "device_id":d,"id":id_,"lease":job["lease"],
                "offset":CHUNK_BYTES,"chunk_sha256":job["chunk_sha256"],
                "final_sha256":digest},headers=dest_auth)
            assert end_ack.status_code==200
            done=self.server.binary_relay.receipt(id_,owner_confirmed=True)
            assert done["state"]=="delivered"
            assert done["sent_bytes"]==len(data)
            assert self.server.security_policy.policy(s)["policy"]=="deny"
            assert self.server.security_policy.policy(d)["policy"]=="deny"
            assert self.server.security_policy.verify_audit()

            # A new owner job is cancelled after destination grant revocation.
            again=await client.post("/mcplunex/owner/devices/binary-create",
                                    data=fields,headers=origin)
            assert again.status_code==200
            new=[j for j in self.server.binary_relay.list_receipts(owner_confirmed=True)
                 if j["state"]=="queued"]
            assert len(new)==1
            grants.revoke(dg,owner_confirmed=True)
            claim=await client.post("/mcplunex/agent/binary/source",
                json={"device_id":s},headers=source_auth)
            assert claim.status_code==200 and claim.json()["job"] is None

    def test_https_owner_device_flow(self):
        asyncio.run(self.perform())


if __name__=="__main__":
    unittest.main()
