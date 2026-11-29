"""M6 constant-memory binary transfer protocol tests, local only."""
import hashlib
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from transfer_grants import TransferGrants
from binary_transfer import (
    BinaryChunkRelay, ChunkRelayError, CHUNK_BYTES, MAX_JOBS, LEASE_TTL
)


class Registry:
    def __init__(self):
        self.items=[
            {"id":"a"*32,"status":"active","platform":"windows"},
            {"id":"b"*32,"status":"active","platform":"android"},
        ]
    def list_devices(self):
        return list(self.items)


class ChunkTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.reg=Registry()
        self.grants=TransferGrants(Path(self.temp.name)/"grants.db",self.reg)
        self.source="a"*32
        self.destination="b"*32
        self.src=self.grants.grant(self.source,"windows","send",
                                  "C:\\LunexMMORPG\\Builds",2*1024**3,7200,
                                  owner_confirmed=True)["grant_id"]
        self.dst=self.grants.grant(self.destination,"android","receive",
                                  "app-private:relay-inbox",2*1024**3,7200,
                                  owner_confirmed=True)["grant_id"]
        self.relay=BinaryChunkRelay(self.grants)
        self.data=(bytes(range(256))*((CHUNK_BYTES+4+255)//256))[:CHUNK_BYTES+4]
        self.sha=hashlib.sha256(self.data).hexdigest()

    def tearDown(self):
        self.temp.cleanup()

    def create(self,**kwargs):
        params=dict(source=self.source,destination=self.destination,
                    source_grant=self.src,destination_grant=self.dst,
                    source_path="C:\\LunexMMORPG\\Builds\\Lunex-APK.apk",
                    destination_path="app-private:relay-inbox",
                    filename="Lunex-APK.apk",total_bytes=len(self.data),
                    sha256=self.sha,owner_confirmed=True)
        params.update(kwargs)
        return self.relay.create(**params)

    def test_owner_required_with_exact_path_and_valid_grants(self):
        for kwargs in ({"owner_confirmed":False},
                       {"destination_grant":self.src},
                       {"source_path":"C:\\Windows\\System32\\secrets.dll"},
                       {"destination_path":"/sdcard/Download"},
                       {"filename":"../../secret"},
                       {"sha256":"0"*32}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ChunkRelayError):
                self.create(**kwargs)

    def test_chunked_transfer_including_final_full_file_digest(self):
        receipt=self.create()
        job_id=receipt["id"]
        assert receipt["sent_bytes"]==0
        source=self.relay.source_claim(self.source)
        self.assertEqual(source["max_bytes"],CHUNK_BYTES)
        self.assertEqual(source["offset"],0)
        self.assertEqual(source["total_bytes"],len(self.data))
        self.assertEqual(source["file_sha256"],self.sha)
        self.assertIsNone(self.relay.destination_claim(self.destination))
        self.assertFalse(self.relay.source_submit("c"*32,job_id,source["lease"],0,self.data[:CHUNK_BYTES]))
        self.assertFalse(self.relay.source_submit(self.source,job_id,"bad",0,self.data[:CHUNK_BYTES]))
        self.assertTrue(self.relay.source_submit(self.source,job_id,source["lease"],0,self.data[:CHUNK_BYTES]))
        self.assertIsNone(self.relay.source_claim(self.source))
        inbound=self.relay.destination_claim(self.destination)
        self.assertEqual(inbound["data"],self.data[:CHUNK_BYTES])
        self.assertEqual(inbound["offset"],0)
        self.assertIsNone(self.relay.destination_claim(self.destination))
        self.assertFalse(self.relay.destination_ack(self.destination,job_id,inbound["lease"],0,"0"*64))
        self.assertTrue(self.relay.destination_ack(self.destination,job_id,inbound["lease"],0,inbound["chunk_sha256"]))
        self.assertFalse(self.relay.destination_ack(self.destination,job_id,inbound["lease"],0,inbound["chunk_sha256"]))
        self.assertEqual(self.relay.receipt(job_id,owner_confirmed=True)["sent_bytes"],CHUNK_BYTES)
        second=self.relay.source_claim(self.source)
        self.assertEqual(second["offset"],CHUNK_BYTES)
        self.assertEqual(second["max_bytes"],4)
        self.assertTrue(self.relay.source_submit(self.source,job_id,second["lease"],CHUNK_BYTES,self.data[CHUNK_BYTES:]))
        inbound=self.relay.destination_claim(self.destination)
        self.assertEqual(inbound["data"],self.data[CHUNK_BYTES:])
        self.assertFalse(self.relay.destination_ack(self.destination,job_id,inbound["lease"],CHUNK_BYTES,
                                                   inbound["chunk_sha256"],final_sha256="0"*64))
        self.assertTrue(self.relay.destination_ack(self.destination,job_id,inbound["lease"],CHUNK_BYTES,
                                                   inbound["chunk_sha256"],final_sha256=self.sha))
        self.assertEqual(self.relay.receipt(job_id,owner_confirmed=True)["state"],"delivered")
        self.assertEqual(self.relay.receipt(job_id,owner_confirmed=True)["sent_bytes"],len(self.data))
        self.assertTrue(all(j.chunk is None for j in self.relay._jobs.values()))

    def test_revoke_midway_stops_changing_state(self):
        job=self.create()
        chunk=self.relay.source_claim(self.source)
        self.assertTrue(self.relay.source_submit(self.source,job["id"],chunk["lease"],0,self.data[:200]))
        self.grants.revoke(self.dst,owner_confirmed=True)
        self.assertIsNone(self.relay.destination_claim(self.destination))
        self.assertEqual(self.relay.receipt(job["id"],owner_confirmed=True)["state"],"cancelled")
        self.assertIsNone(self.relay._jobs[job["id"]].chunk)

    def test_source_lease_expires_and_is_reissued(self):
        job=self.create()
        claim=self.relay.source_claim(self.source)
        self.assertIsNone(self.relay.source_claim(self.source))
        with patch("binary_transfer.time.time",return_value=time.time()+LEASE_TTL+1):
            retry=self.relay.source_claim(self.source)
            self.assertNotEqual(retry["lease"],claim["lease"])
            self.assertFalse(self.relay.source_submit(self.source,job["id"],claim["lease"],0,b"A"))
            self.assertTrue(self.relay.source_submit(self.source,job["id"],retry["lease"],0,b"A"))

    def test_destination_lease_expires_reissues_same_chunk(self):
        job=self.create()
        claim=self.relay.source_claim(self.source)
        self.assertTrue(self.relay.source_submit(self.source,job["id"],claim["lease"],0,self.data[:CHUNK_BYTES]))
        receive=self.relay.destination_claim(self.destination)
        with patch("binary_transfer.time.time",return_value=time.time()+LEASE_TTL+1):
            retry=self.relay.destination_claim(self.destination)
            self.assertEqual(retry["offset"],receive["offset"])
            self.assertEqual(retry["data"],receive["data"])
            self.assertNotEqual(retry["lease"],receive["lease"])
            self.assertFalse(self.relay.destination_ack(self.destination,job["id"],receive["lease"],0,receive["chunk_sha256"]))
            self.assertTrue(self.relay.destination_ack(self.destination,job["id"],retry["lease"],0,retry["chunk_sha256"]))

    def test_one_active_lease_concurrent(self):
        self.create()
        with ThreadPoolExecutor(max_workers=8) as pool:
            jobs=list(pool.map(lambda _:self.relay.source_claim(self.source),range(12)))
        self.assertEqual(sum(j is not None for j in jobs),1)

    def test_limit_queue_expire_and_cancel(self):
        ids=[self.create()["id"] for _ in range(MAX_JOBS)]
        with self.assertRaises(ChunkRelayError):
            self.create()
        self.assertFalse(self.relay.cancel(ids[0],owner_confirmed=False))
        self.assertTrue(self.relay.cancel(ids[0],owner_confirmed=True))
        self.assertFalse(self.relay.cancel(ids[0],owner_confirmed=True))
        self.create()
        with patch("binary_transfer.time.time",return_value=time.time()+3602):
            self.assertIsNone(self.relay.source_claim(self.source))
        self.assertTrue(all(job.state in ("expired","cancelled")
                            for job in self.relay._jobs.values()))

    def test_chunk_size_and_type_checks(self):
        job=self.create()
        claim=self.relay.source_claim(self.source)
        for payload in (b"",b"X"*(CHUNK_BYTES+1),bytearray(b"ok"),"test"):
            self.assertFalse(self.relay.source_submit(self.source,job["id"],claim["lease"],0,payload))
        self.assertFalse(self.relay.source_submit(self.source,job["id"],claim["lease"],1,b"A"))
        self.assertTrue(self.relay.source_submit(self.source,job["id"],claim["lease"],0,b"A"))
        self.assertIsNone(self.relay.receipt(job["id"]))
        self.assertFalse(self.relay.cancel(job["id"],owner_confirmed="true"))


if __name__=="__main__":
    unittest.main()
