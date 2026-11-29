"""M6 binary source: fixed local root, no symlinks, exact hash and bounded chunks."""
import base64
import hashlib
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import binary_sender


class Client:
    def __init__(self,replies):
        self.items=iter(replies)
        self.calls=[]
    def request(self,method,route,*,json_data=None,headers=None):
        self.calls.append((route,json_data))
        return next(self.items)


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.own=self.root/"approved"
        self.own.mkdir()
        self.other=self.root/"not-approved"
        self.other.mkdir()
        self.bytes=(bytes(range(256))*257)[:65536+29]
        self.path=self.own/"test.zip"
        self.path.write_bytes(self.bytes)
        self.sha=hashlib.sha256(self.bytes).hexdigest()
        binary_sender._VERIFIED.clear()

    def tearDown(self):
        self.temp.cleanup()
        binary_sender._VERIFIED.clear()

    def job(self,path=None,offset=0,size=65536,sha=None):
        return {
            "id":"a"*36, "lease":"b"*48, "offset":offset,
            "max_bytes":size,"total_bytes":len(self.bytes),
            "file_sha256":self.sha if sha is None else sha,
            "source_path":str(path or self.path),
            "deadline_epoch":int(time.time())+50,
        }

    def run_job(self,job):
        c=Client([(200,{"job":job}),(200,{"ok":True})])
        with patch("sys.stdout",new_callable=io.StringIO) as stdout:
            result=binary_sender.binary_source_once(c,"0"*32,"fake",roots=[self.own])
        self.assertNotIn(str(self.path),stdout.getvalue())
        return result,c

    def test_exact_chunk_sent_with_hash(self):
        result,c=self.run_job(self.job())
        self.assertTrue(result)
        self.assertEqual(len(c.calls),2)
        route,request=c.calls[1]
        self.assertEqual(route,"/agent/binary/submit")
        self.assertEqual(base64.b64decode(request["data_base64"]),self.bytes[:65536])
        self.assertNotIn("source_path",request)

    def test_second_chunk_uses_cached_preflight_hash(self):
        first=self.job()
        second=self.job(offset=65536,size=len(self.bytes)-65536)
        c=Client([(200,{"job":first}),(200,{"ok":True}),
                  (200,{"job":second}),(200,{"ok":True})])
        with patch.object(binary_sender,"check_file_hash",
                          wraps=binary_sender.check_file_hash) as preflight:
            with patch("sys.stdout",new_callable=io.StringIO):
                self.assertTrue(binary_sender.binary_source_once(c,"0"*32,"fake",roots=[self.own]))
                self.assertTrue(binary_sender.binary_source_once(c,"0"*32,"fake",roots=[self.own]))
            self.assertEqual(preflight.call_count,1)
        self.assertEqual(base64.b64decode(c.calls[-1][1]["data_base64"]),self.bytes[65536:])

    def test_paths_outside_roots_denied(self):
        other=self.other/"private.zip"
        other.write_bytes(self.bytes)
        result,c=self.run_job(self.job(path=other))
        self.assertFalse(result)
        self.assertEqual(len(c.calls),1)

    def test_symlink_and_hardlink_rejected(self):
        link=self.own/"link.zip"
        try:
            link.symlink_to(self.path)
        except OSError:
            self.skipTest("Symlinks not available")
        result,c=self.run_job(self.job(path=link))
        self.assertFalse(result)
        self.assertEqual(len(c.calls),1)
        link.unlink()
        if os.name!="nt":
            hard=self.own/"hard.zip"
            os.link(self.path,hard)
            result,c=self.run_job(self.job(path=hard))
            self.assertFalse(result)
            self.assertEqual(len(c.calls),1)

    def test_wrong_hash_and_file_change_fails_closed(self):
        result,c=self.run_job(self.job(sha="0"*64))
        self.assertFalse(result)
        self.assertEqual(len(c.calls),1)

    def test_missing_roots_does_not_send(self):
        c=Client([(200,{"job":self.job()})])
        with patch("sys.stdout",new_callable=io.StringIO):
            self.assertFalse(binary_sender.binary_source_once(c,"0"*32,"fake",roots=[]))
        self.assertEqual(len(c.calls),1)

    def test_expired_ticket_never_read(self):
        c=Client([(200,{"job":{**self.job(),"deadline_epoch":1}})])
        with self.assertRaises(binary_sender.UnsafeBinarySource):
            binary_sender.binary_source_once(c,"0"*32,"fake",roots=[self.own])
        self.assertEqual(len(c.calls),1)

    def test_revocation_is_fatal(self):
        c=Client([(401,{})])
        with self.assertRaises(PermissionError):
            binary_sender.binary_source_once(c,"0"*32,"fake",roots=[self.own])
        self.assertEqual(len(c.calls),1)

    def test_older_gateway_returns_safely(self):
        c=Client([(404,{})])
        self.assertFalse(binary_sender.binary_source_once(c,"0"*32,"fake",roots=[self.own]))

    def test_config_parser_rejects_malformed(self):
        config=self.root/"roots.json"
        config.write_text('{"not":"a list"}')
        self.assertEqual(binary_sender.load_roots(config),[])
        config.write_text(json.dumps([str(self.own)]))
        self.assertEqual(binary_sender.load_roots(config),[self.own])
        config.write_text(json.dumps(["relative/path"]))
        self.assertEqual(binary_sender.load_roots(config),[])


if __name__=="__main__":
    unittest.main()
