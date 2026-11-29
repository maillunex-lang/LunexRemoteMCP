"""M6.3 source-only agent binary transport unit tests."""
import base64
import hashlib
import io
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import agent


class Client:
    def __init__(self,replies):
        self.items=iter(replies)
        self.calls=[]
    def request(self,method,route,*,json_data=None,headers=None):
        self.calls.append((route,json_data))
        return next(self.items)


class SourceAgentTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.file=self.root/"test.apk"
        self.data=(bytes(range(256))*300)
        self.file.write_bytes(self.data)
        self.digest=hashlib.sha256(self.data).hexdigest()

    def tearDown(self):
        self.temp.cleanup()

    def job(self,path=None,hash_value=None):
        return {"id":"A"*36,"lease":"B"*48,"offset":0,"max_bytes":65536,
                "total_bytes":len(self.data),
                "file_sha256":hash_value or self.digest,
                "source_path":path if path is not None else str(self.file),
                "deadline_epoch":int(time.time())+30}

    def test_allowed_binary_source(self):
        c=Client([(200,{"job":self.job()}),(200,{"ok":True})])
        with patch("sys.stdout",new_callable=io.StringIO):
            agent.binary_once(c,"a"*32,"fake",source_root=self.root)
        self.assertEqual(len(c.calls),2)
        self.assertEqual(c.calls[1][0],"/agent/binary/submit")
        self.assertEqual(base64.b64decode(c.calls[1][1]["data_base64"]),self.data[:65536])
        self.assertNotIn("source_path",c.calls[1][1])

    def test_rejects_external_path_and_hash_change(self):
        for changed in ({"path":str(self.root.parent/"private.apk")},
                        {"hash_value":"0"*64}):
            with self.subTest(changed=changed):
                c=Client([(200,{"job":self.job(**changed)})])
                with patch("sys.stdout",new_callable=io.StringIO) as out:
                    agent.binary_once(c,"a"*32,"fake",source_root=self.root)
                self.assertEqual(len(c.calls),1)
                self.assertNotIn(str(self.root),out.getvalue())

    def test_expired_ticket_and_old_gateway(self):
        job=self.job()
        job["deadline_epoch"]=1
        c=Client([(200,{"job":job})])
        agent.binary_once(c,"a"*32,"fake",source_root=self.root)
        self.assertEqual(len(c.calls),1)
        agent.binary_once(Client([(404,{})]),"a"*32,"fake",source_root=self.root)

    def test_unknown_fields_fail_closed(self):
        c=Client([(200,{"job":{**self.job(),"command":"powershell"}})])
        with self.assertRaises(ValueError):
            agent.binary_once(c,"a"*32,"fake",source_root=self.root)

    def test_auth_failure_does_not_retry_files(self):
        c=Client([(401,{})])
        with self.assertRaises(PermissionError):
            agent.binary_once(c,"a"*32,"fake",source_root=self.root)


if __name__=="__main__":
    unittest.main()
