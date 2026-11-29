"""M4.3 source agent relay tests with a fixed local sandbox only."""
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
    def __init__(self, responses):
        self.items = iter(responses)
        self.calls = []
    def request(self, method, path, *, json_data=None, headers=None):
        self.calls.append((path,json_data))
        return next(self.items)


class AgentSandboxRelayTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        (self.root/"test.txt").write_text("Привет!",encoding="utf-8")
    def tearDown(self):
        self.temp.cleanup()

    def job(self, filename="test.txt", deadline=None):
        return {"id":"A"*36,"lease":"B"*48,"filename":filename,
                "deadline_epoch":int(time.time())+30 if deadline is None else deadline}

    def test_allowed_file_sent_once(self):
        c=Client([(200,{"job":self.job()}),(200,{"ok":True})])
        with patch("sys.stdout",new_callable=io.StringIO):
            agent.relay_once(c,"0"*32,"fake",root=self.root)
        self.assertEqual(len(c.calls),2)
        self.assertEqual(c.calls[1][1]["text"],"Привет!")
        self.assertEqual(c.calls[1][0],"/agent/relay/submit")
        self.assertNotIn("path",c.calls[1][1])
    def test_traversal_does_not_read_file(self):
        for name in ("../secrets.txt","..\\secrets.txt","C:\\Windows\\win.ini","x.apk"):
            with self.subTest(name=name):
                c=Client([(200,{"job":self.job(name)})])
                with patch("sys.stdout",new_callable=io.StringIO):
                    agent.relay_once(c,"0"*32,"fake",root=self.root)
                self.assertEqual(len(c.calls),1)
    def test_expired_ticket_never_read(self):
        c=Client([(200,{"job":self.job(deadline=1)})])
        agent.relay_once(c,"0"*32,"fake",root=self.root)
        self.assertEqual(len(c.calls),1)
    def test_file_too_large_is_not_sent(self):
        (self.root/"big.txt").write_text("X"*6000)
        c=Client([(200,{"job":self.job("big.txt")})])
        with patch("sys.stdout",new_callable=io.StringIO):
            agent.relay_once(c,"0"*32,"fake",root=self.root)
        self.assertEqual(len(c.calls),1)
    def test_old_gateway_is_safe(self):
        c=Client([(404,{})])
        agent.relay_once(c,"0"*32,"fake",root=self.root)
        self.assertEqual(len(c.calls),1)
    def test_bad_token_fails_closed(self):
        c=Client([(401,{})])
        with self.assertRaises(PermissionError):
            agent.relay_once(c,"0"*32,"fake",root=self.root)


if __name__=="__main__":
    unittest.main()
