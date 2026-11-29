"""M6 owner-approved file-only grants, scope and revocation tests."""
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

from transfer_grants import (
    TransferGrants, TransferGrantError, inside_scope, normalized_scope,
    MAX_FILE_BYTES, MAX_GRANTS,
)


class Registry:
    def __init__(self):
        self.items=[{"id":"a"*32,"status":"active","platform":"windows"},
                    {"id":"b"*32,"status":"active","platform":"android"},
                    {"id":"c"*32,"status":"revoked","platform":"linux"}]
    def list_devices(self):
        return list(self.items)


class GrantTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.reg=Registry()
        self.store=TransferGrants(Path(self.temp.name)/"grants.sqlite3",self.reg)
        self.windows="a"*32
        self.android="b"*32
        self.scope="C:\\LunexMMORPG\\Builds"

    def tearDown(self):
        self.temp.cleanup()

    def create(self, **kw):
        args={"device_id":self.windows,"kind":"windows","direction":"send",
              "scope":self.scope,"max_bytes":512*1024**2,
              "duration_seconds":3600,"owner_confirmed":True}
        args.update(kw)
        return self.store.grant(**args)

    def test_owner_confirmed_required(self):
        with self.assertRaises(TransferGrantError):
            self.create(owner_confirmed=False)
        with self.assertRaises(TransferGrantError):
            self.create(owner_confirmed="true")
        self.assertEqual(self.store.list_grants(),[])

    def test_exact_source_target_under_granted_root(self):
        grant=self.create()
        g=grant["grant_id"]
        self.assertTrue(self.store.permits(g,self.windows,"send",
                                           "C:\\LunexMMORPG\\Builds\\AL-08\\test.apk",1024))
        for path in ("C:\\LunexMMORPG\\BuildsEvil\\test.apk",
                     "C:\\Source\\Passwords.txt", "C:\\LunexMMORPG\\Builds\\..\\secrets",
                     "\\\\server\\share\\secret", "C:\\LunexMMORPG\\Builds\\other.txt:stream",
                     "/home/gamedev/data.txt"):
            with self.subTest(path=path):
                self.assertFalse(self.store.permits(g,self.windows,"send",path,1024))
        self.assertFalse(self.store.permits(g,self.android,"send",self.scope,1024))
        self.assertFalse(self.store.permits(g,self.windows,"receive",self.scope,1024))

    def test_size_cap_and_bad_types(self):
        g=self.create()["grant_id"]
        for invalid in (-1,512*1024**2+1,True,"42"):
            self.assertFalse(self.store.permits(g,self.windows,"send",
                                                 self.scope+"\\a.apk",invalid))
        self.assertTrue(self.store.permits(g,self.windows,"send",self.scope+"\\a.apk",0))
        for invalid in (-1,0,True,MAX_FILE_BYTES+1):
            with self.assertRaises(TransferGrantError):
                self.create(max_bytes=invalid)

    def test_expiry_and_revoke(self):
        now=1900000000
        with patch("transfer_grants.time.time",return_value=now):
            g=self.create(duration_seconds=60)["grant_id"]
            self.assertTrue(self.store.permits(g,self.windows,"send",self.scope+"\\x.apk",10))
        with patch("transfer_grants.time.time",return_value=now+61):
            self.assertFalse(self.store.permits(g,self.windows,"send",self.scope+"\\x.apk",10))
        g=self.create()["grant_id"]
        self.assertFalse(self.store.revoke(g,owner_confirmed="true"))
        self.assertTrue(self.store.revoke(g,owner_confirmed=True))
        self.assertFalse(self.store.revoke(g,owner_confirmed=True))
        self.assertFalse(self.store.permits(g,self.windows,"send",self.scope+"\\x.apk",10))

    def test_windows_ambiguous_names_rejected(self):
        for path in ("", "C:\\file:stream", "C:\\a\\..\\b",
                     "C:\\a\\.\\b", "C:\\a\\b.\\z",
                     "\\\\?\\C:\\path", "\\\\server\\share",
                     "C:/a/b", "C:\\a\\b\\\\c", "C:\\a\\b "):
            with self.subTest(path=path),self.assertRaises(TransferGrantError):
                normalized_scope(path,"windows")
        self.assertEqual(normalized_scope("D:\\","windows"),"D:\\")

    def test_system_roots_rejected_for_new_file_grants(self):
        for scope in ("C:\\Windows", "C:\\Program Files\\Common Files"):
            with self.subTest(scope=scope), self.assertRaises(TransferGrantError):
                self.create(scope=scope)
        for scope in ("/", "/root", "/etc", "/proc", "/sys", "/dev"):
            with self.subTest(scope=scope), self.assertRaises(TransferGrantError):
                self.create(device_id="c"*32,kind="linux",scope=scope)

    def test_linux_and_android_scopes(self):
        for path in ("/a/../b", "/a//b","a/b","/a/./b", "/a\x00b"):
            with self.subTest(path=path), self.assertRaises(TransferGrantError):
                normalized_scope(path,"linux")
        self.assertTrue(inside_scope("/home/gamedev","/home/gamedev/data.zip","linux"))
        self.assertFalse(inside_scope("/home/gamedev","/home/gamedev-eve/data.zip","linux"))
        with self.assertRaises(TransferGrantError):
            self.create(device_id=self.android,kind="android",direction="send",
                        scope="app-private:relay-inbox")
        g=self.create(device_id=self.android,kind="android",direction="receive",
                      scope="app-private:relay-inbox")["grant_id"]
        self.assertTrue(self.store.permits(g,self.android,"receive",
                                           "app-private:relay-inbox",4096))
        self.assertFalse(self.store.permits(g,self.android,"receive","/sdcard/Download",4096))

    def test_revoked_or_mismatched_device_refused(self):
        with self.assertRaises(TransferGrantError):
            self.create(device_id="c"*32,kind="linux",scope="/home/gamedev")
        with self.assertRaises(TransferGrantError):
            self.create(kind="linux",scope="/home/gamedev")
        g=self.create()["grant_id"]
        self.reg.items[0]["status"]="revoked"
        self.assertFalse(self.store.permits(g,self.windows,"send",self.scope+"\\x.apk",10))

    def test_persistent_store_and_concurrent_revocation(self):
        g=self.create()["grant_id"]
        fresh=TransferGrants(self.store.path,self.reg)
        self.assertTrue(fresh.permits(g,self.windows,"send",self.scope+"\\x.apk",10))
        with ThreadPoolExecutor(max_workers=8) as pool:
            result=list(pool.map(
                lambda _: fresh.revoke(g,owner_confirmed=True),range(8)))
        self.assertEqual(result.count(True),1)
        self.assertFalse(self.store.permits(g,self.windows,"send",self.scope+"\\x.apk",10))
        self.assertEqual(self.store.list_grants(owner_confirmed=True),[])

    def test_invalid_grant_ids_and_lifetime(self):
        for grant_id in ("../../foo","",None,True):
            self.assertFalse(self.store.permits(grant_id,self.windows,"send",
                                                 self.scope+"\\test.apk",32))
        for lifetime in (0,-1,True,31*86400):
            with self.assertRaises(TransferGrantError):
                self.create(duration_seconds=lifetime)


if __name__=="__main__":
    unittest.main()
