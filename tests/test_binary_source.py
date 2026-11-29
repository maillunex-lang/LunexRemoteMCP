"""M6.3 binary source sandbox tests. All data is synthetic and disposable."""
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from binary_source import BinarySourceError, read_bounded_chunk


class BinarySourceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.file=self.root/"safe.apk"
        self.data=(bytes(range(256))*300)
        self.file.write_bytes(self.data)
        self.digest=hashlib.sha256(self.data).hexdigest()

    def tearDown(self):
        self.temp.cleanup()

    def read(self, **kw):
        args=dict(configured_root=self.root,exact_path=str(self.file),
                  offset=0,max_bytes=65536,expected_size=len(self.data),
                  expected_sha256=self.digest,kind="linux")
        args.update(kw)
        return read_bounded_chunk(**args)

    def test_exact_byte_ranges(self):
        self.assertEqual(self.read(),self.data[:65536])
        self.assertEqual(self.read(offset=65536,max_bytes=len(self.data)-65536),
                         self.data[65536:])

    def test_wrong_digest_or_size_fail_closed(self):
        for changed in ({"expected_sha256":"0"*64},{"expected_size":1},
                        {"expected_size":len(self.data)+1},
                        {"expected_sha256":"bad"}):
            with self.subTest(changed=changed), self.assertRaises(BinarySourceError):
                self.read(**changed)

    def test_outside_root_traversal_and_symlink(self):
        outside=self.root.parent/"not-owned.apk"
        with self.assertRaises(BinarySourceError):
            self.read(exact_path=str(outside))
        pointer=self.root/"link.apk"
        pointer.symlink_to(self.file)
        with self.assertRaises(BinarySourceError):
            self.read(exact_path=str(pointer))
        sub=self.root/"sub"
        sub.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(BinarySourceError):
            self.read(exact_path=str(sub/"safe.apk"))

    def test_invalid_ranges(self):
        for change in ({"offset":-1},{"offset":True},{"offset":len(self.data)},
                       {"max_bytes":65537},{"max_bytes":True},{"max_bytes":0},
                       {"expected_size":True}):
            with self.subTest(change=change),self.assertRaises(BinarySourceError):
                self.read(**change)

    def test_hardlink_refused(self):
        hard=self.root/"hard.apk"
        os.link(self.file,hard)
        with self.assertRaises(BinarySourceError):
            self.read()
        with self.assertRaises(BinarySourceError):
            self.read(exact_path=str(hard))

    def test_permission_root_required(self):
        with self.assertRaises(BinarySourceError):
            self.read(configured_root=Path("relative"))
        with self.assertRaises(BinarySourceError):
            self.read(configured_root=Path("/"))

    def test_incomplete_file_size_rejected(self):
        self.file.write_bytes(self.data[:-1])
        with self.assertRaises(BinarySourceError):
            self.read()

if __name__ == "__main__":
    unittest.main()
