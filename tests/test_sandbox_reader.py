"""M4.1 local-only file sandbox security tests (no production files accessed)."""
import os
import tempfile
import unittest
from pathlib import Path

from scripts.sandbox_reader import (
    MAX_FILE_BYTES, MAX_LIST, MAX_READ_BYTES, SandboxError,
    list_text_files, read_text_file,
)


class SandboxReaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "read-sandbox"
        self.root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_lists_only_explicit_text_names(self):
        (self.root / "notes.txt").write_text("hello", encoding="utf-8")
        (self.root / "safe.md").write_text("ok", encoding="utf-8")
        (self.root / "config.json").write_text("{}", encoding="utf-8")
        (self.root / "password.env").write_text("PRIVATE", encoding="utf-8")
        (self.root / ".hidden.txt").write_text("PRIVATE", encoding="utf-8")
        (self.root / "not_allowed.py").write_text("PRIVATE", encoding="utf-8")
        self.assertEqual([x["name"] for x in list_text_files(self.root)],
                         ["config.json", "notes.txt", "safe.md"])

    def test_reads_utf8_text(self):
        (self.root / "report.txt").write_text("Русский текст ✓", encoding="utf-8")
        out = read_text_file(self.root, "report.txt")
        self.assertEqual(out["text"], "Русский текст ✓")
        self.assertFalse(out["truncated"])

    def test_path_traversal_and_nested_paths_denied(self):
        for name in ("../secrets.txt", "..\\secrets.txt", "/etc/passwd",
                     "C:\\Windows\\win.ini", "x/y.txt", "", ".", ".env",
                     "a.txt:ADS", "config.txt/..", "bad name.txt"):
            with self.subTest(name=name), self.assertRaises(SandboxError):
                read_text_file(self.root, name)

    def test_reserved_names_denied(self):
        for name in ("CON.txt", "nul.md", "LPT1.txt", "COM9.json"):
            (self.root / name).write_text("DO NOT EXPOSE", encoding="utf-8")
            with self.subTest(name=name), self.assertRaises(SandboxError):
                read_text_file(self.root, name)
        self.assertEqual(list_text_files(self.root), [])

    def test_directory_cannot_be_read(self):
        (self.root / "directory.txt").mkdir()
        with self.assertRaises(SandboxError):
            read_text_file(self.root, "directory.txt")
        self.assertEqual(list_text_files(self.root), [])

    def test_file_symlink_denied(self):
        outside = Path(self.tmp.name) / "private.txt"
        outside.write_text("NOT FOR READING", encoding="utf-8")
        try:
            (self.root / "shortcut.txt").symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("Symlinks not available on this platform")
        with self.assertRaises(SandboxError):
            read_text_file(self.root, "shortcut.txt")
        self.assertEqual(list_text_files(self.root), [])

    def test_root_symlink_denied(self):
        redirected = Path(self.tmp.name) / "redirect"
        try:
            redirected.symlink_to(self.root, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Directory symlinks unavailable")
        with self.assertRaises(SandboxError):
            list_text_files(redirected)
        with self.assertRaises(SandboxError):
            read_text_file(redirected, "report.txt")

    def test_large_file_denied(self):
        (self.root / "large.txt").write_bytes(b"x" * (MAX_FILE_BYTES + 1))
        with self.assertRaises(SandboxError):
            read_text_file(self.root, "large.txt")
        self.assertEqual(list_text_files(self.root), [])

    def test_large_text_response_truncated(self):
        (self.root / "large.txt").write_bytes(b"a" * (MAX_READ_BYTES + 11))
        result = read_text_file(self.root, "large.txt")
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["text"]), MAX_READ_BYTES)

    def test_invalid_utf8_denied(self):
        (self.root / "binary.txt").write_bytes(b"\xff\xfe")
        with self.assertRaises(SandboxError):
            read_text_file(self.root, "binary.txt")

    def test_nonexistent_root_denied(self):
        with self.assertRaises(SandboxError):
            list_text_files(self.root / "missing")
        with self.assertRaises(SandboxError):
            read_text_file(self.root / "missing", "foo.txt")

    @unittest.skipIf(os.name == "nt", "Windows does not expose POSIX hardlink checks")
    def test_hardlinked_file_denied(self):
        outside = Path(self.tmp.name) / "private.txt"
        outside.write_text("SECRET", encoding="utf-8")
        os.link(outside, self.root / "copy.txt")
        with self.assertRaises(SandboxError):
            read_text_file(self.root, "copy.txt")

    def test_file_list_cap(self):
        for i in range(MAX_LIST + 1):
            (self.root / f"report{i:02}.txt").write_text("ok", encoding="utf-8")
        with self.assertRaises(SandboxError):
            list_text_files(self.root)

    def test_non_path_root_denied(self):
        with self.assertRaises(SandboxError):
            list_text_files(str(self.root))

    def test_bad_input_types_denied(self):
        with self.assertRaises(SandboxError):
            read_text_file(self.root, None)

if __name__ == "__main__":
    unittest.main()
