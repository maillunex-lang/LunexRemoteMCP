"""Static and unit tests that never require a running daemon."""
import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import server


class ServerTests(unittest.TestCase):
    def test_registered_tools(self):
        names = [tool.name for tool in asyncio.run(server.mcp.list_tools())]
        self.assertEqual(names, ["ping", "vps_info", "list_files"])

    def test_ping(self):
        self.assertTrue(server.ping()["ok"])

    def test_path_escape(self):
        for candidate in ("../", "/etc", ".git", "secrets", "__pycache__", "docs/../../"):
            self.assertIn("error", server.list_files(candidate), candidate)

    def test_listing_excludes_secrets_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("ok")
            (root / ".env").write_text("SECRET")
            (root / "secrets").mkdir()
            (root / "pointer").symlink_to("/etc", target_is_directory=True)
            with patch.object(server, "ALLOWED_ROOT", root):
                listing = server.list_files()
                names = [entry["name"] for entry in listing["entries"]]
                self.assertEqual(names, ["README.md"])
                self.assertIn("error", server.list_files("pointer"))

    def test_authentication(self):
        with tempfile.TemporaryDirectory() as tmp:
            token = Path(tmp) / "token"
            token.write_text("test-only-secret")
            with patch.object(server, "TOKEN_FILE", token):
                verifier = server.StaticBearerVerifier()
                self.assertIsNotNone(asyncio.run(verifier.verify_token("test-only-secret")))
                self.assertIsNone(asyncio.run(verifier.verify_token("incorrect")))


if __name__ == "__main__":
    unittest.main()
