"""Static and unit tests that never require a running daemon."""
import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import server


class ServerTests(unittest.TestCase):
    def test_no_remote_exec_tool(self):
        names = [tool.name for tool in asyncio.run(server.mcp.list_tools())]
        self.assertNotIn("run_command", names)
        self.assertNotIn("exec", names)
        self.assertNotIn("terminal", names)

    def test_registered_tools(self):
        names = [tool.name for tool in asyncio.run(server.mcp.list_tools())]
        self.assertEqual(names, ["roadmap_overview", "roadmap_organize_preview", "roadmap_task_context",  "connected_devices", "file_transfer_request", "file_transfer_status",
                                 "file_transfer_cancel", "panel_status", "panel_devices", "panel_file_grants", "panel_file_grant", "panel_file_revoke", "panel_transfer_request", "panel_transfer_status", "panel_transfer_cancel", "panel_device_policy", "panel_host_info_request", "panel_host_info_result", "panel_pending_devices", "panel_device_approve", "panel_device_revoke", "panel_host_info_cancel", "panel_security_audit", "ping", "vps_info", "list_files", "panel_fs_drives", "panel_fs_list", "panel_fs_stat", "panel_fs_search", "panel_fs_read", "panel_fs_read_lines", "panel_fs_sha256", "panel_fs_mkdir", "panel_fs_create_file", "panel_fs_edit", "panel_fs_copy", "panel_fs_move", "panel_fs_delete", "panel_fs_status", "panel_fs_cancel"])

    def test_roadmap_read_only_tools(self):
        summary = server.roadmap_overview()
        self.assertGreaterEqual(summary.get("stage_count", 0), 18)
        self.assertGreaterEqual(summary.get("task_count", 0), 14)
        self.assertTrue(summary["read_only"])
        preview = server.roadmap_organize_preview()
        self.assertEqual(preview.get("changes"), [])
        self.assertTrue(preview["read_only"])
        response = server.roadmap_task_context("M17.3", 1000, True)
        self.assertEqual(response.get("task_id"), "M17.3")
        self.assertTrue(all("text" not in item for item in response["documents"]))
        denied = server.roadmap_task_context("../etc")
        self.assertIn("error", denied)

    def test_connected_devices_static_mode_unavailable(self):
        with patch.object(server, "device_registry", None), patch.object(server, "security_policy", None):
            result = server.connected_devices()
            self.assertEqual(result["devices"], [])
            self.assertFalse(result["available"])
            self.assertTrue(result["read_only"])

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
