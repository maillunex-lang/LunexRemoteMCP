"""M4.3 Android app-private receiver contract. No device file/storage permissions."""
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
J = ROOT/"android/app/src/main/java/ru/rikagro/lunexagent"
MANIFEST = ROOT/"android/app/src/main/AndroidManifest.xml"
NS="{http://schemas.android.com/apk/res/android}"


class AndroidPrivateInboxTests(unittest.TestCase):
    def test_exact_version_for_in_place_upgrade(self):
        manifest=ET.parse(MANIFEST).getroot()
        self.assertEqual(manifest.attrib[NS+"versionCode"],"4")
        self.assertEqual(manifest.attrib[NS+"versionName"],"0.1.3")
        self.assertEqual(manifest.attrib["package"],"ru.rikagro.lunexagent")
    def test_app_private_destination_and_atomic_unique_name(self):
        src=(J/"PrivateInbox.java").read_text()
        self.assertIn('getFilesDir()',src)
        self.assertIn('"relay-inbox"',src)
        self.assertIn('target.createNewFile()',src)
        self.assertIn('stream.getFD().sync()',src)
        self.assertNotIn('getExternalStorageDirectory',src)
        self.assertNotIn('getExternalFilesDir',src)
        self.assertNotIn('Environment.getExternal',src)
    def test_sender_token_sha_expiry_text_limiting(self):
        src=(J/"PrivateInbox.java").read_text()
        for value in ("MessageDigest.isEqual", "MAX_BYTES = 4096",
                      "sha.digest(data)", "deadline_epoch", "SHA-256",
                      "Invalid Unicode content", "filename", "source",
                      "Duplicate transfer ID", "Reserved file name"):
            self.assertIn(value,src)
    def test_no_new_android_sensitive_permissions(self):
        xml=MANIFEST.read_text()
        for item in ("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
                     "READ_MEDIA", "ACCESSIBILITY", "QUERY_ALL_PACKAGES",
                     "MANAGE_EXTERNAL_STORAGE", "BOOT_COMPLETED"):
            self.assertNotIn(item,xml)
    def test_whitelisted_only_receiver_routes(self):
        api=(J/"Gateway.java").read_text()
        self.assertIn("relay/destination",api)
        self.assertIn("relay/ack",api)
        self.assertNotIn("relay/source",api)
        self.assertNotIn("relay/submit",api)
        service=(J/"AgentService.java").read_text()
        self.assertIn("PrivateInbox.receive",service)
        self.assertIn("relay/ack",service)
        self.assertNotIn("Runtime.getRuntime().exec(",service)
        self.assertNotIn("ProcessBuilder",service)


if __name__=="__main__":
    unittest.main()
