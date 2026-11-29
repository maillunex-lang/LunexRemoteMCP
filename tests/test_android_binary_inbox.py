"""M6.3 Android app-private binary chunk contract tests.

Android Java source contract only; real Android device acceptance remains open.
"""
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
J=ROOT/"android/app/src/main/java/ru/rikagro/lunexagent"
MANIFEST=ROOT/"android/app/src/main/AndroidManifest.xml"
NS="{http://schemas.android.com/apk/res/android}"


class BinaryAndroidTests(unittest.TestCase):
    def test_android_upgrade_preserves_package(self):
        manifest=ET.parse(MANIFEST).getroot()
        self.assertEqual(manifest.attrib["package"],"ru.rikagro.lunexagent")
        self.assertEqual(manifest.attrib[NS+"versionCode"],"4")
        self.assertEqual(manifest.attrib[NS+"versionName"],"0.1.3")
        xml=MANIFEST.read_text()
        for value in ("MANAGE_EXTERNAL_STORAGE","READ_EXTERNAL_STORAGE",
                      "WRITE_EXTERNAL_STORAGE","QUERY_ALL_PACKAGES","BOOT_COMPLETED"):
            self.assertNotIn(value,xml)

    def test_binary_inbox_private_and_hash_guarded(self):
        text=(J/"BinaryInbox.java").read_text()
        for required in ("getFilesDir()",'"binary-inbox"', "MAX_BYTES",
                         "64 * 1024","MessageDigest.isEqual", "chunk_sha256",
                         "file_sha256","new RandomAccessFile(temp",
                         "output.getFD().sync()","temp.renameTo(completed)",
                         '"app-private:relay-inbox"',"Duplicate"):
            if required == "Duplicate":
                self.assertIn("Already completed",text)
            else:
                self.assertIn(required,text)
        self.assertNotIn("getExternalFilesDir",text)
        self.assertNotIn("getExternalStorageDirectory",text)
        self.assertNotIn("Runtime.getRuntime().exec",text)

    def test_only_receive_and_ack(self):
        g=(J/"Gateway.java").read_text()
        self.assertIn("binary/destination",g)
        self.assertIn("binary/ack",g)
        self.assertNotIn("binary/source",g)
        self.assertNotIn("binary/submit",g)
        svc=(J/"AgentService.java").read_text()
        self.assertIn("BinaryInbox.accept",svc)
        self.assertIn("JSONObject.NULL",svc)
        self.assertIn("file_sha256",g if "file_sha256" in g else
                      (J/"BinaryInbox.java").read_text())
        self.assertNotIn("ProcessBuilder",svc)


if __name__=="__main__":
    unittest.main()
