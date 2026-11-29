"""M6 Android chunked binary receipt and SAF export contract.

These static security assertions accompany a real aapt2/javac/d8 APK build.
They do not substitute for physical Android 17 file-transfer acceptance.
"""
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
J = ROOT/"android/app/src/main/java/ru/rikagro/lunexagent"
MANIFEST=ROOT/"android/app/src/main/AndroidManifest.xml"
NS="{http://schemas.android.com/apk/res/android}"


class BinaryAndroidContractTests(unittest.TestCase):
    def test_exact_package_and_upgrade(self):
        manifest=ET.parse(MANIFEST).getroot()
        self.assertEqual(manifest.attrib["package"],"ru.rikagro.lunexagent")
        self.assertEqual(manifest.attrib[NS+"versionCode"],"4")
        self.assertEqual(manifest.attrib[NS+"versionName"],"0.1.3")
        script=(ROOT/"scripts/build_android_test.sh").read_text()
        self.assertIn("--version-code 4 --version-name 0.1.3",script)
        self.assertIn("Lunex-Agent-0.1.3-test.apk",script)

    def test_no_broad_storage_or_privileged_permissions(self):
        xml=MANIFEST.read_text()
        for forbidden in ("MANAGE_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE",
                          "READ_EXTERNAL_STORAGE","READ_MEDIA_IMAGES",
                          "READ_MEDIA_VIDEO","ACCESSIBILITY",
                          "QUERY_ALL_PACKAGES","BOOT_COMPLETED","REQUEST_INSTALL_PACKAGES"):
            self.assertNotIn(forbidden,xml)

    def test_fixed_private_destination_no_arbitrary_paths(self):
        src=(J/"BinaryInbox.java").read_text()
        for required in ("getFilesDir()", '"binary-inbox"',
                         '"app-private:relay-inbox"','Files.isSymbolicLink',
                         "getCanonicalFile()", "validateName(filename)",
                         "TRANSFER_ID.matcher", "FILENAME.matcher",
                         "Reserved transfer filename"):
            self.assertIn(required,src)
        for forbidden in ("getExternalStorageDirectory",
                          "MANAGE_EXTERNAL_STORAGE",
                          "Environment.getExternal", "File(job.getString"):
            self.assertNotIn(forbidden,src)

    def test_one_chunk_constant_memory_and_bounded_size(self):
        src=(J/"BinaryInbox.java").read_text()
        for required in ("CHUNK_LIMIT = 64 * 1024", "FILE_LIMIT = 2L * 1024L",
                         "getAvailableBytes()","Base64.getDecoder()",
                         "encoded.length() > 90000",
                         "chunk.length > CHUNK_LIMIT",
                         "chunk.length > total - offset",
                         "sha256(chunk)","Full-file SHA-256 mismatch"):
            self.assertIn(required,src)
        self.assertNotIn("readAllBytes()",src)
        self.assertNotIn("Files.readAllBytes",src)

    def test_partial_resume_idempotent_ack_and_full_file_commit(self):
        src=(J/"BinaryInbox.java").read_text()
        for required in ('id + ".part"','id + ".json"','id + ".done"',
                         "RandomAccessFile", "output.getFD().sync()",
                         "length == offset","length >= offset + chunk.length",
                         "MessageDigest.isEqual(previous, chunk)",
                         "part.renameTo(completed)", "manifest.renameTo(marker)",
                         "completed.length() == total && sha256(completed).equals(fileSha)"):
            self.assertIn(required,src)

    def test_binary_https_routes_and_explicit_limit(self):
        src=(J/"Gateway.java").read_text()
        self.assertIn('"https://rikagro.ru"',src)
        self.assertIn('route.matches("/agent/binary/(destination|ack)")',src)
        self.assertIn("postLimited(route, payload, credential, 120000)",src)
        self.assertIn("setInstanceFollowRedirects(false)",src)
        self.assertNotIn("setHostnameVerifier",src)
        self.assertNotIn("TrustManager[]",src)

    def test_visible_owner_opt_in_and_service_poll(self):
        service=(J/"AgentService.java").read_text()
        ui=(J/"MainActivity.java").read_text()
        self.assertIn('getBoolean("allow_receive", false)',service)
        self.assertIn("scheduleWithFixedDelay(this::pollBinary",service)
        self.assertIn("BinaryInbox.acceptChunk(this, job)",service)
        self.assertIn("accepted.finalSha256",service)
        self.assertIn("Gateway.postBinary",service)
        self.assertIn("Разрешить приём файлов",ui)
        self.assertIn("Выключить приём файлов",ui)
        self.assertIn('"paired".equals(mode)',ui)

    def test_android_saf_export_only_user_initiated(self):
        src=(J/"MainActivity.java").read_text()
        for required in ("Intent.ACTION_CREATE_DOCUMENT",
                         "Intent.CATEGORY_OPENABLE",
                         "Intent.EXTRA_TITLE",
                         "startActivityForResult",
                         "getContentResolver().openOutputStream",
                         'entry.displayName',
                         'chooseExport(entry)',
                         'getCanonicalFile().getParentFile()'):
            self.assertIn(required,src)
        self.assertNotIn("ACTION_INSTALL_PACKAGE",src)
        self.assertNotIn("PackageInstaller",src)


if __name__=="__main__":
    unittest.main()
