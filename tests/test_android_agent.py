"""Android APK contract tests: expected permissions, owner-approved pairing and no stealth control."""
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "android" / "app" / "src" / "main"
JAVA = ANDROID / "java" / "ru" / "rikagro" / "lunexagent"
NS = "{http://schemas.android.com/apk/res/android}"


class AndroidAgentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = ET.parse(ANDROID / "AndroidManifest.xml").getroot()

    def test_exact_permission_minimization(self):
        names = {node.attrib[NS + "name"] for node in self.manifest.findall("uses-permission")}
        self.assertEqual(names, {
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.POST_NOTIFICATIONS",
            "android.permission.FOREGROUND_SERVICE",
            "android.permission.FOREGROUND_SERVICE_DATA_SYNC",
        })

    def test_no_backup_and_no_cleartext(self):
        app = self.manifest.find("application")
        self.assertEqual(app.attrib[NS + "allowBackup"], "false")
        self.assertEqual(app.attrib[NS + "usesCleartextTraffic"], "false")
        self.assertEqual(app.attrib[NS + "exported"] if NS + "exported" in app.attrib else "not-exported", "not-exported")
        service = app.find("service")
        self.assertEqual(service.attrib[NS + "exported"], "false")
        self.assertEqual(service.attrib[NS + "foregroundServiceType"], "dataSync")

    def test_pure_approved_routes(self):
        gateway = (JAVA / "Gateway.java").read_text()
        self.assertIn('https://rikagro.ru', gateway)
        self.assertIn('HttpsURLConnection', gateway)
        self.assertIn('setInstanceFollowRedirects(false)', gateway)
        for route in ("pair/start", "pair/exchange", "heartbeat", "work/lease", "work/result"):
            self.assertIn(route, gateway)

    def test_keystore_and_identity_no_plaintext(self):
        source = (JAVA / "SecureStore.java").read_text()
        self.assertIn('"AndroidKeyStore"', source)
        self.assertIn('"AES/GCM/NoPadding"', source)
        self.assertIn('"AES/GCM/NoPadding"', source)
        self.assertIn("setKeySize(256)", source)
        self.assertIn('android.util.Base64', source)
        self.assertNotIn('MODE_WORLD_READABLE', source)

    def test_no_unauthorized_controls(self):
        service = (JAVA / "AgentService.java").read_text()
        self.assertIn('FOREGROUND_SERVICE_TYPE_DATA_SYNC', service)
        self.assertIn('START_NOT_STICKY', service)
        self.assertIn('host.info', service)
        self.assertNotIn('Runtime.getRuntime().exec(', service)
        self.assertNotIn('ProcessBuilder', service)
        for name in ("MainActivity.java", "Gateway.java", "AgentService.java"):
            text = (JAVA / name).read_text()
            self.assertNotIn('extends AccessibilityService', text)
            self.assertNotIn('getMediaProjection(', text)

    def test_not_automatically_started_on_boot(self):
        manifest = (ANDROID / "AndroidManifest.xml").read_text()
        self.assertNotIn('BOOT_COMPLETED', manifest)
        self.assertNotIn('QUERY_ALL_PACKAGES', manifest)

    def test_user_approval_flow(self):
        ui = (JAVA / "MainActivity.java").read_text()
        self.assertIn('https://rikagro.ru/mcplunex/owner/devices', ui)
        self.assertIn('request_id', ui)
        self.assertIn('pairing_code', ui)
        self.assertIn('client_nonce', ui)
        self.assertNotIn('owner_secret', ui)
        self.assertIn('startForegroundService(', ui)


if __name__ == "__main__":
    unittest.main()
