"""Regression: Android 17 Keystore must generate GCM IV itself.

The previous APK provided its own IV in ENCRYPT_MODE. AndroidKeyStore rejects
caller-provided IVs with randomized encryption required. This test protects
the exact source contract; real device acceptance is still required.
"""
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / "android/app/src/main/java/ru/rikagro/lunexagent"
BUILD = ROOT / "scripts/build_android_test.sh"
MANIFEST = ROOT / "android/app/src/main/AndroidManifest.xml"
NS = "{http://schemas.android.com/apk/res/android}"


class AndroidKeystoreFixTests(unittest.TestCase):
    def test_keystore_not_supplied_iv_on_encrypt(self):
        src = (MAIN / "SecureStore.java").read_text(encoding="utf-8")
        write = src[src.index("public synchronized void write("):]
        self.assertIn('Cipher.getInstance("AES/GCM/NoPadding")', write)
        self.assertIn("cipher.init(Cipher.ENCRYPT_MODE, key());", write)
        self.assertIn("byte[] iv = cipher.getIV();", write)
        self.assertIn("if (iv == null || iv.length != 12)", write)
        self.assertNotRegex(write, r"cipher\.init\(Cipher\.ENCRYPT_MODE,[^;]*GCMParameterSpec")
        self.assertNotIn("setRandomizedEncryptionRequired(false)", src)
        self.assertNotIn("new SecureRandom().nextBytes(iv)", src)
        self.assertTrue(write.index("cipher.init(Cipher.ENCRYPT_MODE, key());") <
                        write.index("cipher.getIV()"))

    def test_decrypt_uses_saved_iv_and_authenticated_ciphertext(self):
        src = (MAIN / "SecureStore.java").read_text(encoding="utf-8")
        read = src[src.index("public synchronized JSONObject read("):
                   src.index("public synchronized void write(")]
        self.assertIn("new GCMParameterSpec(128, iv)", read)
        self.assertIn("cipher.doFinal(encrypted)", read)
        self.assertIn("android.util.Base64", src)
        self.assertIn("AndroidKeyStore", src)
        self.assertNotIn("setRandomizedEncryptionRequired(false)", src)

    def test_upgrade_version_and_signing_config(self):
        root = ET.parse(MANIFEST).getroot()
        self.assertEqual(root.attrib[NS + "versionCode"], "3")
        self.assertEqual(root.attrib[NS + "versionName"], "0.1.2")
        self.assertEqual(root.attrib["package"], "ru.rikagro.lunexagent")
        script = BUILD.read_text(encoding="utf-8")
        self.assertIn("--version-code 3 --version-name 0.1.2", script)
        self.assertIn("Lunex-Agent-0.1.2-test.apk", script)
        self.assertIn("lunex-agent-android-test", script)

    def test_local_diagnostics_split_network_server_storage(self):
        source = (MAIN / "MainActivity.java").read_text(encoding="utf-8")
        self.assertIn("Android Keystore: не удалось сохранить заявку", source)
        self.assertIn("Android Keystore: не удалось сохранить ключ", source)
        self.assertIn("HTTPS: не удалось связаться с VPS", source)
        self.assertIn("VPS отклонил заявку: HTTP", source)
        self.assertIn("if (response.status != 201)", source)
        self.assertIn("if (result.status == 200)", source)
        self.assertNotRegex(source, r"statusMessage\([^;]*getMessage\(\)")
        self.assertNotIn("android.util.Log", source)


if __name__ == "__main__":
    unittest.main()
