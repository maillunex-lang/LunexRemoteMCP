#!/usr/bin/env bash
# Dependency-free Android SDK build for the test-only Lunex Agent APK.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SDK="${ANDROID_HOME:-/opt/android-sdk}"
TOOLS="${SDK}/build-tools/36.0.0"
ANDROID_JAR="${SDK}/platforms/android-36/android.jar"
SRC="${ROOT}/android/app/src/main"
OUT="${ROOT}/android/build"
for tool in aapt2 d8 zipalign apksigner; do test -x "${TOOLS}/${tool}" || { echo "Missing tool: ${tool}"; exit 1; }; done
test -f "${ANDROID_JAR}"
command -v javac >/dev/null
command -v keytool >/dev/null
command -v zip >/dev/null
mkdir -p "${OUT}/classes" "${OUT}/generated" "${OUT}/dex" "${OUT}/packed"
rm -f "${OUT}/packed/compiled.zip" "${OUT}/unsigned.apk" "${OUT}/aligned.apk"
"${TOOLS}/aapt2" compile --dir "${SRC}/res" -o "${OUT}/packed/compiled.zip"
"${TOOLS}/aapt2" link -o "${OUT}/unsigned.apk" -I "${ANDROID_JAR}" --manifest "${SRC}/AndroidManifest.xml" -R "${OUT}/packed/compiled.zip" --auto-add-overlay --min-sdk-version 29 --target-sdk-version 36 --version-code 3 --version-name 0.1.2 --java "${OUT}/generated"
find "${OUT}/classes" -type f -name '*.class' -delete
javac -source 8 -target 8 -encoding UTF-8 -cp "${ANDROID_JAR}" -d "${OUT}/classes" $(find "${SRC}/java" "${OUT}/generated" -type f -name '*.java' -print)
"${TOOLS}/d8" --min-api 29 --lib "${ANDROID_JAR}" --output "${OUT}/dex" $(find "${OUT}/classes" -type f -name '*.class' -print)
(cd "${OUT}/dex" && zip -q -u "${OUT}/unsigned.apk" classes.dex)
"${TOOLS}/zipalign" -f -p 4 "${OUT}/unsigned.apk" "${OUT}/aligned.apk"
# A standard Android debug key is intentionally used only for the test package.
# Before public release, generate owner-controlled independent release signing keys.
KEY_DIR="${LUNEX_TEST_KEY_DIR:-${HOME}/lunex-agent-android-test}"
mkdir -p "${KEY_DIR}"
chmod 700 "${KEY_DIR}"
KEYSTORE="${KEY_DIR}/debug.keystore"
if [[ ! -f "${KEYSTORE}" ]]; then
    keytool -genkeypair -keystore "${KEYSTORE}" -storepass android -keypass android -alias androiddebugkey -keyalg RSA -keysize 3072 -validity 3650 -dname "CN=Lunex Android Test, O=Lunex, C=DE" -noprompt >/dev/null 2>&1
    chmod 600 "${KEYSTORE}"
fi
APK="${OUT}/Lunex-Agent-0.1.2-test.apk"
"${TOOLS}/apksigner" sign --ks "${KEYSTORE}" --ks-key-alias androiddebugkey --ks-pass pass:android --key-pass pass:android --out "${APK}" "${OUT}/aligned.apk"
"${TOOLS}/apksigner" verify --verbose "${APK}" | head -8
sha256sum "${APK}"
ls -lh "${APK}"
