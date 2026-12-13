#!/usr/bin/env bash
# Runs inside the emulator job: install the release APK, run its built-in crypto
# self-test, then the instrumented UI and on-device tests (debug build).
set -euo pipefail
PKG=io.github.dazedcoder1.sfe

adb uninstall "$PKG" >/dev/null 2>&1 || true
adb install -r "$APK"
adb logcat -c
adb shell am start -W -n "$PKG/.MainActivity" --ez selftest true
result=""
for _ in $(seq 1 90); do
  result=$(adb logcat -d -s SFE:I | grep -o "SFE_SELFTEST.*" | tr -d "\r" | head -1 || true)
  [ -n "$result" ] && break
  sleep 2
done
echo "Self-test: ${result:-no result}"
if [ "$result" != "SFE_SELFTEST OK" ]; then
  adb logcat -d | tail -200
  exit 1
fi

adb uninstall "$PKG" >/dev/null 2>&1 || true
./gradlew :app:connectedDebugAndroidTest --stacktrace
