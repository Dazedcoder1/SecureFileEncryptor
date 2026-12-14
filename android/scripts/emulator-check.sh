#!/usr/bin/env bash
# Runs inside the emulator job: install the release APK, run its built-in crypto
# self-test, then the instrumented UI and on-device tests (debug build), then
# store screenshots of the release APK.
set -euo pipefail
PKG=io.github.dazedcoder1.sfe

adb uninstall "$PKG" >/dev/null 2>&1 || true
adb install -r "$APK"
adb logcat -c
adb shell am start -W -n "$PKG/.MainActivity" --ez selftest true
result=""
for _ in $(seq 1 90); do
  result=$(adb logcat -d -s SFE:V | grep -o "SFE_SELFTEST.*" | tr -d "\r" | head -1 || true)
  [ -n "$result" ] && break
  sleep 2
done
echo "Self-test: ${result:-no result}"
selftest_ok=1
if [ "$result" != "SFE_SELFTEST OK" ]; then
  selftest_ok=0
  echo "::error::The release APK's self-test failed: $result"
  adb logcat -d -s SFE:V AndroidRuntime:E System.err:W | tail -120
fi

# Rooms: a room server on this computer (the emulator reaches it at 10.0.2.2) and
# the website's room engine opening a room for the phone to join.
room_args=()
room_ok=1
if [ -d ../relay/node_modules ] && [ -d ../web/node_modules ]; then
  (cd ../relay && exec node node_modules/wrangler/bin/wrangler.js dev --port 8787 --ip 0.0.0.0 \
    --show-interactive-dev-session=false --var WAIT_MINUTES:60 > "${RUNNER_TEMP:-/tmp}/relay.log" 2>&1) &
  for _ in $(seq 1 60); do curl -fs http://127.0.0.1:8787/ >/dev/null && break; sleep 2; done
  peer_log="${RUNNER_TEMP:-/tmp}/web-peer.log"
  node ../web/scripts/room-peer.mjs http://127.0.0.1:8787 host "from-web.bin:400000:22" "from-android.bin:1500000:21" > "$peer_log" 2>&1 &
  code=""
  for _ in $(seq 1 30); do code=$(awk '/^CODE/{print $2}' "$peer_log"); [ -n "$code" ] && break; sleep 1; done
  echo "Room for the phone to join: ${code:-none}"
  export SFE_RELAY_URL=http://10.0.2.2:8787
  room_args=(-Pandroid.testInstrumentationRunnerArguments.roomRelay=http://10.0.2.2:8787
             -Pandroid.testInstrumentationRunnerArguments.roomCode="$code")
fi

# Run the instrumented tests either way, so one failure doesn't hide another.
adb uninstall "$PKG" >/dev/null 2>&1 || true
./gradlew :app:connectedDebugAndroidTest --stacktrace "${room_args[@]}" || tests_failed=1

if [ ${#room_args[@]} -gt 0 ]; then
  sleep 2
  echo "Website side of the room:"
  cat "$peer_log"
  if ! grep -q '^CHECK ok' "$peer_log"; then
    room_ok=0
    echo "::error::The website's room engine did not receive the phone's file intact."
  fi
fi
# Store screenshots of the release APK. Only for the listing, so a problem here
# never fails the job.
python3 -I scripts/store_screenshots.py "${RUNNER_TEMP:-/tmp}/store-screenshots" \
  || echo "::warning::Could not take the store screenshots."

[ "${tests_failed:-0}" = 0 ] && [ "$selftest_ok" = 1 ] && [ "$room_ok" = 1 ]
