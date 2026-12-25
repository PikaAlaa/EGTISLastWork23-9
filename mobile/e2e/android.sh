#!/usr/bin/env bash
# Installs the debug app on the running emulator and tests it against the real gateway. 10.0.2.2 is this computer.
set -euo pipefail
folder=$(mktemp -d); mkdir -p shots
node mobile/e2e/server.mjs "$folder" & server=$!
trap 'kill $server' EXIT
for _ in $(seq 40); do [ -f "$folder/code.txt" ] && break; sleep 0.5; done
[ -f "$folder/code.txt" ] || { echo "Error: the test gateway did not start"; exit 1; }
adb install -r mobile/android/app/build/outputs/apk/debug/app-debug.apk
adb install -r mobile/android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb shell am instrument -w -e address 10.0.2.2:8443 -e code "$(cat "$folder/code.txt")" eg.etis.phone.test/androidx.test.runner.AndroidJUnitRunner | tee "$folder/result.txt"
for name in 1-pair 2-result; do adb pull "/sdcard/Android/data/eg.etis.phone/files/$name.png" "shots/$name.png" || true; done
grep -q '^OK (' "$folder/result.txt"
# The app people install starts too.
adb uninstall eg.etis.phone; adb install mobile/android/app/build/outputs/apk/release/app-release.apk
adb shell am start -W -n eg.etis.phone/.MainActivity | grep 'Status: ok'
sleep 5; adb shell pidof eg.etis.phone
