#!/usr/bin/env bash
# Builds the app and its share extension and tests them on a simulator against the real gateway on this Mac.
set -euo pipefail
folder=$(mktemp -d); mkdir -p shots
address=$(ipconfig getifaddr en0 || ipconfig getifaddr en1)
node mobile/e2e/server.mjs "$folder" & server=$!
trap 'kill $server; cp /tmp/etis-ios-*.png shots/ 2>/dev/null || true' EXIT
for _ in $(seq 40); do [ -f "$folder/code.txt" ] && break; sleep 0.5; done
[ -f "$folder/code.txt" ] || { echo "Error: the test gateway did not start"; exit 1; }
phone=$(xcrun simctl list devices available | grep -oE 'iPhone [0-9]+[^()]*\([0-9A-F-]{36}\)' | tail -1 | grep -oE '[0-9A-F-]{36}')
cd mobile/ios
TEST_RUNNER_ETIS_TEST_ADDRESS="$address:8443" TEST_RUNNER_ETIS_TEST_CODE="$(cat "$folder/code.txt")" \
  xcodebuild test -project ETIS.xcodeproj -scheme ETIS -destination "id=$phone" CODE_SIGN_IDENTITY=- CODE_SIGNING_REQUIRED=NO | tee "$folder/log.txt" | grep -E 'error|warning: unre|Test Case|TEST|failed' || true
grep -q 'TEST SUCCEEDED' "$folder/log.txt"
