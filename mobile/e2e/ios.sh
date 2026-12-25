#!/usr/bin/env bash
# Builds the app and its share extension and tests them on a simulator against the real gateway on this Mac.
set -euo pipefail
folder=$(mktemp -d); mkdir -p shots
address=$(ipconfig getifaddr en0 || ipconfig getifaddr en1)
node mobile/e2e/server.mjs "$folder" & server=$!
shots=$PWD/shots
trap 'kill $server || true; xcrun xcresulttool export attachments --path "$folder/result.xcresult" --output-path "$shots" || true' EXIT
for _ in $(seq 40); do [ -f "$folder/code.txt" ] && break; sleep 0.5; done
[ -f "$folder/code.txt" ] || { echo "Error: the test gateway did not start"; exit 1; }
phone=$(xcrun simctl list devices available | grep -oE 'iPhone [0-9]+[^()]*\([0-9A-F-]{36}\)' | tail -1 | grep -oE '[0-9A-F-]{36}')
cd mobile/ios
TEST_RUNNER_ETIS_TEST_ADDRESS="$address:8443" TEST_RUNNER_ETIS_TEST_CODE="$(cat "$folder/code.txt")" \
  xcodebuild test -project ETIS.xcodeproj -scheme ETIS -destination "id=$phone" -resultBundlePath "$folder/result.xcresult" CODE_SIGN_IDENTITY=- CODE_SIGNING_REQUIRED=NO | tee "$folder/log.txt" | grep -E 'error|warning: unre|Test Case|TEST|failed' || true
results=$(grep -iE "^Test case .*(passed|failed|skipped)" "$folder/log.txt" | sort -u | cut -c1-200)
echo "::notice title=iPhone tests::${results//$'\n'/%0A}"
grep -q 'TEST SUCCEEDED' "$folder/log.txt"
# A skipped test is not a passed test.
grep -qE 'testPairAndCheck.* passed' "$folder/log.txt" || { echo "Error: the pairing test did not run"; exit 1; }
