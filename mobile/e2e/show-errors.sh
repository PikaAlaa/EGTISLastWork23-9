#!/usr/bin/env bash
# Runs a command. If it fails, its error lines appear on the GitHub run page, which is readable without opening the log.
set -o pipefail
log=$(mktemp)
"$@" 2>&1 | tee "$log"; status=$?
if [ $status -ne 0 ]; then
  text=$(grep -nE 'error|Error|FAILED|failed|went wrong|Exception|Failure|page:|^> |Status:' "$log" | grep -vE '^[0-9]+:> Task .*(UP-TO-DATE|NO-SOURCE)?$' | cut -c1-400 | tail -30; echo ---; tail -15 "$log" | cut -c1-400)
  text=${text//'%'/%25}; text=${text//$'\r'/}; text=${text//$'\n'/%0A}
  echo "::error title=First errors::$text"
fi
exit $status
