#!/bin/bash
# Runs the tests (swift-testing runs the suites in parallel). Arguments select suites: Scripts/test.sh FilterTests
set -uo pipefail
cd "$(dirname "$0")/.."
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]]; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer # swift-testing ships with Xcode
fi
log=$(mktemp)
trap 'rm -f "$log"' EXIT
filters=()
for suite in "$@"; do filters+=(--filter "$suite"); done
# With Xcode 26.3, the runner finds no tests if a variable named S holds anything but a positive number.
env -u S swift test ${filters[@]+"${filters[@]}"} >"$log" 2>&1
status=$?
grep -E "(error|warning):|recorded an issue|Suite .* (passed|failed)|Fatal error|unexpected signal|Test run with" "$log" | sort -u | cut -c1-400
# A run that finds no tests succeeds, so check that some ran.
if [[ $status -ne 0 ]] || ! grep -qE "Test run with [1-9][0-9]* test" "$log"; then
    echo "FAILED"
    exit 1
fi
