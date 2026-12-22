#!/bin/bash
# Exercise the same wrapper as the scheduled jobs without fetching binaries
# or running tracers.
set -euo pipefail
check=$(dirname "$0")/check.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GITHUB_OUTPUT="$tmp/output"

reject() {
	if "$check" "$@" > "$tmp/log" 2>&1; then
		echo "unexpected canary success: $*" >&2
		exit 1
	fi
	if grep -q PRIVATE "$tmp/log"; then
		echo "canary printed test data" >&2
		exit 1
	fi
}

reject fetch spec bash -c 'echo /partial; exit 1'
reject fetch spec true
reject fetch spec echo ' '
reject fetch spec printf '/first\nsecond=value\n'
test ! -s "$GITHUB_OUTPUT"
"$check" fetch spec echo '/binary=/symbols'
test "$(cat "$GITHUB_OUTPUT")" = 'spec=/binary=/symbols'

reject test TestExample true
reject test TestExample echo '--- SKIP: TestExample (0.00s)'
reject test TestExample echo '--- PASS: TestExampleDifferent (0.00s)'
reject test TestExample printf '    --- SKIP: TestExample/sub (0.00s)\n--- PASS: TestExample (0.00s)\n'
reject test TestExample bash -c 'echo PRIVATE >&2; echo "--- PASS: TestExample (0.00s)"; exit 1'
reject test TestExample printf '=== RUN   TestExample\n    some_test.go:12: PRIVATE\nPRIVATE\n--- FAIL: TestExample (0.00s)\n'
grep -q 'at some_test.go:12:' "$tmp/log"
grep -q 'FAIL: TestExample' "$tmp/log"
"$check" test TestExample printf 'PRIVATE\n--- PASS: TestExample (0.00s)\n' > "$tmp/log" 2>&1
grep -qx 'TestExample passed' "$tmp/log"
if grep -q PRIVATE "$tmp/log"; then exit 1; fi
