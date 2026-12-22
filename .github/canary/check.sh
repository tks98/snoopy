#!/bin/bash
# A fetch that failed, an empty test selection and a skipped test can all
# leave a green job without actually checking the release.
set -euo pipefail

action=$1 name=$2
shift 2
case $action in
fetch)
	value=$("$@")
	if [[ ! $value =~ [^[:space:]] || $value == *$'\n'* || $value == *$'\r'* ]]; then
		echo "::error::fetch.sh must return one nonempty line for $name" >&2
		exit 1
	fi
	printf '%s=%s\n' "$name" "$value" >> "$GITHUB_OUTPUT"
	;;
test)
	# Read the entire verbose Go test output so pipefail also sees a
	# nonzero exit after PASS. Never copy captured traffic to the log.
	if ! "$@" 2>&1 | awk -v name="$name" '
		$1 == "---" && $2 == "SKIP:" { skipped = 1 }
		$1 == "---" && $2 == "PASS:" && $3 == name { passed = 1 }
		END { exit !(passed && !skipped) }
	'; then
		echo "::error::$name failed, skipped or did not run" >&2
		exit 1
	fi
	echo "$name passed"
	;;
*) exit 2 ;;
esac
