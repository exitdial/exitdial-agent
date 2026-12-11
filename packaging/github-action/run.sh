#!/bin/sh
# Runs `check --json`, maps the exit code to a result, writes the step outputs and summary, and decides the step's
# own exit code: fail and error fail the job; inconclusive does when fail-on-inconclusive is true.
set -eu

bin="${EXITDIAL_BIN:?EXITDIAL_BIN is not set (the setup step did not run)}"
json="${INPUT_JSON:-}"
[ -n "$json" ] || json="${RUNNER_TEMP:?RUNNER_TEMP is not set}/exitdial-check.json"

set -- check --json
[ -z "${INPUT_EXPECT:-}" ] || set -- "$@" --expect "$INPUT_EXPECT"
[ -z "${INPUT_ONLY:-}" ] || set -- "$@" --only "$INPUT_ONLY"
[ -z "${INPUT_PACK:-}" ] || set -- "$@" --pack "$INPUT_PACK"
if [ -n "${INPUT_ARGS:-}" ]; then
	set -f # split on spaces, never expand * or ?
	# shellcheck disable=SC2086
	set -- "$@" $INPUT_ARGS
	set +f
fi

err="$(mktemp)"
trap 'rm -f "$err"' EXIT
code=0
"$bin" "$@" >"$json" 2>"$err" || code=$?
cat "$err" >&2

case "$code" in
0) if [ -n "${INPUT_EXPECT:-}" ]; then result=pass; else result=ran; fi ;;
3) result=fail ;;
4) result=inconclusive ;;
*) result=error ;;
esac

{
	echo "result=$result"
	echo "exit-code=$code"
	echo "json=$json"
} >>"${GITHUB_OUTPUT:-/dev/null}"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	{
		echo "### Exit check: $result"
		echo
		if [ -s "$err" ]; then
			echo '```'
			cat "$err"
			echo '```'
		fi
		echo "JSON report: \`$json\`"
	} >>"$GITHUB_STEP_SUMMARY"
fi

case "$result" in
pass | ran) exit 0 ;;
inconclusive)
	if [ "${INPUT_FAIL_ON_INCONCLUSIVE:-true}" = true ]; then
		echo "::error::the profile could not be decided (exit code 4)"
		exit 1
	fi
	echo "::warning::the profile could not be decided (exit code 4)"
	exit 0
	;;
fail)
	echo "::error::the expectation profile is not met (exit code 3)"
	exit 1
	;;
*)
	echo "::error::the check could not run (exit code $code)"
	exit 1
	;;
esac
