#!/bin/sh
# Runs each audit make target given as an argument, keeps its full output in
# build/audit/<target>.log, and writes build/audit/report.md with one line per
# check. Every check runs even when an earlier one fails; the exit status is
# non-zero when any failed. Called by `make audit` / `make audit-full`.
set -u

dir=build/audit
mkdir -p "$dir"
report="$dir/report.md"
failed=0
rows=""

for target in "$@"; do
	log="$dir/$target.log"
	printf '== %s ... ' "$target"
	start=$(date +%s)
	if ${MAKE:-make} --no-print-directory "$target" >"$log" 2>&1; then
		status=PASS
	else
		status=FAIL
		failed=1
	fi
	secs=$(($(date +%s) - start))
	printf '%s (%ss)\n' "$status" "$secs"
	if [ "$status" = FAIL ]; then
		# Go test failures name the test above the package summary; show
		# those lines when there are any, the log's tail otherwise.
		if grep -qE -e '--- FAIL|^panic:|DATA RACE' "$log"; then
			grep -E -A3 -e '--- FAIL|^panic:|DATA RACE' "$log" | head -n 30 | sed 's/^/   | /'
		else
			tail -n 15 "$log" | sed 's/^/   | /'
		fi
	fi
	rows="$rows| \`$target\` | $status | ${secs}s | [$target.log]($target.log) |
"
done

overall=PASS
[ "$failed" -eq 0 ] || overall=FAIL

{
	echo "# KissOPS audit report — $overall"
	echo
	echo "| | |"
	echo "|---|---|"
	echo "| Commit | \`$(git rev-parse --short HEAD 2>/dev/null || echo unknown)\`$(git diff --quiet 2>/dev/null || echo ' (dirty tree)') |"
	echo "| Date | $(date -u +%Y-%m-%dT%H:%M:%SZ) |"
	echo "| Go | \`$(go version)\` |"
	echo
	echo "| Check | Result | Time | Log |"
	echo "|---|---|---|---|"
	printf '%s' "$rows"
	echo
	echo "SBOMs: \`$dir/sbom-*.cdx.json\`. What each check covers, and what the"
	echo "audit does not cover: docs/audit.md."
} >"$report"

echo
echo "report: $report ($overall)"
exit "$failed"
