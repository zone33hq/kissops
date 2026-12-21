#!/bin/sh
# The nightly run's report: for each job, a failure opens the issue
# "nightly: <job> fails", or comments on it when it is open already, and a
# success closes it. NEEDS is the workflow's toJSON(needs); RUN_URL links the
# run. Needs gh, jq and a token with issues: write.
set -eu
label=nightly
gh label create "$label" --color B60205 --description "A nightly job fails" 2>/dev/null || true
echo "$NEEDS" | jq -r 'to_entries[] | "\(.key) \(.value.result)"' | while read -r job result; do
	title="nightly: $job fails"
	open=$(gh issue list --label "$label" --state open --search "\"$title\" in:title" --json number,title \
		--jq ".[] | select(.title == \"$title\") | .number" | head -n 1)
	case "$result" in
	failure)
		if [ -n "$open" ]; then
			gh issue comment "$open" --body "Still failing: $RUN_URL"
		else
			gh issue create --label "$label" --title "$title" --body "The nightly job \`$job\` failed: $RUN_URL"
		fi
		;;
	success)
		if [ -n "$open" ]; then
			gh issue close "$open" --comment "Passing again: $RUN_URL"
		fi
		;;
	esac
done
