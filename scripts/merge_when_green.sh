#!/usr/bin/env bash
#
# Merge a pull request only when every CI check has actually passed.
#
#   bash scripts/merge_when_green.sh <pr-number>
#
# Why this exists: `gh pr checks --watch` can fail with a transient API error, and a
# chained `gh pr merge` then merges whatever state the PR happens to be in.
#
# It waits on *conclusions*, not on job status: an unfinished job reports its
# conclusion as null or as an empty string depending on the job type. Both count
# as "not decided yet" here.
#
# Usage from the repository root. Requires the GitHub CLI (`gh`) logged in to an
# account with write access.

set -euo pipefail

PR="${1:?usage: merge_when_green.sh <pr-number>}"
MAX_ATTEMPTS="${MAX_ATTEMPTS:-60}"
SLEEP_SECONDS="${SLEEP_SECONDS:-10}"
MERGE_STYLE="${MERGE_STYLE:-squash}"

rollup() {
  gh pr view "${PR}" --json statusCheckRollup --jq "$1"
}

UNDECIDED='[.statusCheckRollup[] | select(.conclusion == null or .conclusion == "")] | length'
BAD='[.statusCheckRollup[] | select(.conclusion == "FAILURE" or .conclusion == "CANCELLED" or .conclusion == "TIMED_OUT" or .conclusion == "ACTION_REQUIRED" or .conclusion == "STARTUP_FAILURE" or .conclusion == "STALE")] | length'

echo "== waiting for every check on PR #${PR} to conclude =="
for attempt in $(seq 1 "${MAX_ATTEMPTS}"); do
  total="$(rollup '.statusCheckRollup | length')"

  if [ "${total}" -gt 0 ]; then
    failed="$(rollup "${BAD}")"
    if [ "${failed}" -gt 0 ]; then
      echo "FAILED: ${failed} check(s) did not pass. Refusing to merge #${PR}." >&2
      gh pr checks "${PR}" || true
      exit 1
    fi

    pending="$(rollup "${UNDECIDED}")"
    if [ "${pending}" -eq 0 ]; then
      break
    fi
    echo "   ${pending} of ${total} still undecided..."
  fi

  if [ "${attempt}" -eq "${MAX_ATTEMPTS}" ]; then
    echo "FAILED: checks did not conclude in time. Refusing to merge #${PR}." >&2
    exit 1
  fi

  sleep "${SLEEP_SECONDS}"
done

echo "== confirming every conclusion is SUCCESS =="
total_checks="$(rollup '.statusCheckRollup | length')"
conclusions="$(rollup '[.statusCheckRollup[].conclusion | select(. != null and . != "")] | unique | join(",")')"
echo "   ${total_checks} check(s): ${conclusions:-<none>}"

if [ "${total_checks}" -eq 0 ] || [ "${conclusions}" != "SUCCESS" ]; then
  echo "FAILED: not every check concluded SUCCESS (got '${conclusions}'). Refusing to merge." >&2
  exit 1
fi

echo "== merging with ${MERGE_STYLE} =="
gh pr merge "${PR}" "--${MERGE_STYLE}"
echo "MERGED_OK #${PR}"
