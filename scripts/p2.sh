#!/usr/bin/env bash
# shellcheck disable=SC2016 # whole file: backticks inside single quotes are JMESPath literals, not shell
# PatchProof Phase 2 step runner: risk-based prioritization. Same conventions as p1.sh: every
# command is printed before it runs, account IDs and /32 addresses are hidden on screen, and
# each step is logged to ../.pp-logs/p2-<step>.log (earlier runs are kept with a timestamp).
#
# Usage (repo root):  bash scripts/p2.sh <step>
#   rebuild            bootstrap plan (adds the read-only tickets role) + fleet plan: Plan lines only, applies nothing
#   rebuild-apply      apply both saved plans, CI pushes the image, then Phase 1's fleet-check and scan-wait
#   feeds              run the feeds Lambda: CISA KEV + FIRST EPSS, counts, versions, dates, ages
#   enrich             add KEV/EPSS to every finding, then check them against the stored copies
#   score              score every finding (rule in docs/scoring.md), write the units file; tests + report
#   units              remediation units by tier, the largest units, the kernel example
#   rank               severity-only top 15 vs risk top 15, and the proof case
#   workload           findings vs units by tier; the 14-day queue under severity-only vs the risk rule
#   kev                KEV-listed CVEs in the fleet: packages and instances
#   tickets            run the tickets workflow, wait, list the issues
#   tickets-close-test simulate one unit disappearing (its issue closes), then sync again (it reopens)
#   tickets-teardown   label every open PatchProof issue "lab-torn-down" and close it (before down)
#   ui                 console and GitHub links for the screenshots
#   down               destroy the fleet stack (asks first); the bootstrap stack stays
#   leftovers          list everything that could be left; saved to ../.pp-logs/p2-teardown.txt
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
# shellcheck source=scripts/lib.sh
. scripts/lib.sh

STEP=${1:-}
LOGDIR=../.pp-logs
mkdir -p "$LOGDIR"
# p3.sh reuses these steps with PP_LOG_PREFIX=p3 (or p3-after), so its logs are named p3-*
P=${PP_LOG_PREFIX:-p2}
PHASE_LABEL=${PP_PHASE_LABEL:-Phase 2}
LOG="$LOGDIR/$P-${STEP:-none}.log"
[ "$STEP" = down ] || keep "$LOG"
# Phase 1 steps, reused: their own logs are named $P-<step>.log and their headers say this phase
p1() { PP_LOG_PREFIX=$P PP_PHASE_LABEL="$PHASE_LABEL" bash scripts/p1.sh "$@"; }

fn_out() { tf fleet output -raw "$1" 2> /dev/null | strip; }

# Run the tickets workflow with the given -f inputs, wait for it, print its summary
run_tickets() {
  local t0 rid=""
  t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  c "gh workflow run tickets.yml --repo $REPO --ref main $*" || die "could not start the tickets workflow"
  for _ in $(seq 1 30); do
    rid=$(gh run list --repo "$REPO" --workflow tickets.yml --event workflow_dispatch --limit 1 --json databaseId,createdAt \
      -q ".[] | select(.createdAt >= \"$t0\") | .databaseId")
    [ -n "$rid" ] && break; sleep 3
  done
  [ -n "$rid" ] || die "the tickets workflow run did not start"
  c "gh run watch $rid --repo $REPO --exit-status --interval 10 > /dev/null; R=\$?; gh run view $rid --repo $REPO --log | grep -E 'Sync GitHub Issues' | cut -f3- | sed -E 's/^[0-9TZ:.-]+ //' | grep -vE '^##\\[|^\\s*$' | tail -n 90; exit \$R" \
    || die "tickets workflow failed: gh run view $rid --repo $REPO --log-failed"
  echo "Run: https://github.com/$REPO/actions/runs/$rid"
}

issues() { c "gh issue list --repo $REPO --label patchproof --state ${1:-all} --limit 100"; }

run() {
case "$STEP" in

rebuild)
  hdr "rebuild: bootstrap plan + fleet plan (nothing is applied)"; login; venv
  p1 bootstrap || die "bootstrap plan failed"
  p1 plan || die "fleet plan failed"
  echo; echo "Phase 2 resources in the fleet plan:"
  c "grep -E '^  # .* will be created' $LOGDIR/$P-fleet-plan.txt | grep -E 'intel|kev|feeds' | sed -E 's/^  # //; s/ will be created//'"
  echo; echo "Plan lines to approve:"
  c "grep -E '^Plan:|^No changes' $LOGDIR/$P-bootstrap-plan.txt $LOGDIR/$P-fleet-plan.txt"
  ok "Both plans saved, NOT applied. Review the two Plan lines, then: bash scripts/p2.sh rebuild-apply"
  ;;

rebuild-apply)
  hdr "rebuild-apply: bootstrap, fleet, image, fleet-check, scan-wait"; login; venv
  if [ -f terraform/bootstrap/tfplan ]; then p1 bootstrap-apply || die "bootstrap apply failed"; else echo "No saved bootstrap plan: bootstrap left as it is"; fi
  p1 apply || die "fleet apply failed"
  p1 fleet-check || die "fleet-check failed"
  p1 scan-wait || die "scan-wait failed"
  ok "Fleet rebuilt and scanned. Next: bash scripts/p2.sh feeds"
  ;;

feeds)
  hdr "feeds: CISA KEV + FIRST EPSS"; login; venv
  FN=$(fn_out feeds_function); [ -n "$FN" ] || die "no feeds function in the fleet state: run rebuild-apply"
  invoke_wait "$FN" '{"kev": true, "epss": true}' feeds 300 "$LOGDIR/$P-feeds-result.json"
  "$PY" -c 'import json,sys; r=json.load(open(sys.argv[1])); bad=[k for k in ("kev","epss") if r[k]["status"] not in ("updated","unchanged","fetched","cached")]; sys.exit(f"feed problem: {bad}" if bad else 0)' "$LOGDIR/$P-feeds-result.json" \
    || die "a feed is stale or missing (see the result above): the last good copy is kept"
  c "$PY scripts/report.py feeds --json-out $LOGDIR/$P-feeds.json" || die "feeds check failed"
  B=$(fn_out intel_bucket)
  c "aws s3api list-object-versions --bucket $B --prefix kev/ --query 'Versions[].{key:Key,latest:IsLatest,modified:LastModified,bytes:Size}' --output table"
  c "aws events describe-rule --name patchproof-threat-feeds-daily --query '{schedule:ScheduleExpression,state:State}' --output table"
  ok "KEV and EPSS stored. Next: bash scripts/p2.sh enrich"
  ;;

enrich)
  hdr "enrich: KEV + EPSS on every finding"; login; venv
  FN=$(fn_out ingest_function)
  invoke_wait "$FN" '{"enrich": true}' enrich 900 "$LOGDIR/$P-enrich-result.json"
  c "$PY scripts/report.py enrich-check --json-out $LOGDIR/$P-enrich.json" || die "enrichment does not match the stored KEV/EPSS copies"
  ok "Every finding enriched. Next: bash scripts/p2.sh score"
  ;;

score)
  hdr "score: risk score, tier, due date and reason for every finding"; login; venv
  c "$PY -m pytest tests/test_scoring.py -v --no-header -p no:cacheprovider 2>&1 | tail -n 70" || die "scoring tests fail: nothing scored"
  FN=$(fn_out ingest_function)
  invoke_wait "$FN" '{"score": true}' score 900 "$LOGDIR/$P-score-result.json"
  c "$PY scripts/report.py score --json-out $LOGDIR/$P-score.json" || die "some open findings are unscored or on an old rule"
  ok "Every open finding scored; units file written. Next: bash scripts/p2.sh units"
  ;;

units)
  hdr "units: findings grouped into the action that fixes them"; login; venv
  c "$PY scripts/report.py units --json-out $LOGDIR/$P-units.json" || die "no units file"
  c "aws s3api head-object --bucket $(fn_out intel_bucket) --key units/latest.json --query '{bytes:ContentLength,modified:LastModified,version:VersionId}' --output table"
  ;;

rank)
  hdr "rank: severity only vs the risk rule"; login; venv
  c "$PY scripts/report.py rank --json-out $LOGDIR/$P-rank.json"
  ;;

workload)
  hdr "workload: findings vs units, and the 14-day queue"; login; venv
  c "$PY scripts/report.py workload --json-out $LOGDIR/$P-workload.json"
  ;;

kev)
  hdr "kev: KEV-listed CVEs in the fleet"; login; venv
  c "$PY scripts/report.py kev --json-out $LOGDIR/$P-kev.json"
  ;;

tickets)
  hdr "tickets: remediation units -> GitHub Issues (read-only AWS role, GITHUB_TOKEN)"; login
  c "gh secret list --repo $REPO | grep -E 'AWS_TICKETS_ROLE_ARN'" || die "AWS_TICKETS_ROLE_ARN is not set: run rebuild-apply"
  # The workflow writes at most 60 issues a run; run it again while the summary says it was capped
  for pass in 1 2 3 4 5; do
    echo "--- tickets pass $pass"
    run_tickets -f mode=sync | tee "$LOGDIR/$P-tickets-pass$pass.txt"
    [ "${PIPESTATUS[0]}" = 0 ] || die "tickets pass $pass failed: stopping (see the run link above)"  # die in a pipe only ends the subshell
    grep -q 'Capped:' "$LOGDIR/$P-tickets-pass$pass.txt" || break
  done
  echo "--- idempotence check: one more run should make no writes"
  run_tickets -f mode=sync | tee "$LOGDIR/$P-tickets-rerun.txt"
  [ "${PIPESTATUS[0]}" = 0 ] || die "the idempotence rerun failed"
  grep -q 'Writes: none' "$LOGDIR/$P-tickets-rerun.txt" || die "the rerun made writes: not idempotent"
  issues all
  N=$(gh issue list --repo "$REPO" --label patchproof --state open --limit 500 --json number -q 'length')
  ok "$N open PatchProof issues (unit issues + 1 tracking issue); the rerun made no writes"
  ;;

tickets-close-test)
  hdr "tickets-close-test: a unit disappears, its issue closes; it comes back, the issue reopens"; login
  # the lowest-ranked open issue: the test does not touch the most urgent work
  NUM=$(gh issue list --repo "$REPO" --label patchproof --state open --limit 500 --json number,body \
    -q '[.[] | select(.body | test("patchproof-unit: U-"))] | max_by(.number) | .number')  # a unit issue, not the tracking one
  [ -n "$NUM" ] || die "no open PatchProof issue: run tickets first"
  UNIT=$(gh issue view "$NUM" --repo "$REPO" --json body -q .body | grep -oE 'patchproof-unit: U-[0-9a-f]{10}' | cut -d' ' -f2)
  [ -n "$UNIT" ] || die "issue #$NUM has no unit key"
  echo "Test unit: $UNIT (issue #$NUM)"
  run_tickets -f mode=sync -f "drop_unit=$UNIT"
  c "gh issue view $NUM --repo $REPO --json state,stateReason,comments -q '\"state: \" + .state + \" (\" + (.stateReason // \"\") + \")\", \"last comment: \" + .comments[-1].body'"
  [ "$(gh issue view "$NUM" --repo "$REPO" --json state -q .state)" = CLOSED ] || die "issue #$NUM did not close"
  echo; echo "Sync again without the simulation: the unit is still in the findings, so the issue reopens"
  run_tickets -f mode=sync
  c "gh issue view $NUM --repo $REPO --json state,comments -q '\"state: \" + .state, \"last comment: \" + .comments[-1].body'"
  [ "$(gh issue view "$NUM" --repo "$REPO" --json state -q .state)" = OPEN ] || die "issue #$NUM did not reopen"
  ok "Issue #$NUM closed when its unit disappeared, and reopened when it came back"
  ;;

tickets-teardown)
  hdr "tickets-teardown: mark every open PatchProof issue lab-torn-down (kept as evidence)"; login
  run_tickets -f mode=teardown
  issues all
  ;;

ui)
  hdr "links for the screenshots (hide account IDs and IPs before sharing)"
  R=us-east-1
  cat <<EOF
09-kev-epss-feeds      terminal: bash scripts/p2.sh feeds (log: $LOGDIR/$P-feeds.log)
                       https://$R.console.aws.amazon.com/dynamodbv2/home?region=$R#item-explorer?table=patchproof-kev
10-scoring-rule        https://github.com/$REPO/blob/main/docs/scoring.md
11-scoring-tests       terminal: bash scripts/p2.sh score (the pytest part; log: $LOGDIR/$P-score.log)
12-enriched-findings   https://$R.console.aws.amazon.com/dynamodbv2/home?region=$R#item-explorer?table=patchproof-findings
                       (open one KEV item: kev, epss_percentile, risk_score, risk_tier, due_date, risk_reason)
13-severity-vs-risk    terminal: bash scripts/p2.sh rank (log: $LOGDIR/$P-rank.log)
14-remediation-units   terminal: bash scripts/p2.sh units and workload (logs: $LOGDIR/$P-units.log, p2-workload.log)
15-github-issues       https://github.com/$REPO/issues?q=label%3Apatchproof
16-issue-detail        the top P1 issue from the list above
17-teardown            terminal: bash scripts/p2.sh leftovers (saved: $LOGDIR/$P-teardown.txt)
Also useful:           https://github.com/$REPO/actions/workflows/tickets.yml
                       https://$R.console.aws.amazon.com/lambda/home?region=$R#/functions/patchproof-threat-feeds?tab=monitoring
EOF
  ;;

down)
  p1 down
  ;;

leftovers)
  hdr "leftovers"; login
  p1 leftovers
  c "aws iam get-role --role-name patchproof-github-tickets --query 'Role.{role:RoleName,created:CreateDate}' --output table"
  echo "Kept on purpose: patchproof-github-tickets (bootstrap; it can read nothing once the intel bucket is gone)"
  ;;

*) sed -n '3,24p' "$0"; exit 1 ;;
esac
}

pp_main "$@"
