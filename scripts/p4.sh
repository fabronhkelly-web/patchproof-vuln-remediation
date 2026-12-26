#!/usr/bin/env bash
# PatchProof Phase 4 step runner: evidence and reporting. Same conventions as p1.sh-p3.sh: every command
# is printed before it runs, account IDs and /32 addresses are hidden on screen, and each step is logged to
# ../.pp-logs/p4-<step>.log (earlier runs are kept). The reports read only the masked copies in docs/evidence/.
#
# Usage (repo root):  bash scripts/p4.sh <step>
#   github     save every PatchProof GitHub issue once (read-only REST API) and merge the 47 after-build-#6 units
#   inventory  docs/evidence/manifest.json (every file in ../.pp-logs/), the masked copies and their index
#   sla        docs/sla-report.md, docs/evidence/sla.json and the two charts (both SLA clocks)
#   poam       docs/poam.md, docs/poam.csv, docs/evidence/poam-items.json
#   oscal      oscal/ssp.json, assessment-plan.json, assessment-results.json, poam.json (generated)
#   validate   the 4 OSCAL documents: NIST JSON schemas (check-jsonschema) and oscal-cli (constraints)
#   reports    inventory, sla, poam, oscal, validate in order (all offline)
#   prices     us-east-1 on-demand prices, saved once (AWS Price List: public offer files and the free Query API)
#   dash-plan  plan the reporting stack (the patchproof-sla dashboard): Plan line, metric check, STOP
#   dash-apply apply the saved plan
#   publish    put the SLA metrics (PutMetricData, 1 request) at each run's real time
#   dash-check read every point back (GetMetricData) and compare it with sla.json
#   cost       Cost Explorer (at most 5 requests, $0.01 each), then docs/cost-report.md
#   ui         the dashboard URL and the GitHub links
#   down       destroy the reporting stack (the custom metrics cannot be deleted: they expire)
#   leftovers  the Phase 1-3 checks plus the dashboard and metrics; saved to ../.pp-logs/p4-teardown.txt
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
# shellcheck source=scripts/lib.sh
. scripts/lib.sh

STEP=${1:-}
LOGDIR=../.pp-logs
mkdir -p "$LOGDIR"
PHASE_LABEL="Phase 4"
LOG="$LOGDIR/p4-${STEP:-none}.log"
keep "$LOG"

GH=https://github.com/$REPO/blob/main

reporting_init() {
  local b; b=$(tf bootstrap output -raw state_bucket 2> /dev/null) || die "the bootstrap stack's state_bucket output is missing"
  c "terraform -chdir=terraform/reporting init -input=false -no-color -reconfigure -backend-config=bucket=$b | grep -E 'Successfully|Error|initialized'" \
    || die "reporting init failed"
}

tools() {  # the hash-pinned report tools (matplotlib, check-jsonschema) on top of the dev venv
  venv
  "$PY" -c 'import matplotlib, check_jsonschema' 2> /dev/null && return 0
  c "$PY -m pip install -q --require-hashes -r requirements-reports.txt" || die "could not install requirements-reports.txt"
}

run() {
case "$STEP" in

github)
  hdr "github: the after-build-#6 units from GitHub Issues (read-only)"; venv
  command -v gh > /dev/null || die "gh (GitHub CLI) is needed"
  c "$PY scripts/evidence.py github" || die "the units did not match p3-after-run-followup-units.json"
  ok "Saved $LOGDIR/p4-github-issues.json and $LOGDIR/p4-units-after.json"
  ;;

inventory)
  hdr "inventory: manifest of ../.pp-logs/, masked copies in docs/evidence/"; venv
  [ -f "$LOGDIR/p4-units-after.json" ] || die "run: bash scripts/p4.sh github"
  c "$PY scripts/evidence.py inventory" || die "inventory failed (or a masked copy still holds an account ID, an IP or an SSO id)"
  c "du -sh docs/evidence; git status --short docs/evidence | head -5"
  ok "docs/evidence/manifest.json and docs/evidence/README.md written"
  ;;

sla)
  hdr "sla: both clocks, MTTR, KEV timeline, findings per run"; tools
  c "$PY scripts/sla.py report" || die "sla report failed"
  ok "docs/sla-report.md, docs/evidence/sla.json, docs/sla-open-findings.png, docs/sla-mttr.png"
  ;;

poam)
  hdr "poam: every open item with a written reason"; venv
  c "$PY scripts/poam.py" || die "POA&M generation failed (an item with no reason stops it)"
  ok "docs/poam.md, docs/poam.csv, docs/evidence/poam-items.json"
  ;;

oscal)
  hdr "oscal: SSP extract, assessment plan, assessment results, POA&M (OSCAL 1.2.3)"; venv
  c "$PY scripts/oscal.py generate" || die "OSCAL generation failed"
  ok "oscal/*.json written (rerun: only metadata.last-modified changes)"
  ;;

validate)
  hdr "validate: NIST OSCAL 1.2.3 JSON schemas, then oscal-cli constraints"; tools
  c "$PY scripts/oscal.py validate" || die "JSON schema validation failed"
  command -v docker > /dev/null || die "docker is needed for oscal-cli (it runs in a pinned JRE container)"
  c "bash scripts/oscal-cli.sh" || die "oscal-cli validation failed"
  ok "All 4 OSCAL documents are valid (schema and constraints)"
  ;;

reports)
  for s in inventory sla poam oscal validate; do bash scripts/p4.sh "$s" || exit 1; done
  ;;

prices)
  hdr "prices: us-east-1 on-demand prices (AWS Price List, free)"; login; venv
  c "$PY scripts/cost.py prices" || die "a price was not found exactly once: see above"
  ok "Saved $LOGDIR/p4-prices.json"
  ;;

dash-plan)
  hdr "dash-plan: the patchproof-sla dashboard (terraform/reporting)"; login; venv
  [ -f "$LOGDIR/p4-prices.json" ] || bash scripts/p4.sh prices || exit 1
  reporting_init
  c "terraform -chdir=terraform/reporting validate -no-color" || die "validate failed"
  tfplan reporting tfplan "$LOGDIR/p4-reporting-plan.txt"
  c "terraform -chdir=terraform/reporting show -json tfplan > $LOGDIR/p4-reporting-plan.json && $PY scripts/sla.py plan-check $LOGDIR/p4-reporting-plan.json" \
    || die "the dashboard and the published metrics differ"
  echo; echo "Dashboards already in the account (the free tier covers 3 of up to 50 metrics each):"
  c "aws cloudwatch list-dashboards --query '{count: length(DashboardEntries), names: DashboardEntries[].DashboardName}' --output json | tee $LOGDIR/p4-dashboards.json"
  c "aws cloudwatch list-metrics --namespace PatchProof/SLA --query 'length(Metrics)' --output text | sed 's/^/PatchProof\/SLA metrics already there: /'"
  ok "Plan saved, NOT applied. Review the Plan line, then: bash scripts/p4.sh dash-apply"
  ;;

dash-apply)
  hdr "dash-apply: create the dashboard from the saved plan"; login
  [ -f terraform/reporting/tfplan ] || die "run dash-plan first"
  c "terraform -chdir=terraform/reporting apply -input=false -no-color tfplan 2>&1 | tee $LOGDIR/p4-reporting-apply.txt | grep -E 'Creation complete|Error|Apply complete'"
  rm -f terraform/reporting/tfplan
  grep -q 'Apply complete' "$LOGDIR/p4-reporting-apply.txt" || die "apply did not finish: see $LOGDIR/p4-reporting-apply.txt"
  c "terraform -chdir=terraform/reporting output -no-color"
  ok "Dashboard created. Next: bash scripts/p4.sh publish"
  ;;

publish)
  hdr "publish: the SLA series as CloudWatch custom metrics (PatchProof/SLA)"; login; venv
  c "$PY scripts/sla.py publish" || die "publish failed"
  ok "Published. Next: bash scripts/p4.sh dash-check"
  ;;

dash-check)
  hdr "dash-check: GetMetricData against sla.json"; login; venv
  [ -f "$LOGDIR/p4-publish.json" ] || die "run publish first"
  c "$PY scripts/sla.py check" || die "a point differs from sla.json, or the dashboard reads a metric that was never published"
  ok "Saved $LOGDIR/p4-dash-check.json"
  ;;

cost)
  hdr "cost: actual (Cost Explorer) against expected (run logs x prices)"; login; venv
  c "$PY scripts/cost.py inputs" || die "cost inputs failed"
  [ -f "$LOGDIR/p4-prices.json" ] || c "$PY scripts/cost.py prices" || die "prices failed"
  c "$PY scripts/cost.py actual" || die "Cost Explorer failed"
  c "$PY scripts/evidence.py inventory" || die "inventory failed"
  c "$PY scripts/cost.py report" || die "cost report failed"
  ok "docs/cost-report.md, docs/evidence/cost.json"
  ;;

ui)
  hdr "ui: the dashboard and the evidence on GitHub"; login
  echo "CloudWatch dashboard (sign in to the console first):"
  c "terraform -chdir=terraform/reporting output -raw dashboard_url; echo"
  echo
  echo "GitHub:"
  for f in docs/evidence/README.md docs/evidence/manifest.json docs/sla-report.md docs/poam.md docs/poam.csv \
           oscal/ssp.json oscal/assessment-plan.json oscal/assessment-results.json oscal/poam.json docs/cost-report.md README.md; do
    echo "  $GH/$f"
  done
  echo "  https://github.com/$REPO/actions/workflows/ci.yml   (the oscal job: oscal-cli validate)"
  ;;

down)
  hdr "down: destroy the reporting stack (the bootstrap stack stays)"; login; venv; reporting_init
  tfplan reporting tfdestroy "$LOGDIR/p4-destroy-plan.txt" -destroy
  echo "This destroys the patchproof-sla dashboard. The PatchProof/SLA custom metrics cannot be deleted:"
  echo "with no new data they bill nothing, leave the console list after 2 weeks and expire after 15 months."
  read -r -p "Type yes to destroy: " A; [ "$A" = yes ] || die "cancelled"
  c "terraform -chdir=terraform/reporting apply -input=false -no-color tfdestroy 2>&1 | tee $LOGDIR/p4-destroy.txt | grep -E 'Destruction complete|Error|Apply complete'"
  rm -f terraform/reporting/tfdestroy
  grep -q 'Apply complete' "$LOGDIR/p4-destroy.txt" || die "destroy did not finish: see $LOGDIR/p4-destroy.txt"
  ok "Reporting stack destroyed. Next: bash scripts/p4.sh leftovers"
  ;;

leftovers)
  hdr "leftovers: the Phase 1-3 checks, then Phase 4's (each list should be empty)"; login
  P3_PREFIX=p4 PP_PHASE_LABEL="Phase 4" bash scripts/p3.sh leftovers
  {
    echo; echo "PatchProof Phase 4 additions, $(date '+%F %T %Z')"
    q() { printf '\n%s\n' "--- $1"; shift; "$@" 2>&1 | strip; }
    q "CloudWatch dashboard patchproof-sla" aws cloudwatch list-dashboards --dashboard-name-prefix patchproof --query 'DashboardEntries[].DashboardName' --output text
    q "Reporting stack resources in state" terraform -chdir=terraform/reporting state list
    q "PatchProof/SLA metrics still listed (they cannot be deleted; they leave the list 2 weeks after the last data point)" \
      aws cloudwatch list-metrics --namespace PatchProof/SLA --query 'length(Metrics)' --output text
  } | tee -a "$LOGDIR/p4-teardown.txt"
  ok "Saved to $LOGDIR/p4-teardown.txt"
  ;;

*) sed -n '6,25p' "$0"; exit 1 ;;
esac
}

pp_main "$@"
