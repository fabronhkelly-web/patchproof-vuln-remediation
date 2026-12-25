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

*) sed -n '6,15p' "$0"; exit 1 ;;
esac
}

pp_main "$@"
