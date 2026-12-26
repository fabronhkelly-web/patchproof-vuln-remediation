#!/usr/bin/env bash
# shellcheck disable=SC2016 # whole file: backticks inside single quotes are JMESPath literals, not shell
# PatchProof Phase 3 step runner: remediation with guardrails. Same conventions as p1.sh and
# p2.sh: every command is printed before it runs, account IDs and /32 addresses are hidden on
# screen, and each step is logged to ../.pp-logs/p3-<step>.log (earlier runs are kept).
#
# Usage (repo root):  bash scripts/p3.sh <step>
#   rebuild           bootstrap plan (CI may push the Jenkins image) + fleet plan: Plan lines only, applies nothing
#   rebuild-apply     apply both saved plans, CI pushes both images, fleet-check, scan-wait, then
#                     Phase 2's feeds, enrich, score and units, so the units are fresh
#   rebuild-continue  rebuild-apply's steps after the images (jenkins-up .. units), applies nothing
#   baseline          the "before": open findings per instance and tier, KEV, units, open issues
#   jenkins-up        wait for Jenkins healthy on pp-tools-jenkins; print the port-forward command
#   jenkins-tunnel    SSM port forward localhost:8080 -> Jenkins (keep it open in its own terminal)
#   jenkins-password  put the Jenkins admin password on the clipboard (never printed)
#   ansible-bundle    lint the playbooks, zip them, upload to the artifacts bucket
#   run-bad           start the pipeline with INJECT_BAD_CHANGE=true; stops at the approval gate
#   rollback-proof    wait for that run; show the halt, the rollback, the canary healthy, prod unchanged
#   run               start the real run; stops at the approval gate
#   run-followup '<scope>'  a follow-up run on a narrower scope, e.g. 'P1 prod'; stops at the gate
#   after [run-followup]  wait for the run, rescan; Phase 2 enrich/score/units/rank; before/after; MTTR
#   tickets           sync GitHub Issues: the fixed units' issues close by themselves
#   image             the rebuilt app image: Grype and Inspector before/after; retire the old image
#   patch-jenkins     patch the tools group (Jenkins itself) outside its own pipeline; before/after
#   status            the newest pipeline run: result and stages
#   ui                links for screenshots 18-31
#   down              copy the evidence, delete pre-patch AMIs and the password parameter, destroy the fleet
#   leftovers         everything Phase 3 could leave; saved to ../.pp-logs/p3-teardown.txt
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
# shellcheck source=scripts/lib.sh
. scripts/lib.sh

STEP=${1:-}
LOGDIR=../.pp-logs
mkdir -p "$LOGDIR"
PHASE_LABEL=${PP_PHASE_LABEL:-Phase 3}
# p4.sh reuses `leftovers` with P3_PREFIX=p4, so that run's log is p4-*
LOG="$LOGDIR/${P3_PREFIX:-p3}-${STEP:-none}.log"
[ "$STEP" = down ] || [ "$STEP" = jenkins-tunnel ] || keep "$LOG"
p1() { PP_LOG_PREFIX=p3 PP_PHASE_LABEL="Phase 3" bash scripts/p1.sh "$@"; }
p2() { PP_LOG_PREFIX=${P2_PREFIX:-p3} PP_PHASE_LABEL="$PHASE_LABEL" bash scripts/p2.sh "$@"; }

out() { tf fleet output -raw "$1" 2> /dev/null | strip; }
# The id is read from Terraform state once per step and kept: Terraform needs a valid SSO token,
# and when it expired mid-wait, every later check sent SSM an empty instance list (build #5)
jid() {
  [ -n "${JID:-}" ] || JID=$(out jenkins_instance_id)
  [ -n "$JID" ] || { echo "no Jenkins instance id from terraform output (SSO token expired? aws sso login --sso-session portfolio)" >&2; return 1; }
  echo "$JID"
}
JOB=patchproof-remediation

# Run a shell command on an instance through SSM Run Command (owner credentials) and print its output.
#   on_host <instance> <comment> <command...>
on_host() {
  local iid=$1 comment=$2 cid st=""; shift 2
  local params; params=$("$PY" -c 'import json,sys; print(json.dumps({"commands": sys.argv[1:]}))' "$@")
  cid=$(aws ssm send-command --instance-ids "$iid" --document-name AWS-RunShellScript --comment "$comment" \
    --parameters "$params" --query Command.CommandId --output text | strip) || return 1
  for _ in $(seq 1 60); do
    sleep 3
    st=$(aws ssm get-command-invocation --command-id "$cid" --instance-id "$iid" --query Status --output text 2> /dev/null | strip)
    [[ "$st" =~ ^(Success|Failed|TimedOut|Cancelled)$ ]] && break
  done
  # --output text adds a newline after the output's own one: drop trailing blank lines, or
  # every `| tail -1` caller reads "" (Jenkins was up but jenkins-up showed /login n/a)
  aws ssm get-command-invocation --command-id "$cid" --instance-id "$iid" --query StandardOutputContent --output text \
    | strip | awk 'NF { for (; n > 0; n--) print ""; print; next } { n++ }'
  [ "$st" = Success ]
}
# Jenkins REST, called on the Jenkins host itself (the admin password never leaves it). The
# filtering (grep, tail) also runs there: Run Command returns only the first 24,000 characters.
#   jsh '<shell command using $JAPI>'
JAPI=/opt/jenkins/bin/jenkins-api.sh
jsh() { local id; id=$(jid) || return 1; on_host "$id" "PatchProof jenkins-api" "JAPI=$JAPI; $1"; }
done_build() { jsh "\$JAPI build $1" | grep -q '"inProgress":false'; }
show_stages() {
  jsh "\$JAPI build $1"
  echo
  jsh "\$JAPI stages $1" | "$PY" -c '
import json, sys
for s in json.load(sys.stdin).get("stages", []):
    print("  %-20s %-12s %6d s" % (s["name"], s["status"], s.get("durationMillis", 0) // 1000))'
}

# Start the pipeline; wait until it is waiting at the approval gate (or has ended)
start_run() {
  local bad=$1 label=$2 scope=${3:-P1,P2 canary,prod} q n="" i
  c "aws ssm describe-instance-information --filters Key=InstanceIds,Values=$(jid) --query 'InstanceInformationList[0].[InstanceId,PingStatus]' --output text" \
    || die "the Jenkins host is not registered with SSM"
  echo "Starting $JOB: SCOPE='$scope' BAKE_MINUTES=5 INJECT_BAD_CHANGE=$bad"
  q=$(jsh "\$JAPI trigger 'SCOPE=$scope' BAKE_MINUTES=5 INJECT_BAD_CHANGE=$bad" | tail -1)
  [ -n "$q" ] || die "Jenkins did not queue the build (is it up? bash scripts/p3.sh jenkins-up)"
  echo "Queued: ${q#http://127.0.0.1:8080}"
  for _ in $(seq 1 40); do
    n=$(jsh "\$JAPI queue $q" | "$PY" -c 'import json,sys; d=json.load(sys.stdin); e=d.get("executable") or {}; print(e.get("number",""))' 2> /dev/null)
    [ -n "$n" ] && break; sleep 5
  done
  [ -n "$n" ] || die "the build did not leave the queue"
  echo "$n" > "$LOGDIR/p3-$label.build"
  echo "Build #$n started ($(date '+%F %T')). Waiting for the approval gate..."
  for i in $(seq 1 180); do
    [ "$(jsh "\$JAPI console $n | grep -c 'Approve this change?' || true" | tail -1)" != 0 ] && break
    done_build "$n" && break
    [ $((i % 6)) = 0 ] && echo "  $(date +%T) build #$n still before the gate"
    sleep 10
  done
  echo; echo "----- build #$n console (the plan as shown at the gate) -----"
  jsh "\$JAPI console $n | sed -n '/Approve this change?/,/Approve or Abort/p' | head -70"
  if done_build "$n"; then
    jsh "\$JAPI console $n | tail -40"
    die "build #$n ended before the approval gate"
  fi
  ok "STOP: build #$n waits at the approval gate. Approve it in Jenkins (signed in as admin):
   http://localhost:8080/job/$JOB/$n/input/   (the tunnel must be open: bash scripts/p3.sh jenkins-tunnel)"
}

# Wait until a build ends; print its stages
wait_build() {
  local n=$1 max=${2:-480} i b fails=0
  JID=$(jid) || die "cannot find the Jenkins instance"
  for i in $(seq 1 "$max"); do
    b=$(jsh "\$JAPI build $n")
    if [ -z "$b" ]; then
      fails=$((fails + 1))
      [ "$fails" -lt 10 ] || die "10 checks in a row got no answer from Jenkins (SSO token expired? aws sso login --sso-session portfolio, then rerun this step)"
    else fails=0; fi
    grep -q '"inProgress":false' <<< "$b" && break
    [ $((i % 6)) = 0 ] && echo "  $(date +%T) build #$n running: $(jsh "\$JAPI console $n | grep -v '^\s*$' | tail -1 | cut -c1-150")"
    sleep 30
  done
  show_stages "$n"
  done_build "$n" || die "build #$n is still running after $max checks: rerun this step to keep waiting"
}

run() {
case "$STEP" in

rebuild)
  hdr "rebuild: bootstrap plan + fleet plan (nothing is applied)"; login; venv
  p1 bootstrap || die "bootstrap plan failed"
  p1 plan || die "fleet plan failed"
  echo; echo "Phase 3 resources in the fleet plan:"
  c "grep -E '^  # .* will be created' $LOGDIR/p3-fleet-plan.txt | grep -E 'patch|artifacts|jenkins|instance_phase3|pp-tools' | sed -E 's/^  # //; s/ will be created//'"
  echo; echo "Bootstrap changes:"
  c "grep -E '^  # .* will be (updated|created|destroyed)' $LOGDIR/p3-bootstrap-plan.txt | sed -E 's/^  # //' || echo none"
  echo; echo "Plan lines to approve:"
  c "grep -E '^Plan:|^No changes' $LOGDIR/p3-bootstrap-plan.txt $LOGDIR/p3-fleet-plan.txt"
  echo "Jenkins adds about \$0.028/h: t3.small \$0.0208 + public IPv4 \$0.005 + 20 GiB gp3 \$0.0022"
  ok "Both plans saved, NOT applied. Review the two Plan lines, then: bash scripts/p3.sh rebuild-apply"
  ;;

rebuild-apply)
  hdr "rebuild-apply: bootstrap, fleet, images, fleet-check, scan-wait, feeds, enrich, score, units"; login; venv
  if [ -f terraform/bootstrap/tfplan ]; then p1 bootstrap-apply || die "bootstrap apply failed"; else echo "No saved bootstrap plan: bootstrap left as it is"; fi
  p1 apply || die "fleet apply failed"
  # The Jenkins image: CI builds, tests, scans and pushes it; the host pulls the newest one
  T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  c "gh workflow run jenkins-image.yml --repo $REPO --ref main" || die "could not start the jenkins-image workflow"
  RID=""
  for _ in $(seq 1 30); do
    RID=$(gh run list --repo "$REPO" --workflow jenkins-image.yml --event workflow_dispatch --limit 1 --json databaseId,createdAt -q ".[] | select(.createdAt >= \"$T0\") | .databaseId")
    [ -n "$RID" ] && break; sleep 3
  done
  [ -n "$RID" ] || die "the jenkins-image workflow run did not start"
  c "gh run watch $RID --repo $REPO --exit-status --interval 20 > /dev/null; R=\$?; gh run view $RID --repo $REPO | head -16; exit \$R" || die "jenkins-image workflow failed"
  c "aws ecr describe-images --repository-name patchproof-jenkins --query 'sort_by(imageDetails,&imagePushedAt)[-1].{tag:imageTags[0],digest:imageDigest,pushed:imagePushedAt}' --output table"
  bash scripts/p3.sh rebuild-continue || exit 1
  ;;
rebuild-continue)
  hdr "rebuild-continue: jenkins-up, fleet-check, scan-wait, feeds, enrich, score, units (no Terraform)"; login; venv
  bash scripts/p3.sh jenkins-up || die "Jenkins did not come up"
  p1 fleet-check || die "fleet-check failed"
  p1 scan-wait || die "scan-wait failed"
  p2 feeds || die "feeds failed"
  p2 enrich || die "enrich failed"
  p2 score || die "score failed"
  p2 units || die "units failed"
  ok "Fleet rebuilt (with Jenkins), scanned, enriched and scored. Next: bash scripts/p3.sh baseline"
  ;;

baseline)
  hdr "baseline: the before numbers"; login; venv
  c "$PY scripts/report3.py status --json-out $LOGDIR/p3-baseline.json --units-out $LOGDIR/p3-units-before.json" || die "status failed"
  c "$PY scripts/report.py kev --json-out $LOGDIR/p3-kev-before.json | tail -25"
  c "aws inspector2 list-finding-aggregations --aggregation-type AWS_EC2_INSTANCE --query 'responses[].ec2InstanceAggregation.{instance:instanceId,all:severityCounts.all,critical:severityCounts.critical,high:severityCounts.high}' --output table"
  c "aws inspector2 list-finding-aggregations --aggregation-type AWS_ECR_CONTAINER --query 'responses[].awsEcrContainerAggregation.{repo:repository,tag:imageTags[0],all:severityCounts.all,critical:severityCounts.critical}' --output table"
  c "gh issue list --repo $REPO --label patchproof --state open --limit 100 --json number -q length | sed 's/^/open PatchProof issues: /'"
  c "date -u +%Y-%m-%dT%H:%M:%SZ > $LOGDIR/p3-baseline.at && cat $LOGDIR/p3-baseline.at"
  ok "Before evidence: $LOGDIR/p3-baseline.json and p3-units-before.json"
  ;;

jenkins-up)
  hdr "jenkins-up: Jenkins healthy on pp-tools-jenkins"; login; venv
  J=$(jid); [ -n "$J" ] || die "no Jenkins instance in the fleet state"
  c "aws ec2 describe-instances --instance-ids $J --query 'Reservations[0].Instances[0].{name:Tags[?Key==\`Name\`]|[0].Value,type:InstanceType,patchGroup:Tags[?Key==\`PatchGroup\`]|[0].Value,state:State.Name,imdsv2:MetadataOptions.HttpTokens,hopLimit:MetadataOptions.HttpPutResponseHopLimit,profile:IamInstanceProfile.Arn}' --output table"
  echo "Waiting for SSM Online, then for Jenkins to answer /login on 127.0.0.1:8080 (up to 20 min)..."
  for i in $(seq 1 80); do
    PING=$(aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$J" --query 'InstanceInformationList[0].PingStatus' --output text 2> /dev/null | strip)
    if [ "$PING" = Online ]; then
      CODE=$(on_host "$J" "PatchProof jenkins-up" "/opt/jenkins/bin/jenkins-api.sh ready 2> /dev/null || echo 000" | tail -1)
      [ "$CODE" = 200 ] && break
    fi
    printf '%s  +%4ds  SSM %s, Jenkins /login %s\n' "$(date +%T)" "$((i * 15))" "${PING:-none}" "${CODE:-n/a}"
    sleep 15
  done
  [ "${CODE:-}" = 200 ] || { on_host "$J" "PatchProof jenkins logs" "systemctl status pp-jenkins --no-pager | tail -15; journalctl -u pp-jenkins --no-pager | tail -30"; die "Jenkins is not answering"; }
  on_host "$J" "PatchProof jenkins facts" \
    "echo \"image: \$(cat /var/lib/patchproof-jenkins-digest)\"" \
    "docker inspect jenkins --format 'container: {{.Config.Image}} user={{.Config.User}} network={{.HostConfig.NetworkMode}} capDrop={{.HostConfig.CapDrop}}'" \
    "echo \"listening: \$(ss -ltnH 'sport = :8080' | awk '{print \$4}')\"" \
    "echo \"plugins: \$(docker exec jenkins sh -c 'ls /var/jenkins_home/plugins/*.jpi | wc -l')\"" \
    "echo \"stored AWS keys in Jenkins home: \$(docker exec jenkins sh -c 'grep -rlE \"AKIA[0-9A-Z]{16}\" /var/jenkins_home 2>/dev/null | wc -l')\"" \
    "echo \"jenkins version: \$(curl -fsS -I http://127.0.0.1:8080/login | tr -d '\\r' | sed -n 's/^X-Jenkins: //p')\""
  c "aws ec2 describe-security-groups --group-ids $(out security_group_id) --query 'SecurityGroups[0].{group:GroupName,inboundRules:length(IpPermissions)}' --output table"
  command -v session-manager-plugin > /dev/null 2>&1 && c "session-manager-plugin --version" \
    || echo "Session Manager plugin NOT found: install https://s3.amazonaws.com/session-manager-downloads/plugin/latest/windows/SessionManagerPluginSetup.exe"
  echo
  echo "Port forward (no inbound rule; SSM carries it). In a SECOND terminal:"
  echo "  bash scripts/p3.sh jenkins-tunnel"
  echo "which runs:"
  echo "  aws ssm start-session --target $J --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"8080\"],\"localPortNumber\":[\"8080\"]}'"
  ok "Jenkins is up on 127.0.0.1:8080 of pp-tools-jenkins. Then open http://localhost:8080 (user admin; password: bash scripts/p3.sh jenkins-password)"
  ;;

jenkins-tunnel)
  hdr "jenkins-tunnel: localhost:8080 -> pp-tools-jenkins 127.0.0.1:8080 (Ctrl+C to close)"; login
  J=$(jid); [ -n "$J" ] || die "no Jenkins instance in the fleet state"
  c "aws ssm start-session --target $J --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"8080\"],\"localPortNumber\":[\"8080\"]}'"
  ;;

jenkins-password)
  hdr "jenkins-password: to the clipboard, never to the screen or a log"; login
  P=$(out jenkins_password_parameter); [ -n "$P" ] || die "no password parameter name in the fleet state"
  c "aws ssm describe-parameters --parameter-filters Key=Name,Values=$P --query 'Parameters[0].{name:Name,type:Type,modified:LastModifiedDate,version:Version}' --output table"
  aws ssm get-parameter --name "$P" --with-decryption --query Parameter.Value --output text | tr -d '\r\n' | clip.exe \
    || die "could not copy the password"
  echo "The admin password is on the clipboard (user: admin). It was not printed. Paste it only into the Jenkins sign-in page."
  ;;

ansible-bundle)
  hdr "ansible-bundle: lint, zip, upload"; login; venv
  c "docker run --rm -v \"\$(pwd -W 2> /dev/null || pwd):/repo\" -w /repo/ansible python:3.13-slim sh -c 'pip install -q --root-user-action=ignore -r ../requirements-ansible.txt > /dev/null 2>&1 && yamllint -s . && echo yamllint: ok && ansible-lint -q playbooks && echo ansible-lint: ok, production profile'" \
    || die "lint failed: nothing uploaded"
  B=$(out artifacts_bucket); [ -n "$B" ] || die "no artifacts bucket in the fleet state"
  c "$PY scripts/ansible_bundle.py --upload $B" || die "upload failed"
  c "aws s3api list-objects-v2 --bucket $B --prefix ansible/ --query 'Contents[].{key:Key,bytes:Size,modified:LastModified}' --output table"
  ;;

run-bad)
  hdr "run-bad: the drill (INJECT_BAD_CHANGE=true on the first canary)"; login; venv
  start_run true run-bad
  ;;

rollback-proof)
  hdr "rollback-proof: halt, rollback, canary healthy, prod unchanged"; login; venv
  [ -f "$LOGDIR/p3-run-bad.build" ] || die "run run-bad first"
  N=$(cat "$LOGDIR/p3-run-bad.build")
  echo "Waiting for build #$N to finish (it should FAIL: halted and rolled back)..."
  wait_build "$N" 240
  jsh "\$JAPI build $N" | grep -q '"result":"FAILURE"' || echo "NOTE: build #$N did not end FAILURE"
  c "$PY scripts/report3.py run --run build-$N --json-out $LOGDIR/p3-rollback-proof.json" || die "no evidence for build-$N"
  CANARY=$("$PY" -c 'import json,sys; print((json.load(open(sys.argv[1])).get("halt") or {}).get("instance", ""))' "$LOGDIR/p3-rollback-proof.json")
  [ -n "$CANARY" ] || die "build #$N has no halt evidence: the drill did not reach the canary (see its console above)"
  c "aws ec2 describe-replace-root-volume-tasks --filters Name=instance-id,Values=$CANARY --query 'ReplaceRootVolumeTasks[].{task:ReplaceRootVolumeTaskId,state:TaskState,started:StartTime,completed:CompleteTime,deleteOld:DeleteReplacedRootVolume,image:ImageId}' --output table"
  c "aws ec2 describe-images --owners self --filters Name=tag:Purpose,Values=prepatch --query 'Images[].{ami:ImageId,instance:Tags[?Key==\`Instance\`]|[0].Value,run:Tags[?Key==\`Run\`]|[0].Value,created:CreationDate}' --output table"
  echo "Canary health now (through SSM):"
  on_host "$CANARY" "PatchProof rollback-proof health" "curl -fsS -m 5 http://127.0.0.1:8080/health; echo" "ls /etc/systemd/system/pp-web.service.d 2>/dev/null || echo 'no drop-ins (bad release gone)'"
  c "aws ec2 describe-instance-status --instance-ids $CANARY --include-all-instances --query 'InstanceStatuses[0].{instance:InstanceStatus.Status,system:SystemStatus.Status}' --output table"
  echo "Build #$N console, the halt and rollback part:"
  jsh "\$JAPI console $N | grep -E 'HALT|Rollback|rollback|task |UNCHANGED|CHANGED|Halted|health' | tail -30"
  ok "Drill evidence saved: $LOGDIR/p3-rollback-proof.json"
  ;;

run)
  hdr "run: the real remediation run"; login; venv
  start_run false run
  ;;

run-followup)
  SCOPE=${2:-}
  [[ "$SCOPE" =~ ^P[1-4](,P[1-4])*\ [a-z]+(,[a-z]+)*$ ]] || die "usage: bash scripts/p3.sh run-followup 'P1 prod'"
  hdr "run-followup: a follow-up run, scope $SCOPE"; login; venv
  start_run false run-followup "$SCOPE"
  ;;

after)
  hdr "after: wait for the run, rescan, re-score, before/after"; login; venv
  # after = the run; after run-followup = the follow-up run (its files get a -run-followup suffix)
  L=${2:-run}; SFX=""; [ "$L" = run ] || SFX="-$L"
  [[ "$L" =~ ^run(-followup)?$ ]] || die "usage: bash scripts/p3.sh after [run-followup]"
  [ -f "$LOGDIR/p3-$L.build" ] || die "run $L first"
  N=$(cat "$LOGDIR/p3-$L.build")
  wait_build "$N" 800
  jsh "\$JAPI build $N" | grep -q '"result":"SUCCESS"' || echo "NOTE: build #$N did not end SUCCESS: the comparison still runs on what was patched"
  # If the pipeline's Rescan stage timed out before Inspector rescanned every patched instance
  # (build #5: 2 of 5 took about 3 h), finish that stage here with the owner's credentials
  ART=$(out artifacts_bucket)
  [ -n "$ART" ] || die "no artifacts bucket from terraform output"
  if ! aws s3api head-object --bucket "$ART" --key "runs/build-$N/rescan.json" > /dev/null 2>&1; then
    echo "runs/build-$N/rescan.json is missing: running the Rescan stage here (owner credentials)"
    RD="$LOGDIR/p3-rescan-build-$N"; mkdir -p "$RD"
    c "aws s3 cp s3://$ART/runs/build-$N/state.json $RD/state.json --only-show-errors" || die "no state.json for build-$N"
    PP_EVIDENCE_DIR=$RD PP_ARTIFACTS_BUCKET=$ART PP_INTEL_BUCKET=$(out intel_bucket) PP_FINDINGS_TABLE=$(out findings_table) \
      c "$PY -u scripts/remediate.py rescan --timeout 60 --settle 5" || die "rescan for build-$N failed"
  fi
  c "$PY scripts/report3.py run --run build-$N --json-out $LOGDIR/p3-$L.json" || die "no evidence for build-$N"
  # Rescan: Inspector has rescanned every instance after the run (the pipeline's Rescan stage waited too)
  c "aws inspector2 list-coverage --filter-criteria '{\"resourceType\":[{\"comparison\":\"EQUALS\",\"value\":\"AWS_EC2_INSTANCE\"}]}' --query 'coveredResources[].{instance:resourceId,status:scanStatus.statusCode,lastScanned:lastScannedAt}' --output table"
  P2_PREFIX=p3-after$SFX p2 enrich || die "enrich failed"
  P2_PREFIX=p3-after$SFX p2 score || die "score failed"
  P2_PREFIX=p3-after$SFX p2 units || die "units failed"
  P2_PREFIX=p3-after$SFX p2 rank || die "rank failed"
  APPROVED=$("$PY" -c 'import json,sys; print((json.load(open(sys.argv[1])).get("approval") or {}).get("approved_at",""))' "$LOGDIR/p3-$L.json")
  c "$PY scripts/report3.py status --json-out $LOGDIR/p3-after$SFX.json" || die "status failed"
  c "$PY scripts/report3.py compare --before $LOGDIR/p3-baseline.json --after $LOGDIR/p3-after$SFX.json --units-before $LOGDIR/p3-units-before.json --approval-at '$APPROVED' --json-out $LOGDIR/p3-compare$SFX.json" \
    || die "compare failed"
  c "$PY scripts/report.py kev --json-out $LOGDIR/p3-kev-after$SFX.json | tail -25"
  ok "Before/after: $LOGDIR/p3-compare$SFX.json"
  ;;

tickets)
  hdr "tickets: the fixed units' issues close by themselves"; login
  SINCE=$(cat "$LOGDIR/p3-baseline.at" 2> /dev/null || date -u +%F)
  p2 tickets || die "tickets sync failed"
  c "gh issue list --repo $REPO --label patchproof --state closed --search 'closed:>=${SINCE:0:10}' --limit 100 --json number,title,closedAt -q '.[] | \"#\\(.number) \\(.closedAt) \\(.title)\"' | head -60"
  c "gh issue list --repo $REPO --label patchproof --state closed --search 'closed:>=${SINCE:0:10}' --limit 200 --json number -q length | sed 's/^/closed since the baseline: /'"
  c "gh issue list --repo $REPO --label patchproof --state open --limit 200 --json number -q length | sed 's/^/still open: /'"
  ;;

image)
  hdr "image: the app image rebuilt on a patched base"; login; venv
  c "aws ecr describe-images --repository-name patchproof-app --query 'sort_by(imageDetails,&imagePushedAt)[].{tag:imageTags[0],digest:imageDigest,pushed:imagePushedAt}' --output table"
  NEW=$(aws ecr describe-images --repository-name patchproof-app --query 'sort_by(imageDetails,&imagePushedAt)[-1].imageTags[0]' --output text | strip)
  OLD=$(aws ecr describe-images --repository-name patchproof-app --query 'sort_by(imageDetails,&imagePushedAt)[0].imageTags[0]' --output text | strip)
  [ "$NEW" != "$OLD" ] || die "only one image in ECR: push the rebuilt image first (commit the new base digest to main)"
  for t in "$OLD" "$NEW"; do
    rm -rf "$LOGDIR/scan-$t"
    c "gh run download --repo $REPO --name scan-$t --dir $LOGDIR/scan-$t > /dev/null && ls $LOGDIR/scan-$t" || die "no CI scan artifact for $t"
  done
  c "$PY - $LOGDIR/scan-$OLD/grype.json $LOGDIR/scan-$NEW/grype.json <<'PYEOF'
import json, sys
from collections import Counter
def load(p):
    m = json.load(open(p))['matches']
    return {(x['vulnerability']['id'], x['artifact']['name']) for x in m}, Counter(x['vulnerability']['severity'] for x in m)
(o, oc), (n, nc) = load(sys.argv[1]), load(sys.argv[2])
print('Grype matches   before', len(o), dict(oc)); print('                after ', len(n), dict(nc))
gone = sorted(o - n); print('Left the report:', len(gone), 'matches,', len({c for c, _ in gone}), 'CVEs')
for c, p in gone[:25]: print('  -', c, p)
new = sorted(n - o); print('New in the report:', len(new))
for c, p in new[:10]: print('  +', c, p)
PYEOF"
  for t in "$OLD" "$NEW"; do
    c "aws inspector2 list-finding-aggregations --aggregation-type AWS_ECR_CONTAINER --aggregation-request '{\"awsEcrContainerAggregation\":{\"imageTags\":[{\"comparison\":\"EQUALS\",\"value\":\"$t\"}]}}' --query 'responses[].awsEcrContainerAggregation.{tag:imageTags[0],all:severityCounts.all,critical:severityCounts.critical,high:severityCounts.high,medium:severityCounts.medium}' --output table"
  done
  echo "Retire the old image: its findings stay open in Inspector for as long as it exists in ECR."
  c "aws ecr batch-delete-image --repository-name patchproof-app --image-ids imageTag=$OLD --query '{deleted:imageIds[].imageTag,failures:failures}' --output json"
  ok "Old image $OLD retired; Inspector closes its findings, and the next score/tickets pass closes the image units"
  ;;

patch-jenkins)
  hdr "patch-jenkins: the tools group (Jenkins itself), patched outside its own pipeline"; login; venv
  J=$(jid)
  c "aws inspector2 list-finding-aggregations --aggregation-type AWS_EC2_INSTANCE --aggregation-request '{\"ec2InstanceAggregation\":{\"instanceIds\":[{\"comparison\":\"EQUALS\",\"value\":\"$J\"}]}}' --query 'responses[0].ec2InstanceAggregation.severityCounts' --output table | tee $LOGDIR/p3-jenkins-before.txt | grep . || echo '0 findings (Inspector aggregates only instances with findings)' | tee $LOGDIR/p3-jenkins-before.txt"
  c "aws inspector2 list-finding-aggregations --aggregation-type AWS_ECR_CONTAINER --aggregation-request '{\"awsEcrContainerAggregation\":{\"repositories\":[{\"comparison\":\"EQUALS\",\"value\":\"patchproof-jenkins\"}]}}' --query 'responses[].awsEcrContainerAggregation.{tag:imageTags[0],all:severityCounts.all,critical:severityCounts.critical,high:severityCounts.high}' --output table"
  on_host "$J" "PatchProof pkg digest" "$(cat ansible/playbooks/files/pkg_digest.sh)"
  T0=$(date -u +%Y-%m-%dT%H:%M:%SZ); SECONDS=0
  CID=$(aws ssm send-command --instance-ids "$J" --document-name AWS-RunPatchBaseline --comment "PatchProof patch-jenkins" \
    --parameters 'Operation=Install,RebootOption=RebootIfNeeded' --query Command.CommandId --output text | strip)
  echo "AWS-RunPatchBaseline Install (RebootIfNeeded) on pp-tools-jenkins: command $CID"
  for _ in $(seq 1 120); do
    sleep 20
    ST=$(aws ssm get-command-invocation --command-id "$CID" --instance-id "$J" --query Status --output text 2> /dev/null | strip)
    printf '%s  +%4ds  %s\n' "$(date +%T)" "$SECONDS" "${ST:-pending}"
    [[ "$ST" =~ ^(Success|Failed|TimedOut|Cancelled)$ ]] && break
  done
  [ "$ST" = Success ] || die "patching the Jenkins host ended $ST"
  c "aws ssm describe-instance-patch-states --instance-ids $J --query 'InstancePatchStates[0].{baseline:BaselineId,installed:InstalledCount,missing:MissingCount,failed:FailedCount,rebootPending:InstalledPendingRebootCount,operation:Operation,end:OperationEndTime}' --output table"
  on_host "$J" "PatchProof pkg digest" "$(cat ansible/playbooks/files/pkg_digest.sh)"
  if bash scripts/p3.sh jenkins-up > /dev/null 2>&1; then echo "Jenkins healthy again after patching"; else die "Jenkins is not healthy after patching"; fi
  echo "Waiting for Inspector to rescan pp-tools-jenkins (after $T0)..."
  ID=$(aws ssm list-associations --association-filter-list key=AssociationName,value=InspectorInventoryCollection-do-not-delete --query 'Associations[0].AssociationId' --output text | strip)
  [ -n "$ID" ] && [ "$ID" != None ] && c "aws ssm start-associations-once --association-ids $ID"
  # Compare epoch seconds: the CLI prints lastScannedAt in local time (-07:00), T0 is UTC, so a
  # string comparison was wrong. Up to 240 min: Inspector took about 3 h after builds #5 and #6.
  T0E=$(date -d "$T0" +%s); LE=0
  for i in $(seq 1 240); do
    L=$(aws inspector2 list-coverage --filter-criteria "{\"resourceId\":[{\"comparison\":\"EQUALS\",\"value\":\"$J\"}]}" --query 'coveredResources[0].lastScannedAt' --output text | strip)
    LE=$(date -d "$L" +%s 2> /dev/null || echo 0)
    [ "$LE" -gt "$T0E" ] && break
    [ $((i % 15)) = 0 ] && echo "  $(date +%T) not rescanned yet (last scan $L)"
    sleep 60
  done
  [ "$LE" -gt "$T0E" ] || die "Inspector did not rescan pp-tools-jenkins within 240 min: rerun the rescan part later"
  echo "Last scanned: $L ($(( (LE - T0E) / 60 )) min after the patch started)"
  sleep 120
  c "aws inspector2 list-finding-aggregations --aggregation-type AWS_EC2_INSTANCE --aggregation-request '{\"ec2InstanceAggregation\":{\"instanceIds\":[{\"comparison\":\"EQUALS\",\"value\":\"$J\"}]}}' --query 'responses[0].ec2InstanceAggregation.severityCounts' --output table | tee $LOGDIR/p3-jenkins-after.txt | grep . || echo '0 findings (Inspector aggregates only instances with findings)' | tee $LOGDIR/p3-jenkins-after.txt"
  ok "Jenkins host patched by Patch Manager (tools group); before/after in $LOGDIR/p3-jenkins-{before,after}.txt"
  ;;

status)
  hdr "status: the newest pipeline run"; login; venv
  N=$(jsh "\$JAPI last" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["number"])') || die "no build yet"
  show_stages "$N"
  jsh "\$JAPI console $N | tail -25"
  ;;

ui)
  hdr "links for the screenshots (hide account IDs and IPs before sharing)"
  R=us-east-1
  cat <<EOF
18-patch-baselines     https://$R.console.aws.amazon.com/systems-manager/patch-manager/baselines?region=$R
                       (the three patchproof-*-security baselines and their patch groups)
19-before-baseline     terminal: bash scripts/p3.sh baseline (log: $LOGDIR/p3-baseline.log)
20-jenkins-casc        https://github.com/$REPO/blob/main/jenkins/jenkins.yaml
                       https://github.com/$REPO/blob/main/jenkins/Jenkinsfile
21-jenkins-login-tunnel terminal with bash scripts/p3.sh jenkins-tunnel + http://localhost:8080 (signed in)
22-approval-gate       http://localhost:8080/job/$JOB/$(cat "$LOGDIR/p3-run-followup.build" 2> /dev/null || echo '<build>')/console
                       (no build waits at the gate now: the plan text, "Approve this change?" and "Approved by admin")
23-bad-change-halt     http://localhost:8080/job/$JOB/$(cat "$LOGDIR/p3-run-bad.build" 2> /dev/null || echo '<bad build>')/ (stage view: Canary failed, Halt and rollback)
24-rollback-proof      terminal: bash scripts/p3.sh rollback-proof (log: $LOGDIR/p3-rollback-proof.log)
25-pipeline-green      http://localhost:8080/job/$JOB/$(cat "$LOGDIR/p3-run-followup.build" 2> /dev/null || cat "$LOGDIR/p3-run.build" 2> /dev/null || echo '<run build>')/ (every stage green: build #6;
                       build #5 patched all 5 targets but ended FAILURE in Rescan, README issue 38)
26-before-after        terminal: bash scripts/p3.sh after run-followup (the compare tables; log: $LOGDIR/p3-after.log)
27-kev-to-zero         the KEV table in the same log, or https://$R.console.aws.amazon.com/inspector/v2/home?region=$R#/findings/all
28-issues-closed       https://github.com/$REPO/issues?q=label%3Apatchproof+is%3Aclosed
29-image-rebuild       terminal: bash scripts/p3.sh image (log: $LOGDIR/p3-image.log)
                       https://github.com/$REPO/actions/workflows/container.yml
30-jenkins-self-patch  terminal: bash scripts/p3.sh patch-jenkins (log: $LOGDIR/p3-patch-jenkins.log)
31-teardown            terminal: bash scripts/p3.sh leftovers (saved: $LOGDIR/p3-teardown.txt)
Also useful:           https://$R.console.aws.amazon.com/systems-manager/run-command/complete-commands?region=$R
                       https://$R.console.aws.amazon.com/ec2/home?region=$R#Images:visibility=owned-by-me
EOF
  ;;

down)
  hdr "down: evidence copied, pre-patch AMIs and the password removed, fleet destroyed"; login; venv
  B=$(out artifacts_bucket)
  if [ -n "$B" ]; then
    c "aws s3 sync s3://$B $LOGDIR/p3-artifacts --only-show-errors && find $LOGDIR/p3-artifacts -type f | wc -l | sed 's/^/evidence files copied: /'"
  fi
  for AMI in $(aws ec2 describe-images --owners self --filters Name=tag:Project,Values=patchproof-vuln-remediation Name=tag:Purpose,Values=prepatch --query 'Images[].ImageId' --output text | strip); do
    SNAPS=$(aws ec2 describe-images --image-ids "$AMI" --query 'Images[0].BlockDeviceMappings[].Ebs.SnapshotId' --output text | strip)
    c "aws ec2 deregister-image --image-id $AMI"
    for S in $SNAPS; do c "aws ec2 delete-snapshot --snapshot-id $S"; done
  done
  P=$(out jenkins_password_parameter)
  [ -n "$P" ] && c "aws ssm delete-parameter --name $P || true"
  p1 down
  ;;

leftovers)
  hdr "leftovers: Phase 3 additions (each list should be empty)"; login
  T=${P3_PREFIX:-p3}  # Phase 4 reuses these checks with P3_PREFIX=p4 (saved to p4-teardown.txt)
  P2_PREFIX=$T p2 leftovers
  {
    echo "PatchProof Phase 3 additions, $(date '+%F %T %Z')"
    q() { printf '\n%s\n' "--- $1"; shift; "$@" 2>&1 | strip; }
    q "Pre-patch AMIs (self, Project tag)" aws ec2 describe-images --owners self --filters Name=tag:Project,Values=patchproof-vuln-remediation --query 'Images[].ImageId' --output text
    q "EBS snapshots (self, Project tag)" aws ec2 describe-snapshots --owner-ids self --filters Name=tag:Project,Values=patchproof-vuln-remediation --query 'Snapshots[].SnapshotId' --output text
    # The API filters only by instance-id (task-state is not a filter): the state is checked in --query
    q "Replace-root-volume tasks still running (records of finished ones stay; they cost nothing)" aws ec2 describe-replace-root-volume-tasks --query 'ReplaceRootVolumeTasks[?TaskState==`pending` || TaskState==`in-progress` || TaskState==`failing`].ReplaceRootVolumeTaskId' --output text
    q "ECR repositories" aws ecr describe-repositories --query "repositories[?starts_with(repositoryName,'patchproof')].repositoryName" --output text
    q "Patch baselines (custom)" aws ssm describe-patch-baselines --filters Key=OWNER,Values=Self --query "BaselineIdentities[?starts_with(BaselineName,'patchproof')].BaselineName" --output text
    q "Patch groups" aws ssm describe-patch-groups --query 'Mappings[].PatchGroup' --output text
    q "SSM parameters /patchproof/" aws ssm describe-parameters --parameter-filters Key=Name,Option=BeginsWith,Values=/patchproof/ --query 'Parameters[].Name' --output text
    q "S3 artifacts bucket" aws s3api list-buckets --query "Buckets[?starts_with(Name,'patchproof-artifacts')].Name" --output text
    q "IAM role patchproof-jenkins" aws iam list-roles --query "Roles[?RoleName=='patchproof-jenkins'].RoleName" --output text
    q "Evidence kept locally" sh -c "find $LOGDIR/p3-artifacts -type f 2> /dev/null | wc -l"
  } | tee -a "$LOGDIR/$T-teardown.txt"
  ok "Saved to $LOGDIR/$T-teardown.txt (the Phase 1-2 checks above, then these)"
  ;;

*) sed -n '3,32p' "$0"; exit 1 ;;
esac
}

pp_main "$@"
