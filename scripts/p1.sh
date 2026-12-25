#!/usr/bin/env bash
# shellcheck disable=SC2016 # whole file: backticks inside single quotes are JMESPath literals, not shell
# PatchProof Phase 1 step runner. Each step prints every command before it runs it,
# hides account IDs and /32 addresses on screen, and saves a log in ../.pp-logs/.
#
# Usage (repo root):  bash scripts/p1.sh <step>
#   bootstrap         plan the bootstrap stack (state bucket, KMS key, CI role): shows the Plan line, applies nothing
#   bootstrap-apply   apply that saved plan, store the CI role as the AWS_ROLE_ARN secret
#   plan              plan the fleet stack: shows the Plan line, applies nothing
#   apply             apply the saved fleet plan, then run the container workflow so CI pushes the image
#   fleet-check       SSM online, patch groups and tags, no inbound rules, IMDSv2, encrypted EBS, health endpoint
#   scan-wait         wait for Inspector coverage and first findings, then backfill the findings table
#   baseline          counts by severity, resource and package; top 10 CVEs; Inspector vs Grype for the image
#   ui                console links for the screenshots
#   down              destroy the fleet (asks first): ECR emptied, Inspector off, registry back to BASIC
#   leftovers         list everything this phase could have left; saved to ../.pp-logs/p1-teardown.txt
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
# shellcheck source=scripts/lib.sh
. scripts/lib.sh

STEP=${1:-}
LOGDIR=../.pp-logs
mkdir -p "$LOGDIR"
# p2.sh reuses these steps with PP_LOG_PREFIX=p2, so its logs are named p2-*
P=${PP_LOG_PREFIX:-p1}
PHASE_LABEL=${PP_PHASE_LABEL:-Phase 1}
LOG="$LOGDIR/$P-${STEP:-none}.log"
case $STEP in
  bootstrap) keep "$LOG" "$LOGDIR/$P-bootstrap-plan.txt" ;;
  plan) keep "$LOG" "$LOGDIR/$P-fleet-plan.txt" "$LOGDIR/$P-fleet-plan.json" ;;
  apply) keep "$LOG" "$LOGDIR/$P-fleet-apply.txt" ;;
  down) keep "$LOGDIR/$P-destroy-plan.txt" "$LOGDIR/$P-destroy.txt" ;;
  *) keep "$LOG" ;;
esac


run() {
case "$STEP" in

bootstrap)
  hdr "bootstrap: plan (state bucket + KMS key + GitHub CI role)"; login; venv
  c "aws iam list-open-id-connect-providers --query 'OpenIDConnectProviderList[].Arn' --output text | tr '\t' '\n' | grep token.actions.githubusercontent.com" \
    || die "GitHub OIDC provider missing (it belongs to the OrbitWatch bootstrap stack; this project never creates it)"
  echo "GitHub OIDC provider exists -> read with a data source, not managed here"
  c "terraform -chdir=terraform/bootstrap init -input=false -no-color | grep -E 'Successfully|Error|initialized'" || die "init failed"
  c "terraform -chdir=terraform/bootstrap validate -no-color" || die "validate failed"
  tfplan bootstrap tfplan "$LOGDIR/$P-bootstrap-plan.txt"
  c "grep -E '^  # .* will be (created|updated|destroyed)' $LOGDIR/$P-bootstrap-plan.txt | sed -E 's/^  # //'"
  ok "Bootstrap plan saved, NOT applied. Review the Plan line, then: bash scripts/p1.sh bootstrap-apply"
  ;;

bootstrap-apply)
  hdr "bootstrap: apply the saved plan"; login
  [ -f terraform/bootstrap/tfplan ] || die "run bootstrap first (it saves the plan)"
  c "terraform -chdir=terraform/bootstrap apply -input=false -no-color tfplan 2>&1 | grep -E 'Creation complete|Modifications complete|Error|Apply complete'" || die "apply failed"
  rm -f terraform/bootstrap/tfplan
  c "terraform -chdir=terraform/bootstrap output -no-color"
  B=$(tf bootstrap output -raw state_bucket)
  c "aws s3api get-bucket-versioning --bucket $B --query Status --output text"
  c "aws s3api get-bucket-encryption --bucket $B --query 'ServerSideEncryptionConfiguration.Rules[0].{sse:ApplyServerSideEncryptionByDefault.SSEAlgorithm,bucketKey:BucketKeyEnabled}' --output table"
  c "aws s3api get-public-access-block --bucket $B --query PublicAccessBlockConfiguration --output table"
  c "aws iam get-role --role-name patchproof-github-ci --query 'Role.AssumeRolePolicyDocument.Statement[0].Condition' --output json"
  c "terraform -chdir=terraform/bootstrap output -raw github_ci_role_arn | gh secret set AWS_ROLE_ARN --repo $REPO" \
    || die "could not set the AWS_ROLE_ARN secret"
  # Phase 2: the tickets workflow's read-only role
  if tf bootstrap output -raw github_tickets_role_arn > /dev/null 2>&1; then
    c "aws iam get-role-policy --role-name patchproof-github-tickets --policy-name read-remediation-units --query PolicyDocument --output json"
    c "terraform -chdir=terraform/bootstrap output -raw github_tickets_role_arn | gh secret set AWS_TICKETS_ROLE_ARN --repo $REPO" \
      || die "could not set the AWS_TICKETS_ROLE_ARN secret"
  fi
  c "gh secret list --repo $REPO"
  ok "Bootstrap applied; CI can assume patchproof-github-ci (and the tickets workflow patchproof-github-tickets) from main"
  ;;

plan)
  hdr "fleet: plan"; login; venv; fleet_init
  c "terraform -chdir=terraform/fleet validate -no-color" || die "validate failed"
  tfplan fleet tfplan "$LOGDIR/$P-fleet-plan.txt"
  echo; echo "Resources by type:"
  c "grep -E '^  # .* will be created' $LOGDIR/$P-fleet-plan.txt | sed -E 's/^  # (data\\.)?([a-z0-9_]+)\\..*/\\2/' | sort | uniq -c | sort -rn"
  echo; echo "Fleet in this plan (name, OS, patch group, criticality, exposure, AMI date):"
  c "terraform -chdir=terraform/fleet show -json tfplan > $LOGDIR/$P-fleet-plan.json && $PY scripts/report.py plan-fleet $LOGDIR/$P-fleet-plan.json"
  ok "Fleet plan saved, NOT applied. Review the Plan line, then: bash scripts/p1.sh apply"
  ;;

apply)
  hdr "fleet: apply the saved plan, then CI builds, scans and pushes the image"; login; venv
  [ -f terraform/fleet/tfplan ] || die "run plan first"
  SECONDS=0
  c "terraform -chdir=terraform/fleet apply -input=false -no-color tfplan 2>&1 | tee $LOGDIR/$P-fleet-apply.txt | grep -E 'Creation complete|Error|Apply complete' | grep -vE 'iam_role_policy|lambda_permission|event_target' | tail -30"
  rm -f terraform/fleet/tfplan
  grep -q 'Apply complete' "$LOGDIR/$P-fleet-apply.txt" || die "apply did not finish: see $LOGDIR/$P-fleet-apply.txt"
  c "terraform -chdir=terraform/fleet output -no-color fleet"
  echo "Terraform elapsed: $((SECONDS/60)) min $((SECONDS%60)) s"
  # CI pushes the image: run the container workflow on main now that the repository exists.
  # Only once: a second push of the same code would make Inspector report every finding twice.
  NIMG=$(aws ecr describe-images --repository-name patchproof-app --query 'length(imageDetails)' --output json | strip)
  if [ "${NIMG:-0}" != 0 ]; then
    c "aws ecr describe-images --repository-name patchproof-app --query 'sort_by(imageDetails,&imagePushedAt)[-1].{tag:imageTags[0],digest:imageDigest,pushed:imagePushedAt}' --output table"
    ok "Fleet applied; the image is already in ECR, so the container workflow was not re-run"
    return 0
  fi
  T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  c "gh workflow run container.yml --repo $REPO --ref main" || die "could not start the container workflow"
  RID=""
  for _ in $(seq 1 30); do
    RID=$(gh run list --repo "$REPO" --workflow container.yml --event workflow_dispatch --limit 1 --json databaseId,createdAt -q ".[] | select(.createdAt >= \"$T0\") | .databaseId")
    [ -n "$RID" ] && break; sleep 3
  done
  [ -n "$RID" ] || die "the container workflow run did not start"
  c "gh run watch $RID --repo $REPO --exit-status --interval 20 > /dev/null; R=\$?; gh run view $RID --repo $REPO | head -20; exit \$R" || die "container workflow failed"
  c "aws ecr describe-images --repository-name patchproof-app --query 'sort_by(imageDetails,&imagePushedAt)[-1].{tag:imageTags[0],digest:imageDigest,pushed:imagePushedAt,compressedBytes:to_string(imageSizeInBytes)}' --output table"
  echo "Total elapsed: $((SECONDS/60)) min $((SECONDS%60)) s"
  ok "Fleet applied and image pushed"
  ;;

fleet-check)
  hdr "fleet-check: SSM only, no inbound, IMDSv2, encrypted EBS, health endpoint"; login; venv
  IDS=$(ids); [ -n "$IDS" ] || die "no fleet in Terraform state"
  N=$(wc -w <<< "$IDS")
  echo "Waiting for $N instances to report Online to SSM (up to 10 min)..."
  for _ in $(seq 1 60); do
    ON=$(aws ssm describe-instance-information --filters "Key=InstanceIds,Values=${IDS// /,}" --query "length(InstanceInformationList[?PingStatus=='Online'])" --output json | strip)
    [ "$ON" = "$N" ] && break; sleep 10
  done
  # shellcheck disable=SC2086 # one argument per ID
  c "aws ssm describe-instance-information --filters Key=InstanceIds,Values=${IDS// /,} --query 'InstanceInformationList[].[InstanceId,PingStatus,PlatformName,PlatformVersion,AgentVersion]' --output table"
  [ "$ON" = "$N" ] || die "$ON of $N instances are Online in SSM"
  c "aws ec2 describe-instances --instance-ids $IDS --query 'Reservations[].Instances[].{name:Tags[?Key==\`Name\`]|[0].Value,patchGroup:Tags[?Key==\`PatchGroup\`]|[0].Value,criticality:Tags[?Key==\`Criticality\`]|[0].Value,exposure:Tags[?Key==\`Exposure\`]|[0].Value,keyPair:KeyName||\`none\`,imdsv2:MetadataOptions.HttpTokens}' --output table"
  VPC=$(tf fleet output -raw vpc_id | strip)
  c "aws ec2 describe-security-groups --filters Name=vpc-id,Values=$VPC --query 'SecurityGroups[].{group:GroupName,inboundRules:length(IpPermissions),outboundRules:length(IpPermissionsEgress)}' --output table"
  IN=$(aws ec2 describe-security-groups --filters "Name=vpc-id,Values=$VPC" --query 'sum(SecurityGroups[].length(IpPermissions))' --output json | strip)
  [ "$IN" = 0 ] || die "found $IN inbound rules in the fleet VPC"
  echo "Inbound rules in the fleet VPC: 0"
  c "aws ec2 describe-volumes --filters Name=attachment.instance-id,Values=${IDS// /,} --query 'Volumes[].{volume:VolumeId,encrypted:Encrypted,type:VolumeType,sizeGiB:Size}' --output table"
  BAD=$(aws ec2 describe-volumes --filters "Name=attachment.instance-id,Values=${IDS// /,}" --query 'length(Volumes[?Encrypted==`false`])' --output json | strip)
  [ "$BAD" = 0 ] || die "$BAD unencrypted volumes"
  # The health endpoint, checked from inside each instance through SSM Run Command
  # shellcheck disable=SC2086
  # Phase 3: the Jenkins host (patch group tools) runs Jenkins instead of the web app, so it must
  # answer /login 200. Jenkins answers /health with an empty 302, so the body is checked too.
  CMD=$(aws ssm send-command --instance-ids $IDS --document-name AWS-RunShellScript --comment "PatchProof fleet-check health" \
    --parameters '{"commands":["curl -fsS -m 5 http://127.0.0.1:8080/health | grep \"\\\"status\\\": *\\\"ok\\\"\" || curl -sS -m 5 -o /dev/null -w \"jenkins /login %{http_code}\\n\" http://127.0.0.1:8080/login | grep -x \"jenkins /login 200\""]}' \
    --query Command.CommandId --output text | strip)
  echo "Run Command $CMD: curl http://127.0.0.1:8080/health on every instance (Jenkins: /login)"
  sleep 8
  for i in $IDS; do
    for _ in $(seq 1 10); do
      S=$(aws ssm get-command-invocation --command-id "$CMD" --instance-id "$i" --query Status --output text 2> /dev/null | strip)
      [[ "$S" =~ ^(Success|Failed|TimedOut|Cancelled)$ ]] && break; sleep 3
    done
    printf '%s %-8s %s\n' "$i" "$S" "$(aws ssm get-command-invocation --command-id "$CMD" --instance-id "$i" --query StandardOutputContent --output text | strip)"
  done
  HEALTHY=$(aws ssm list-command-invocations --command-id "$CMD" --query "length(CommandInvocations[?Status=='Success'])" --output json | strip)
  [ "$HEALTHY" = "$N" ] || die "$HEALTHY of $N instances answered /health"
  c "aws ecr describe-images --repository-name patchproof-app --query 'length(imageDetails)' --output json"
  ok "$N/$N Online in SSM, 0 inbound rules, IMDSv2 required, EBS encrypted, $HEALTHY/$N healthy"
  ;;

scan-wait)
  hdr "scan-wait: Inspector coverage and first findings"; login; venv
  c "aws inspector2 batch-get-account-status --query 'accounts[0].{account:state.status,ec2:resourceState.ec2.status,ecr:resourceState.ecr.status}' --output table"
  c "aws inspector2 get-configuration --query '{ec2ScanMode:ec2Configuration.scanModeState.scanMode,ecrRescan:ecrConfiguration.rescanDurationState.rescanDuration}' --output table"
  c "aws ecr get-registry-scanning-configuration --query 'scanningConfiguration.{type:scanType,rules:rules[].repositoryFilters[].filter}' --output json"
  # Exactly the current resources: this fleet's instance IDs and the newest image digest
  # (an old, deleted image or a replaced instance can still be listed in coverage for a while).
  DIGEST=$(aws ecr describe-images --repository-name patchproof-app --query 'sort_by(imageDetails,&imagePushedAt)[-1].imageDigest' --output text | strip)
  # shellcheck disable=SC2046 # one printf argument per instance ID
  WANT=$(printf '`"%s"`,' $(ids) "$DIGEST"); WANT="[${WANT%,}]"
  N=$(( $(wc -w <<< "$(ids)") + 1 ))   # instances + the image
  echo "Waiting for Inspector to scan $N resources: $(ids) and image ${DIGEST:0:19}... (up to 60 min)"
  SECONDS=0; PREV=-1; STILL=0
  while [ $SECONDS -lt 3600 ]; do
    SCANNED=$(aws inspector2 list-coverage --filter-criteria '{"scanStatusCode":[{"comparison":"EQUALS","value":"ACTIVE"}]}' \
      --query "length(coveredResources[?lastScannedAt!=\`null\` && (contains($WANT, resourceId) || contains($WANT, resourceMetadata.ecrImage.imageDigest || \`none\`) || ends_with(resourceId, '$DIGEST'))])" --output json 2> /dev/null | strip)
    # Every count in this script uses --output json: with text output the CLI applies --query to
    # each page separately (list-coverage printed "6" and "0", the aggregation "15263" and "None")
    [[ "$SCANNED" =~ ^[0-9]+$ ]] || SCANNED=0
    F=$(aws inspector2 list-finding-aggregations --aggregation-type ACCOUNT --query 'responses[0].accountAggregation.severityCounts.all' --output json 2> /dev/null | strip)
    [[ "$F" =~ ^[0-9]+$ ]] || F=0
    printf '%s  +%4ds  scanned %s/%s  active findings %s\n' "$(date +%T)" "$SECONDS" "${SCANNED:-0}" "$N" "${F:-0}"
    # Done when every resource has been scanned and the count has held still for 5 polls after
    # that. One poll was not enough: Inspector's aggregation lags its scans, and in the Phase 2
    # rebuild it still showed only the image's 68 findings when all 6 resources were scanned.
    if [ "${SCANNED:-0}" -ge "$N" ] && [ "${F:-0}" -gt 0 ] && [ "$F" = "$PREV" ]; then STILL=$((STILL + 1)); else STILL=0; fi
    [ "$STILL" -ge 5 ] && break
    PREV=${F:-0}; sleep 60
  done
  c "aws inspector2 list-coverage --query 'coveredResources[].{type:resourceType,id:resourceId,status:scanStatus.statusCode,reason:scanStatus.reason,lastScanned:lastScannedAt}' --output table"
  [ "${SCANNED:-0}" -ge "$N" ] || die "only ${SCANNED:-0} of $N resources scanned after $((SECONDS/60)) min"
  echo "Inspector time to full coverage: $((SECONDS/60)) min $((SECONDS%60)) s after scan-wait started"
  FN=$(tf fleet output -raw ingest_function | strip)
  # Asynchronous: a 12-minute synchronous call lost its reply twice from this network (read
  # timeout at 60 s, then at 910 s, with the function finishing fine). So start it, wait for the
  # function's own result line in CloudWatch Logs, then reconcile.
  T0=$(date +%s)
  c "AWS_MAX_ATTEMPTS=1 aws lambda invoke --function-name $FN --invocation-type Event --cli-binary-format raw-in-base64-out --payload '{\"backfill\": true}' $LOGDIR/$P-backfill-invoke.json --query StatusCode --output json" \
    || die "could not start the backfill"
  echo "Backfill started (asynchronous; the function's limit is 900 s). Waiting for its result line..."
  RESULT=""
  for _ in $(seq 1 32); do
    sleep 30
    RESULT=$(aws logs filter-log-events --log-group-name "/aws/lambda/$FN" --start-time "$((T0 * 1000))" \
      --filter-pattern '"\"mode\": \"backfill\""' --query 'events[0].message' --output json 2> /dev/null | strip)
    [ -n "$RESULT" ] && [ "$RESULT" != null ] && break
    printf '%s  +%4ds  backfill running\n' "$(date +%T)" "$(( $(date +%s) - T0 ))"
  done
  [ -n "$RESULT" ] && [ "$RESULT" != null ] || die "no backfill result after 16 min: check /aws/lambda/$FN"
  # shellcheck disable=SC1003 # tr deletes the backslashes of the JSON-escaped log line
  echo "Backfill result: $(grep -oE '\{[^{}]*\\"mode\\"[^{}]*\}' <<< "$RESULT" | tr -d '\\')"
  echo "Backfill took $(( ($(date +%s) - T0) / 60 )) min $(( ($(date +%s) - T0) % 60 )) s (to within 30 s)"
  c "$PY scripts/report.py reconcile" || die "findings table does not match Inspector"
  ok "Every resource scanned; findings table matches Inspector"
  ;;

baseline)
  hdr "baseline: the Phase 1 numbers"; login; venv
  TAG=$(aws ecr describe-images --repository-name patchproof-app --query 'sort_by(imageDetails,&imagePushedAt)[-1].imageTags[0]' --output text | strip)
  rm -rf "$LOGDIR/scan-$TAG"
  c "gh run download --repo $REPO --name scan-$TAG --dir $LOGDIR/scan-$TAG && ls $LOGDIR/scan-$TAG" || echo "(no CI scan artifact for $TAG: the Grype comparison will be skipped)"
  c "$PY scripts/report.py baseline --grype $LOGDIR/scan-$TAG/grype.json --image-tag $TAG --json-out $LOGDIR/$P-baseline.json"
  ok "Baseline written to $LOGDIR/$P-baseline.json"
  ;;

ui)
  hdr "console links for the screenshots (hide account IDs and IPs before sharing)"
  R=us-east-1; RID=$(gh run list --repo "$REPO" --workflow container.yml --branch main --limit 1 --json databaseId -q '.[0].databaseId')
  cat <<EOF
00-bootstrap          terminal: bash scripts/p1.sh bootstrap-apply (log: $LOGDIR/$P-bootstrap-apply.log)
                      https://$R.console.aws.amazon.com/s3/buckets?region=$R
01-fleet-plan         terminal: bash scripts/p1.sh plan (log: $LOGDIR/$P-plan.log)
02-ssm-managed-fleet  https://$R.console.aws.amazon.com/systems-manager/fleet-manager/managed-nodes?region=$R
03-inspector-coverage https://$R.console.aws.amazon.com/inspector/v2/home?region=$R#/coverage
04-inspector-findings https://$R.console.aws.amazon.com/inspector/v2/home?region=$R#/findings/by-vulnerability
                      https://$R.console.aws.amazon.com/inspector/v2/home?region=$R#/findings/by-instance
05-findings-table     https://$R.console.aws.amazon.com/dynamodbv2/home?region=$R#item-explorer?table=patchproof-findings
06-ci-sbom-grype      https://github.com/$REPO/actions/runs/$RID  (job summary + scan-* artifact)
07-baseline-report    terminal: bash scripts/p1.sh baseline (log: $LOGDIR/$P-baseline.log)
08-teardown           terminal: bash scripts/p1.sh leftovers (saved: $LOGDIR/$P-teardown.txt)
Also useful:          https://$R.console.aws.amazon.com/ecr/private-registry/repositories?region=$R
                      https://$R.console.aws.amazon.com/lambda/home?region=$R#/functions/patchproof-findings-ingest?tab=monitoring
EOF
  ;;

down)
  hdr "down: destroy the fleet (the bootstrap stack stays)"; login; venv; fleet_init
  tfplan fleet tfdestroy "$LOGDIR/$P-destroy-plan.txt" -destroy
  echo "This destroys: 5 instances, the VPC, the ECR repository and its images, the findings table,"
  echo "the Lambda and EventBridge rule, Inspector EC2+ECR scanning, and the registry's enhanced scanning;"
  echo "with Phase 2 also the intel bucket (every version), the KEV table, the feeds Lambda and its daily schedule."
  read -r -p "Type yes to destroy: " A; [ "$A" = yes ] || die "cancelled"
  SECONDS=0
  c "terraform -chdir=terraform/fleet apply -input=false -no-color tfdestroy 2>&1 | tee $LOGDIR/$P-destroy.txt | grep -E 'Destruction complete|Error|Apply complete' | tail -12"
  rm -f terraform/fleet/tfdestroy
  echo "Elapsed: $((SECONDS/60)) min $((SECONDS%60)) s"
  grep -q 'Apply complete' "$LOGDIR/$P-destroy.txt" || die "destroy did not finish: see $LOGDIR/$P-destroy.txt"
  ok "Fleet destroyed. Next: bash scripts/p1.sh leftovers"
  ;;

leftovers)
  hdr "leftovers: everything the fleet stack could leave behind (each list should be empty)"; login
  {
    echo "PatchProof $PHASE_LABEL teardown check, $(date '+%F %T %Z')"
    q() { printf '\n%s\n' "--- $1"; shift; "$@" 2>&1 | strip; }
    q "EC2 instances (not terminated)" aws ec2 describe-instances --filters Name=tag:Project,Values=patchproof-vuln-remediation Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down --query 'Reservations[].Instances[].InstanceId' --output text
    q "VPCs" aws ec2 describe-vpcs --filters Name=tag:Project,Values=patchproof-vuln-remediation --query 'Vpcs[].VpcId' --output text
    q "Network interfaces" aws ec2 describe-network-interfaces --filters Name=tag:Project,Values=patchproof-vuln-remediation --query 'NetworkInterfaces[].NetworkInterfaceId' --output text
    q "Elastic IPs (whole account)" aws ec2 describe-addresses --query 'Addresses[].AllocationId' --output text
    q "EBS volumes" aws ec2 describe-volumes --filters Name=tag:Name,Values='pp-*' --query 'Volumes[].VolumeId' --output text
    q "ECR repositories" aws ecr describe-repositories --query "repositories[?starts_with(repositoryName,'patchproof')].repositoryName" --output text
    q "ECR registry scanning (expect BASIC, no rules)" aws ecr get-registry-scanning-configuration --query 'scanningConfiguration.[scanType,length(rules)]' --output text
    q "Inspector (expect DISABLED)" aws inspector2 batch-get-account-status --query 'accounts[0].[state.status,resourceState.ec2.status,resourceState.ecr.status]' --output text
    q "DynamoDB tables" aws dynamodb list-tables --query "TableNames[?starts_with(@,'patchproof')]" --output text
    q "Lambda functions" aws lambda list-functions --query "Functions[?starts_with(FunctionName,'patchproof')].FunctionName" --output text
    q "EventBridge rules" aws events list-rules --name-prefix patchproof --query 'Rules[].Name' --output text
    q "Log groups" aws logs describe-log-groups --log-group-name-prefix /aws/lambda/patchproof --query 'logGroups[].logGroupName' --output text
    q "S3 intel bucket (Phase 2)" aws s3api list-buckets --query "Buckets[?starts_with(Name,'patchproof-intel')].Name" --output text
    q "IAM roles (expect only patchproof-github-ci and, from Phase 2, patchproof-github-tickets: bootstrap)" aws iam list-roles --query "Roles[?starts_with(RoleName,'patchproof')].RoleName" --output text
    q "Instance profiles" aws iam list-instance-profiles --query "InstanceProfiles[?starts_with(InstanceProfileName,'patchproof')].InstanceProfileName" --output text
    q "SSM managed nodes still registered (Online)" aws ssm describe-instance-information --query "InstanceInformationList[?PingStatus=='Online'].InstanceId" --output text
    q "Kept on purpose: bootstrap stack" aws s3 ls
    q "Kept on purpose: Inspector service-linked roles (existed before PatchProof, 2026-11-30)" aws iam list-roles --path-prefix /aws-service-role/inspector2.amazonaws.com/ --query 'Roles[].RoleName' --output text
  } | tee "$LOGDIR/$P-teardown.txt"
  ok "Saved to $LOGDIR/$P-teardown.txt"
  ;;

*) sed -n '3,16p' "$0"; exit 1 ;;
esac
}

pp_main "$@"
