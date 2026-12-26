#!/usr/bin/env bash
# PatchProof Phase 5 step runner: Kubernetes workloads (EKS, Trivy Operator, cosign, Argo CD, Kyverno).
# Same conventions as p1.sh-p4.sh: every command is printed before it runs, and each step is logged to
# ../.pp-logs/p5-<step>.log (earlier runs are kept). The screen and the log hide account IDs, /32
# addresses, node and pod IPs, node names and the EKS endpoint host. kubectl uses a project-local
# kubeconfig (.kube/patchproof-k8s, git-ignored), never ~/.kube/config.
#
# Usage (repo root):  bash scripts/p5.sh <step>
#   cost           hourly cost table and the expected total for the phase (before anything is built)
#   plan           your /32, then the bootstrap plan (CI role: ECR push for the k8s repo) and the eks plan: STOP
#   apply          apply both saved plans (bootstrap first), then the feeds (KEV, EPSS)
#   kubeconfig     aws eks update-kubeconfig into .kube/patchproof-k8s; nodes, add-ons, access entries
#   platform       Argo CD (pinned helm install), the registry ConfigMap, the root app; wait for all healthy
#   scan-wait      wait for a Trivy VulnerabilityReport for every running container
#   deploy-old     CI builds base-old (signed, attested) and opens the digest PR; merged as drill setup; app synced
#   detect         time from the old pods running to Trivy's report showing CVE-2023-4911
#   collect        run the collector now; the ingest Lambda stores the snapshot; the real fixture is saved
#   score          feeds refresh, then score every finding (rule 2026-12-24.1); Trivy against Inspector ECR
#   rank           the KEV unit against severity order; open the k8s unit issues (tickets workflow)
#   unsigned-test  push an unsigned image (other tag); kubectl set image: its pods are refused; pods unchanged
#   fix            CI builds base-patched, signs, attests, opens the digest PR: STOP (the owner merges it)
#   sync-wait      wait for Argo CD to sync the merge and the rolling update to finish (0 unavailable)
#   verify         Trivy and Inspector clean for the new digest; retire the old image; the unit closes
#   tickets        the tickets workflow closes the drill unit's issue
#   timeline       detected -> ranked -> PR -> merged -> synced -> healthy -> clean -> closed
#   reports        the Phase 4 generators, extended (inventory, SLA, POA&M, OSCAL, validate)
#   ui             Argo CD on https://localhost:8080 (password to the clipboard, never printed) and links
#   down           delete the Argo CD apps, uninstall Argo CD, destroy the eks stack (ECR repo, Inspector off)
#   leftovers      the Phase 1-4 checks plus EKS, ENIs, LBs, volumes, KMS, logs: ../.pp-logs/p5-teardown.txt
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
# shellcheck source=scripts/lib.sh
. scripts/lib.sh

STEP=${1:-}
LOGDIR=../.pp-logs
mkdir -p "$LOGDIR" .kube
PHASE_LABEL="Phase 5"
LOG="$LOGDIR/p5-${STEP:-none}.log"
keep "$LOG"

CLUSTER=patchproof-k8s
APP=patchproof-k8s-app
NS=pp-app
DRILL_CVE=CVE-2023-4911
VALUES=deploy/apps/patchproof-k8s-app/values.yaml
# A C:/ path on Windows: with MSYS_NO_PATHCONV the Windows aws and kubectl read /c/... as C:\c\...
KUBECONFIG="$(pwd -W 2> /dev/null || pwd)/.kube/patchproof-k8s"
export KUBECONFIG
# Node and pod IPs (10.40.0.0/16, not CIDRs), node names, public IPs, the endpoint host, the OIDC issuer id, the SSO id
PP_EXTRA_MASK='s/\b10\.40\.\d{1,3}\.\d{1,3}\b(?!\/)/<vpc-ip>/g; s/\bip-10-40-\d{1,3}-\d{1,3}\b/ip-<node>/g;
  s/\b(?!(?:10|127|169|172|192|0)\.)\d{1,3}(?:\.\d{1,3}){3}\b(?![\/\d])/<ip>/g;
  s/\b[0-9A-F]{32}\.[a-z0-9]+\.us-east-1\.eks\.amazonaws\.com/<eks-endpoint>/g; s/\/id\/[0-9A-F]{32}/\/id\/<oidc-id>/g; s/\bd-[0-9a-f]{10}\b/d-<sso>/g'
export PP_EXTRA_MASK

eo() { tf eks output -raw "$1" 2> /dev/null | strip; }
reg_host() { local u; u=$(eo ecr_repository_url); [ -n "$u" ] || die "no ecr_repository_url: run apply"; echo "${u%%/*}"; }

eks_init() {
  local b; b=$(tf bootstrap output -raw state_bucket 2> /dev/null) || die "the bootstrap stack's state_bucket output is missing"
  c "terraform -chdir=terraform/eks init -input=false -no-color -reconfigure -backend-config=bucket=$b | grep -E 'Successfully|Error|initialized'" \
    || die "eks init failed"
}

kube_ok() { kubectl version --request-timeout=10s > /dev/null 2>&1 || die "the cluster does not answer: run kubeconfig (or your IP changed: plan, apply)"; }

# The digest in values.yaml on GitHub (main, or a branch), read through the API: the local tree is untouched
values_digest() {
  gh api "repos/$REPO/contents/$VALUES?ref=${1:-main}" -q .content | base64 -d | sed -nE 's/^ *digest: "(sha256:[0-9a-f]{64})".*/\1/p'
}

# GITHUB_TOKEN may open pull requests only with this repository setting on (README: Phase 5, CI)
pr_setting() {
  local v; v=$(gh api "repos/$REPO/actions/permissions/workflow" -q .can_approve_pull_request_reviews)
  echo "Repository setting \"Allow GitHub Actions to create and approve pull requests\": $v"
  [ "$v" = true ] || die "turn it on (Settings > Actions > General > Workflow permissions), or: gh api -X PUT repos/$REPO/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=true"
}

# Dispatch k8s-image for base $1, wait for it, find its digest PR; save to $LOGDIR/p5-$2-pr.json
build_pr() {
  local base=$1 name=$2 t0 rid="" pr=""
  t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  c "gh workflow run k8s-image.yml --repo $REPO --ref main -f base=$base" || die "could not start k8s-image"
  for _ in $(seq 1 40); do
    rid=$(gh run list --repo "$REPO" --workflow k8s-image.yml --event workflow_dispatch --limit 1 --json databaseId,createdAt \
      -q ".[] | select(.createdAt >= \"$t0\") | .databaseId")
    [ -n "$rid" ] && break; sleep 3
  done
  [ -n "$rid" ] || die "the k8s-image run did not appear"
  echo "Run: https://github.com/$REPO/actions/runs/$rid (build, Syft, Grype, push, cosign sign + attest + verify, then the PR)"
  c "gh run watch $rid --repo $REPO --exit-status --interval 20 > /dev/null" || die "k8s-image run $rid failed: gh run view $rid --repo $REPO --log-failed"
  c "gh run view $rid --repo $REPO --json conclusion,createdAt,updatedAt,jobs -q '{conclusion, createdAt, updatedAt, jobs: [.jobs[] | {name, conclusion, startedAt, completedAt}]}' > $LOGDIR/p5-$name-run.json && cat $LOGDIR/p5-$name-run.json"
  for _ in $(seq 1 20); do
    pr=$(gh pr list --repo "$REPO" --state open --json number,headRefName,createdAt \
      -q "[.[] | select(.createdAt >= \"$t0\" and (.headRefName | startswith(\"k8s-image/\")) and (.headRefName | endswith(\"-$base\")))][0].number")
    [ -n "$pr" ] && [ "$pr" != null ] && break; sleep 5
  done
  [ -n "$pr" ] && [ "$pr" != null ] || die "no digest pull request from run $rid"
  gh pr view "$pr" --repo "$REPO" --json number,url,title,headRefName,createdAt,state,mergedAt,mergeCommit,files \
    | "$PY" -c 'import json,sys; d=json.load(sys.stdin); json.dump({"run_id": sys.argv[1], "pr": d}, open(sys.argv[2], "w"), indent=1)' "$rid" "$LOGDIR/p5-$name-pr.json"
  c "gh pr view $pr --repo $REPO --json number,url,title,headRefName,createdAt -q '\"PR #\\(.number) \\(.title)\\n\\(.url)\\nbranch \\(.headRefName), opened \\(.createdAt)\"'"
  c "gh pr diff $pr --repo $REPO"
  echo "$pr" > "$LOGDIR/p5-$name-pr.txt"
}

# Wait for CI on the pull request's head commit. The bump job starts ci.yml by workflow_dispatch on the
# branch (events made with GITHUB_TOKEN start no pull_request run): its check runs are on the head commit,
# but GitHub lists only pull_request/push runs under the PR's checks. GitHub also starts a pull_request
# run for the bot's PR and holds it as "action_required" (someone must approve it): not waited for.
pr_checks() {
  local sha n bad pending
  sha=$(gh pr view "$1" --repo "$REPO" --json headRefOid -q .headRefOid)
  for _ in $(seq 1 60); do
    n=$(gh api "repos/$REPO/commits/$sha/check-runs?per_page=100" -q '.total_count')
    pending=$(gh api "repos/$REPO/commits/$sha/check-runs?per_page=100" -q '[.check_runs[] | select(.status != "completed")] | length')
    [ "${n:-0}" -gt 0 ] && [ "$pending" = 0 ] && break
    printf '%s  CI on %s: %s check runs, %s not finished\n' "$(date +%T)" "${sha:0:7}" "${n:-0}" "${pending:-?}"; sleep 20
  done
  c "gh api 'repos/$REPO/commits/$sha/check-runs?per_page=100' -q '.check_runs[] | \"\\(.name)\t\\(.conclusion)\"' | sort"
  bad=$(gh api "repos/$REPO/commits/$sha/check-runs?per_page=100" -q '[.check_runs[] | select(.conclusion != "success" and .conclusion != "skipped")] | length')
  [ "${n:-0}" -gt 0 ] && [ "$bad" = 0 ] || die "CI is not green on PR #$1 (${sha:0:7})"
  echo "CI green on PR #$1 head ${sha:0:7}: $n check runs (on the commit; GitHub does not list workflow_dispatch runs under the PR)"
}

# An open digest PR from an earlier run of this step is reused (no second build)
open_pr() {
  local f="$LOGDIR/p5-$1-pr.txt" n
  [ -f "$f" ] || return 1
  n=$(cat "$f"); [ "$(gh pr view "$n" --repo "$REPO" --json state -q .state 2> /dev/null)" = OPEN ] || return 1
  echo "Reusing the open PR #$n from the earlier run (no new build)"
}

app_wait() {  # Argo CD Application $1 Synced and Healthy, up to $2 s
  local a=$1 max=${2:-900} t0 s; t0=$(date +%s)
  while :; do
    s=$(kubectl -n argocd get application "$a" -o jsonpath='{.status.sync.status}/{.status.health.status}' 2> /dev/null)
    printf '%s  %-22s %s\n' "$(date +%T)" "$a" "${s:-missing}"
    [ "$s" = Synced/Healthy ] && return 0
    [ $(( $(date +%s) - t0 )) -gt "$max" ] && return 1
    sleep 15
  done
}

ingest_wait() {  # the ingest Lambda's "trivy" result after $1 (epoch s); saved to $2
  local fn t0=$1 out=$2 r="" waited=0; fn=$(eo ingest_function)
  while [ "$waited" -lt 600 ]; do
    sleep 15; waited=$(( $(date +%s) - t0 ))
    r=$(aws logs filter-log-events --log-group-name "/aws/lambda/$fn" --start-time "$((t0 * 1000))" \
      --filter-pattern '"\"mode\": \"trivy\""' --query 'events[-1].message' --output json 2> /dev/null | strip)
    [ -n "$r" ] && [ "$r" != null ] && break; r=""
    printf '%s  +%4ds  waiting for the ingest Lambda (S3 notification)\n' "$(date +%T)" "$waited"
  done
  [ -n "$r" ] || die "no trivy result from $fn in 10 minutes: check /aws/lambda/$fn"
  "$PY" -c 'import json,sys; m=json.loads(sys.argv[1]); print(json.dumps(json.loads(m[m.index("{"):]), indent=1))' "$r" | tee "$out"
}

collect_now() {  # run the CronJob once now and wait for the ingest
  local j t0; j="collect-$(date +%H%M%S)"; t0=$(date +%s)
  c "kubectl -n pp-collector create job --from=cronjob/trivy-collector $j" || die "could not start the collector"
  c "kubectl -n pp-collector wait --for=condition=complete job/$j --timeout=300s" || { kubectl -n pp-collector logs "job/$j" | tail -20; die "collector job failed"; }
  c "kubectl -n pp-collector logs job/$j | tail -5"
  ingest_wait "$t0" "$LOGDIR/p5-$1-ingest.json"
}

# Run the tickets workflow with the given -f inputs, wait for it, print its summary (as p2.sh)
run_tickets() {
  local t0 rid=""
  t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  c "gh workflow run tickets.yml --repo $REPO --ref main $*" || die "could not start the tickets workflow"
  for _ in $(seq 1 30); do
    rid=$(gh run list --repo "$REPO" --workflow tickets.yml --event workflow_dispatch --limit 1 --json databaseId,createdAt \
      -q ".[] | select(.createdAt >= \"$t0\") | .databaseId")
    [ -n "$rid" ] && break; sleep 3
  done
  [ -n "$rid" ] || die "the tickets run did not appear"
  gh run watch "$rid" --repo "$REPO" --exit-status --interval 10 > /dev/null; local rc=$?
  gh run view "$rid" --repo "$REPO" --log | sed -nE 's/^[^\t]*\t[^\t]*\t[0-9TZ:.-]+ //p' | grep -E '^(Units|Plan|Writes|Capped|Opened|Updated|Closed|Reopened|Tracking|Scope|  #)' | head -60
  echo "Run: https://github.com/$REPO/actions/runs/$rid"
  return $rc
}

tickets_sync() {  # passes until not capped, then an idempotence check
  for pass in 1 2 3; do
    run_tickets -f mode=sync | tee "$LOGDIR/p5-$1-pass$pass.txt"
    [ "${PIPESTATUS[0]}" = 0 ] || die "tickets pass $pass failed"
    grep -q 'Capped:' "$LOGDIR/p5-$1-pass$pass.txt" || break
  done
  c "gh issue list --repo $REPO --label patchproof --state open --search 'k8s in:title' --limit 50"
}

run() {
# ENIs the VPC CNI created (description aws-K8S-...) still in the VPC after the nodes are gone: wait up to
# 10 min while any is attached (detaching from a terminated node), then delete the available ones.
cni_enis() {
  local vpc=$1 i n e
  for i in $(seq 1 20); do
    n=$(aws ec2 describe-network-interfaces --filters Name=vpc-id,Values="$vpc" Name=description,Values='aws-K8S-*' \
      Name=status,Values=in-use,attaching,detaching --query 'length(NetworkInterfaces)' --output json | strip)
    [ "${n:-0}" = 0 ] && break
    echo "$(date +%T)  $n aws-K8S ENI(s) still attached; waiting 30 s ($i of 20)"
    sleep 30
  done
  echo "aws-K8S ENIs in $vpc (available, to delete):"
  aws ec2 describe-network-interfaces --filters Name=vpc-id,Values="$vpc" Name=description,Values='aws-K8S-*' Name=status,Values=available \
    --query 'NetworkInterfaces[].[NetworkInterfaceId,Description,Status]' --output text | strip
  for e in $(aws ec2 describe-network-interfaces --filters Name=vpc-id,Values="$vpc" Name=description,Values='aws-K8S-*' Name=status,Values=available \
    --query 'NetworkInterfaces[].NetworkInterfaceId' --output text | strip); do
    aws ec2 delete-network-interface --network-interface-id "$e" && echo "deleted $e"
  done
  echo "done: $(aws ec2 describe-network-interfaces --filters Name=vpc-id,Values="$vpc" Name=description,Values='aws-K8S-*' --query 'length(NetworkInterfaces)' --output json | strip) aws-K8S ENI(s) left"
}

case "$STEP" in

cost)
  hdr "cost: the hourly cost and the expected total, before anything is built"; login; venv
  c "aws eks describe-cluster-versions --cluster-type eks --query 'clusterVersions[?versionStatus==\`STANDARD_SUPPORT\`].{version:clusterVersion,status:versionStatus,released:releaseDate,endStandard:endOfStandardSupportDate,endExtended:endOfExtendedSupportDate,default:defaultVersion}' --output json > $LOGDIR/p5-eks-versions.json && cat $LOGDIR/p5-eks-versions.json"
  c "$PY scripts/cost.py p5-prices" || die "a Phase 5 price was not found exactly once"
  c "$PY scripts/cost.py p5-estimate" || die "estimate failed"
  ok "Saved $LOGDIR/p5-eks-versions.json, p5-prices.json, p5-cost-estimate.json"
  ;;

plan)
  hdr "plan: bootstrap (CI role) and eks stacks, nothing applied"; login; venv
  ARN=$(aws sts get-caller-identity --query Arn --output text | strip)
  case "$ARN" in *assumed-role/AWSReservedSSO_*) echo "Caller: an SSO role (it becomes the only cluster admin: enable_cluster_creator_admin_permissions)";;
    *) die "run as your SSO role: the cluster creator becomes the cluster admin";; esac
  IP=$(curl -fsS https://checkip.amazonaws.com | strip) || die "could not find your public IP"
  [[ "$IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "unexpected IP answer"
  printf 'api_allowed_cidrs = ["%s/32"]\n' "$IP" > terraform/eks/p5.auto.tfvars  # git-ignored (*.tfvars)
  echo "EKS API endpoint: public, limited to $IP/32 (terraform/eks/p5.auto.tfvars, git-ignored)"
  c "terraform -chdir=terraform/bootstrap init -input=false -no-color | grep -E 'Successfully|Error|initialized'" || die "bootstrap init failed"
  tfplan bootstrap tfplan "$LOGDIR/p5-bootstrap-plan.txt"
  c "sed -n '/~ resource\\|~ policy/,/^$/p' $LOGDIR/p5-bootstrap-plan.txt | grep -E '^\s+[-+~] |resource' | head -40"
  eks_init
  c "terraform -chdir=terraform/eks validate -no-color" || die "validate failed"
  tfplan eks tfplan "$LOGDIR/p5-eks-plan.txt"
  c "terraform -chdir=terraform/eks show -json tfplan > $LOGDIR/p5-eks-plan.json"
  "$PY" - "$LOGDIR/p5-eks-plan.json" << 'PYCHK' || die "the plan breaks a Phase 5 rule (see above)"
import json, sys
p = json.load(open(sys.argv[1]))
rc = [r for r in p.get("resource_changes", []) if "create" in r["change"]["actions"]]
bad = []
types = {}
for r in rc:
    a = r["change"]["after"] or {}
    types[r["type"]] = types.get(r["type"], 0) + 1
    if r["type"] == "aws_eks_cluster":
        v = a["vpc_config"][0]
        print(f"cluster {a['name']} {a['version']}: public endpoint {v['endpoint_public_access']}, private {v['endpoint_private_access']}, allowed {v['public_access_cidrs']}")
        if "0.0.0.0/0" in v["public_access_cidrs"] or not all(c.endswith("/32") for c in v["public_access_cidrs"]):
            bad.append("the API endpoint is open wider than one /32")
        if not a.get("encryption_config"):
            bad.append("no secrets encryption")
    if r["type"] == "aws_security_group_rule" and a.get("type") == "ingress" and "0.0.0.0/0" in (a.get("cidr_blocks") or []):
        bad.append(f"ingress from 0.0.0.0/0: {r['address']}")
    if r["type"] == "aws_vpc_security_group_ingress_rule" and a.get("cidr_ipv4") == "0.0.0.0/0":
        bad.append(f"ingress from 0.0.0.0/0: {r['address']}")
    if r["type"] == "aws_launch_template":
        m = (a.get("metadata_options") or [{}])[0]
        print(f"launch template: IMDS tokens {m.get('http_tokens')}, hop limit {m.get('http_put_response_hop_limit')}")
        if m.get("http_tokens") != "required" or m.get("http_put_response_hop_limit") != 1:
            bad.append("IMDSv2 with hop limit 1 is not set")
    if r["type"] in ("aws_nat_gateway", "aws_lb", "aws_eip"):
        bad.append(f"{r['type']} would be created (cost)")
print("to create by type: " + ", ".join(f"{k} {v}" for k, v in sorted(types.items())))
for b in bad:
    print("RULE BROKEN: " + b)
sys.exit(1 if bad else 0)
PYCHK
  ok "Both plans saved, NOT applied. Review the two Plan lines above, then: bash scripts/p5.sh apply"
  ;;

apply)
  hdr "apply: bootstrap (CI role change), then the eks stack"; login; venv
  [ -f terraform/eks/tfplan ] || die "run plan first"
  if [ -f terraform/bootstrap/tfplan ]; then
    c "terraform -chdir=terraform/bootstrap apply -input=false -no-color tfplan 2>&1 | tee $LOGDIR/p5-bootstrap-apply.txt | grep -E 'Modifications complete|Creation complete|Error|Apply complete'"
    rm -f terraform/bootstrap/tfplan
    grep -q 'Apply complete' "$LOGDIR/p5-bootstrap-apply.txt" || die "bootstrap apply did not finish"
  fi
  c "terraform -chdir=terraform/eks apply -input=false -no-color tfplan 2>&1 | tee $LOGDIR/p5-eks-apply.txt | grep -E 'Creation complete after|Error|Apply complete' | grep -E 'eks_cluster|node_group|addon|Apply complete|Error'"
  rm -f terraform/eks/tfplan
  grep -q 'Apply complete' "$LOGDIR/p5-eks-apply.txt" || die "apply did not finish: see $LOGDIR/p5-eks-apply.txt"
  c "terraform -chdir=terraform/eks output -no-color"
  FN=$(eo feeds_function)
  invoke_wait "$FN" '{"kev": true, "epss": true}' feeds 300 "$LOGDIR/p5-feeds-result.json"
  ok "Cluster up (the clock runs: about \$0.25/h). Next: bash scripts/p5.sh kubeconfig"
  ;;

kubeconfig)
  hdr "kubeconfig: project-local file, then what the cluster runs"; login
  c "aws eks update-kubeconfig --name $CLUSTER --kubeconfig $KUBECONFIG --alias $CLUSTER" || die "update-kubeconfig failed"
  kube_ok
  c "kubectl version"
  c "kubectl get nodes -o wide"
  c "kubectl get pods -A"
  c "aws eks list-addons --cluster-name $CLUSTER --output text"
  for a in vpc-cni coredns kube-proxy eks-pod-identity-agent; do
    c "aws eks describe-addon --cluster-name $CLUSTER --addon-name $a --query 'addon.{name:addonName,version:addonVersion,status:status}' --output text"
  done
  c "aws eks list-access-entries --cluster-name $CLUSTER --query 'accessEntries' --output text | sed -E 's#role/[^/]+/#role/.../#'"
  c "aws eks list-pod-identity-associations --cluster-name $CLUSTER --query 'associations[].{ns:namespace,sa:serviceAccount}' --output table"
  c "aws eks describe-cluster --name $CLUSTER --query 'cluster.{version:version,platform:platformVersion,endpointPublic:resourcesVpcConfig.endpointPublicAccess,publicCidrs:resourcesVpcConfig.publicAccessCidrs,logging:logging.clusterLogging[0].types,encryption:encryptionConfig[0].resources}' --output json"
  ok "kubectl works through $KUBECONFIG. Next: bash scripts/p5.sh platform"
  ;;

platform)
  hdr "platform: Argo CD (pinned helm install), then everything else from deploy/"; login; kube_ok
  REG=$(reg_host)
  c "helm upgrade --install argocd argo-cd --repo https://argoproj.github.io/argo-helm --version 10.20.14 --namespace argocd --create-namespace -f deploy/argocd/values.yaml --wait --timeout 10m" \
    || die "Argo CD install failed"
  # restrict-registries reads the registry host from here (it holds the account ID: never in Git)
  c "kubectl create namespace kyverno --dry-run=client -o yaml | kubectl apply -f -"
  c "kubectl -n kyverno create configmap pp-registry --from-literal=registry=$REG --dry-run=client -o yaml | kubectl apply -f -"
  c "kubectl apply -f deploy/root.yaml"
  for a in patchproof-root kyverno kyverno-policies trivy-operator trivy-collector; do
    app_wait "$a" 1200 || { kubectl -n argocd get applications; die "$a is not Synced/Healthy"; }
  done
  c "kubectl -n argocd get applications"
  c "kubectl get pods -A -o wide"
  c "kubectl get clusterpolicies"
  c "kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations"
  c "helm list -A"
  c "kubectl top nodes 2> /dev/null || kubectl describe nodes | grep -A8 'Allocated resources'"
  ok "Platform healthy. Next: bash scripts/p5.sh scan-wait"
  ;;

scan-wait)
  hdr "scan-wait: a VulnerabilityReport for every running container"; kube_ok; venv
  c "$PY scripts/k8s.py scan-wait --timeout 2400" || die "not every workload has a report yet: run scan-wait again"
  c "kubectl get vulnerabilityreports -A --no-headers | wc -l | sed 's/^/VulnerabilityReports: /'"
  c "kubectl get sbomreports -A --no-headers | wc -l | sed 's/^/SbomReports: /'"
  ok "Every running container is scanned. Next: bash scripts/p5.sh deploy-old"
  ;;

deploy-old)
  hdr "deploy-old: base-old (CVE-2023-4911) built, signed and attested in CI, rolled out by Argo CD"; login; kube_ok; venv
  PR=$(cat "$LOGDIR/p5-deploy-old-pr.txt" 2> /dev/null)
  if [ -n "$PR" ] && [ "$(gh pr view "$PR" --repo "$REPO" --json state -q .state)" = MERGED ]; then
    echo "PR #$PR is already merged: checking the deployment and the signature only"
  else
    pr_setting
    open_pr deploy-old || build_pr old deploy-old
    PR=$(cat "$LOGDIR/p5-deploy-old-pr.txt")
    pr_checks "$PR"
    echo "Drill setup, not a remediation: this script merges the base-old PR itself (the fix PR is the owner's to merge)."
    c "gh pr merge $PR --repo $REPO --squash --delete-branch" || die "could not merge PR #$PR"
  fi
  OLD=$(values_digest main); [ -n "$OLD" ] || die "no digest in $VALUES on main"
  echo "$OLD" > "$LOGDIR/p5-old-digest.txt"; echo "Old (planted) digest: $OLD"
  REG=$(reg_host)
  c "sed 's#IMAGE_REGISTRY_PLACEHOLDER#$REG#' deploy/apps/patchproof-k8s-app/application.yaml | kubectl apply -f -" || die "could not apply the Application"
  app_wait "$APP" 900 || { kubectl -n argocd get application "$APP" -o yaml | sed -n '/^status:/,$p' | head -60; die "the app did not sync"; }
  c "kubectl -n $NS rollout status deploy/$APP --timeout=300s" || die "rollout failed"
  c "kubectl -n $NS get pods -o custom-columns=POD:.metadata.name,READY:.status.containerStatuses[0].ready,STARTED:.status.containerStatuses[0].state.running.startedAt,IMAGE:.status.containerStatuses[0].imageID"
  c "kubectl -n $NS get deploy,rs,pdb,networkpolicy,svc"
  c "kubectl get ns $NS --show-labels"
  ecr_login "$REG"
  c "cosign verify --key awskms:///alias/$CLUSTER-cosign --insecure-ignore-tlog=true $REG/$APP@$OLD > $LOGDIR/p5-cosign-verify-old.json 2> $LOGDIR/p5-cosign-verify-old.txt; cat $LOGDIR/p5-cosign-verify-old.txt" || die "cosign verify failed"
  c "cosign verify-attestation --key awskms:///alias/$CLUSTER-cosign --insecure-ignore-tlog=true --type spdxjson $REG/$APP@$OLD > /dev/null && echo 'SBOM attestation: verified'" || die "attestation verify failed"
  ok "The signed base-old image runs (2 pods). Next: bash scripts/p5.sh detect"
  ;;

detect)
  hdr "detect: pods running -> Trivy report with $DRILL_CVE"; kube_ok; venv
  OLD=$(cat "$LOGDIR/p5-old-digest.txt" 2> /dev/null) || die "run deploy-old first"
  c "$PY scripts/k8s.py detect --digest $OLD" || die "no detection"
  ok "Detected. Next: bash scripts/p5.sh collect"
  ;;

collect)
  hdr "collect: CronJob now -> S3 snapshot -> ingest Lambda -> findings table"; login; kube_ok; venv
  collect_now collect
  B=$(eo intel_bucket)
  c "aws s3 cp s3://$B/trivy/$CLUSTER/latest.json $LOGDIR/p5-trivy-snapshot.json --only-show-errors"
  ACCT=$(aws sts get-caller-identity --query Account --output text | strip)
  "$PY" scripts/k8s.py fixture "$LOGDIR/p5-trivy-snapshot.json" tests/fixtures/trivy-snapshot.json --account "$ACCT" || die "fixture failed"
  c "$PY -m pytest tests/test_phase5.py -q --no-header -p no:cacheprovider" || die "the mapping tests fail on the real report"
  ok "Stored; tests/fixtures/trivy-snapshot.json is the real report (masked; commit it). Next: bash scripts/p5.sh score"
  ;;

score)
  hdr "score: refresh KEV and EPSS, score every finding, Trivy against Inspector ECR"; login; venv
  c "$PY -m pytest tests/test_scoring.py -q --no-header -p no:cacheprovider" || die "scoring tests fail: nothing scored"
  invoke_wait "$(eo feeds_function)" '{"kev": true, "epss": true}' feeds 300 "$LOGDIR/p5-feeds-result.json"
  # refresh = enrich + score: items stored before this EPSS fetch get their EPSS now (score alone keeps theirs)
  invoke_wait "$(eo ingest_function)" '{"refresh": true}' refresh 900 "$LOGDIR/p5-score-result.json"
  c "$PY scripts/report.py score --json-out $LOGDIR/p5-score.json" || die "some open findings are unscored"
  OLD=$(cat "$LOGDIR/p5-old-digest.txt")
  echo "Inspector ECR scan of the old digest:"
  c "aws inspector2 list-findings --filter-criteria '{\"ecrImageHash\":[{\"comparison\":\"EQUALS\",\"value\":\"$OLD\"}],\"findingStatus\":[{\"comparison\":\"EQUALS\",\"value\":\"ACTIVE\"}]}' --query 'length(findings)' --output text | sed 's/^/active Inspector findings (first page): /'"
  c "$PY scripts/k8s.py crosscheck --digest $OLD --label old" || die "crosscheck failed"
  ok "Scored. Next: bash scripts/p5.sh rank"
  ;;

rank)
  hdr "rank: the KEV unit against severity order, then the k8s unit issues"; login; venv
  c "$PY scripts/k8s.py rank" || die "the drill unit is not in the units file"
  tickets_sync tickets-open
  ok "Ranked; the k8s unit issues are open. Next: bash scripts/p5.sh unsigned-test"
  ;;

unsigned-test)
  hdr "unsigned-test: an image with no signature must be refused; the pods stay as they are"; login; kube_ok; venv
  REG=$(reg_host); TAG="unsigned-$(date +%Y%m%d-%H%M%S)"
  ecr_login "$REG"
  c "docker build --provenance=false --sbom=false --build-arg BASE=patched -t $REG/$APP:$TAG app/k8s -q" || die "build failed"
  c "docker push -q $REG/$APP:$TAG" || die "push failed"
  DIG=$(aws ecr describe-images --repository-name "$APP" --image-ids imageTag="$TAG" --query 'imageDetails[0].imageDigest' --output text | strip)
  echo "Unsigned image: $APP:$TAG @ $DIG (pushed from this laptop, never signed)"
  P0=$(kubectl -n $NS get pods -o jsonpath='{range .items[*]}{.metadata.uid} {.status.containerStatuses[0].imageID}{"\n"}{end}' | sort)
  T0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  # The policy checks pods (autogen off), so the Deployment change itself is accepted: the refusal comes
  # when its new ReplicaSet tries to create a pod. maxUnavailable 0 keeps the old pods; Argo CD's
  # self-heal then puts the Deployment back to what Git says.
  c "kubectl -n $NS set image deploy/$APP app=$REG/$APP@$DIG"
  echo "Waiting 45 s for the new ReplicaSet's pod creation to be refused..."
  sleep 45
  kubectl -n $NS get events --field-selector reason=FailedCreate -o json > "$LOGDIR/p5-unsigned-events.json"
  "$PY" -c 'import json,sys; [print(e["lastTimestamp"] or e["eventTime"], e["involvedObject"]["name"], e["message"]) for e in json.load(open(sys.argv[1]))["items"] if (e["lastTimestamp"] or e["eventTime"] or "") >= sys.argv[2]]' \
    "$LOGDIR/p5-unsigned-events.json" "$T0" | tee "$LOGDIR/p5-unsigned-refusal.txt"
  app_wait "$APP" 300 || echo "Argo CD has not healed the Deployment yet"
  c "kubectl -n $NS get rs -o custom-columns=RS:.metadata.name,DESIRED:.spec.replicas,READY:.status.readyReplicas,IMAGE:.spec.template.spec.containers[0].image"
  P1=$(kubectl -n $NS get pods -o jsonpath='{range .items[*]}{.metadata.uid} {.status.containerStatuses[0].imageID}{"\n"}{end}' | sort)
  D1=$(kubectl -n $NS get deploy $APP -o jsonpath='{.spec.template.spec.containers[0].image}')
  "$PY" - "$LOGDIR/p5-unsigned-refusal.txt" "$P0" "$P1" "$D1" "$DIG" "$TAG" << 'PYCHK' || die "the guardrail test failed (see above)"
import json, sys
f, p0, p1, d1, dig, tag = sys.argv[1:]
msg = open(f, encoding="utf-8").read()
doc = {"refused": "not signed by this repository" in msg or "verify-image-signatures" in msg, "message": msg.strip(),
       "pods_unchanged": p0 == p1 and bool(p0), "deployment_back_to_git": dig not in d1, "deployment_image": d1,
       "unsigned_digest": dig, "tag": tag, "pods_before": p0.split("\n"), "pods_after": p1.split("\n")}
json.dump(doc, open(f.replace("refusal.txt", "test.json"), "w"), indent=1)
print(f"refused by Kyverno: {doc['refused']}; pods unchanged: {doc['pods_unchanged']}; Deployment back to Git: {doc['deployment_back_to_git']}")
sys.exit(0 if doc["refused"] and doc["pods_unchanged"] else 1)
PYCHK
  # Retire the unsigned image now: it never ran, and its Inspector findings would only duplicate the patched image's
  c "aws ecr batch-delete-image --repository-name $APP --image-ids imageTag=$TAG --query '{deleted: imageIds[].imageTag, failures: failures}' --output json"
  ok "Kyverno refused the unsigned image; the pods did not change. Saved $LOGDIR/p5-unsigned-test.json. Next: bash scripts/p5.sh fix"
  ;;

fix)
  hdr "fix: CI rebuilds on base-patched, signs, attests, opens the digest PR"; login; kube_ok; venv
  pr_setting
  open_pr fix || build_pr patched fix
  PR=$(cat "$LOGDIR/p5-fix-pr.txt")
  BR=$(gh pr view "$PR" --repo "$REPO" --json headRefName -q .headRefName)
  NEW=$(values_digest "$BR"); [ -n "$NEW" ] || die "no digest on $BR"
  echo "$NEW" > "$LOGDIR/p5-new-digest.txt"; echo "New (patched) digest: $NEW"
  # Watch the rollout from now on: the samples show whether availability ever dropped (PDB, maxUnavailable 0)
  W="$LOGDIR/p5-rollout-watch.pid"
  if [ -f "$W" ] && kill -0 "$(cat "$W")" 2> /dev/null; then
    echo "The rollout watcher from the earlier run is still sampling (pid $(cat "$W")): $LOGDIR/p5-rollout-watch.log"
  else
    nohup bash scripts/p5.sh rollout-watch > /dev/null 2>&1 &
    echo $! > "$W"
    echo "Rollout watcher started in the background (pid $!): $LOGDIR/p5-rollout-watch.log"
  fi
  pr_checks "$PR"
  echo
  echo "STOP. The change approval is yours: review and merge PR #$PR on GitHub:"
  gh pr view "$PR" --repo "$REPO" --json url -q .url
  echo "Then run: bash scripts/p5.sh sync-wait"
  ;;

rollout-watch)  # internal: started by fix
  kube_ok; venv
  NEW=$(cat "$LOGDIR/p5-new-digest.txt")
  "$PY" scripts/k8s.py rollout --new "$NEW" --timeout 14400
  ;;

sync-wait)
  hdr "sync-wait: the merge -> Argo CD sync -> rolling update"; login; kube_ok; venv
  PR=$(cat "$LOGDIR/p5-fix-pr.txt"); NEW=$(cat "$LOGDIR/p5-new-digest.txt")
  M=$(gh pr view "$PR" --repo "$REPO" --json state,mergedAt,mergeCommit -q '"\(.state) \(.mergedAt) \(.mergeCommit.oid)"')
  read -r STATE MERGED SHA <<< "$M"
  [ "$STATE" = MERGED ] || die "PR #$PR is $STATE: merge it first"
  echo "PR #$PR merged at $MERGED as ${SHA:0:12}"
  t0=$(date +%s); REV=""
  while [ $(( $(date +%s) - t0 )) -lt 900 ]; do
    REV=$(kubectl -n argocd get application "$APP" -o jsonpath='{.status.sync.revisions}' 2> /dev/null)
    S=$(kubectl -n argocd get application "$APP" -o jsonpath='{.status.sync.status}/{.status.health.status}')
    printf '%s  revisions %s  %s\n' "$(date +%T)" "${REV:0:60}" "$S"
    [[ "$REV" == *"$SHA"* ]] && [ "$S" = Synced/Healthy ] && break
    sleep 15
  done
  [[ "$REV" == *"$SHA"* ]] || die "Argo CD has not synced ${SHA:0:12} in 15 minutes"
  SYNCED=$(kubectl -n argocd get application "$APP" -o jsonpath='{.status.operationState.finishedAt}')
  for _ in $(seq 1 60); do [ -f "$LOGDIR/p5-rollout.json" ] && [ "$LOGDIR/p5-rollout.json" -nt "$LOGDIR/p5-fix-pr.txt" ] && break; sleep 10; done
  [ -f "$LOGDIR/p5-rollout.json" ] && [ "$LOGDIR/p5-rollout.json" -nt "$LOGDIR/p5-fix-pr.txt" ] \
    || c "$PY scripts/k8s.py rollout --new $NEW --timeout 600" || die "the rollout did not finish"
  c "kubectl -n $NS rollout status deploy/$APP --timeout=60s"
  c "kubectl -n $NS get pods,rs,pdb -o wide"
  c "kubectl -n $NS get events --field-selector reason=ScalingReplicaSet --sort-by=.lastTimestamp | tail -8"
  "$PY" - "$LOGDIR" "$MERGED" "$SHA" "$SYNCED" << 'PYCHK' || die "availability dropped during the rollout"
import json, sys
d, merged, sha, synced = sys.argv[1:]
r = json.load(open(f"{d}/p5-rollout.json"))
doc = {"merged_at": merged, "merge_sha": sha, "synced_at": synced, "healthy_at": (r.get("last") or {}).get("at"),
       "min_available": r["min_available"], "min_ready_pods": r["min_ready_pods"], "samples": r["samples"]}
json.dump(doc, open(f"{d}/p5-sync-wait.json", "w"), indent=1)
print(json.dumps(doc, indent=1))
sys.exit(0 if r["done"] and r["min_available"] >= 2 else 1)
PYCHK
  ok "Synced with no unavailable replica (min available above). Next: bash scripts/p5.sh verify"
  ;;

verify)
  hdr "verify: Trivy and Inspector clean for the new digest; retire the old image; the unit closes"; login; kube_ok; venv
  OLD=$(cat "$LOGDIR/p5-old-digest.txt"); NEW=$(cat "$LOGDIR/p5-new-digest.txt")
  c "$PY scripts/k8s.py scan-wait --timeout 1800" || die "the new pods have no Trivy report yet: run verify again"
  echo "Inspector ECR on the new digest (wait for its scan):"
  for _ in $(seq 1 40); do
    N=$(aws inspector2 list-findings --filter-criteria "{\"ecrImageHash\":[{\"comparison\":\"EQUALS\",\"value\":\"$NEW\"}]}" --max-results 100 --query 'length(findings)' --output text | strip)
    [ "${N:-0}" -gt 0 ] && break; printf '%s  no Inspector findings yet for the new digest\n' "$(date +%T)"; sleep 30
  done
  c "aws inspector2 list-findings --filter-criteria '{\"ecrImageHash\":[{\"comparison\":\"EQUALS\",\"value\":\"$NEW\"}],\"vulnerabilityId\":[{\"comparison\":\"EQUALS\",\"value\":\"$DRILL_CVE\"}]}' --query 'length(findings)' --output text | sed 's/^/Inspector $DRILL_CVE findings on the new digest: /'"
  echo "Retire the old image (signed, but it must not stay deployable): delete it from ECR"
  c "aws ecr batch-delete-image --repository-name $APP --image-ids imageDigest=$OLD --output json | tee $LOGDIR/p5-retire-old.json"
  c "aws ecr describe-images --repository-name $APP --query 'imageDetails[].{digest:imageDigest,tags:join(\`,\`,imageTags||\`[]\`),type:artifactMediaType,pushed:imagePushedAt}' --output table"
  echo "Waiting for Inspector to close the old image's findings (up to 240 min, as Phase 3's Rescan):"
  t0=$(date +%s)
  while :; do
    A=$(aws inspector2 list-findings --filter-criteria "{\"ecrImageHash\":[{\"comparison\":\"EQUALS\",\"value\":\"$OLD\"}],\"findingStatus\":[{\"comparison\":\"EQUALS\",\"value\":\"ACTIVE\"}]}" --max-results 100 --query 'length(findings)' --output text | strip)
    printf '%s  +%5ds  active findings on the old digest: %s\n' "$(date +%T)" "$(( $(date +%s) - t0 ))" "$A"
    [ "${A:-1}" = 0 ] && break
    [ $(( $(date +%s) - t0 )) -gt 14400 ] && die "Inspector still lists findings on the deleted image: run verify again later"
    sleep 60
  done
  collect_now verify
  invoke_wait "$(eo ingest_function)" '{"refresh": true}' refresh 900 "$LOGDIR/p5-verify-score-result.json"
  c "$PY scripts/k8s.py crosscheck --digest $NEW --label new"
  c "$PY scripts/k8s.py verify --new $NEW --old $OLD --label after" || die "not clean yet (see above)"
  ok "Clean in both sources; the drill unit is closed. Next: bash scripts/p5.sh tickets"
  ;;

tickets)
  hdr "tickets: the drill unit's issue closes by itself"; login; venv
  tickets_sync tickets
  UNIT=$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["drill_unit"]["unit_id"])' "$LOGDIR/p5-rank.json")
  c "gh issue list --repo $REPO --state all --search '$UNIT in:body' --json number,title,state,createdAt,closedAt,url > $LOGDIR/p5-tickets-closed-raw.json && cat $LOGDIR/p5-tickets-closed-raw.json"
  "$PY" - "$LOGDIR" << 'PYCHK' || die "the drill unit's issue is not closed"
import json, sys
d = sys.argv[1]
issues = json.load(open(f"{d}/p5-tickets-closed-raw.json"))
closed = [i for i in issues if i["state"] == "CLOSED"]
doc = {"issue": closed[0] if closed else (issues[0] if issues else None), "closed_at": closed[0]["closedAt"] if closed else None}
json.dump(doc, open(f"{d}/p5-tickets-closed.json", "w"), indent=1)
print(json.dumps(doc, indent=1))
sys.exit(0 if closed else 1)
PYCHK
  ok "The drill issue closed. Next: bash scripts/p5.sh timeline"
  ;;

timeline)
  hdr "timeline: the drill, minutes between steps"; venv
  c "$PY scripts/k8s.py timeline" || die "a step has no time yet (see the table)"
  ;;

reports)
  hdr "reports: before/after and units, then inventory, SLA, POA&M, OSCAL and validation, with Phase 5"; login; venv
  B=$(eo intel_bucket)
  MERGED=$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["merged_at"])' "$LOGDIR/p5-sync-wait.json") || die "run sync-wait first"
  echo "The units file as it stood before the merge (the intel bucket is versioned): the last version before $MERGED"
  c "aws s3api list-object-versions --bucket $B --prefix units/latest.json --query 'Versions[].{v: VersionId, at: LastModified}' --output json > $LOGDIR/p5-units-versions.json"
  VID=$("$PY" - "$LOGDIR/p5-units-versions.json" "$MERGED" << 'PYV'
import json, sys
from datetime import datetime
t = datetime.fromisoformat(sys.argv[2].replace("Z", "+00:00"))
vs = [v for v in json.load(open(sys.argv[1])) if datetime.fromisoformat(v["at"].replace("Z", "+00:00")) < t]
print(max(vs, key=lambda v: v["at"])["v"] if vs else "")
PYV
)
  [ -n "$VID" ] || die "no units file version before $MERGED"
  c "aws s3api get-object --bucket $B --key units/latest.json --version-id $VID $LOGDIR/p5-units-before.json --query '{version: VersionId, modified: LastModified}' --output json"
  c "$PY scripts/report3.py status --as-of $MERGED --json-out $LOGDIR/p5-before.json" || die "status (before) failed"
  c "$PY scripts/report3.py status --json-out $LOGDIR/p5-after.json --units-out $LOGDIR/p5-units-after.json" || die "status (after) failed"
  c "$PY scripts/report3.py compare --before $LOGDIR/p5-before.json --after $LOGDIR/p5-after.json --units-before $LOGDIR/p5-units-before.json --approval-at $MERGED --json-out $LOGDIR/p5-compare.json" \
    || die "compare failed"
  echo "The k8s GitHub Issues (unit or k8s tracking marker in the body): state, unit, times"
  c "gh issue list --repo $REPO --state all --label patchproof --limit 300 --json number,state,stateReason,title,body,createdAt,closedAt > $LOGDIR/p5-github-issues-raw.json"
  "$PY" - "$LOGDIR" << 'PYGH' || die "no k8s issues found"
import json, re, sys
d = sys.argv[1]
units = {u["unit_id"] for n in ("p5-units-before.json", "p5-units-after.json") for u in json.load(open(f"{d}/{n}"))["units"]}
out = []
for i in json.load(open(f"{d}/p5-github-issues-raw.json")):
    body = i.get("body") or ""
    m = re.search(r"<!-- patchproof-unit: (U-[0-9a-f]{10}) -->", body)
    tracking = "<!-- patchproof-tracking: backlog:k8s- -->" in body
    if not tracking and not (m and m.group(1) in units):
        continue
    out.append({"number": i["number"], "state": i["state"].lower(), "state_reason": (i.get("stateReason") or "").lower() or None,
                "title": i["title"], "unit_id": m.group(1) if m else None, "tracking": tracking,
                "created_at": i["createdAt"], "closed_at": i.get("closedAt")})
out.sort(key=lambda x: x["number"])
json.dump({"issues": out}, open(f"{d}/p5-github-issues.json", "w"), indent=1)
print(f"{len(out)} k8s issues: {sum(x['state'] == 'open' for x in out)} open, {sum(x['state'] == 'closed' for x in out)} closed")
sys.exit(0 if out else 1)
PYGH
  bash scripts/p4.sh reports || die "the Phase 4 generators failed"
  ;;

ui)
  hdr "ui: Argo CD through a port-forward (no load balancer), and the links"; login; kube_ok
  kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d | clip.exe \
    && echo "Argo CD admin password copied to the clipboard (not printed). User: admin"
  echo "Links:"
  echo "  Argo CD          https://localhost:8080   (self-signed certificate; this port-forward only)"
  echo "  EKS console      https://us-east-1.console.aws.amazon.com/eks/clusters/$CLUSTER?region=us-east-1"
  echo "  ECR repository   https://us-east-1.console.aws.amazon.com/ecr/repositories/private/<acct>/$APP?region=us-east-1"
  echo "  Inspector        https://us-east-1.console.aws.amazon.com/inspector/v2/home?region=us-east-1#/findings/container-images"
  echo "  k8s-image runs   https://github.com/$REPO/actions/workflows/k8s-image.yml"
  echo "  digest PRs       https://github.com/$REPO/pulls?q=is%3Apr+head%3Ak8s-image"
  echo "  issues           https://github.com/$REPO/issues?q=label%3Apatchproof+k8s"
  echo "Ctrl-C ends the port-forward."
  c "kubectl -n argocd port-forward svc/argocd-server 8080:443"
  ;;

down)
  hdr "down: Argo CD apps, Argo CD, then the eks stack (the bootstrap stack stays)"; login; venv; eks_init
  if kubectl version --request-timeout=10s > /dev/null 2>&1; then
    # The app first, then the root app: the finalizers delete what each one deployed
    c "kubectl -n argocd delete application $APP --ignore-not-found --wait --timeout=5m"
    c "kubectl -n argocd delete application patchproof-root --ignore-not-found --wait --timeout=10m"
    c "kubectl -n argocd get applications 2> /dev/null"
    # webhooksCleanup is off in deploy/apps/kyverno/values.yaml: remove the webhooks so nothing blocks deletes
    c "kubectl delete validatingwebhookconfigurations,mutatingwebhookconfigurations -l webhook.kyverno.io/managed-by=kyverno --ignore-not-found"
    c "helm uninstall argocd -n argocd --wait --timeout 5m"
    c "kubectl get svc -A --field-selector spec.type=LoadBalancer; kubectl get pvc -A"
  else
    echo "The cluster does not answer (expired IP or already gone): Terraform destroys it anyway."
  fi
  VPC=$(tf eks output -raw vpc_id 2> /dev/null | strip)
  # A rerun after a destroy has no p5.auto.tfvars (removed below): the variable is required but unused by a
  # destroy, so pass a placeholder. Earlier destroy files are kept with their timestamp, not overwritten.
  DVAR=()
  [ -f terraform/eks/p5.auto.tfvars ] || DVAR=(-var 'api_allowed_cidrs=["127.0.0.1/32"]')
  if [ -z "$(tf eks state list 2> /dev/null)" ]; then
    echo "The eks stack has no resources in state: already destroyed (its destroy files are left as they are)."
  else
    keep "$LOGDIR"/p5-destroy-plan.txt "$LOGDIR"/p5-destroy.txt "$LOGDIR"/p5-destroy-plan2.txt "$LOGDIR"/p5-destroy2.txt \
      "$LOGDIR"/p5-destroy-plan-eks.txt "$LOGDIR"/p5-destroy-eks.txt "$LOGDIR"/p5-destroy-enis.txt "$LOGDIR"/p5-destroy-plan3.txt
    tfplan eks tfdestroy "$LOGDIR/p5-destroy-plan.txt" -destroy "${DVAR[@]}"
    rm -f terraform/eks/tfdestroy # the full plan is shown for the record; the destroy runs in two parts below
    echo "This destroys the cluster, nodes, VPC, ECR repository (with its images), the findings table, the intel"
    echo "bucket, the Lambdas and turns Inspector EC2 and ECR scanning off. The two KMS keys (EKS secrets, cosign)"
    echo "wait 7 days, then go. Then GitHub Actions is no longer allowed to open pull requests."
    read -r -p "Type yes to destroy: " A; [ "$A" = yes ] || die "cancelled"
    # 1) the cluster and nodes first (module.eks and what depends on it)
    tfplan eks tfdestroy "$LOGDIR/p5-destroy-plan-eks.txt" -destroy -target=module.eks "${DVAR[@]}"
    c "terraform -chdir=terraform/eks apply -input=false -no-color tfdestroy 2>&1 | tee $LOGDIR/p5-destroy-eks.txt | grep -E 'Error|Apply complete'"
    rm -f terraform/eks/tfdestroy
    grep -q 'Apply complete' "$LOGDIR/p5-destroy-eks.txt" || die "cluster destroy did not finish: see $LOGDIR/p5-destroy-eks.txt"
    # 2) ENIs the VPC CNI left behind (description aws-K8S-<instance>): they hold the subnets and the node
    #    security group (README issue 73). Wait while they detach from the terminated nodes, then delete them.
    [ -n "$VPC" ] && cni_enis "$VPC" | tee "$LOGDIR/p5-destroy-enis.txt"
    # 3) everything else
    tfplan eks tfdestroy "$LOGDIR/p5-destroy-plan2.txt" -destroy "${DVAR[@]}"
    c "terraform -chdir=terraform/eks apply -input=false -no-color tfdestroy 2>&1 | tee $LOGDIR/p5-destroy.txt | grep -E 'Destruction complete|Error|Apply complete'"
    rm -f terraform/eks/tfdestroy
    if ! grep -q 'Apply complete' "$LOGDIR/p5-destroy.txt" && [ -n "$VPC" ]; then
      echo "Destroy stopped: deleting ENIs left in $VPC again, then destroying again"
      cni_enis "$VPC" | tee -a "$LOGDIR/p5-destroy-enis.txt"
      tfplan eks tfdestroy "$LOGDIR/p5-destroy-plan3.txt" -destroy "${DVAR[@]}"
      c "terraform -chdir=terraform/eks apply -input=false -no-color tfdestroy 2>&1 | tee $LOGDIR/p5-destroy2.txt | grep -E 'Destruction complete|Error|Apply complete'"
      rm -f terraform/eks/tfdestroy
      grep -q 'Apply complete' "$LOGDIR/p5-destroy2.txt" || die "destroy did not finish: see $LOGDIR/p5-destroy2.txt"
    fi
  fi
  rm -f "$KUBECONFIG" terraform/eks/p5.auto.tfvars
  # Turned on for the digest PRs only (Phase 5): off again, as before the phase
  c "gh api -X PUT repos/$REPO/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false"
  c "gh api repos/$REPO/actions/permissions/workflow"
  ok "EKS stack destroyed; GitHub Actions may no longer open pull requests. Next: bash scripts/p5.sh leftovers"
  ;;

leftovers)
  hdr "leftovers: the Phase 1-4 checks, then Phase 5's (each list should be empty)"; login
  P3_PREFIX=p5 PP_PHASE_LABEL="Phase 5" bash scripts/p3.sh leftovers
  {
    echo; echo "PatchProof Phase 4 and 5 additions, $(date '+%F %T %Z')"
    q() { printf '\n%s\n' "--- $1"; shift; "$@" 2>&1 | strip; }
    q "CloudWatch dashboard patchproof-sla" aws cloudwatch list-dashboards --dashboard-name-prefix patchproof --query 'DashboardEntries[].DashboardName' --output text
    q "EKS clusters" aws eks list-clusters --query 'clusters' --output text
    q "EKS node groups of $CLUSTER" sh -c "aws eks list-nodegroups --cluster-name $CLUSTER --query nodegroups --output text 2> /dev/null || echo 'none (the cluster does not exist)'"
    q "EC2 instances tagged for the cluster (not terminated)" aws ec2 describe-instances --filters "Name=tag:eks:cluster-name,Values=$CLUSTER" "Name=instance-state-name,Values=pending,running,stopping,stopped" --query 'Reservations[].Instances[].InstanceId' --output text
    q "ENIs tagged for the cluster" aws ec2 describe-network-interfaces --filters "Name=tag:cluster.k8s.amazonaws.com/name,Values=$CLUSTER" --query 'NetworkInterfaces[].NetworkInterfaceId' --output text
    q "VPCs named patchproof-k8s*" aws ec2 describe-vpcs --filters "Name=tag:Name,Values=patchproof-k8s*" --query 'Vpcs[].VpcId' --output text
    q "Load balancers (ELBv2) tagged for the cluster" sh -c "aws elbv2 describe-load-balancers --query 'LoadBalancers[].LoadBalancerArn' --output text | tr '\t' '\n' | grep -c . || true"
    q "Classic load balancers" aws elb describe-load-balancers --query 'LoadBalancerDescriptions[].LoadBalancerName' --output text
    q "EBS volumes left by PVCs" aws ec2 describe-volumes --filters "Name=tag-key,Values=kubernetes.io/created-for/pvc/name" --query 'Volumes[].VolumeId' --output text
    q "EBS volumes tagged for the cluster" aws ec2 describe-volumes --filters "Name=tag:eks:cluster-name,Values=$CLUSTER" --query 'Volumes[].VolumeId' --output text
    q "KMS key of the cluster (alias/eks/$CLUSTER): state and deletion date (7-day waiting period)" sh -c "k=\$(aws kms list-aliases --query \"Aliases[?AliasName=='alias/eks/$CLUSTER'].TargetKeyId\" --output text); if [ -n \"\$k\" ]; then aws kms describe-key --key-id \"\$k\" --query 'KeyMetadata.{state:KeyState,deletion:DeletionDate}' --output text; else echo 'alias gone (deleted with the key schedule)'; fi"
    q "KMS cosign signing key (alias/$CLUSTER-cosign)" sh -c "k=\$(aws kms list-aliases --query \"Aliases[?AliasName=='alias/$CLUSTER-cosign'].TargetKeyId\" --output text); if [ -n \"\$k\" ]; then aws kms describe-key --key-id \"\$k\" --query 'KeyMetadata.{state:KeyState,deletion:DeletionDate}' --output text; else echo 'alias gone'; fi"
    q "GitHub Actions may open pull requests (should be false)" gh api "repos/$REPO/actions/permissions/workflow" -q .can_approve_pull_request_reviews
    q "KMS keys pending deletion with an EKS or PatchProof description" sh -c "for k in \$(aws kms list-keys --query 'Keys[].KeyId' --output text); do aws kms describe-key --key-id \$k --query \"KeyMetadata.[KeyState,DeletionDate,Description]\" --output text 2>/dev/null; done | grep -iE 'patchproof|$CLUSTER' || true"
    q "Log groups /aws/eks/$CLUSTER and /aws/lambda/patchproof-*" sh -c "aws logs describe-log-groups --log-group-name-prefix /aws/eks/$CLUSTER --query 'logGroups[].logGroupName' --output text; aws logs describe-log-groups --log-group-name-prefix /aws/lambda/patchproof --query 'logGroups[].logGroupName' --output text"
    q "IAM roles patchproof-k8s*" aws iam list-roles --query "Roles[?starts_with(RoleName,'patchproof-k8s')].RoleName" --output text
    q "Inspector EC2/ECR scanning" aws inspector2 batch-get-account-status --query 'accounts[0].resourceState.{ec2:ec2.status,ecr:ecr.status}' --output text
    q "eks stack resources in state" terraform -chdir=terraform/eks state list
    q "Local kubeconfig" sh -c "ls .kube 2> /dev/null || true"
  } | tee -a "$LOGDIR/p5-teardown.txt"
  ok "Saved to $LOGDIR/p5-teardown.txt"
  ;;

*) sed -n '8,30p' "$0"; exit 1 ;;
esac
}

pp_main "$@"
