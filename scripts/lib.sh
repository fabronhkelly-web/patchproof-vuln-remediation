#!/usr/bin/env bash
# shellcheck disable=SC2034 # REPO and PY are used by the scripts that source this file
# Helpers shared by scripts/p1.sh-p5.sh (sourced, never run on its own).
# The caller sets STEP, LOGDIR, LOG and PHASE_LABEL first.

export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
export AWS_PROFILE=${AWS_PROFILE:-aws-lab} AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
# The Windows aws CLI prints with cp1252 and dies on systemd's "└─" or "→" in command output
export PYTHONUTF8=1 PYTHONIOENCODING=utf-8

REPO=fabronhkelly-web/patchproof-vuln-remediation
PY=.venv/Scripts/python; [ -x "$PY" ] || PY=.venv/bin/python

# Keep earlier runs: a rerun renames the step's previous log (and plan/apply text) with its timestamp.
keep() { local f; for f in "$@"; do [ -s "$f" ] && mv "$f" "${f%.*}.$(date -r "$f" +%Y%m%d-%H%M%S).${f##*.}"; done; return 0; }
c() { printf '\n\033[1;36m$ %s\033[0m\n' "$*"; bash -o pipefail -c "$*"; }   # show, then run
hdr() { printf '\n\033[1;33m===== PatchProof %s | %s | %s =====\033[0m\n' "$PHASE_LABEL" "$1" "$(date '+%F %T')"; }
ok() { printf '\n\033[1;32m✔ %s\033[0m\n' "$*"; }
die() { printf '\n\033[1;31m✘ %s\033[0m\n' "$*"; exit 1; }
tf() { terraform -chdir=terraform/"$1" "${@:2}"; }
strip() { tr -d '\r'; }

# The CLI can still hold cached role credentials after the SSO token itself has expired, but
# Terraform needs the token. So check the token's expiry (10 minutes margin), not just the CLI.
sso_valid() {
  python - << 'PYCHK'
import datetime, glob, json, os, sys
now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=10)
ok = False
for f in glob.glob(os.path.expanduser("~/.aws/sso/cache/*.json")):
    try:
        d = json.load(open(f))
        if "accessToken" in d and "expiresAt" in d:
            exp = datetime.datetime.fromisoformat(d["expiresAt"].replace("Z", "+00:00"))
            ok = ok or exp > now
    except Exception:
        pass
sys.exit(0 if ok else 1)
PYCHK
}

login() {
  if ! sso_valid || ! aws sts get-caller-identity > /dev/null 2>&1; then
    echo "SSO token expired or about to: aws sso login --sso-session portfolio (click Allow in the browser)"
    aws sso login --sso-session portfolio || die "SSO login failed"
  fi
  aws sts get-caller-identity --query Arn --output text > /dev/null || die "AWS sign-in failed"
}

# Plan into $2 (plan file name) for stack $1, log to $3. A failed plan never leaves a plan file behind.
tfplan() {
  local stack=$1 out=$2 log=$3; shift 3
  rm -f "terraform/$stack/$out"
  printf '\n\033[1;36m$ terraform -chdir=terraform/%s plan -input=false -no-color %s-out=%s > %s 2>&1\033[0m\n' "$stack" "${*:+$* }" "$out" "$log"
  terraform -chdir="terraform/$stack" plan -input=false -no-color "$@" -out="$out" > "$log" 2>&1
  local rc=$?
  grep -E '^Plan:|^No changes|^Error' "$log"
  if [ $rc -ne 0 ] || grep -q '^Error' "$log"; then
    rm -f "terraform/$stack/$out"
    sed -n '/^Error/,+8p' "$log" | head -20
    die "plan failed (exit $rc): nothing saved, see $log"
  fi
}

venv() {  # pinned tools for the report scripts
  [ -x "$PY" ] && return 0
  c "python -m venv .venv && .venv/Scripts/python -m pip install -q -r requirements-dev.txt" || die "could not create .venv"
}

fleet_init() {
  local b; b=$(tf bootstrap output -raw state_bucket 2> /dev/null) || die "run bootstrap and bootstrap-apply first"
  c "terraform -chdir=terraform/fleet init -input=false -no-color -reconfigure -backend-config=bucket=$b | grep -E 'Successfully|Error|initialized'" \
    || die "fleet init failed"
}

ids() { tf fleet output -json fleet 2> /dev/null | "$PY" -c 'import json,sys; print(" ".join(v["instance_id"] for v in json.load(sys.stdin).values()))'; }

# Start a Lambda asynchronously and wait for its own result line in CloudWatch Logs
# (a long synchronous invoke lost its reply from this network: README issues 13 and 14).
#   invoke_wait <function> <payload json> <mode> <max seconds> <saved result file>
invoke_wait() {
  local fn=$1 payload=$2 mode=$3 max=$4 out=$5 t0 result="" waited=0
  t0=$(date +%s)
  c "AWS_MAX_ATTEMPTS=1 aws lambda invoke --function-name $fn --invocation-type Event --cli-binary-format raw-in-base64-out --payload '$payload' $out.invoke --query StatusCode --output json" \
    || die "could not start $fn"
  echo "Started $fn $payload (asynchronous). Waiting for its \"mode\": \"$mode\" result line (up to $max s)..."
  while [ "$waited" -lt "$max" ]; do
    sleep 15; waited=$(( $(date +%s) - t0 ))
    result=$(aws logs filter-log-events --log-group-name "/aws/lambda/$fn" --start-time "$((t0 * 1000))" \
      --filter-pattern "\"\\\"mode\\\": \\\"$mode\\\"\"" --query 'events[0].message' --output json 2> /dev/null | strip)
    [ -n "$result" ] && [ "$result" != null ] && break
    result=""
    printf '%s  +%4ds  %s running\n' "$(date +%T)" "$waited" "$fn"
  done
  [ -n "$result" ] || die "no result from $fn after $max s: check /aws/lambda/$fn"
  # the log line is a JSON string holding the INFO prefix and the result object
  "$PY" -c 'import json,sys; m=json.loads(sys.argv[1]); print(json.dumps(json.loads(m[m.index("{"):]), indent=1))' "$result" | tee "$out"
  echo "$fn took $(( $(date +%s) - t0 )) s (to within 15 s)"
}

# A runner may set PP_EXTRA_MASK to more perl substitutions (p5.sh: node IPs, the EKS endpoint host)
pp_mask_extra() { if [ -n "${PP_EXTRA_MASK:-}" ]; then perl -pe "BEGIN { \$| = 1 } $PP_EXTRA_MASK"; else cat; fi; }

# Hide account IDs and /32 addresses on screen and in the log; `down` stays raw so its prompt shows.
pp_main() {
  if [ "$STEP" = down ]; then run "$@"; exit $?; fi
  run "$@" 2>&1 | sed -u -E 's/(^|[^0-9a-f])[0-9]{12}([^0-9a-f]|$)/\1<acct>\2/g; s/\b[0-9]{1,3}(\.[0-9]{1,3}){3}\/32/<your-ip>\/32/g' \
    | pp_mask_extra | tee >(sed -u -E 's/\x1b\[[0-9;]*m//g' > "$LOG")
  exit "${PIPESTATUS[0]}"
}
