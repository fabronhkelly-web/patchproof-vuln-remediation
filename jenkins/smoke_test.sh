#!/usr/bin/env bash
# Smoke test of the Jenkins image (CI: jenkins-image.yml; locally: bash jenkins/smoke_test.sh <image>).
# Starts it with a throwaway admin password (never the real one) and checks that JCasC applied:
# no setup wizard, anonymous gets nothing, admin signs in, CSRF crumbs are on, the agent port is
# off, the pipeline job exists with its 3 parameters, and python3 + boto3 import.
set -euo pipefail
IMAGE=${1:?image}
NAME=pp-jenkins-smoke
DIR=$(mktemp -d)
PW=$(openssl rand -hex 16)
printf '%s' "$PW" > "$DIR/adminPassword"
chmod 0755 "$DIR" # the container runs as uid 1000, not the runner's user
chmod 0444 "$DIR/adminPassword"
cleanup() { docker rm -f "$NAME" > /dev/null 2>&1 || true; rm -rf "$DIR"; }
trap cleanup EXIT

MOUNT=$DIR
command -v cygpath > /dev/null 2>&1 && MOUNT=$(cygpath -w "$DIR") # Git Bash / MSYS2 on Windows: Docker Desktop needs a Windows path
docker run -d --name "$NAME" -p 127.0.0.1:18080:8080 -v "$MOUNT:/run/secrets:ro" \
  -e "JAVA_OPTS=-Djenkins.install.runSetupWizard=false" "$IMAGE" > /dev/null
J=http://127.0.0.1:18080
for i in $(seq 1 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "$J/login" || true)
  [ "$code" = 200 ] && break
  sleep 3
done
[ "$code" = 200 ] || { docker logs "$NAME" | tail -60; echo "FAIL: Jenkins did not start"; exit 1; }
echo "ok   Jenkins answers /login (after about $((i * 3)) s)"

fail() { echo "FAIL: $*"; docker logs "$NAME" 2>&1 | grep -iE 'casc|error|exception' | tail -30; exit 1; }
docker logs "$NAME" 2>&1 | grep -qiE 'ConfiguratorException|Unknown attribute|io.jenkins.plugins.casc.*Exception' && fail "JCasC reported an error"

anon=$(curl -s -o /dev/null -w "%{http_code}" "$J/api/json" || true)
[ "$anon" = 403 ] || fail "anonymous /api/json gave $anon, expected 403"
echo "ok   anonymous: 403"

AUTH=(--user "admin:$PW")
me=$(curl -fsS "${AUTH[@]}" "$J/whoAmI/api/json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])' || true)
[ "$me" = admin ] || fail "signed in as '$me'"
echo "ok   admin signs in"

curl -fsS "${AUTH[@]}" "$J/crumbIssuer/api/json" > /dev/null || fail "no CSRF crumb issuer"
echo "ok   CSRF crumb issuer on"

headers=$(curl -fsS -I "${AUTH[@]}" "$J/")
port=$(printf '%s\n' "$headers" | tr -d '\r' | sed -n 's/^[Xx]-[Ss]sh-[Ee]ndpoint: //p;s/^[Xx]-Jenkins-CLI-Port: //p')
[ -z "$port" ] || fail "an agent/CLI port is advertised: $port"
curl -fsS "${AUTH[@]}" "$J/tcpSlaveAgentListener/" > /dev/null 2>&1 && fail "the inbound agent listener is on"
echo "ok   inbound agent port off"

job=$(curl -fsS "${AUTH[@]}" "$J/job/patchproof-remediation/api/json?tree=name,property%5BparameterDefinitions%5Bname%5D%5D")
python3 - "$job" <<'PY' || fail "pipeline job or its parameters missing"
import json, sys
d = json.loads(sys.argv[1])
names = [p["name"] for prop in d["property"] for p in prop.get("parameterDefinitions") or []]
assert d["name"] == "patchproof-remediation" and names == ["SCOPE", "BAKE_MINUTES", "INJECT_BAD_CHANGE"], names
print("ok   job patchproof-remediation with parameters", ", ".join(names))
PY

execs=$(curl -fsS "${AUTH[@]}" "$J/computer/api/json?tree=computer%5BnumExecutors%5D" | python3 -c 'import json,sys; print(json.load(sys.stdin)["computer"][0]["numExecutors"])')
[ "$execs" = 2 ] || fail "built-in node has $execs executors"
echo "ok   2 executors on the built-in node"

# Jenkins' own declarative linter on the Jenkinsfile (the crumb is tied to the session cookie)
JF=$(dirname "$0")/Jenkinsfile
JAR=.smoke-cookies.txt # relative: works for Linux curl and Windows curl alike
crumb=$(curl -fsS -c "$JAR" "${AUTH[@]}" "$J/crumbIssuer/api/json" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["crumbRequestField"] + ": " + d["crumb"])')
lint=$(curl -fsS -b "$JAR" "${AUTH[@]}" -H "$crumb" -X POST -F "jenkinsfile=<$JF" "$J/pipeline-model-converter/validate")
rm -f "$JAR"
echo "$lint" | grep -q 'Jenkinsfile successfully validated' || fail "Jenkinsfile: $lint"
echo "ok   Jenkinsfile validated by Jenkins' declarative linter"

docker exec "$NAME" /opt/pp/bin/python -c 'import boto3, sys; print("ok   python", sys.version.split()[0], "boto3", boto3.__version__)'
docker exec "$NAME" id -u | grep -qx 1000 || fail "Jenkins does not run as uid 1000"
echo "ok   runs as uid 1000 (jenkins)"
echo "SMOKE TEST PASSED"
