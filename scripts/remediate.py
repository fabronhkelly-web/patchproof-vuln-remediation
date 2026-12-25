#!/usr/bin/env python3
"""PatchProof remediation pipeline helper: the AWS work behind each Jenkinsfile stage.

Runs inside the Jenkins container with the Jenkins INSTANCE ROLE (no stored keys). Each stage
is one command; state is kept in evidence/state.json in the workspace and copied, with every
other piece of evidence, to s3://$PP_ARTIFACTS_BUCKET/runs/<run>/.

    preflight       caller identity, targets Online in SSM, units in scope, before counts
    change-request  the plan as JSON (+ its SHA-256) in the artifacts bucket
    approve         who approved, when, and the plan's SHA-256 (change-control evidence)
    rollout         one patch group, one instance at a time: pre-patch AMI, Patch Manager,
                    Ansible, reboot, health; halts at the first failure
    rollback        replace the failed instance's root volume from its pre-patch AMI, verify
    rescan          wait for Inspector to rescan every patched instance, before/after counts

Everything on an instance goes through SSM Run Command (AWS-RunPatchBaseline,
AWS-ApplyAnsiblePlaybooks, AWS-RunShellScript). There is no SSH anywhere.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

PROJECT_TAG = "patchproof-vuln-remediation"
TIERS = ("P1", "P2", "P3", "P4")
GROUPS = ("canary", "prod")  # Jenkins may change these two only (its role enforces it too)
REPO_ROOT = Path(__file__).resolve().parents[1]
PKG_DIGEST = REPO_ROOT / "ansible" / "playbooks" / "files" / "pkg_digest.sh"
EVIDENCE = Path(os.environ.get("PP_EVIDENCE_DIR", "evidence"))
STATE = EVIDENCE / "state.json"
BUNDLE_POINTER = "ansible/latest.json"
MAX_FIX_PACKAGES = 60
# AWS-ApplyAnsiblePlaybooks' allowedPattern for ExtraVariables (no spaces, | : ( ) ; & in values)
EXTRA_VARS_RE = re.compile(r"^\w+=[^\s|:();&]+(\s+\w+=[^\s|:();&]+)*$")
TERMINAL = {"Success", "Failed", "TimedOut", "Cancelled", "Cancelling", "Undeliverable", "Terminated"}


# --- small helpers -------------------------------------------------------------------
def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg):
    print(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}", flush=True)


def canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), default=str).encode()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def parse_scope(text):
    """'P1,P2 canary,prod' -> (['P1','P2'], ['canary','prod']). Groups keep their order (rollout order)."""
    parts = (text or "").split()
    if len(parts) != 2:
        raise ValueError(f"SCOPE must be '<tiers> <groups>', e.g. 'P1,P2 canary,prod', not {text!r}")
    tiers = [t.strip().upper() for t in parts[0].split(",") if t.strip()]
    groups = [g.strip().lower() for g in parts[1].split(",") if g.strip()]
    bad = [t for t in tiers if t not in TIERS] + [g for g in groups if g not in GROUPS]
    if bad or not tiers or not groups:
        raise ValueError(f"SCOPE has values outside {TIERS} / {GROUPS}: {bad or text}")
    if groups[0] != "canary" and "canary" in groups:
        raise ValueError("canary must come first")
    return tiers, groups


def evidence_fields(text):
    """Every 'PP-EVIDENCE k=v k=v' line in a command's output, merged into one dict."""
    out = {}
    for m in re.finditer(r"PP-EVIDENCE ([^\"\n\\]*)", text or ""):
        for kv in m.group(1).split():
            if "=" in kv:
                k, v = kv.split("=", 1)
                out[k] = v
    return out


def failure_text(r, limit=600):
    """Why a step failed: Ansible's last fatal line if there is one, else the end of its output."""
    text = (r.get("stdout") or "") + (r.get("stderr") or "")
    fatal = [ln.strip() for ln in text.splitlines() if "fatal:" in ln or "FAILED!" in ln]
    return (fatal[-1] if fatal else text.strip())[-limit:] if text else ""


SSM_STDOUT_LIMIT = 24000


def is_truncated(text):
    """True when get_command_invocation cut the output short (it keeps the first 24,000 characters)."""
    return "--Output truncated--" in (text or "") or len(text or "") >= SSM_STDOUT_LIMIT


def extra_vars(**kw):
    """ExtraVariables for AWS-ApplyAnsiblePlaybooks: empty values left out, checked against its pattern."""
    pairs = [f"{k}={v}" for k, v in kw.items() if v not in (None, "", [])]
    text = " ".join(pairs) or "SSM=True"
    if not EXTRA_VARS_RE.match(text):
        raise ValueError(f"ExtraVariables not accepted by AWS-ApplyAnsiblePlaybooks: {text}")
    return text


# --- units and the plan (pure, tested) ---------------------------------------------------
def units_in_scope(units, tiers, groups):
    return [u for u in units if u.get("tier") in tiers and u.get("patch_group") in groups]


def instance_work(units, name):
    """What the playbooks get for one instance: package@unit pairs (fixable, not kernel), kernel units, all units."""
    mine = [u for u in units if name in (u.get("resources") or [])]
    fix, kernel = [], []
    for u in mine:
        if not u.get("fixable"):
            continue
        if u.get("family") == "kernel":
            kernel.append(u["unit_id"])
            continue
        fix += [f"{p}@{u['unit_id']}" for p in u.get("package_names") or [] if re.fullmatch(r"[A-Za-z0-9.+_-]+", p)]
    return {
        "units": [u["unit_id"] for u in mine],
        "fix_packages": ",".join(sorted(set(fix))[:MAX_FIX_PACKAGES]),
        "kernel_units": ",".join(sorted(kernel)),
        "os_units": ",".join(sorted(u["unit_id"] for u in mine if u.get("fixable"))),
    }


def build_plan(run, scope, tiers, groups, instances, units_doc, bundle, bake, inject, build_url, pre):
    units = units_in_scope(units_doc.get("units", []), tiers, groups)
    rollout = []
    for g in groups:
        members = []
        for inst in sorted((i for i in instances if i["patch_group"] == g), key=lambda i: i["name"]):
            work = instance_work(units, inst["name"])
            if not work["units"]:
                continue  # nothing in scope on this instance: it is not changed
            members.append(
                {
                    **inst,
                    **work,
                    "prepatch_ami_name": f"pp-prepatch-{inst['name']}-{run}",
                    "pre_pkg_sha256": pre.get(inst["id"], {}).get("pkg_sha256"),
                    "bad_change": bool(inject and g == "canary" and not members),  # first canary only
                }
            )
        rollout.append({"group": g, "instances": members})
    kev = sorted({c["cve"] for u in units for c in u.get("kev_cves") or []})
    due = sorted(u["due_date"] for u in units if u.get("due_date"))
    return {
        "run": run,
        "created_at": now(),
        "jenkins_build_url": build_url,
        "scope": {"text": scope, "tiers": tiers, "groups": groups},
        "bake_minutes": bake,
        "inject_bad_change": inject,
        "units_file": {k: units_doc.get(k) for k in ("generated_at", "rule_version")},
        "ansible_bundle": bundle,
        "method": {
            "os_patching": "AWS-RunPatchBaseline Scan, then Install, RebootIfNeeded (PatchProof security baselines)",
            "beyond_patch": "fix_beyond_patch.yml via AWS-ApplyAnsiblePlaybooks (S3 bundle), twice, reboot between",
            "health": "restart_app.yml / health.yml + EC2 status checks + SSM PingStatus Online",
            "prepatch_image": "CreateImage NoReboot=true after `sync` (crash-consistent; no outage before the change)",
            "rollback": "CreateReplaceRootVolumeTask, pre-patch ImageId: same instance ID, tags and Terraform state",
            "order": "canary one at a time, bake, health again; then prod one at a time; halt at the first failure",
        },
        "rollout": rollout,
        "units": [
            {
                k: u.get(k)
                for k in ("unit_id", "tier", "score", "due_date", "due_basis", "action", "findings", "resources")
            }
            | {"kev_cves": [c["cve"] for c in u.get("kev_cves") or []]}
            for u in units
        ],
        "kev_cves": kev,
        "earliest_due": due[0] if due else None,
    }


def plan_text(plan):
    lines = [
        f"Change {plan['run']}: scope {plan['scope']['text']}, bake {plan['bake_minutes']} min"
        + (", DRILL: bad change on the first canary" if plan["inject_bad_change"] else ""),
        f"Units: {len(plan['units'])} ({dict(Counter(u['tier'] for u in plan['units']))}), "
        f"KEV CVEs: {len(plan['kev_cves'])}, earliest due {plan['earliest_due']}",
    ]
    for step in plan["rollout"]:
        lines.append(f"{step['group']}:")
        for i in step["instances"]:
            lines.append(
                f"  {i['name']} ({i['os']}): {len(i['units'])} units; pre-patch AMI {i['prepatch_ami_name']}"
                + ("; BAD CHANGE (drill)" if i["bad_change"] else "")
            )
    lines.append("Top units by due date:")
    for u in sorted(plan["units"], key=lambda u: (u["due_date"] or "9999", -(u["score"] or 0)))[:12]:
        kev = f" KEV {','.join(u['kev_cves'][:3])}" if u["kev_cves"] else ""
        lines.append(f"  {u['tier']} due {u['due_date']} {u['unit_id']} {u['action'][:90]}{kev}")
    lines.append(f"Rollback: {plan['method']['rollback']}")
    return "\n".join(lines)


def count_table(items, ids):
    """Open findings per instance: by tier, KEV findings and KEV CVEs."""
    out = {i: {"tiers": Counter(), "kev_findings": 0, "kev_cves": set()} for i in ids}
    for it in items:
        rid = it.get("resource_id")
        if rid not in out or it.get("status") != "OPEN":
            continue
        out[rid]["tiers"][it.get("risk_tier") or "unscored"] += 1
        if it.get("kev"):
            out[rid]["kev_findings"] += 1
            out[rid]["kev_cves"].add(it.get("cve"))
    return {
        i: {"tiers": dict(v["tiers"]), "kev_findings": v["kev_findings"], "kev_cves": sorted(v["kev_cves"])}
        for i, v in out.items()
    }


# --- AWS -------------------------------------------------------------------------------
def ec2_aggregation_request(ids):
    """ListFindingAggregations arguments: severity counts per EC2 instance (tested against botocore's model)."""
    return {
        "aggregationType": "AWS_EC2_INSTANCE",
        "aggregationRequest": {
            "ec2InstanceAggregation": {"instanceIds": [{"comparison": "EQUALS", "value": i} for i in ids]}
        },
    }


class Aws:
    def __init__(self, session=None):
        import boto3  # imported here so the pure functions above test without boto3 credentials

        self.s = session or boto3.Session()
        self.region = self.s.region_name or os.environ.get("AWS_REGION", "us-east-1")
        c = self.s.client
        self.ssm, self.ec2, self.s3, self.sts, self.inspector = (
            c("ssm"),
            c("ec2"),
            c("s3"),
            c("sts"),
            c("inspector2"),
        )
        self.ddb = self.s.resource("dynamodb")
        self.artifacts = os.environ["PP_ARTIFACTS_BUCKET"]
        self.intel = os.environ["PP_INTEL_BUCKET"]
        self.table = os.environ["PP_FINDINGS_TABLE"]

    # S3
    def put(self, key, body, content_type="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body, indent=1, default=str).encode()
        r = self.s3.put_object(Bucket=self.artifacts, Key=key, Body=data, ContentType=content_type)
        return r.get("VersionId")

    def get_json(self, bucket, key):
        r = self.s3.get_object(Bucket=bucket, Key=key)
        return json.loads(r["Body"].read()), r.get("VersionId")

    # Fleet
    def fleet(self, groups):
        pages = self.ec2.get_paginator("describe_instances").paginate(
            Filters=[
                {"Name": "tag:Project", "Values": [PROJECT_TAG]},
                {"Name": "tag:PatchGroup", "Values": list(groups)},
                {"Name": "instance-state-name", "Values": ["running"]},
            ]
        )
        out = []
        for page in pages:
            for r in page["Reservations"]:
                for i in r["Instances"]:
                    t = {x["Key"]: x["Value"] for x in i.get("Tags", [])}
                    out.append(
                        {
                            "id": i["InstanceId"],
                            "name": t.get("Name", i["InstanceId"]),
                            "os": t.get("OS", "unknown"),
                            "patch_group": t.get("PatchGroup"),
                            "criticality": t.get("Criticality"),
                            "exposure": t.get("Exposure"),
                            "root_device": i.get("RootDeviceName"),
                        }
                    )
        return sorted(out, key=lambda i: i["name"])

    def ssm_ping(self, ids):
        out = {}
        pages = self.ssm.get_paginator("describe_instance_information").paginate(
            Filters=[{"Key": "InstanceIds", "Values": list(ids)}]
        )
        for page in pages:
            for i in page["InstanceInformationList"]:
                out[i["InstanceId"]] = i["PingStatus"]
        return out

    def wait_online(self, iid, timeout=900):
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.ssm_ping([iid]).get(iid) == "Online":
                return True
            time.sleep(15)
        return False

    def ec2_status_ok(self, iid, timeout=900):
        t0 = time.time()
        while time.time() - t0 < timeout:
            st = self.ec2.describe_instance_status(InstanceIds=[iid], IncludeAllInstances=True)["InstanceStatuses"]
            if st and st[0]["InstanceStatus"]["Status"] == "ok" and st[0]["SystemStatus"]["Status"] == "ok":
                return True
            time.sleep(15)
        return False

    # Run Command
    def run(self, iid, document, params, comment, prefix, timeout=3600):
        """Send one command to one instance and wait for it. Output also goes to the artifacts bucket."""
        t0 = time.time()
        cid = self.ssm.send_command(
            InstanceIds=[iid],
            DocumentName=document,
            Parameters=params,
            Comment=comment[:100],
            TimeoutSeconds=600,  # delivery timeout; the document's own executionTimeout limits the run
            OutputS3BucketName=self.artifacts,
            OutputS3KeyPrefix=prefix,
        )["Command"]["CommandId"]
        log(f"  {document} {comment} -> command {cid}")
        inv = {}
        while time.time() - t0 < timeout:
            time.sleep(10)
            try:
                inv = self.ssm.get_command_invocation(CommandId=cid, InstanceId=iid)
            except self.ssm.exceptions.InvocationDoesNotExist:
                continue
            if inv["Status"] in TERMINAL:
                break
        status = inv.get("Status", "Unknown")
        if status not in TERMINAL:
            status = "TimedOut"
        # Two API limits: a multi-step document (AWS-ApplyAnsiblePlaybooks: downloadContent,
        # runShellScript) returns no output without a PluginName, and any output is cut at
        # 24,000 characters. The command's S3 output has every step, whole.
        stdout = inv.get("StandardOutputContent", "")
        if not stdout or is_truncated(stdout):
            stdout = self.full_output(prefix, cid, iid, "stdout") or stdout
        stderr = inv.get("StandardErrorContent", "")
        if status != "Success" and (not stderr or is_truncated(stderr)):
            stderr = self.full_output(prefix, cid, iid, "stderr") or stderr
        return {
            "document": document,
            "command_id": cid,
            "status": status,
            "seconds": int(time.time() - t0),
            "stdout": stdout,
            "stderr": stderr,
            "evidence": evidence_fields(stdout),
        }

    def full_output(self, prefix, cid, iid, stream="stdout"):
        """One stream of every step of a command, whole, from its S3 output (steps in name order)."""
        base = f"{prefix.rstrip('/')}/{cid}/{iid}/"
        keys = []
        for page in self.s3.get_paginator("list_objects_v2").paginate(Bucket=self.artifacts, Prefix=base):
            keys += [o["Key"] for o in page.get("Contents", []) if o["Key"].endswith("/" + stream)]
        parts = [self.s3.get_object(Bucket=self.artifacts, Key=k)["Body"].read() for k in sorted(keys)]
        return b"".join(parts).decode("utf-8", "replace")

    def shell(self, iid, script, comment, prefix, timeout=1800):
        lines = script.splitlines() if isinstance(script, str) else script
        params = {"commands": lines, "executionTimeout": [str(timeout)]}
        return self.run(iid, "AWS-RunShellScript", params, comment, prefix, timeout + 120)

    def playbook(self, iid, bundle, playbook, extra, prefix, timeout=3600):
        params = {
            "SourceType": ["S3"],
            "SourceInfo": [json.dumps({"path": f"https://s3.amazonaws.com/{self.artifacts}/{bundle['key']}"})],
            "InstallDependencies": ["False"],
            "PlaybookFile": [f"playbooks/{playbook}"],
            "ExtraVariables": [extra],
            "Check": ["False"],
            "Verbose": ["-v"],
            "TimeoutSeconds": [str(timeout)],
        }
        return self.run(iid, "AWS-ApplyAnsiblePlaybooks", params, playbook, prefix, timeout + 120)

    # Findings
    def inspector_counts(self, ids):
        r = self.inspector.list_finding_aggregations(**ec2_aggregation_request(ids))
        out = {i: {"all": 0, "critical": 0, "high": 0, "medium": 0} for i in ids}
        for resp in r.get("responses", []):
            a = resp["ec2InstanceAggregation"]
            out[a["instanceId"]] = {k: int(v) for k, v in (a.get("severityCounts") or {}).items()}
        return out

    def table_counts(self, ids):
        table = self.ddb.Table(self.table)
        items, kw = [], {"ProjectionExpression": "resource_id, #s, risk_tier, kev, cve"}
        kw["ExpressionAttributeNames"] = {"#s": "status"}
        while True:
            page = table.scan(**kw)
            items += page["Items"]
            if "LastEvaluatedKey" not in page:
                break
            kw["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        return count_table(items, ids)

    def last_scanned(self, iid):
        r = self.inspector.list_coverage(filterCriteria={"resourceId": [{"comparison": "EQUALS", "value": iid}]})
        cov = r.get("coveredResources") or [{}]
        ts = cov[0].get("lastScannedAt")
        return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else None


# --- state ---------------------------------------------------------------------------------
def load_state():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save_state(aws, state):
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state, indent=1, default=str))
    aws.put(f"runs/{state['run']}/state.json", state)


def step(record, name, result=None, **extra):
    entry = {"step": name, "at": now(), **extra}
    if result is not None:
        entry.update({k: result[k] for k in ("document", "command_id", "status", "seconds", "evidence")})
    record.setdefault("steps", []).append(entry)
    log(f"  {name}: {entry.get('status', 'ok')} {entry.get('evidence', '') or ''}")
    return entry


ENSURE_TOOLS = """set -eu  # POSIX sh: Run Command runs scripts with sh (dash on Ubuntu)
export DEBIAN_FRONTEND=noninteractive
if ! command -v ansible-playbook > /dev/null 2>&1 || ! command -v unzip > /dev/null 2>&1; then
  if command -v apt-get > /dev/null 2>&1; then
    apt-get update -q && apt-get install -y -q ansible-core unzip python3-apt
  elif dnf install -y -q ansible-core unzip; then
    true
  else
    dnf install -y -q python3-pip unzip && python3 -m pip install -q 'ansible-core>=2.15,<2.16'
  fi
fi
echo "PP-EVIDENCE ansible=$(ansible-playbook --version | head -1 | tr ' ' '_')"
"""

REBOOT_IF_NEEDED = """set -u
M=/var/lib/patchproof/rebooted-{token}
if [ -f "$M" ]; then echo "PP-EVIDENCE reboot=done kernel=$(uname -r)"; exit 0; fi
need=no
[ -f /var/run/reboot-required ] && need=yes
[ -f /var/lib/patchproof/reboot-required ] && need=yes
if command -v dnf > /dev/null 2>&1 && dnf needs-restarting --help > /dev/null 2>&1; then
  dnf needs-restarting -r > /dev/null 2>&1; [ $? -eq 1 ] && need=yes
fi
if [ "$need" = yes ]; then
  mkdir -p /var/lib/patchproof && touch "$M" && rm -f /var/lib/patchproof/reboot-required
  echo "PP-EVIDENCE reboot=needed kernel=$(uname -r)"
  exit 194
fi
echo "PP-EVIDENCE reboot=not-needed kernel=$(uname -r)"
"""


# --- stages ------------------------------------------------------------------------------
def cmd_preflight(aws, a):
    tiers, groups = parse_scope(a.scope)
    who = aws.sts.get_caller_identity()["Arn"]
    log(f"Caller: {re.sub(r'[0-9]{12}', '<acct>', who)} (the Jenkins instance role; no stored keys)")
    if ":assumed-role/" not in who or "jenkins" not in who:
        log("WARNING: not running as the Jenkins instance role")
    units_doc, units_version = aws.get_json(aws.intel, "units/latest.json")
    instances = aws.fleet(groups)
    ping = aws.ssm_ping([i["id"] for i in instances])
    offline = [i["name"] for i in instances if ping.get(i["id"]) != "Online"]
    log(
        f"Targets ({', '.join(groups)}): " + ", ".join(f"{i['name']}={ping.get(i['id'], 'missing')}" for i in instances)
    )
    if not instances or offline:
        sys.exit(f"HALT preflight: not every target is Online in SSM: {offline or 'no instances'}")
    units = units_in_scope(units_doc["units"], tiers, groups)
    log(f"Units file {units_doc.get('generated_at')} rule {units_doc.get('rule_version')}: {len(units)} units in scope")
    for u in units:
        kev = ",".join(c["cve"] for c in u.get("kev_cves") or [])
        log(
            f"  {u['tier']} {u['unit_id']} due {u['due_date']} {u['patch_group']}/{u['platform']} {u['family']}"
            f" ({u['findings']} findings) {('KEV ' + kev) if kev else ''}"
        )
    bundle, _ = aws.get_json(aws.artifacts, BUNDLE_POINTER)
    log(f"Ansible bundle {bundle['key']} sha256 {bundle['sha256'][:16]}...")
    ids = [i["id"] for i in instances]
    pre = {}
    for inst in instances:  # read-only: the installed-package digest, for the rollback proof
        r = aws.shell(inst["id"], PKG_DIGEST.read_text(), "pkg digest (preflight)", f"runs/{a.run}/ssm/{inst['name']}")
        if r["status"] != "Success":
            sys.exit(f"HALT preflight: package digest failed on {inst['name']}: {r['stderr'][-300:]}")
        pre[inst["id"]] = r["evidence"]
    before = {"at": now(), "inspector": aws.inspector_counts(ids), "table": aws.table_counts(ids)}
    state = {
        "run": a.run,
        "scope": a.scope,
        "tiers": tiers,
        "groups": groups,
        "instances": instances,
        "units_version": units_version,
        "bundle": bundle,
        "preflight": pre,
        "before": before,
        "units_doc": units_doc,
    }
    aws.put(f"runs/{a.run}/before.json", before)
    save_state(aws, state)
    for inst in instances:
        b, t = before["inspector"][inst["id"]], before["table"][inst["id"]]
        log(f"Before {inst['name']}: Inspector {b.get('all', 0)} open; tiers {t['tiers']}; KEV {t['kev_findings']}")


def cmd_change_request(aws, a):
    st = load_state()
    plan = build_plan(
        st["run"],
        st["scope"],
        st["tiers"],
        st["groups"],
        st["instances"],
        st["units_doc"],
        st["bundle"],
        a.bake,
        a.inject_bad_change,
        os.environ.get("BUILD_URL"),
        st["preflight"],
    )
    plan["units_file"]["s3_version_id"] = st["units_version"]
    body = canonical(plan)
    digest = sha256(body)
    version = aws.put(f"runs/{st['run']}/plan.json", body)
    st.update(plan=plan, plan_sha256=digest, plan_version_id=version)
    save_state(aws, st)
    text = plan_text(plan) + f"\nPlan SHA-256: {digest}"
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "plan.txt").write_text(text)
    print(text, flush=True)
    if not any(s["instances"] for s in plan["rollout"]):
        sys.exit("HALT: nothing in scope to change")


def cmd_approve(aws, a):
    st = load_state()
    stored = aws.s3.get_object(Bucket=aws.artifacts, Key=f"runs/{st['run']}/plan.json", VersionId=st["plan_version_id"])
    digest = sha256(stored["Body"].read())
    if digest != st["plan_sha256"]:
        sys.exit(f"HALT: the stored plan changed after the change request ({digest} != {st['plan_sha256']})")
    approval = {
        "run": st["run"],
        "approver": a.approver,
        "approved_at": now(),
        "plan_key": f"runs/{st['run']}/plan.json",
        "plan_version_id": st["plan_version_id"],
        "plan_sha256": digest,
        "jenkins_build_url": os.environ.get("BUILD_URL"),
        "requested_at": st["plan"]["created_at"],
    }
    aws.put(f"runs/{st['run']}/approval.json", approval)
    st["approval"] = approval
    save_state(aws, st)
    log(f"Approved by {a.approver} at {approval['approved_at']}; plan SHA-256 {digest}")


def health(aws, st, inst, rec, playbook="health.yml", label="health"):
    pfx = f"runs/{st['run']}/ssm/{inst['name']}"
    r = aws.playbook(inst["id"], st["bundle"], playbook, extra_vars(pp_run=st["run"]), pfx)
    step(rec, label, r)
    ec2_ok = aws.ec2_status_ok(inst["id"], timeout=600)
    online = aws.wait_online(inst["id"], timeout=300)
    step(rec, f"{label}-aws", status="ok" if ec2_ok and online else "Failed", ec2_status_ok=ec2_ok, ssm_online=online)
    if r["status"] != "Success":
        return f"{playbook} failed: {failure_text(r)}"
    if not (ec2_ok and online):
        return f"EC2 status checks ok={ec2_ok}, SSM Online={online}"
    return None


def change_instance(aws, st, inst):
    """Every step for one instance. Returns (record, failure reason or None)."""
    run, pfx = st["run"], f"runs/{st['run']}/ssm/{inst['name']}"
    rec = {"instance": inst["id"], "name": inst["name"], "started_at": now()}
    st.setdefault("changes", {})[inst["name"]] = rec

    def must(name, r):
        step(rec, name, r)
        return None if r["status"] == "Success" else f"{name}: {r['status']} {failure_text(r)}"

    if err := must("tooling", aws.shell(inst["id"], ENSURE_TOOLS, "ansible-core + unzip", pfx)):
        return rec, err
    r = aws.shell(inst["id"], PKG_DIGEST.read_text(), "pkg digest (pre-patch)", pfx)
    if err := must("pkg-digest-before", r):
        return rec, err
    rec["pre_pkg"] = r["evidence"]
    # Pre-patch AMI. NoReboot: no outage before the change; `sync` first flushes the page cache.
    aws.shell(inst["id"], "sync", "sync before CreateImage", pfx, timeout=120)
    t0 = time.time()
    tags = [
        {"Key": "Project", "Value": PROJECT_TAG},
        {"Key": "Purpose", "Value": "prepatch"},
        {"Key": "Instance", "Value": inst["name"]},
        {"Key": "Run", "Value": run},
        {"Key": "Name", "Value": inst["prepatch_ami_name"]},
    ]
    ami = aws.ec2.create_image(
        InstanceId=inst["id"],
        Name=f"{inst['prepatch_ami_name']}-{int(t0)}",
        Description=f"PatchProof pre-patch image of {inst['name']} for {run}",
        NoReboot=True,
        TagSpecifications=[{"ResourceType": "image", "Tags": tags}, {"ResourceType": "snapshot", "Tags": tags}],
    )["ImageId"]
    rec["prepatch_ami"] = ami
    save_state(aws, st)
    log(f"  pre-patch AMI {ami}: waiting until available")
    aws.ec2.get_waiter("image_available").wait(ImageIds=[ami], WaiterConfig={"Delay": 15, "MaxAttempts": 120})
    step(rec, "prepatch-ami", status="Success", image_id=ami, seconds=int(time.time() - t0))

    rec["patch_started_at"] = now()
    base = {"Operation": ["Scan"], "RebootOption": ["NoReboot"]}
    if err := must("patch-scan", aws.run(inst["id"], "AWS-RunPatchBaseline", base, "scan", pfx)):
        return rec, err
    install = {"Operation": ["Install"], "RebootOption": ["RebootIfNeeded"]}
    if err := must("patch-install", aws.run(inst["id"], "AWS-RunPatchBaseline", install, "install", pfx)):
        return rec, err
    aws.wait_online(inst["id"])
    r = aws.shell(inst["id"], PKG_DIGEST.read_text(), "pkg digest (after Patch Manager)", pfx)
    step(rec, "pkg-digest-after-patch-manager", r)  # records whether Patch Manager moved the AL2023 release

    xv = extra_vars(
        pp_run=run,
        pp_fix_packages=inst["fix_packages"],
        pp_kernel_units=inst["kernel_units"],
        pp_os_units=inst["os_units"],
    )
    for n in (1, 2):  # pass 2 runs on the new kernel, so the old kernels can go
        if err := must(
            f"fix-beyond-patch-{n}", aws.playbook(inst["id"], st["bundle"], "fix_beyond_patch.yml", xv, pfx)
        ):
            return rec, err
        r = aws.shell(inst["id"], REBOOT_IF_NEEDED.format(token=f"{run}-{n}"), f"reboot if needed ({n})", pfx)
        if err := must(f"reboot-{n}", r):
            return rec, err
        aws.wait_online(inst["id"])
    if err := health(aws, st, inst, rec, "restart_app.yml", "restart-and-health"):
        return rec, err
    if inst.get("bad_change"):
        log("  DRILL: applying the bad change (INJECT_BAD_CHANGE=true)")
        r = aws.playbook(
            inst["id"], st["bundle"], "bad_change.yml", extra_vars(pp_patch_group=inst["patch_group"]), pfx
        )
        if err := must("bad-change", r):
            return rec, err
        if err := health(aws, st, inst, rec, "health.yml", "health-after-release"):
            return rec, err
    r = aws.shell(inst["id"], PKG_DIGEST.read_text(), "pkg digest (after)", pfx)
    step(rec, "pkg-digest-after", r)
    rec["post_pkg"] = r["evidence"]
    rec["patched_at"] = now()
    return rec, None


def halt(aws, st, group, inst, reason):
    st["halt"] = {"group": group, "instance": inst["id"], "name": inst["name"], "reason": reason, "at": now()}
    save_state(aws, st)
    aws.put(f"runs/{st['run']}/halt.json", st["halt"])
    log(f"HALT {group} {inst['name']}: {reason}")
    sys.exit(1)


def cmd_rollout(aws, a):
    st = load_state()
    if st.get("halt"):
        sys.exit(f"HALT already recorded: {st['halt']['reason']}")
    plan = st["plan"]
    members = next((s["instances"] for s in plan["rollout"] if s["group"] == a.group), [])
    if not members:
        log(f"{a.group}: nothing in scope")
        return
    for inst in members:
        log(f"== {a.group} {inst['name']} ({inst['id']}, {inst['os']}): {len(inst['units'])} units")
        rec, err = change_instance(aws, st, inst)
        rec["finished_at"] = now()
        save_state(aws, st)
        aws.put(f"runs/{st['run']}/{a.group}/{inst['name']}.json", rec)
        if err:
            halt(aws, st, a.group, inst, err)
    if a.bake:
        log(f"{a.group}: baking {a.bake} min, then health again")
        time.sleep(a.bake * 60)
        for inst in members:
            rec = st["changes"][inst["name"]]
            if err := health(aws, st, inst, rec, "health.yml", "health-after-bake"):
                save_state(aws, st)
                halt(aws, st, a.group, inst, f"after the bake: {err}")
    save_state(aws, st)
    log(f"{a.group}: {len(members)} instance(s) patched and healthy")


def cmd_rollback(aws, a):
    st = load_state()
    h = st.get("halt")
    if not h:
        sys.exit("no halt recorded: nothing to roll back")
    rec = st["changes"][h["name"]]
    inst = next(i for s in st["plan"]["rollout"] for i in s["instances"] if i["name"] == h["name"])
    ami = rec.get("prepatch_ami")
    out = {"run": st["run"], "instance": inst["id"], "name": inst["name"], "reason": h["reason"], "started_at": now()}
    if not ami:
        out.update(result="nothing to roll back: the instance was not changed before the failure")
        aws.put(f"runs/{st['run']}/rollback.json", out)
        log(out["result"])
        return
    t0 = time.time()
    tags = [
        {"Key": "Project", "Value": PROJECT_TAG},
        {"Key": "Purpose", "Value": "rollback"},
        {"Key": "Instance", "Value": inst["name"]},
        {"Key": "Run", "Value": st["run"]},
    ]
    task = aws.ec2.create_replace_root_volume_task(
        InstanceId=inst["id"],
        ImageId=ami,
        DeleteReplacedRootVolume=True,
        TagSpecifications=[{"ResourceType": "replace-root-volume-task", "Tags": tags}],
    )["ReplaceRootVolumeTask"]
    out.update(task_id=task["ReplaceRootVolumeTaskId"], image_id=ami)
    log(f"Rollback {inst['name']}: replace-root-volume task {task['ReplaceRootVolumeTaskId']} from {ami}")
    state = task["TaskState"]
    while state not in ("succeeded", "failed", "failed-detached") and time.time() - t0 < 1800:
        time.sleep(15)
        state = aws.ec2.describe_replace_root_volume_tasks(ReplaceRootVolumeTaskIds=[out["task_id"]])[
            "ReplaceRootVolumeTasks"
        ][0]["TaskState"]
        log(f"  task {state}")
    out.update(task_state=state, task_seconds=int(time.time() - t0))
    if state != "succeeded":
        aws.put(f"runs/{st['run']}/rollback.json", out)
        sys.exit(f"ROLLBACK FAILED: task {state}")
    online = aws.wait_online(inst["id"])
    ec2_ok = aws.ec2_status_ok(inst["id"])
    expected = rec.get("pre_pkg", {}).get("pkg_sha256", "")
    r = aws.playbook(
        inst["id"],
        st["bundle"],
        "rollback_verify.yml",
        extra_vars(pp_run=st["run"], pp_expected_pkg_sha=expected),
        f"runs/{st['run']}/ssm/{inst['name']}",
    )
    out.update(
        ssm_online=online,
        ec2_status_ok=ec2_ok,
        verify=r["status"],
        verify_evidence=r["evidence"],
        expected_pkg_sha256=expected,
        total_seconds=int(time.time() - t0),
        finished_at=now(),
    )
    # Prod (and every other target) untouched: its package digest equals the preflight one
    untouched = {}
    for s in st["plan"]["rollout"]:
        for i in s["instances"]:
            if i["name"] in st.get("changes", {}):
                continue
            d = aws.shell(
                i["id"], PKG_DIGEST.read_text(), "pkg digest (after rollback)", f"runs/{st['run']}/ssm/{i['name']}"
            )
            untouched[i["name"]] = {
                "before": st["preflight"][i["id"]].get("pkg_sha256"),
                "now": d["evidence"].get("pkg_sha256"),
                "unchanged": d["evidence"].get("pkg_sha256") == st["preflight"][i["id"]].get("pkg_sha256"),
            }
    out["untouched_targets"] = untouched
    aws.put(f"runs/{st['run']}/rollback.json", out)
    st["rollback"] = out
    save_state(aws, st)
    log(
        f"Rollback verify: {r['status']} {r['evidence']}; SSM Online={online}, EC2 status ok={ec2_ok}; "
        f"{out['total_seconds']} s from task start"
    )
    for n, u in untouched.items():
        log(f"  {n}: packages {'UNCHANGED' if u['unchanged'] else 'CHANGED'} since preflight")
    if r["status"] != "Success" or not (online and ec2_ok) or not all(u["unchanged"] for u in untouched.values()):
        sys.exit("ROLLBACK NOT VERIFIED")


def cmd_rescan(aws, a):
    st = load_state()
    changed = [(n, r) for n, r in st.get("changes", {}).items() if r.get("patched_at")]
    if not changed:
        sys.exit("nothing was patched")
    try:  # Inspector rescans when the SSM inventory changes: collect it now instead of within 30 min
        assoc = aws.ssm.list_associations(
            AssociationFilterList=[{"key": "AssociationName", "value": "InspectorInventoryCollection-do-not-delete"}]
        )["Associations"]
        if assoc:
            aws.ssm.start_associations_once(AssociationIds=[assoc[0]["AssociationId"]])
            log(f"Inventory collection started now ({assoc[0]['AssociationId']})")
    except Exception as e:  # not fatal: the schedule runs within 30 minutes anyway
        log(f"could not start the inventory association now: {e}")
    t0, waiting = time.time(), dict(changed)
    while waiting and time.time() - t0 < a.timeout * 60:
        for n, r in list(waiting.items()):
            ts = aws.last_scanned(r["instance"])
            if ts and ts > r["patched_at"]:
                r["rescanned_at"] = ts
                log(f"  {n}: rescanned at {ts} ({int(time.time() - t0)} s)")
                del waiting[n]
        if waiting:
            log(f"  waiting for Inspector: {', '.join(waiting)} (+{int(time.time() - t0)} s)")
            time.sleep(60)
    if waiting:
        sys.exit(f"Inspector did not rescan {list(waiting)} within {a.timeout} min")
    log(f"Every patched instance rescanned; letting findings events settle for {a.settle} min")
    time.sleep(a.settle * 60)
    ids = [r["instance"] for _, r in changed]
    after = {"at": now(), "inspector": aws.inspector_counts(ids), "table": aws.table_counts(ids)}
    rows = []
    for n, r in changed:
        i = r["instance"]
        rows.append(
            {
                "name": n,
                "instance": i,
                "patched_at": r["patched_at"],
                "rescanned_at": r.get("rescanned_at"),
                "inspector_before": st["before"]["inspector"][i],
                "inspector_after": after["inspector"][i],
                "table_before": st["before"]["table"][i],
                "table_after": after["table"][i],
            }
        )
        b, f = st["before"]["inspector"][i].get("all", 0), after["inspector"][i].get("all", 0)
        kb, kf = st["before"]["table"][i]["kev_findings"], after["table"][i]["kev_findings"]
        log(
            f"{n}: Inspector open {b} -> {f}; KEV findings {kb} -> {kf}; tiers {st['before']['table'][i]['tiers']}"
            f" -> {after['table'][i]['tiers']}"
        )
    aws.put(f"runs/{st['run']}/rescan.json", {"run": st["run"], "after": after, "instances": rows})
    st["after"] = after
    save_state(aws, st)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("preflight")
    p.add_argument("--run", required=True)
    p.add_argument("--scope", required=True)
    p = sub.add_parser("change-request")
    p.add_argument("--bake", type=int, default=5)
    p.add_argument("--inject-bad-change", action="store_true")
    p = sub.add_parser("approve")
    p.add_argument("--approver", required=True)
    p = sub.add_parser("rollout")
    p.add_argument("--group", required=True, choices=GROUPS)
    p.add_argument("--bake", type=int, default=0)
    sub.add_parser("rollback")
    p = sub.add_parser("rescan")
    p.add_argument("--timeout", type=int, default=120, help="minutes to wait for Inspector")
    p.add_argument("--settle", type=int, default=5, help="minutes for the findings events to land")
    a = ap.parse_args(argv)
    aws = Aws()
    {
        "preflight": cmd_preflight,
        "change-request": cmd_change_request,
        "approve": cmd_approve,
        "rollout": cmd_rollout,
        "rollback": cmd_rollback,
        "rescan": cmd_rescan,
    }[a.cmd](aws, a)


if __name__ == "__main__":
    main()
