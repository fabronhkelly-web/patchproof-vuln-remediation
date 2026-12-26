"""PatchProof Phase 4 evidence: the inventory of ../.pp-logs/ and the masked copies in docs/evidence/.

github     save every PatchProof GitHub issue (with its body) to ../.pp-logs/p4-github-issues.json, once,
           then merge the after-build-#6 units into ../.pp-logs/p4-units-after.json (see after_units())
inventory  docs/evidence/manifest.json: one row per file in ../.pp-logs/ (path, phase, step, size,
           SHA-256, written); masked copies of the files the reports use, with both SHA-256 values
           and docs/evidence/README.md: what each copied file proves and which README claim it supports

Masking (mask_text / mask_json): AWS account IDs (any 12-digit number standing alone, and every account
ID seen in an ARN or a bucket name), IPv4 addresses, SSO directory ids (d-xxxxxxxxxx) and Route 53
hosted zone ids. Everything else is copied as it is. The reports (sla.py, poam.py, oscal.py) read only
the masked copies, so they rerun offline and in CI from what is committed.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess  # noqa: S404  (gh, with fixed arguments)
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOGDIR = Path(os.environ.get("PP_LOGS", ROOT.parent / ".pp-logs"))
EVID = ROOT / "docs" / "evidence"
REPO = "fabronhkelly-web/patchproof-vuln-remediation"

# --- masking (pure, tested) -------------------------------------------------------------------
ACCT = "<acct>"
OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
# Not part of a longer word, version or dotted number. Package versions look like addresses:
# "ubuntu0.24.04.1", rpm "0:4.16.1.3-29" (after an epoch "N:", before a release "-N"): not masked
IPV4_RE = re.compile(rf"(?<![\w.])(?<!\d:){OCTET}(?:\.{OCTET}){{3}}(?![\w.]|\.\d|-\d)")
NOT_SENSITIVE_IPS = {"127.0.0.1", "0.0.0.0"}  # noqa: S104  (loopback and "any": they identify nothing)
# 12 digits not inside a hex string (sha256 values have long digit runs; lib.sh's screen mask uses the same
# rule) and not a UUID's last group (SSM command ids such as ...-84f9-880542641662)
ACCOUNT_RE = re.compile(r"(?<![0-9A-Fa-f])(?<![0-9A-Fa-f]{4}-)\d{12}(?![0-9A-Fa-f])")
SSO_RE = re.compile(r"(?<![0-9A-Za-z])d-[0-9a-f]{10}(?![0-9a-f])")
ZONE_RE = re.compile(r"(hostedzone/)Z[0-9A-Z]{8,32}")
ARN_ACCOUNT_RE = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:(\d{12}):")
BUCKET_ACCOUNT_RE = re.compile(r"patchproof-[a-z-]+-(\d{12})\b")
# Phase 5: the EKS API endpoint host, its OIDC issuer id, and node names (they hold the node's private IP)
EKS_HOST_RE = re.compile(r"\b[0-9A-F]{32}(\.[a-z0-9]+\.[a-z0-9-]+\.eks\.amazonaws\.com)")
OIDC_ID_RE = re.compile(r"(oidc\.eks\.[a-z0-9-]+\.amazonaws\.com/id/)[0-9A-F]{32}")
NODE_NAME_RE = re.compile(r"\bip-\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}(?=\.ec2\.internal|\.[a-z0-9-]+\.compute\.internal|\b)")


def find_account_ids(text):
    return set(ARN_ACCOUNT_RE.findall(text)) | set(BUCKET_ACCOUNT_RE.findall(text))


def mask_text(text, account_ids=()):
    for acct in sorted(account_ids):
        text = re.sub(rf"(?<!\d){acct}(?!\d)", ACCT, text)
    text = ACCOUNT_RE.sub(ACCT, text)
    text = IPV4_RE.sub(lambda m: m.group(0) if m.group(0) in NOT_SENSITIVE_IPS else "<ip>", text)
    text = SSO_RE.sub("d-<sso>", text)
    text = EKS_HOST_RE.sub(r"<eks-endpoint>\1", text)
    text = OIDC_ID_RE.sub(r"\1<oidc-id>", text)
    text = NODE_NAME_RE.sub("ip-<node>", text)
    return ZONE_RE.sub(r"\1<zone>", text)


def mask_json(obj, account_ids=()):
    """Mask every string; a bare 12-digit number (an account ID as a JSON number) becomes "<acct>"."""
    if isinstance(obj, dict):
        return {mask_text(k, account_ids): mask_json(v, account_ids) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_json(v, account_ids) for v in obj]
    if isinstance(obj, str):
        return mask_text(obj, account_ids)
    if isinstance(obj, int) and not isinstance(obj, bool) and 10**11 <= abs(obj) < 10**12:
        return ACCT
    return obj


def leaks(text):
    """What the committed-evidence test looks for: [(kind, match)]. Empty means clean."""
    out = [("account-id", m) for m in ACCOUNT_RE.findall(text)]
    out += [("ipv4", m.group(0)) for m in IPV4_RE.finditer(text) if m.group(0) not in NOT_SENSITIVE_IPS]
    out += [("sso-id", m) for m in SSO_RE.findall(text)]
    out += [("hosted-zone", m.group(0)) for m in re.finditer(r"hostedzone/Z[0-9A-Z]{8,32}", text)]
    out += [("eks-endpoint", m.group(0)) for m in EKS_HOST_RE.finditer(text)]
    out += [("oidc-id", m.group(0)) for m in OIDC_ID_RE.finditer(text)]
    out += [("node-name", m.group(0)) for m in NODE_NAME_RE.finditer(text)]
    return out


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    return sha256_bytes(Path(path).read_bytes())


# --- the files the reports use ----------------------------------------------------------------
# (path in ../.pp-logs/, what it proves, the README claim it supports). The same path under docs/evidence/.
SELECTED = [
    # baseline and after
    (
        "p1-baseline.json",
        "Phase 1 baseline: open findings, unique CVEs, by severity and resource",
        "15,263 open / 8,019 CVEs",
    ),
    ("p1-time-to-detect.txt", "Phase 1: time from launch to Inspector's first findings", "Phase 1 detection"),
    (
        "p2-score.json",
        "Phase 2: every open finding scored under rule 2026-12-24.1, by tier",
        "15,261 scored, rule 2026-12-24.1",
    ),
    ("p2-units.json", "Phase 2 units file summary (413 units)", "413 units"),
    ("p2-kev.json", "Phase 2: KEV-listed CVEs in the fleet", "KEV in the fleet"),
    (
        "p3-baseline.json",
        "Before Phase 3: open findings per resource, tier, severity, KEV",
        "15,369 open, KEV 12 / 8 CVEs",
    ),
    ("p3-baseline.at", "Time of the Phase 3 baseline", "Baseline time"),
    ("p3-after.json", "After build #5 as the table showed it (includes issue 42's stale items)", "After build #5"),
    (
        "p3-after-run-followup.json",
        "After build #6: open findings per resource and tier (the POA&M as-of)",
        "344 open, KEV 0",
    ),
    ("p3-kev-before.json", "KEV CVEs open before Phase 3, with CISA dates and resources", "8 KEV CVEs"),
    ("p3-kev-after.json", "KEV CVEs the table showed after build #5", "KEV after build #5"),
    ("p3-kev-after-run-followup.json", "KEV CVEs open after build #6: none", "KEV 8 CVEs -> 0"),
    (
        "p3-kev-inspector-before-fix.txt",
        "Inspector: the 3 ubuntu22 KEV findings CLOSED (before the table fix)",
        "KEV closed at 08:37Z",
    ),
    (
        "p3-kev-inspector-after-fix.txt",
        "Inspector: the same 3 KEV findings CLOSED, with first/last observed",
        "KEV closed at 08:37Z",
    ),
    ("p3-kev-table-before-fix.txt", "Findings table KEV items before the issue 42 fix", "Issue 42"),
    ("p3-kev-table-after-fix.txt", "Findings table KEV items after the issue 42 fix", "Issue 42"),
    # compare runs
    ("p3-compare.json", "Before/after build #5 per tier, every before-unit open or closed, MTTR", "After build #5"),
    (
        "p3-compare-run-followup.json",
        "Before/after build #6: 437 units, 393 closed, detection and close times",
        "393 closed, MTTR 6.26 h",
    ),
    # units before and after
    ("p3-units.json", "Units file summary before Phase 3 (437 units)", "437 units before"),
    (
        "p3-units-before.json",
        "Every unit before Phase 3: packages, targets, resources, KEV and top CVEs",
        "437 units before",
    ),
    ("p3-after-units.json", "Units file summary after build #5", "Units after build #5"),
    ("p3-after-run-followup-units.json", "Units file summary after build #6 (47 units, 20:34:02Z)", "47 units after"),
    (
        "p4-github-issues.json",
        "Every PatchProof GitHub issue, with body, labels and state (read through the REST API)",
        "48 of 63 closed, 15 open",
    ),
    (
        "p4-units-after.json",
        "The 47 after-build-#6 units: 46 from GitHub Issues, 1 (P4) from the compare file",
        "47 units after",
    ),
    (
        "p4-risk-acceptance.json",
        "The system owner's recorded acceptance of the 2 ESM-only units, with expiry and compensating controls",
        "2 risks accepted",
    ),
    # change control: approvals and plans, builds #2-#6
    *[
        (f"p3-artifacts/runs/build-{b}/{f}", what, claim)
        for b in (2, 3, 4, 5, 6)
        for f, what, claim in (
            ("plan.json", f"Build #{b} change request: scope, units, rollout, method", "Approval gate"),
            ("approval.json", f"Build #{b} approval: approver, time, plan SHA-256 and S3 version", "Approval gate"),
            ("before.json", f"Build #{b} preflight counts per instance", "Before/after per instance"),
        )
        if not (b == 2 and f == "approval.json")  # build #2 failed at the gate (README issue 34)
    ],
    # the drills and the per-instance changes
    (
        "p3-artifacts/runs/build-3/halt.json",
        "Build #3 halt: the canary install timed out (README issue 35)",
        "Halt and rollback",
    ),
    ("p3-artifacts/runs/build-3/rollback.json", "Build #3 rollback: task, time, digests", "Halt and rollback"),
    ("p3-artifacts/runs/build-3/canary/pp-canary-al2023.json", "Build #3 canary steps", "Halt and rollback"),
    ("p3-artifacts/runs/build-4/halt.json", "Build #4 halt on the planted bad change", "Rollback in 51 s"),
    (
        "p3-artifacts/runs/build-4/rollback.json",
        "Build #4 rollback: 51 s, digest back to cd76f2..., 4 others unchanged",
        "Rollback in 51 s",
    ),
    (
        "p3-artifacts/runs/build-4/canary/pp-canary-al2023.json",
        "Build #4 canary steps up to the failed health check",
        "Rollback in 51 s",
    ),
    (
        "p3-build4-playbook-evidence.txt",
        "Build #4 playbook output: Connection refused on 8080 (README issue 36)",
        "Rollback in 51 s",
    ),
    ("p3-rollback-proof.log", "rollback-proof step output for build #4", "Rollback in 51 s"),
    *[
        (
            f"p3-artifacts/runs/build-5/{g}/{n}.json",
            f"Build #5 {n}: every step, digests, patched_at",
            "Canary then prod",
        )
        for g, n in (
            ("canary", "pp-canary-al2023"),
            ("canary", "pp-canary-ubuntu24"),
            ("prod", "pp-prod-al2023"),
            ("prod", "pp-prod-rhel9"),
            ("prod", "pp-prod-ubuntu22"),
        )
    ],
    ("p3-artifacts/runs/build-5/rescan.json", "Build #5 rescan: before/after per instance", "Before and after"),
    ("p3-artifacts/runs/build-6/prod/pp-prod-ubuntu22.json", "Build #6: ubuntu22 kernel 1073 -> 1076", "Build #6"),
    ("p3-artifacts/runs/build-6/rescan.json", "Build #6 rescan: before/after for ubuntu22", "Build #6"),
    ("p3-run.log", "Build #5 start", "Build #5"),
    ("p3-image.log", "App image rebuild: Grype and Inspector before/after", "Grype 352 -> 212, Inspector 68 -> 32"),
    (
        "p3-patch-jenkins.log",
        "Jenkins host patched outside its own pipeline: nothing to patch",
        "pp-tools-jenkins 0 findings",
    ),
    ("p3-tickets-pass1.txt", "GitHub Issues sync after build #6", "Issues closed"),
    ("p3-tickets-rerun.txt", "Idempotence rerun: Writes: none", "Issues idempotent"),
    # teardown checks
    ("p1-teardown.txt", "Phase 1 leftovers check", "Phase 1 teardown"),
    ("p1-destroy-count.txt", "Phase 1: 30 resources destroyed", "Phase 1 teardown"),
    ("p2-teardown.txt", "Phase 2 leftovers check", "Phase 2 teardown"),
    ("p2-destroy.txt", "Phase 2 destroy output", "Phase 2 teardown"),
    ("p3-teardown.txt", "Phase 3 leftovers check: only bootstrap left", "Phase 3 teardown"),
    ("p3-destroy.txt", "Phase 3 destroy: 72 destroyed", "Phase 3 teardown"),
]
# Written by Phase 4 steps E and F (AWS calls): copied once they exist, not required before
LATER = [
    ("p4-dashboards.json", "Dashboards in the account before dash-apply (free tier: 3)", "Dashboard cost"),
    ("p4-reporting-plan.txt", "The reporting stack's plan (Plan: line)", "Dashboard plan"),
    (
        "p4-publish-request.json",
        "The exact PutMetricData request: every SLA data point and its timestamp",
        "Dashboard data",
    ),
    ("p4-publish.json", "When the SLA metrics were published, and how many", "Dashboard data"),
    ("p4-dash-check.json", "GetMetricData read-back of every published point against sla.json", "Dashboard = sla.json"),
    ("p4-cost-inputs.json", "Fleet hours, sizes, images and AMIs per phase, from the run logs", "Expected cost"),
    (
        "p4-prices.json",
        "us-east-1 on-demand prices from the AWS Price List (offer files and Query API)",
        "Expected cost",
    ),
    ("p4-cost-ce.json", "Cost Explorer responses (actual cost) and the request count", "Actual cost"),
    ("p4-destroy.txt", "Phase 4 destroy: the dashboard (1 destroyed)", "Phase 4 teardown"),
    ("p4-teardown.txt", "Phase 4 leftovers: Phase 1-3 checks plus the dashboard, all empty", "Only bootstrap left"),
]
# Phase 5 (EKS): copied once they exist, so the reports build without them
P5 = [
    ("p5-cost-estimate.json", "Phase 5 expected cost per hour and for the phase, before the plan", "Phase 5 cost"),
    ("p5-prices.json", "us-east-1 prices for EKS, t3.medium, EBS, public IPv4, KMS (AWS Price List)", "Phase 5 cost"),
    ("p5-eks-versions.json", "EKS versions in standard support and the add-on versions", "Pinned versions"),
    ("p5-bootstrap-plan.txt", "Bootstrap plan for Phase 5 (Plan: 0 to add, 1 to change, 0 to destroy)", "Plan line"),
    ("p5-eks-plan.txt", "EKS stack plan (Plan: 86 to add, 0 to change, 0 to destroy)", "Plan line"),
    ("p5-scan-wait.json", "Trivy reports for every running container (coverage)", "Trivy scans every workload"),
    ("p5-cosign-verify-old.json", "cosign verify of the old image with the KMS key", "Signed image"),
    ("p5-detect.json", "Pod running -> Trivy report with the KEV CVE", "Detection time"),
    ("p5-score.json", "Scored findings after collect (rule 2026-12-24.1)", "Same scoring rule"),
    ("p5-rank.json", "The KEV unit's risk rank against severity rank", "KEV above non-exploited Criticals"),
    ("p5-crosscheck-old.json", "Trivy vs Inspector for the old digest", "Cross-check"),
    ("p5-unsigned-test.json", "Kyverno's refusal of the unsigned image; pods unchanged", "Kyverno refuses unsigned"),
    ("p5-grype-old.txt", "Grype on the old image in CI (from the run log): severity counts, CVE-2023-4911", "Grype"),
    ("p5-fix-run.json", "The k8s-image CI run for the patched build", "Rebuilt, signed, attested"),
    ("p5-grype-patched.txt", "Grype on the patched image in CI (from the run log)", "CVE leaves the scan"),
    ("p5-fix-pr.json", "The digest-bump pull request", "Change approval"),
    ("p5-sync-wait.json", "Merge, Argo CD sync and healthy times", "GitOps rollout"),
    ("p5-rollout.json", "Deployment and pod samples during the rollout (0 unavailable)", "No downtime"),
    ("p5-retire-old.json", "ECR delete of the old image", "Old image retired"),
    ("p5-crosscheck-new.json", "Trivy vs Inspector for the new digest", "Cross-check"),
    ("p5-verify-after.json", "Trivy and Inspector clean of the KEV CVE; unit closed", "Verified"),
    ("p5-tickets-closed.json", "The drill unit's GitHub Issue, closed by itself", "Issue closed"),
    ("p5-timeline.json", "The drill timeline: detected to issue closed", "Drill timeline"),
    ("p5-units-before.json", "The units file before the merge (an earlier S3 version)", "k8s SLA"),
    ("p5-before.json", "Open findings at the merge, rebuilt from the table", "Before/after"),
    ("p5-after.json", "Open findings after the drill", "Before/after"),
    ("p5-units-after.json", "The units file after the drill", "k8s POA&M"),
    ("p5-compare.json", "Every k8s unit before the merge: open or closed, detection and close times", "k8s SLA"),
    ("p5-github-issues.json", "The k8s GitHub Issues: state, unit, times", "k8s POA&M"),
    ("p5-cost-inputs.json", "Measured Phase 5 hours (apply start to destroy end) and images scanned", "Phase 5 cost"),
    ("p5-cost-ce.json", "Cost Explorer responses for the Phase 5 days", "Phase 5 actual cost"),
    (
        "p5-destroy.txt",
        "Phase 5 destroy, first try: 82 destroyed, then DependencyViolation (README issue 73)",
        "Phase 5 teardown",
    ),
    ("p5-destroy2.txt", "Phase 5 destroy, the retry after the ENI cleanup: the last 4 destroyed", "Phase 5 teardown"),
    ("p5-teardown.txt", "Phase 5 leftovers: Phase 1-4 checks plus EKS, KMS, logs, repo setting", "Only bootstrap left"),
]
LATER += P5
SELECTED += LATER
LATER_PATHS = {p for p, _, _ in LATER}
SELECTED_PATHS = [p for p, _, _ in SELECTED]
COMPACT_ABOVE = 300_000  # bytes: large JSON is copied without indentation


# --- inventory (pure parts tested) --------------------------------------------------------------
STEP_TS = re.compile(r"\.\d{8}-\d{6}$")


def phase_of(rel, mtime, phase_starts):
    m = re.match(r"p(\d)-", rel)
    if m:
        return f"p{m.group(1)}"
    if rel.startswith("p3-artifacts/") or rel.startswith("p3-rescan-"):
        return "p3"
    # scan-<image tag>/ folders (CI's SBOM and Grype copies): the phase that was running when written
    started = [p for p, t in sorted(phase_starts.items(), key=lambda kv: kv[1]) if t <= mtime]
    return started[-1] if started else "p1"


def step_of(rel):
    first = rel.split("/")[0]
    if rel.startswith("p3-artifacts/runs/"):
        return "/".join(rel.split("/")[2:4])  # build-N/<file or folder>
    if "/" in rel:
        return first
    stem = first.rsplit(".", 1)[0] if "." in first else first
    stem = STEP_TS.sub("", stem)
    return re.sub(r"^p\d-", "", stem)


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def walk(logdir):
    """Every evidence file, sorted; Phase 4's own step logs (p4-*.log) are left out: they are written
    while the inventory runs, so listing them would change the manifest on every run."""
    out = []
    for p in sorted(Path(logdir).rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(logdir).as_posix()
        if re.match(r"p4-.*\.log$", rel) or re.match(r"p5-(reports|ui)([.-].*)?\.(log|txt)$", rel):
            continue
        out.append((rel, p))
    return out


def masked_bytes(rel, raw, account_ids):
    """The masked copy. Nothing to mask: the original bytes (so its SHA-256 is the original's, and an approved
    plan's recorded plan_sha256 can be checked against the committed copy itself). JSON is masked as text,
    which keeps its layout; only when that breaks the JSON (a bare numeric account ID) is it rewritten."""
    text = raw.decode("utf-8", errors="replace")
    masked = mask_text(text, account_ids)
    if masked == text:
        return raw
    if rel.endswith(".json") and text.strip():
        try:
            json.loads(masked)
            return masked.encode()
        except ValueError:
            obj = mask_json(json.loads(text), account_ids)
            indent = None if len(raw) > COMPACT_ABOVE else 1
            return (json.dumps(obj, indent=indent, ensure_ascii=False) + "\n").encode()
    return masked.encode()


def inventory(logdir=LOGDIR, evid=EVID):
    files = walk(logdir)
    if not files:
        raise SystemExit(f"no evidence under {logdir}")
    missing = [p for p in SELECTED_PATHS if p not in LATER_PATHS and not (Path(logdir) / p).is_file()]
    if missing:
        raise SystemExit(f"selected evidence missing from {logdir}: {missing}")
    starts = {}
    for rel, p in files:
        m = re.match(r"p(\d)-", rel)
        if m:
            starts[f"p{m.group(1)}"] = min(starts.get(f"p{m.group(1)}", 1e12), p.stat().st_mtime)
    accounts = set()
    for _rel, p in files:
        if p.stat().st_size < 5_000_000:
            accounts |= find_account_ids(p.read_text("utf-8", errors="replace"))
    selected = set(SELECTED_PATHS)
    rows, copied = [], 0
    for rel, p in files:
        raw = p.read_bytes()
        st = p.stat()
        row = {
            "path": rel,
            "phase": phase_of(rel, st.st_mtime, starts),
            "step": step_of(rel),
            "size": st.st_size,
            "sha256": sha256_bytes(raw),
            "written": iso(st.st_mtime),
        }
        if rel in selected:
            masked = masked_bytes(rel, raw, accounts)
            dest = Path(evid) / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(masked)
            row["masked_copy"] = f"docs/evidence/{rel}"
            row["masked_sha256"] = sha256_bytes(masked)
            copied += 1
        rows.append(row)
    by_phase = {}
    for r in rows:
        s = by_phase.setdefault(r["phase"], {"files": 0, "bytes": 0, "copied": 0})
        s["files"] += 1
        s["bytes"] += r["size"]
        s["copied"] += "masked_copy" in r
    manifest = {
        "source": "../.pp-logs/ (the run logs; not in Git)",
        "excluded": "p4-*.log and p5-reports/p5-ui logs (the report steps' own logs, written while the inventory runs)",
        "masking": "account IDs, IPv4 addresses, SSO ids (d-xxxxxxxxxx), hosted zone ids; see scripts/evidence.py",
        "accounts_masked": len(accounts),
        "totals": {"files": len(rows), "bytes": sum(r["size"] for r in rows), "copied": copied},
        "by_phase": dict(sorted(by_phase.items())),
        "files": rows,
    }
    Path(evid).mkdir(parents=True, exist_ok=True)
    (Path(evid) / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    return manifest


# --- after-build-#6 units (pure, tested) ---------------------------------------------------------
UNIT_KEY = re.compile(r"<!-- patchproof-unit: (U-[0-9a-f]{10}) -->")
TRACKING_KEY = "<!-- patchproof-tracking: backlog -->"


def cell(text):
    return text.strip().strip("*`").strip()


def parse_unit_issue(issue):
    """One unit issue's body: tier, score, due, target, packages, findings, resources, top CVEs."""
    body = issue["body"] or ""
    m = UNIT_KEY.search(body)
    if not m:
        return None
    rows = {}
    for line in body.splitlines():
        parts = [cell(c) for c in line.split("|")[1:-1]]
        if len(parts) == 2 and parts[0]:
            rows[parts[0]] = parts[1]
    tier, score = (x.strip() for x in rows["Tier, score"].split(",", 1))
    due = re.match(r"\**(\d{4}-\d{2}-\d{2})", rows["Due"].strip("*")).group(1)
    due_basis = re.search(r"\((.*)\)\s*$", rows["Due"])
    findings = int(re.match(r"(\d+)", rows["Findings closed by this action"]).group(1))
    action = re.search(r"^\*\*(.+)\*\*$", body, re.M)
    cves = []
    for line in body.splitlines():
        parts = [cell(c) for c in line.split("|")[1:-1]]
        if len(parts) == 8 and parts[0].startswith("CVE-"):
            cves.append(
                {
                    "cve": parts[0],
                    "severity": parts[1],
                    "cvss": float(parts[2]) if parts[2] not in ("", "-") else None,
                    "epss": float(parts[3]) if parts[3] not in ("", "-") else None,
                    "kev": parts[5] != "",
                    "score": int(parts[6]),
                    "tier": parts[7],
                }
            )
    return {
        "unit_id": m.group(1),
        "issue": issue["number"],
        "tier": tier.strip("*"),
        "score": int(score.split("/")[0]),
        "due_date": due,
        "due_basis": due_basis.group(1) if due_basis else None,
        "action": action.group(1) if action else issue["title"],
        "target_version": rows.get("Target version"),
        "packages": rows.get("Packages"),
        "findings": findings,
        "resources": [r.strip() for r in rows.get("Resources", "").split(",") if r.strip()],
        "reason": rows.get("Why"),
        "top_cves": cves,
        "kev": any(c["kev"] for c in cves),
    }


def parse_tracking(issue):
    """The tracking issue's table: one row per P2/P3 unit without its own issue."""
    out = []
    for line in (issue["body"] or "").splitlines():
        parts = [cell(c) for c in line.split("|")[1:-1]]
        if len(parts) == 7 and parts[0].startswith("U-"):
            out.append(
                {
                    "unit_id": parts[0],
                    "issue": issue["number"],
                    "tier": parts[1],
                    "score": int(parts[2]),
                    "due_date": parts[3],
                    "action": parts[4],
                    "findings": int(parts[5]),
                    "kev": parts[6] != "",
                }
            )
    return out


ACTION_GROUP = re.compile(r"on patch group (\S+) \(([a-z0-9_]+)\)")
# "[P2] Rebuild image: sqlite3 on image-rebuild (debian_13)", "[P1] Patch kernel on canary (ubuntu_24_04)"
TITLE_UNIT = re.compile(r"^\[P\d\] (?:Patch|Rebuild image:) (\S+) on (\S+) \(([a-z0-9_]+)\)$")


def after_units(issues, compare_units, detail_docs):
    """The after-build-#6 units: every open unit issue and every tracking row (GitHub), plus the units
    GitHub never lists (P4) that the compare file still shows open. Details (patch group, platform,
    family, packages, resources) come from the newest units document that has the unit.

    issues: GitHub issues (all states); compare_units: p3-compare-run-followup.json "units";
    detail_docs: [(source name, generated_at, units list)], newest first.
    """
    gh = {}
    for iss in issues:
        if iss.get("state") != "open":
            continue
        body = iss.get("body") or ""
        if body.startswith(TRACKING_KEY):
            for row in parse_tracking(iss):
                gh[row["unit_id"]] = {**row, "source": f"GitHub issue #{iss['number']} (tracking row)"}
        else:
            u = parse_unit_issue(iss)
            if u:
                t = TITLE_UNIT.match(iss.get("title") or "")
                if t:  # the title names family, patch group and platform (used when no units doc has the unit)
                    u["title_family"], u["title_group"], u["title_platform"] = t.groups()
                gh[u["unit_id"]] = {**u, "source": f"GitHub issue #{iss['number']}"}
    cmp_by = {c["unit_id"]: c for c in compare_units}
    for c in compare_units:  # never ticketed (P4) but still open
        if c["state"] == "open" and c["unit_id"] not in gh and c["tier"] == "P4":
            gh[c["unit_id"]] = {
                "unit_id": c["unit_id"],
                "issue": None,
                "tier": c["tier"],
                "due_date": c["due_date"],
                "kev": c["kev"],
                "source": "p3-compare-run-followup.json (P4 units are not ticketed)",
            }
    out = []
    for uid, u in gh.items():
        det_src, det = next(
            ((name, x) for name, _, units in detail_docs for x in units if x["unit_id"] == uid), (None, {})
        )
        c = cmp_by.get(uid)
        row = {
            "unit_id": uid,
            "tier": u["tier"],
            "score": u.get("score", det.get("score")),
            "due_date": u["due_date"],
            "due_basis": u.get("due_basis") or det.get("due_basis"),
            "patch_group": det.get("patch_group") or (c or {}).get("patch_group") or u.get("title_group"),
            "platform": det.get("platform") or (c or {}).get("platform") or u.get("title_platform"),
            "family": det.get("family") or (c or {}).get("family") or u.get("title_family"),
            "action": u.get("action") or det.get("action"),
            "target_version": u.get("target_version") or det.get("target_version"),
            "package_names": det.get("package_names")
            or [p.strip(" `") for p in (u.get("packages") or "").split(",") if p],
            "findings": u.get("findings", det.get("findings")),
            "resources": u.get("resources") or det.get("resources") or [],
            "reason": u.get("reason") or det.get("reason"),
            "kev": bool(u.get("kev")),
            "top_cves": u.get("top_cves") or det.get("top_cves") or [],
            "issue": u.get("issue"),
            "source": u["source"],
            "details_source": det_src or ("GitHub issue title and body" if u.get("issue") else None),
            "detected_at": (c or {}).get("detected_at"),
            "detected_basis": "earliest Inspector firstObservedAt of its findings (p3-compare-run-followup.json)"
            if c and c.get("detected_at")
            else None,
        }
        if not row["patch_group"]:
            m = ACTION_GROUP.search(row["action"] or "")
            if m:
                row["patch_group"], row["platform"] = m.group(1), m.group(2)
        out.append(row)
    out.sort(key=lambda r: (r["tier"], r["due_date"], -(r["score"] or 0), r["unit_id"]))
    return out


# --- commands ----------------------------------------------------------------------------------
def gh_json(*args):
    res = subprocess.run(["gh", "api", *args], capture_output=True, text=True, check=True)  # noqa: S603, S607
    return json.loads(res.stdout)


def cmd_github(args):
    path = LOGDIR / "p4-github-issues.json"
    if path.exists() and not args.refresh:
        print(f"{path.name} already saved ({json.loads(path.read_text())['fetched_at']}); --refresh to fetch again")
    else:
        issues = []
        for page in range(1, 10):
            batch = gh_json(f"repos/{REPO}/issues?state=all&labels=patchproof&per_page=100&page={page}")
            issues += [i for i in batch if "pull_request" not in i]
            if len(batch) < 100:
                break
        keep = ("number", "title", "state", "state_reason", "created_at", "closed_at", "updated_at", "html_url", "body")
        rows = [{**{k: i.get(k) for k in keep}, "labels": sorted(lb["name"] for lb in i["labels"])} for i in issues]
        rows.sort(key=lambda r: r["number"])
        for r in rows:
            r["body_sha256"] = sha256_bytes((r["body"] or "").encode())
        doc = {
            "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": f"GET /repos/{REPO}/issues?state=all&labels=patchproof (GitHub REST API, read-only)",
            "issues": rows,
        }
        path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        print(f"saved {len(rows)} issues to {path}")
    doc = json.loads(path.read_text(encoding="utf-8"))
    compare = json.loads((LOGDIR / "p3-compare-run-followup.json").read_text(encoding="utf-8"))
    b6 = json.loads((LOGDIR / "p3-artifacts/runs/build-6/state.json").read_text(encoding="utf-8"))["units_doc"]
    before = json.loads((LOGDIR / "p3-units-before.json").read_text(encoding="utf-8"))
    docs = [
        ("p3-artifacts/runs/build-6/state.json units_doc", b6["generated_at"], b6["units"]),
        ("p3-units-before.json", before["generated_at"], before["units"]),
    ]
    units = after_units(doc["issues"], compare["units"], docs)
    # the 3 units created after the baseline have no saved detection time: the earliest PatchProof record
    for u in units:
        if not u["detected_at"]:
            if (u["details_source"] or "").startswith("p3-artifacts/runs/build-6"):
                u["first_recorded_at"], u["detected_basis"] = b6["generated_at"], "not saved: first in build-6 units"
            else:
                iss = next(i for i in doc["issues"] if i["number"] == u["issue"])
                u["first_recorded_at"], u["detected_basis"] = (
                    iss["created_at"],
                    f"not saved: issue #{u['issue']} created",
                )
    summary = json.loads((LOGDIR / "p3-after-run-followup-units.json").read_text(encoding="utf-8"))
    tiers = {}
    for u in units:
        t = tiers.setdefault(u["tier"], {"units": 0, "findings": 0})
        t["units"] += 1
        t["findings"] += u["findings"] or 0
    out = {
        "as_of": summary["generated_at"],
        "sources": {
            "github": "p4-github-issues.json (open unit issues and the tracking issue's rows)",
            "untracked_p4": "p3-compare-run-followup.json (state open, tier P4)",
            "details": [d[0] for d in docs],
            "check": "p3-after-run-followup-units.json tier_summary",
        },
        "tier_summary": dict(sorted(tiers.items())),
        "expected_tier_summary": summary["tier_summary"],
        "matches_expected": dict(sorted(tiers.items())) == dict(sorted(summary["tier_summary"].items())),
        "units": units,
    }
    (LOGDIR / "p4-units-after.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(f"{len(units)} after-build-#6 units -> {LOGDIR / 'p4-units-after.json'}")
    for t, v in out["tier_summary"].items():
        e = summary["tier_summary"].get(t, {})
        print(
            f"  {t}: {v['units']} units, {v['findings']} findings   (units file: {e.get('units')}, {e.get('findings')})"
        )
    n_issue = sum(1 for u in units if u["source"].startswith("GitHub") and "tracking" not in u["source"])
    n_track = sum(1 for u in units if "tracking" in u["source"])
    print(
        f"  sources: {n_issue} unit issues, {n_track} tracking-issue rows, {len(units) - n_issue - n_track} from the compare file"
    )
    print("  matches the units file:", out["matches_expected"])
    return 0 if out["matches_expected"] else 1


def cmd_inventory(args):
    m = inventory(Path(args.logdir), Path(args.evid))
    print(f"{m['totals']['files']} files, {m['totals']['bytes']:,} bytes; {m['totals']['copied']} masked copies")
    print(f"{'phase':6} {'files':>6} {'bytes':>12} {'copied':>7}")
    for ph, s in m["by_phase"].items():
        print(f"{ph:6} {s['files']:>6} {s['bytes']:>12,} {s['copied']:>7}")
    bad = scan_dir(Path(args.evid))
    print("masked copies scanned for account IDs, IPv4, SSO ids, hosted zones:", "clean" if not bad else bad[:5])
    write_readme(m, Path(args.evid))
    return 1 if bad else 0


def scan_dir(evid):
    bad = []
    for p in sorted(Path(evid).rglob("*")):
        if p.is_file() and p.suffix in (".json", ".txt", ".log", ".md", ".at", ".csv"):
            for kind, val in leaks(p.read_text(encoding="utf-8", errors="replace")):
                bad.append((p.relative_to(evid).as_posix(), kind, val))
    return bad


def write_readme(manifest, evid=EVID):
    rows = {r["path"]: r for r in manifest["files"]}
    lines = [
        "# PatchProof evidence index",
        "",
        "Generated by `scripts/evidence.py inventory` (`bash scripts/p4.sh inventory`). Do not edit by hand.",
        "",
        "- **Where it comes from.** Every run in Phases 1-3 logged to `../.pp-logs/` (outside Git).",
        f"  [`manifest.json`](manifest.json) lists all {manifest['totals']['files']} files there: path, phase,"
        " step, size, SHA-256 and the time each was written.",
        f"- **What is here.** {manifest['totals']['copied']} of them, the ones the reports use, copied with"
        " account IDs, IPv4 addresses, SSO ids and hosted zone ids masked. For each one the manifest records"
        " the SHA-256 of the original (`sha256`) and of this masked copy (`masked_sha256`).",
        "- **Who reads it.** `scripts/sla.py`, `scripts/poam.py` and `scripts/oscal.py` read only these masked"
        " copies, so every report reruns offline and in CI. The OSCAL documents carry the masked copies'"
        " SHA-256 in their `back-matter`.",
        "- **A test** (`tests/test_phase4.py`) fails if any file here holds a 12-digit account ID,"
        " an IPv4 address or an SSO id.",
        "",
        "## Check a hash",
        "",
        "```bash",
        "sha256sum docs/evidence/p3-compare-run-followup.json",
        "jq -r '.files[] | select(.path==\"p3-compare-run-followup.json\") | .masked_sha256' docs/evidence/manifest.json",
        "# the two must match; the owner can also check the original:",
        "sha256sum ../.pp-logs/p3-compare-run-followup.json   # = .sha256 in the manifest",
        "```",
        "",
        "## Files",
        "",
        "| File | What it proves | Supports (README) | SHA-256 (masked copy) |",
        "|---|---|---|---|",
    ]
    for path, what, claim in SELECTED:
        r = rows.get(path)
        if r is None:  # a step E/F file not written yet
            continue
        lines.append(f"| [`{path}`]({path}) | {what} | {claim} | `{r['masked_sha256'][:16]}…` |")
    lines += [
        "",
        "Derived files written by the reports (not copies): [`sla.json`](sla.json) (`scripts/sla.py`),"
        " [`poam-items.json`](poam-items.json) (`scripts/poam.py`), [`cost.json`](cost.json) (`scripts/cost.py`).",
        "",
    ]
    (Path(evid) / "README.md").write_text("\n".join(lines), encoding="utf-8")


def cmd_accept(args):
    """Record the system owner's risk acceptance (once; the decision is the owner's, quoted as given)."""
    path = Path(args.logdir) / "p4-risk-acceptance.json"
    if path.exists():
        print(f"{path.name} already saved; not overwritten")
        return 0
    doc = {
        "decided_on": args.date,
        "decided_by": "PatchProof system owner (the lab's owner)",
        "how": "in the Claude Code session, replying to the Phase 4 step-1 report that listed the 2 risk-accepted items",
        "statement": args.statement,
        "units": sorted(args.unit),
        "expires": args.expires,
        "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {path}: {doc['units']} accepted on {doc['decided_on']}, expires {doc['expires']}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("github")
    g.add_argument("--refresh", action="store_true", help="fetch the issues again (the old file is replaced)")
    i = sub.add_parser("inventory")
    i.add_argument("--logdir", default=str(LOGDIR))
    i.add_argument("--evid", default=str(EVID))
    c = sub.add_parser("accept")
    c.add_argument("--unit", action="append", required=True)
    c.add_argument("--date", required=True)
    c.add_argument("--expires", required=True)
    c.add_argument("--statement", required=True)
    c.add_argument("--logdir", default=str(LOGDIR))
    a = ap.parse_args(argv)
    return {"github": cmd_github, "inventory": cmd_inventory, "accept": cmd_accept}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
