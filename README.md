# PatchProof: Risk-Based Vulnerability Remediation with Continuous ATO Evidence

Find vulnerabilities across a small AWS fleet and its container image, rank them by real-world risk (CISA KEV, EPSS, exposure), fix them on a deadline with a canary group and rollback, and produce the evidence a federal assessor asks for: before/after scans, SLA metrics, a POA&M and OSCAL output.

Everything is Terraform, every instance is managed only through AWS Systems Manager (no SSH, no inbound rules), and every number in this README comes from a run log.

## Roadmap

| Phase | What it proves | Status |
|---|---|---|
| 1. Fleet and finding | A mixed EC2 fleet and a container image, scanned by Amazon Inspector (and Syft + Grype in CI), with every finding normalized into one table. Baseline numbers. | In progress |
| 2. Risk-based prioritization | Each finding enriched with CISA KEV, FIRST EPSS, exposure and asset criticality; a written, tested scoring rule; due dates by tier; a GitHub Issue per finding group. A KEV "Medium" outranks a non-exploited "Critical". | Planned |
| 3. Remediation with guardrails | SSM Patch Manager with canary then prod, health checks, automatic halt and rollback (pre-patch AMI); Ansible playbooks run through SSM; Jenkins as the remediation pipeline with a change-control approval gate; container rebuilt on a patched base. Drills: a planted KEV package and a patch that breaks the app. | Planned |
| 4. Evidence and reporting | Before/after scans, SLA dashboard (open, overdue, MTTR, % within SLA), POA&M, OSCAL validated against the NIST schema, cost report. | Planned |
| 5. Kubernetes workloads (optional) | EKS with Trivy Operator feeding the same findings table, scoring and SLAs; fix by rebuilding, signing (cosign) and rolling out through Argo CD with Kyverno enforcing signatures. | Optional |

## Phase 1 design

```
                   ┌───────────────────────── VPC 10.30.0.0/16, one public subnet, ZERO inbound rules ─┐
  SSM Session /    │  canary: pp-canary-al2023, pp-canary-ubuntu24                                     │
  Run Command ────►│  prod:   pp-prod-al2023, pp-prod-ubuntu22, pp-prod-rhel9                          │
  (outbound only)  │  each: SSM agent, sample web app on :8080 (/health), IMDSv2, encrypted gp3        │
                   └──────────────┬───────────────────────────────────────────────────────────────────┘
                                  │ Inspector scans through the SSM agent
  GitHub Actions ── docker build ─┼─ Syft SBOM ─ Grype (report only) ─ push ─► ECR (enhanced scanning)
  (OIDC, no keys)                 ▼                                              │
                         Amazon Inspector ◄──────────────────────────────────────┘
                                  │ "Inspector2 Finding" events (default bus)
                                  ▼
                   EventBridge rule ─► Lambda (normalize) ─► DynamoDB patchproof-findings
                                         ▲
                          one-shot backfill from inspector2 ListFindings
```

### Network choice and cost

One public subnet in one AZ. Each instance has a public IPv4 address for **outbound** traffic only (SSM, Inspector, package mirrors), and the security group has **no inbound rules at all**, so nothing on the internet can open a connection to the fleet.

| Option | Hourly cost (us-east-1) | Why not |
|---|---|---|
| **Public subnet, public IPv4 per instance, no inbound rules (chosen)** | 5 × $0.005 = **$0.025/h** | |
| Private subnet + NAT gateway | $0.045/h + $0.005 EIP + $0.045/GB | Nearly twice the cost for the same outbound-only result |
| Private subnet + SSM interface endpoints | 3 × $0.01/h = $0.03/h | Ubuntu and RHEL still need a NAT gateway to reach their package mirrors in Phase 3 |

A free S3 gateway endpoint keeps Amazon Linux repository traffic, which is served from S3, on the AWS network. The VPC's default security group is stripped of all rules.

### Fleet

AMIs were pinned on purpose to images a few months old so Inspector has real findings. Each was looked up with `aws ec2 describe-images --include-deprecated` on 2026-12-23.

| Name | OS | Patch group | Criticality | Exposure | AMI | AMI date |
|---|---|---|---|---|---|---|
| pp-canary-al2023 | Amazon Linux 2023 | canary | low | internal | ami-0d3ea3be63e250129 (al2023-ami-2023.12.20260917.1) | 2026-09-17 |
| pp-canary-ubuntu24 | Ubuntu 24.04 LTS | canary | medium | internet | ami-025d99823a4caad37 (noble 20260904) | 2026-09-04 |
| pp-prod-al2023 | Amazon Linux 2023 | prod | high | internet | ami-0d3ea3be63e250129 (al2023-ami-2023.12.20260917.1) | 2026-09-17 |
| pp-prod-ubuntu22 | Ubuntu 22.04 LTS | prod | medium | internal | ami-05a3e9423ae4d7a19 (jammy 20260904) | 2026-09-04 |
| pp-prod-rhel9 | RHEL 9.6 | prod | high | internal | ami-07006ea0a33e11e4e (RHEL-9.6.0_HVM-20260811) | 2026-08-11 |

All are `t3.micro`. **Exposure** is the asset's business role: `internet` means it would sit behind a public load balancer in production. In this lab, no instance accepts any inbound connection. Ubuntu's unattended upgrades are switched off at first boot, because patching is centrally controlled (Patch Manager, Phase 3) and silent upgrades would change the baseline. The subnet has room for the Phase 3 Jenkins server, which is one more entry in `var.instances`.

The **container image** (`app/container`) is a gunicorn WSGI app with `/health`. It uses a multi-stage Dockerfile: dependencies are hash-checked in a build stage, and only the virtualenv is copied into the runtime stage. It runs as non-root uid 10001 and has a `HEALTHCHECK`. The base image is pinned by digest: `python:3.13.15-slim-trixie` (Debian 13), published **2026-09-25** and intentionally older. Phase 3 rebuilds it on a patched base.

### Findings schema (DynamoDB `patchproof-findings`)

There is one item per (Inspector finding × vulnerable package). The partition key is `finding_id`, and a GSI `cve-index` on `cve` supports Phase 2 grouping. Writes use `UpdateItem SET`, so fields added by later phases are never overwritten.

| Field | Example | Source |
|---|---|---|
| finding_id | `0a1b…e8f9#openssl-libs` | Inspector finding id + package |
| cve | `CVE-2026-1234` | vulnerabilityId |
| package, package_version, fixed_version, package_manager | `openssl-libs`, `1:3.0.8-1.amzn2023.0.14`, `1:3.0.8-1.amzn2023.0.16`, `OS` | vulnerablePackages |
| severity, cvss, cvss_version, inspector_score | `HIGH`, `7.5`, `3.1`, `7.5` | Inspector (highest CVSS v3.x) |
| epss | `0.00042` | Inspector's EPSS, where present |
| exploit_available, fix_available | `NO`, `YES` | Inspector |
| resource_id, resource_type, resource_name | `i-0123…`, `EC2`, `pp-prod-al2023` (images: `patchproof-app@sha256:…`, `ECR_IMAGE`) | resource |
| patch_group, criticality, exposure | `prod`, `high`, `internet` | instance tags; for images, the ECR repository's tags (`image-rebuild`, `high`, `internet`) |
| first_seen, last_seen | ISO 8601 UTC | firstObservedAt, lastObservedAt |
| status | `OPEN` / `CLOSED` / `SUPPRESSED` | Inspector status |

### CI

- **ci.yml:** ruff, pytest, `terraform fmt`/`validate` for both stacks, Checkov (Terraform, Dockerfile, GitHub Actions; every skip has a one-line reason next to the resource), and shellcheck.
- **container.yml:** hadolint, `docker build`, smoke test (healthy, non-root), a Syft SBOM (SPDX JSON) and a Grype scan, then a push of the same image to ECR (main branch only, via OIDC, and only when the fleet exists). The SBOM and Grype report are uploaded as the `scan-<tag>` artifact.
- **In Phase 1, Grype reports but never fails the build.** Gating on findings comes in Phase 3, once findings have risk scores and due dates.
- All actions are pinned by commit SHA. AWS access is OIDC only (`patchproof-github-ci`, main branch of this repo only, ECR push to `patchproof-app` only).

### Idle cost per hour (fleet up)

| Item | $/h |
|---|---|
| 4 × t3.micro (Amazon Linux, Ubuntu) | 0.0416 |
| 1 × t3.micro RHEL 9 (includes the RHEL license fee, +$0.029/h over Linux) | 0.0392 |
| 5 public IPv4 addresses | 0.0250 |
| 50 GiB gp3 | 0.0055 |
| Inspector EC2 scanning (5 instances, about $1.26 per instance-month) | 0.0086 |
| DynamoDB on demand, Lambda, EventBridge, ECR storage | ≈ 0 |
| **Total** | **≈ $0.12/h** (about $0.07/h without RHEL) |

The bootstrap stack, which is kept between phases, costs about $1/month for its KMS key, plus pennies of S3.

## How to run Phase 1

From the repo root in Git Bash or MSYS2 (in a fresh VS Code terminal, run `bind 'set enable-bracketed-paste off'` first):

```bash
bash scripts/p1.sh bootstrap        # plan only: shows the Plan line
bash scripts/p1.sh bootstrap-apply  # state bucket, KMS key, CI role; sets the AWS_ROLE_ARN secret
bash scripts/p1.sh plan             # plan only: Plan line + fleet list
bash scripts/p1.sh apply            # fleet, then CI builds, scans and pushes the image
bash scripts/p1.sh fleet-check      # SSM online, 0 inbound rules, IMDSv2, encrypted EBS, /health
bash scripts/p1.sh scan-wait        # Inspector coverage + findings, backfill, reconcile
bash scripts/p1.sh baseline         # the numbers below
bash scripts/p1.sh down             # destroy the fleet (asks first)
bash scripts/p1.sh leftovers        # proof that only the bootstrap stack is left
```

## Phase 1 results

_Filled in from `../.pp-logs/` after the run._

## Issues hit and fixes

| # | Phase | Issue | Fix |
|---|---|---|---|
| 1 | 1 | `pip install checkov boto3==1.45.8` fails: Checkov pins its own boto3 | Checkov gets its own virtualenv locally (`.venv-checkov`); CI runs it through the pinned checkov-action |
| 2 | 1 | AWS provider 6.75 warns that `hash_key` in a DynamoDB GSI is deprecated | Use a `key_schema { attribute_name, key_type = "HASH" }` block in the GSI (the table's own `hash_key` is still current) |
| 3 | 1 | Checkov CKV_AWS_394: `aws_availability_zones` result can change when AWS adds an AZ | Pin the subnet by zone ID (`availability_zone_id = "use1-az1"`), stable across accounts, and drop the data source |
| 4 | 1 | A file-wide `# shellcheck disable` placed after `set -uo pipefail` applied only to that line | File-wide directives must come right after the shebang, before the first command |
| 5 | 1 | `docker run -v "$S:/mnt" -w /mnt` from Git Bash: "working directory 'C:/Program Files/Git/mnt' is invalid" | Git Bash rewrote the container path; run with `MSYS_NO_PATHCONV=1` (p1.sh exports it) |
| 6 | 1 | `terraform plan` failed with "refresh cached SSO token failed … InvalidGrantException" although `aws sts get-caller-identity` worked: the CLI still had cached role credentials, but the SSO token had expired 11 minutes earlier | `login()` in p1.sh now checks the SSO token's `expiresAt` (10-minute margin) and runs `aws sso login --sso-session portfolio` when needed |
| 7 | 1 | That failed plan still wrote a `tfplan` file, and the step only checked that the file existed, so it reported "plan saved" | New `tfplan()` helper: checks Terraform's exit code and the log for `Error`, deletes the plan file on failure and stops |
| 8 | 1 | pp-prod-rhel9 never registered with SSM. Its console log showed the kernel OOM-killed `dnf install <ssm-agent-url>` after 8 minutes: dnf loaded Red Hat's repo metadata on a 1 GiB t3.micro while the `dnf-makecache` timer ran | RHEL boot script now installs the agent with `rpm -Uvh` (no repo metadata) and adds a 1 GiB swap file so Phase 3's `dnf` patching survives. Kept t3.micro rather than t3.small (+$0.0104/h) |
| 9 | 1 | All 56,089 Lambda invocations failed, 0 items stored: `ValueError: time data 'Thu Dec 24 07:06:10.934 UTC 2026' does not match format '%b %d, %Y, %I:%M:%S %p'`. The event time format had been guessed, not taken from a real event | Parse the real format (taken from the Lambda logs) plus ISO and the old guess; an unknown format is stored raw with a warning instead of failing the finding; test fixtures use the real format. Lost events are recovered by the backfill. Timeout raised to 900 s for a backfill of about 15,000 findings |
| 10 | 1 | ECR held 3 digests for one push: the tag pointed at an OCI index (`UNSUPPORTED_MEDIA_TYPE` in Inspector) plus a provenance attestation, and the image Inspector actually scanned had no tag, so it could not be matched to the Grype report | `docker build --provenance=false --sbom=false` in CI pushes one image manifest (the SBOM comes from Syft); the old index and its children were deleted from ECR |
| 11 | 1 | `scan-wait` polled for 27 minutes after every resource was scanned. `aws ... list-coverage --query 'length(...)' --output text` printed `6` and `0`: with text output the CLI applies `--query` to each page separately, so the count was `"6\n0"` and never passed the numeric test | Use `--output json` (the query runs once on the merged result) for every count in p1.sh (the findings aggregation had the same problem: `15263` and `None`), and reject anything that is not a number |
| 12 | 1 | The step logs in `../.pp-logs/` stayed empty while a step ran | The log writer's `sed` buffered its output; it now runs with `sed -u` |
| 13 | 1 | The synchronous backfill invoke failed after 60 s with "Read timeout on endpoint URL", the CLI's retries started 2 more backfills (Lambda concurrency 3), reconcile ran mid-backfill (7,270 of 15,621 findings) and the step still printed ✔ | Invoke with `AWS_MAX_ATTEMPTS=1` and `--cli-read-timeout 910` (the function's timeout is 900 s), check that the result says `"mode": "backfill"`, and stop if reconcile fails. The extra backfills did no harm: every write is an idempotent `UpdateItem` |
| 14 | 1 | Even with `--cli-read-timeout 910`, the synchronous backfill invoke timed out: the function finished in about 11.5 minutes, but the reply to a 12-minute HTTP request never reached the workstation | The backfill is invoked asynchronously (`--invocation-type Event`); p1.sh waits for the function's own `"mode": "backfill"` result line in CloudWatch Logs, then reconciles |
| 15 | 1 | The baseline's top-10 table showed CVE-2026-74705 as HIGH while ranking it among the Criticals: vendors rate the same CVE differently (Ubuntu CRITICAL, Red Hat HIGH) and the table printed the first item's severity | Rank and display the highest severity seen for the CVE across resources |
