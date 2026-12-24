# PatchProof: Risk-Based Vulnerability Remediation with Continuous ATO Evidence

Find vulnerabilities across a small AWS fleet and its container image, rank them by real-world risk (CISA KEV, EPSS, exposure), fix them on a deadline with a canary group and rollback, and produce the evidence a federal assessor asks for: before/after scans, SLA metrics, a POA&M and OSCAL output.

Everything is Terraform, every instance is managed only through AWS Systems Manager (no SSH, no inbound rules), and every number in this README comes from a run log.

## Roadmap

| Phase | What it proves | Status |
|---|---|---|
| 1. Fleet and finding | A mixed EC2 fleet and a container image, scanned by Amazon Inspector (and Syft + Grype in CI), with every finding normalized into one table. Baseline numbers. | Done (2026-12-24) |
| 2. Risk-based prioritization | Each finding enriched with CISA KEV, FIRST EPSS, exposure and asset criticality; a written, tested scoring rule; due dates by tier; a GitHub Issue per finding group. A KEV "Medium" outranks a non-exploited "Critical". | In progress: rule written and tested ([docs/scoring.md](docs/scoring.md)) |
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

Run on 2026-12-23 and 2026-12-24 in us-east-1. Every number below comes from the run logs (`p1-*.log`, `p1-baseline.json`, `p1-time-to-detect.txt`). Screenshots are in [docs/screenshots](docs/screenshots/), with account IDs and IP addresses masked.

### Bootstrap and fleet

- **Bootstrap:** `Plan: 11 to add, 0 to change, 0 to destroy`, then `11 added`.
  - The state bucket is versioned and encrypted with SSE-KMS and a bucket key, and all four public-access blocks are on.
  - The CI role's trust is limited to `main` of this repository. ([00-bootstrap](docs/screenshots/00-bootstrap.png))
- **Fleet:** 5 instances on pinned older AMIs ([01-fleet-plan](docs/screenshots/01-fleet-plan.png)). `fleet-check` showed: ([02-ssm-managed-fleet](docs/screenshots/02-ssm-managed-fleet.png))
  - 5 of 5 instances Online in SSM, with agents 3.3.4624.0 (AL2023), 3.3.4793.0 (Ubuntu) and 3.3.6133.0 (RHEL 9.6).
  - **0 inbound rules** in the VPC (the default SG has 0 in and 0 out; the fleet SG has 0 in and 2 out), IMDSv2 required on all 5, no key pairs.
  - 5 encrypted 10 GiB gp3 volumes.
  - `/health` returned `ok` on all 5 through Run Command.

### Detection

Inspector's EC2 scan mode is `EC2_HYBRID`, and ECR is on enhanced scanning with continuous rescans for `patchproof-*`. All 6 resources (5 instances and the image) reached `SUCCESSFUL` coverage ([03-inspector-coverage](docs/screenshots/03-inspector-coverage.png)).

| Resource | Launched or pushed (UTC) | First finding (UTC) | Minutes |
|---|---|---|---|
| patchproof-app:28bb86643659 | 07:15:40 | 07:16:03 | 0.4 |
| pp-canary-al2023 | 06:47:03 | 06:48:29 | 1.4 |
| pp-canary-ubuntu24 | 06:47:06 | 06:48:04 | 1.0 |
| pp-prod-al2023 | 06:47:03 | 06:48:21 | 1.3 |
| pp-prod-rhel9 (replaced, issue 8) | 07:04:33 | 07:06:10 | 1.6 |
| pp-prod-ubuntu22 | 06:47:03 | 06:48:12 | 1.1 |

**Normalized store:**
- The backfill wrote **15,621 findings** (all statuses) as **28,352 items** (one per finding × package) in 12 min 8 s.
- The reconcile check compares Inspector with the table: 0 findings missing, 0 unknown to Inspector, 0 with a different status ([05-findings-table](docs/screenshots/05-findings-table.png)).
- After the backfill, new findings arrive through the EventBridge rule.

### Baseline: open findings ([04-inspector-findings](docs/screenshots/04-inspector-findings.png), [07-baseline-report](docs/screenshots/07-baseline-report.png))

| Severity | Findings | Unique CVEs |
|---|---|---|
| Critical | 79 | 51 |
| High | 4,767 | 2,832 |
| Medium | 4,197 | 2,447 |
| Low | 808 | 421 |
| Informational | 1 | 1 |
| Untriaged | 5,411 | 3,409 |
| **Total** | **15,263** | **8,019** |

| Resource | Patch group | Criticality | Exposure | Crit | High | Med | Low | Total |
|---|---|---|---|---|---|---|---|---|
| pp-canary-ubuntu24 | canary | medium | internet | 44 | 1,857 | 604 | 46 | 5,821 |
| pp-prod-ubuntu22 | prod | medium | internal | 33 | 1,844 | 919 | 45 | 4,983 |
| pp-prod-rhel9 | prod | high | internal | 0 | 776 | 782 | 61 | 1,619 |
| pp-prod-al2023 | prod | high | internet | 0 | 132 | 931 | 323 | 1,386 |
| pp-canary-al2023 | canary | low | internal | 0 | 132 | 931 | 323 | 1,386 |
| patchproof-app:28bb86643659 | image-rebuild | high | internet | 2 | 26 | 30 | 10 | 68 |

Totals include Untriaged and Informational findings, which is why the Ubuntu totals exceed their Crit+High+Med+Low.

What the baseline shows:
- **A fix is available for 15,047 of 15,263 findings (98.6%).** This fleet is behind on patching; vendors have already shipped the fixes.
- **The kernel accounts for 13,445 of 15,263 findings (88.1%).**
  - `linux-image-aws` alone has 10,052 findings on the two Ubuntu hosts; `kernel` and `kernel-tools` have 3,393 each.
  - Outside the kernel, the largest are rsync (172), openssl (160), expat (115), openssl-libs (112) and glibc (90).
  - A kernel update needs a reboot, so Phase 3 needs a canary group and health checks.
- **Untriaged findings have no score.** All 5,411 lack a CVSS score, and 5,391 of them are Ubuntu `linux-image-aws` CVEs that the vendor has not yet rated. Ranking by severity alone would put them last.
- **Severity alone ranks poorly.**
  - All of the top 10 CVEs are kernel CVEs with CVSS 10.0, but their EPSS is between 0.0038 and 0.0069, and none has a known public exploit.
  - Inspector reports a public exploit for 605 findings, and only 18 findings have EPSS ≥ 0.1.
  - Vendors also disagree: CVE-2026-74705 is Critical on Ubuntu and High on Red Hat.
  - Phase 2 adds CISA KEV, EPSS, exposure and asset criticality to the ranking.

### Container image: Inspector vs Grype ([06-ci-sbom-grype](docs/screenshots/06-ci-sbom-grype.png))

| | Unique CVEs | CVE × package |
|---|---|---|
| Inspector (ECR enhanced scanning) | 68 | 68 |
| Grype (in CI, from the Syft SBOM) | 175 | 352 |
| Found by both | 68 | |
| Grype only | 107 | |
| Inspector only | 0 | |

- Both scanners rated all 68 shared CVEs the same.
- **86 of Grype's 107 extra CVEs are Debian packages with no fix:** 60 marked `wont-fix` and 26 `not-fixed`. Inspector does not report these.
- **21 are in the CPython 3.13.15 interpreter.** The official `python` image compiles it into `/usr/local` and no package manager owns it.
  - Syft finds the binary and Grype matches it (all 21 have a fix); Inspector only reads the OS package database, so it misses them.
  - Because of this gap, CI keeps Grype alongside Inspector. Phase 3's rebuild on a newer base image fixes both kinds.
- Grype's extra CVEs by severity: Critical 2, High 18, Medium 50, Low 9, Negligible 28.
- The CI build stayed green with a "found vulnerabilities with level 'medium' or higher" warning, as intended: Grype only reports in Phase 1.

### Teardown ([08-teardown](docs/screenshots/08-teardown.png))

- `bash scripts/p1.sh down` destroyed all **30 fleet resources**. It needed one rerun: the Inspector enabler timed out after 5 minutes (issue 17), and the rerun showed `Plan: 0 to add, 0 to change, 1 to destroy`.
- `leftovers` found everything empty:
  - no instances, VPCs, network interfaces, Elastic IPs, volumes, ECR repositories, DynamoDB tables, Lambda functions, EventBridge rules, log groups, instance profiles, or SSM nodes still Online;
  - ECR scanning is back to `BASIC` and Inspector is `DISABLED`, as before the project.
- Only the bootstrap stack is left: the state bucket, its KMS key and the `patchproof-github-ci` role, at about $1/month. The account's Inspector service-linked role existed before PatchProof and is left alone.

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
| 16 | 1 | Writing the results, the log of the first fleet plan and apply (`Plan: 30 to add`) was gone: rerunning `plan` and `apply` for the Lambda update overwrote `p1-plan.log`, `p1-fleet-plan.txt` and `p1-fleet-apply.txt`, so a number could no longer be traced to a log | p1.sh now renames a step's previous log and plan/apply files with their timestamp before a rerun. The fleet's resource count is taken from the destroy plan at teardown instead |
| 17 | 1 | `p1.sh down` failed after 5 minutes: `aws_inspector2_enabler` delete timed out with Inspector still `IN_PROGRESS` (disabling it takes longer than the provider's 5-minute default). The other 29 resources were already gone; the rerun destroyed the enabler in 0 s. The rerun also overwrote the first destroy's plan and apply files, because issue 16's fix did not cover `down` | `timeouts { delete = "15m" }` on the enabler; p1.sh now keeps `down`'s earlier plan and apply files too. The total (30) was recovered from the versioned state file in the state bucket (`p1-destroy-count.txt`) |
| 18 | 2 | The planned SLA table cited CISA BOD 19-02 (Critical 15 days) and BOD 22-01 (KEV). The live KEV feed's `requiredAction` text pointed to **BOD 26-04** (10 June 2026), which revokes both and sets deadlines from exposure, KEV status, automatability and technical impact (3, 14 or 60 days, or "fix on system upgrade") | The rule keeps the severity SLAs (FedRAMP's High 30 / Moderate 90 / Low 180; Critical 15 as PatchProof policy) and the KEV rule, and adds BOD 26-04 Table 1 as a "never later than" deadline. The earliest deadline wins. Automatable and technical impact are estimated from the CVSS vector and flagged as estimates; the findings Lambda now stores the vector ([docs/scoring.md](docs/scoring.md)) |
| 19 | 2 | actionlint: `tickets.yml` "could not parse as YAML: mapping values are not allowed": an unquoted `run:` line contained `: ` | Use a block scalar (`run: \|`) |
| 20 | 2 | Checkov CKV_GHA_7 failed `tickets.yml`: workflow_dispatch inputs must be empty (a SLSA rule for build workflows) | Skipped inline with the reason: the workflow builds nothing; its inputs only pick the mode and the close test |
| 21 | 2 | `scan-wait` stayed at 1/6 for 55 minutes: the image was scanned (68 findings) but none of the 5 instances appeared in `inspector2 list-coverage` at all, not even as pending. The SSM side was healthy: 5/5 Online, `InspectorInventoryCollection-do-not-delete` and the Linux/VM-scanner distributor associations all `Success`, inventory captured, resource data sync successful. But Inspector never created its `InvokeInspectorLinuxSsmPlugin-do-not-delete` scan association (deep inspection was `ACTIVATED`). CloudTrail showed why: `inspector2 Enable` at 18:03:09Z returned `ec2: ENABLING`, and Terraform launched the instances 8-10 s later, in parallel. Inspector discovers an instance when it launches, so these launches were missed, and there is no documented call to trigger rediscovery. Phase 1 had the same race and was lucky; this time Inspector had been disabled only 1 h 39 min earlier | `aws_instance.fleet` now `depends_on` `aws_inspector2_enabler.this`, whose create waits until EC2 scanning is ENABLED (11 s here). The running fleet was recovered by replacing the 5 instances (`terraform plan -replace=...`: `Plan: 5 to add, 0 to change, 5 to destroy`), so they launched with Inspector already ENABLED. Result: all 5 new instances were in coverage within 2 minutes of launch, `ACTIVE`/`SUCCESSFUL` (`EC2_INSPECTOR_AGENT_BASED`) 3 min 22 s after scan-wait started; backfill 15,619 findings as 28,350 items, reconcile 0/0/0 |
| 22 | 2 | After that fix, `scan-wait` declared success while the account aggregation still showed only the image's 68 findings: its "done" test was "all resources scanned and the count unchanged for one poll", and Inspector's aggregation lags its scans. The backfill happened to read all 15,619 findings (ListFindings was ahead of the aggregation), so no data was lost | The count must now hold still for 5 consecutive polls (5 minutes) after every resource is scanned |
| 23 | 2 | The first score pass made 702 remediation units and would have opened 377 issues: binary packages built from one source package were separate units (`brotli` and `libbrotli1`, RHEL `libgcc`, `libgomp` and `libstdc++`), though one update fixes them all. The units also counted 17,773 findings against 15,261 open, because a finding on two such packages counted in both | Within a patch group and platform, units with the same target version and exactly the same CVEs are merged into one, named after the member with the most findings (`units.py`, tested). Estimated from the units file: 702 to 413 units, 377 to 232 issues |
| 24 | 2 | Even after merging, about 230 units qualified for an issue under the planned rule (every P1 and P2 unit, plus the top 25 P3): far too many public issues to be a usable to-do list | The owner set a cap: every P1 unit and the 20 highest-scoring P2 units get their own issue (hard cap 60, most urgent first); every other P2 and P3 unit is a row in one "Remediation backlog" tracking issue; P4 gets none. A unit that leaves the cap has its issue closed with a pointer to the tracking issue. Documented in [docs/scoring.md](docs/scoring.md#github-issues-capped-at-about-60); tested for idempotence |
| 25 | 2 | The proof case picked CVE-2026-111497 as its "KEV High", but Ubuntu rates the same CVE Critical, so it only showed two vendors scoring one CVE differently | The KEV side must now be a CVE that no finding in the fleet rates Critical. The proof now uses CVE-2026-53266 (kernel-core on pp-prod-rhel9, HIGH 8.8, KEV): risk rank 5 against severity rank 959, above the top non-exploited Critical (CVSS 10, risk rank 118). A test covers it |
| 26 | 2 | The first `tickets` run failed with `HeadBucket ... (403) Forbidden`. HeadBucket needs `s3:ListBucket` with no prefix, and the read-only tickets role may list only `units/*`. `p2.sh tickets` also ran its idempotence rerun after the failed pass, because `die` inside `run_tickets \| tee` exits only the pipe's subshell | The workflow reads `units/latest.json` directly and tells the cases apart from the error (NoSuchBucket means the fleet is down, NoSuchKey or 404 means no units yet, any other error fails the run). The role stays least-privilege and needs no apply. `p2.sh` checks `PIPESTATUS` after each pass and stops at the first failure |
