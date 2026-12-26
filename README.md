# PatchProof: Risk-Based Vulnerability Remediation with Continuous ATO Evidence

Find vulnerabilities across a small AWS fleet, its container images and a Kubernetes cluster, rank them by real-world risk (CISA KEV, EPSS, exposure), fix them on a deadline with a canary group and rollback, and produce the evidence a federal assessor asks for: before/after scans, SLA metrics, a POA&M and OSCAL output.

Everything is Terraform, every EC2 instance is managed only through AWS Systems Manager (no SSH, no inbound rules), the EKS nodes accept traffic only from the cluster's own security groups, and every number in this README comes from a run log.

## Project summary ([39-readme-summary](docs/screenshots/39-readme-summary.png))

- **What it proves:** risk-based remediation with the evidence an assessor asks for. Findings are ranked by CISA KEV, EPSS and exposure, not by severity alone, and fixed through an approval-gated, canary-first pipeline with automatic rollback. Every claim traces to a hashed run log.
- **Findings:** 15,369 → 344 open (−97.8%). KEV: 8 CVEs in 12 findings → 0. A KEV High ranked 5th by risk and 959th by severity.
- **Guardrail drill:** a bad change on the canary halted the rollout. Prod was not touched, and the canary was rolled back from its pre-patch AMI in 51 s.
- **SLA:** 393 units closed, MTTR mean 6.26 h, median 5.56 h, p90 6.88 h. Within SLA: 100% on the detection clock, 98.5% on the policy clock (6 KEV units whose CISA due dates had passed before the fleet existed). 0 open units overdue.
- **Kubernetes (Phase 5):** a signed image with a KEV glibc ran on EKS. Trivy Operator saw it in 0.4 min, and the shared rule ranked it 3rd by risk against 71st by severity, above the top non-exploited Critical (35th). Kyverno refused an unsigned image. The fix was rebuilt, signed with an AWS KMS key, approved as a merged PR and rolled out by Argo CD with no pod unavailable, and the issue closed by itself: **43.1 min** from pod running to issue closed. k8s SLA: 25 units closed, MTTR 0.69 h.
- **POA&M:** 29 items for the EC2 fleet and images, plus 16 k8s items, each with a written reason. **OSCAL 1.2.3:** SSP extract, assessment plan, assessment results and POA&M, each valid against NIST's schemas and `oscal-cli` in CI. Phase 5 adds SI-7, and CM-7(5) and SR-11 as partial.
- **Cost:** about $6 for the three fleet phases (model $6.17; Cost Explorer $7.77 account-wide, $2.92 of it other projects'). $0.12–0.20 per hour with the fleet up. The EKS cluster cost $0.25 per hour while up: 2.88 h, $1.49 expected for Phase 5. $1/month idle.
- **Read:** [POA&M](docs/poam.md) · [OSCAL](oscal/) · [SLA report](docs/sla-report.md) · [cost report](docs/cost-report.md) · [control mapping](docs/controls.md) · [evidence index](docs/evidence/README.md)

## Roadmap

| Phase | What it proves | Status |
|---|---|---|
| 1. Fleet and finding | A mixed EC2 fleet and a container image, scanned by Amazon Inspector (and Syft + Grype in CI), with every finding normalized into one table. Baseline numbers. | Done (2026-12-24) |
| 2. Risk-based prioritization | Each finding enriched with CISA KEV, FIRST EPSS, exposure and asset criticality; a written, tested scoring rule; due dates by tier; a GitHub Issue per finding group. A KEV "Medium" outranks a non-exploited "Critical". | Done (2026-12-24). Rule: [docs/scoring.md](docs/scoring.md) |
| 3. Remediation with guardrails | SSM Patch Manager with canary then prod, health checks, automatic halt and rollback (pre-patch AMI); Ansible playbooks run through SSM; Jenkins as the remediation pipeline with a change-control approval gate; container rebuilt on a patched base. Drills: a planted KEV package and a patch that breaks the app. | Done (2026-12-25). Builds #4–#6; 15,369 → 344 open findings, KEV 12 → 0 |
| 4. Evidence and reporting | Before/after scans, SLA dashboard (open, overdue, MTTR, % within SLA), POA&M, OSCAL validated against the NIST schema, cost report. | Done (2026-12-25). [POA&M](docs/poam.md) (29 items), [OSCAL 1.2.3](oscal/) (4 documents valid), [SLA report](docs/sla-report.md), [cost report](docs/cost-report.md) |
| 5. Kubernetes workloads (optional) | EKS with Trivy Operator feeding the same findings table, scoring and SLAs; fix by rebuilding, signing (cosign) and rolling out through Argo CD with Kyverno enforcing signatures. | Done (2026-12-26 UTC). KEV drill 43.1 min end to end; Kyverno refused the unsigned image; 25 k8s units closed |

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

## Phase 2 design: risk-based prioritization

Phase 1 found 15,263 open findings. Phase 2 answers "which of these do we fix first, and by when?" with a written rule that a reviewer can check, not with severity alone.

```
CISA KEV ─┐   patchproof-threat-feeds   ┌─ S3 patchproof-intel-<acct> (versioned: raw KEV, EPSS by day, units)
FIRST EPSS┘   (Lambda, daily 06:00 UTC) └─ DynamoDB patchproof-kev
                         │ then_refresh
                         ▼
Inspector ──► patchproof-findings-ingest ──► DynamoDB patchproof-findings (+ KEV, EPSS, score, tier, due date, reason)
(EventBridge)   enrich + score                      │
                                                    └─► units/latest.json ──► tickets.yml (GitHub Actions) ──► GitHub Issues
```

- **Threat feeds** (`lambda/feeds`, run daily by `patchproof-threat-feeds-daily`):
  - **CISA KEV:** fetched from cisa.gov, falling back to CISA's GitHub mirror. It is checked before it is used: at least 1,000 entries, valid CVE ids and dates, a catalog version no older than the stored one, and no drop of more than 10% in entries. The raw file goes to the versioned intel bucket and every entry to the `patchproof-kev` table.
  - **FIRST EPSS:** fetched for every CVE in the fleet, 100 per request, and cached per day in the bucket. If a fetch fails, the last good copy stays in use.
  - Each finding records the KEV catalog version and the EPSS date it was scored with. A KEV copy older than 48 hours or an EPSS copy older than 72 hours is flagged stale.
- **Enrichment and scoring:** the ingest Lambda gained `enrich` and `score` modes for the whole table. New findings arriving through EventBridge are enriched and scored as they are written.
- **The scoring rule** (version `2026-12-24.1`) is written out, with its reasons and a worked example, in [docs/scoring.md](docs/scoring.md). 57 tests check it (`tests/test_scoring.py`), including a test that the numbers in the document match the code.
  - **Score (0–100):**
    - impact: CVSS × 4;
    - threat: KEV listed 40, plus 5 for known ransomware use; otherwise EPSS bands plus 10 for a public exploit, capped at 35;
    - context: points for internet exposure and asset criticality.
  - **Tiers:** P1 ≥ 70, P2 ≥ 50, P3 ≥ 30, P4 below.
  - **Due date: the earliest of four deadlines.**
    - The severity SLA: Critical 15, High 30, Moderate 90, Low 180 days. Untriaged findings count as Moderate.
    - KEV: 14 days, or CISA's due date if that is sooner.
    - **CISA BOD 26-04** Table 1: 3, 14 or 60 days, from exposure, KEV status, automatability and technical impact. Automatability and impact are estimated from the CVSS vector and flagged as estimates (issue 18).
    - The tier cap: P1 7 days, P2 14 days.
  - Every finding carries its score, tier, due date, what set the due date, and a one-line reason, such as "KEV + internal + high criticality + CVSS 8.8".
- **Remediation units:** one issue per finding would be thousands of issues. Findings are grouped into the action that fixes them, keyed by:
  - patch group (or the image);
  - platform;
  - package family (every kernel package is one family);
  - whether a fix exists.

  Binary packages built from one source package are merged into one unit (issue 23). A unit takes the highest score and the earliest due date of its findings.
- **GitHub Issues** (`.github/workflows/tickets.yml`, daily and on demand):
  - **Access:** the workflow reads `units/latest.json` through a read-only OIDC role, `patchproof-github-tickets`. That role can read only `units/*` in the intel bucket. It writes issues with the workflow's own `GITHUB_TOKEN`.
  - **Who gets an issue:** every P1 unit and the 20 highest-scoring P2 units get their own issue, with a hard cap of 60. Every other P2 and P3 unit is a row in one "Remediation backlog" tracking issue (issue 24).
  - **Idempotent:** each issue carries a hidden unit key. A rerun updates, reopens or closes issues and never creates duplicates.
  - **Closing:** when a unit has no open findings left, its issue is closed as completed. When it drops to P4 or moves into the backlog, its issue is closed as not planned, with a comment saying why.
- **Cost:** Phase 2 adds almost nothing to the fleet's idle cost of about $0.12/h.
  - The intel bucket holds a few MB: the 2 MB KEV file, kept as a new version only when it changes, plus a small EPSS file per day.
  - The KEV table has 1,867 items, billed on demand.
  - The daily feeds run takes about 70 seconds, and a full-table score run about 6 minutes at 512 MB (under a cent).
  - The tickets workflow runs on GitHub's free minutes for public repositories.

### CI additions

- **ci.yml** now also runs actionlint (pinned by image digest) on every workflow. Its pytest job runs the scoring, units, feeds and tickets tests (114 tests in all).
- **tickets.yml** is described above. Its `workflow_dispatch` inputs (`mode`, `drop_unit`, `max_writes`) carry a Checkov CKV_GHA_7 skip with its reason (issue 20).

## How to run Phase 2

```bash
bash scripts/p2.sh rebuild            # bootstrap plan (+ read-only tickets role) and fleet plan: Plan lines only
bash scripts/p2.sh rebuild-apply      # apply both, CI pushes the image, then fleet-check and scan-wait
bash scripts/p2.sh feeds              # CISA KEV + FIRST EPSS: versions, counts, dates, staleness
bash scripts/p2.sh enrich             # KEV/EPSS on every finding, checked against the stored copies
bash scripts/p2.sh score              # scoring tests, then score every finding and write the units file
bash scripts/p2.sh units              # remediation units by tier, the largest units
bash scripts/p2.sh rank               # severity-only top 15 vs risk top 15, and the proof case
bash scripts/p2.sh workload           # the 14-day queue: severity-only vs the risk rule
bash scripts/p2.sh kev                # KEV-listed CVEs in the fleet
bash scripts/p2.sh tickets            # run tickets.yml until nothing is capped, then an idempotence rerun
bash scripts/p2.sh tickets-close-test # simulate a unit disappearing (issue closes), then sync (it reopens)
bash scripts/p2.sh down               # destroy the fleet (asks first); then: leftovers, tickets-teardown
```

## Phase 2 results

Run on 2026-12-24 in us-east-1. Every number below comes from the run logs (`p2-*.log`, `p2-*.json`, `p2-tickets-*.txt`).

### Rebuild

- **Plans:**
  - Bootstrap: `Plan: 2 to add, 0 to change, 0 to destroy` (the tickets role and its policy), applied with `2 added`.
  - Fleet: `Plan: 45 to add, 0 to change, 0 to destroy` (Phase 1's fleet plus the 15 intel resources), applied with `45 added`.
- **The instances had to be replaced.** They launched while Inspector EC2 scanning was still enabling, and Inspector never picked them up (issue 21).
  - The fix is a `depends_on` on the Inspector enabler, then `Plan: 5 to add, 0 to change, 5 to destroy`, applied.
  - All 6 resources were scanned 201 s after scan-wait started.
- **fleet-check passed:** 5 of 5 Online in SSM, 0 inbound rules, IMDSv2 required, EBS encrypted, 5 of 5 healthy.
- **Backfill:** 15,619 findings (all statuses) as 28,350 items, in 10 min 8 s. The reconcile against Inspector showed 0 missing, 0 unknown and 0 with a different status.
- **Lambda update:** applied later with `Plan: 0 to add, 1 to change, 0 to destroy` (the ingest Lambda with the unit merge).

### Threat feeds ([09-kev-epss-feeds](docs/screenshots/09-kev-epss-feeds.png))

| Feed | Result |
|---|---|
| CISA KEV | catalog `2026.12.23` (released 2026-12-23T17:48Z), 1,867 entries, 366 with known ransomware use; all 1,867 in `patchproof-kev`, which matches the catalog |
| FIRST EPSS | scores dated 2026-12-24 for 7,999 of the fleet's 8,003 CVEs; FIRST has no score for the other 4. The API response carries no model version |
| Run | 69 s for both feeds; the daily rule `cron(0 6 * * ? *)` is ENABLED |

### Enrichment ([12-enriched-findings](docs/screenshots/12-enriched-findings.png))

- `enrich` updated all **28,350 items with 0 errors** in 334 s.
- The check found 0 items not enriched. It also found 0 where the KEV flag disagrees with the KEV table, and 0 where EPSS disagrees with the stored copy.
- Of 15,261 open findings, **12 findings (8 CVEs) are KEV-listed**.
- Inspector already supplied EPSS for 15,221 of them. For the other 40, neither Inspector nor FIRST has a score; they are flagged `no_epss`.

### Scoring ([10-scoring-rule](docs/screenshots/10-scoring-rule.png), [11-scoring-tests](docs/screenshots/11-scoring-tests.png))

All 57 scoring tests passed. Then `score` scored **all 15,261 open findings with rule 2026-12-24.1** (0 errors, 353 s).

| Tier | Findings | Unique CVEs | Score range |
|---|---|---|---|
| P1 | 367 | 293 | 52–95 |
| P2 | 6,010 | 5,474 | 16–69 |
| P3 | 5,865 | 4,468 | 30–49 |
| P4 | 3,019 | 2,465 | 13–29 |

P1 and P2 include findings whose score is lower than the tier but whose deadline is within 7 or 14 days. The deadline raises the tier, so a 3-day BOD 26-04 deadline never sits in P3.

**What set the due date:**

| Due basis | Findings |
|---|---|
| BOD 26-04 row 7 (14 days) | 4,998 |
| High SLA (30 days) | 2,878 |
| Moderate SLA (90 days, untriaged) | 2,141 |
| Moderate SLA (90 days) | 1,786 |
| BOD 26-04 row 8 (60 days) | 1,129 |
| P2 tier (14 days) | 508 |
| BOD 26-04 row 6 (14 days) | 504 |
| Low SLA (180 days) | 367 |
| BOD 26-04 row 5 (3 days) | 340 |
| Critical SLA (15 days) | 323 |
| BOD 26-04 rows 14 and 13 (60 days) | 260 |
| P1 tier (7 days) | 15 |
| KEV (CISA due date) | 12 |

**Flags:**
- `untriaged`: 5,409.
- `no_fix`: 216.
- `no_epss`: 40.
- `cisa_due_passed`: 12. All 12 KEV findings were already past CISA's due date when the fleet was scanned, because the fleet runs pinned old AMIs: these fixes were overdue the day it launched.
- `forensic_triage`: 3. BOD 26-04 rows 1, 3 and 9 require forensic triage as well as the fix.

The largest due basis is BOD 26-04 row 7: 4,998 findings with 14 days. The cause is BOD 26-04's default for a CVE with no CVSS vector, which is "not automatable, total impact". Most of these are unrated Ubuntu kernel CVEs on the internet-facing canary. They all fall into one kernel unit, which is P1 anyway, so the default costs one action, not 4,998.

### Severity vs risk: the proof case ([13-severity-vs-risk](docs/screenshots/13-severity-vs-risk.png))

**The severity-only top 15 and the risk top 15 have no finding in common.**
- **Severity-only top 15:** all are Ubuntu `linux-image-aws` CVEs rated CVSS 10.0, with EPSS 0.0044–0.0069, none KEV-listed and no public exploit. On the internal prod host they score 49 (P3).
- **Risk top 15:** 8 of the 15 are KEV-listed, and the rest have EPSS between 0.56 and 0.91.

| | Finding | Severity | CVSS | KEV | Score | Risk rank | Severity rank |
|---|---|---|---|---|---|---|---|
| KEV, rated below Critical | CVE-2026-53266, `kernel-core` on pp-prod-rhel9 | High | 8.8 | yes | 88 (P1) | **5** | 959 |
| Top non-exploited Critical | CVE-2026-74280, `linux-image-aws` on pp-canary-ubuntu24 | Critical | 10.0 | no | 56 (P1) | 118 | **1** |

**Proven with fleet data: a KEV-listed High outranks the top non-exploited Critical.**
- No vendor rates CVE-2026-53266 Critical anywhere in the fleet, so this is not one vendor rating the same CVE lower than another (issue 25).
- The literal "KEV Medium" case is in the fleet too: CVE-2020-11023 is Medium and KEV-listed, on `libgcc`, `libgomp` and `libstdc++` on pp-prod-rhel9. Its unit scores 81 (P1) and is due 2025-02-13.
- The rule's own worked example is in [docs/scoring.md](docs/scoring.md). It is tested: a KEV Medium on an internet-facing host scores 82 (P1), and a non-exploited Critical on an internal host scores 48 (P3).

### KEV-listed CVEs in the fleet

8 of the fleet's 8,018 open CVEs are on the KEV list. They account for 46 finding × package items: 39 on pp-prod-rhel9, 5 on pp-prod-ubuntu22 and 2 on pp-canary-ubuntu24.

| CVE | Added to KEV | CISA due | Packages | Instances |
|---|---|---|---|---|
| CVE-2020-11023 | 2025-01-23 | 2025-02-13 | libgcc, libgomp, libstdc++ | pp-prod-rhel9 |
| CVE-2026-31431 | 2026-05-01 | 2026-05-15 | kernel packages | pp-prod-rhel9 |
| CVE-2026-53362 | 2026-08-27 | 2026-08-30 | linux-image-aws | pp-prod-ubuntu22 |
| CVE-2025-39964 | 2026-09-18 | 2026-09-21 | kernel packages | pp-prod-rhel9 |
| CVE-2026-53266 | 2026-09-18 | 2026-09-21 | kernel packages | pp-prod-rhel9, pp-prod-ubuntu22 |
| CVE-2026-46300 | 2026-10-28 | 2026-10-31 | kernel packages | pp-prod-rhel9 |
| CVE-2026-111497 | 2026-10-27 | 2026-11-10 | brotli, libbrotli, libbrotli1 | all three non-Amazon Linux instances |
| CVE-2026-52910 | 2026-12-09 | 2026-12-12 | kernel packages | pp-prod-rhel9, pp-prod-ubuntu22 |

None of the 8 is on Amazon Linux 2023.

### Remediation units and workload ([14-remediation-units](docs/screenshots/14-remediation-units.png))

**15,261 open findings come down to 413 actions.**

| Tier | Units | Findings |
|---|---|---|
| P1 | 25 | 13,701 |
| P2 | 182 | 1,308 |
| P3 | 191 | 615 |
| P4 | 15 | 23 |
| **Total** | **413** | **15,647** |

The unit totals count a finding once in each unit it falls into: a finding on two packages from different source packages is in two units. That is why the total is 15,647 rather than 15,261.

- **The kernel is most of the work, and it is five actions.**
  - One kernel update on pp-canary-ubuntu24 (unit U-1c224f3e46) closes 5,434 findings.
  - The prod Ubuntu 22.04 kernel closes 4,616, RHEL 9 1,137, and each Amazon Linux 2023 kernel 1,128.
- **The merge of binary packages from one source package** cut the first pass's 702 units to 413 (issue 23).

**What is due in the next 14 days:**

| Policy | Findings | Unique CVEs | Units (actions) |
|---|---|---|---|
| Severity only: every Critical and High | 5,774 | 3,323 | 229 |
| Risk rule: due within 14 days | 6,377 | 5,674 | 199 |

- **The risk queue has more findings but fewer actions:** 10.4% more findings, but 199 actions instead of 229. It is also a different set of work; only 2,573 findings are in both queues.
- **It pulls in 3,804 findings that are not Critical or High:**
  - BOD 26-04 rows 7, 6 and 5: 3,485, 149 and 41;
  - the P2 tier cap: 128;
  - KEV: 1.
- **It leaves 3,201 Critical and High findings for later.** They keep their own deadlines: the High SLA (30 days) for 2,878 and the Critical SLA (15 days) for 323.

### GitHub Issues ([15-github-issues](docs/screenshots/15-github-issues.png), [16-issue-detail](docs/screenshots/16-issue-detail.png))

- **First sync: `Writes: create 46`.** That is 45 unit issues (all 25 P1 units plus the 20 highest-scoring P2 units) and one tracking issue listing the other 353 P2 and P3 units.
  - Each issue has labels for tier, patch group and due date (plus `kev` where it applies).
  - Each issue body lists the action and target version, the packages, the top CVEs, and the reason and basis for its due date.
  - The most overdue is #1, `[P1] Patch libgcc on prod (rhel_9)`, KEV, due 2025-02-13.
- **Idempotence:** the rerun reported `Writes: none (everything up to date)`.
- **Close and reopen test (`tickets-close-test`):**
  - Dropping the unit behind #45 (`[P2] Patch expat on prod (rhel_9)`) closed #45 as completed, with a comment saying the drop was simulated.
  - The next sync reopened #45, with a comment saying "this unit has open findings again (14 findings, P2)".
  - While #45 was out, the 21st P2 unit moved inside the limit and was opened as #47. When #45 came back, the sync closed #47 as not planned and pointed to the tracking issue. That is the cap working as designed, and #47 stays closed as evidence.
- **Failure on the first try:** the first tickets run failed on a 403 from S3, and the workflow was fixed without widening the role (issue 26).

### Teardown ([17-teardown](docs/screenshots/17-teardown.png))

- `bash scripts/p2.sh down`: `Plan: 0 to add, 0 to change, 45 to destroy`, then `45 destroyed` in one run. The Inspector enabler took 1 min 55 s, within its 15-minute timeout (issue 17). The fleet state is empty.
- **`leftovers` found everything empty:**
  - no instances, VPCs, network interfaces, Elastic IPs, volumes, ECR repositories, DynamoDB tables, Lambda functions, EventBridge rules, log groups, instance profiles, SSM nodes still Online, or intel bucket;
  - ECR scanning is back to `BASIC` and Inspector is `DISABLED`.
- **Only the bootstrap stack is left:** the state bucket, its KMS key, `patchproof-github-ci`, and (new in Phase 2) the read-only `patchproof-github-tickets` role. That is 13 resources at about $1/month.
- **GitHub Issues are kept as evidence, not deleted.** `tickets-teardown` reported `Writes: teardown 46`: every open issue got the `lab-torn-down` label, a comment, and a close as not planned. That leaves 0 open and 47 closed (#47 closed earlier in the close test).
- `tickets.yml` still runs daily. With the intel bucket gone, it skips with a notice and makes no changes.

## Phase 3 design: remediation with guardrails

Phase 2 said what to fix first and by when. Phase 3 fixes it the way a regulated shop would: an approved change, canary first, health checks, an automatic halt and rollback when something breaks, then prod, then a rescan that shows the findings leaving.

```
units/latest.json ─► Jenkins (pp-tools-jenkins, Docker, 127.0.0.1:8080, SSM port forward only)
                      Preflight ─► Change request ─► Approval gate (admin, plan SHA-256) ─► Canary ─► Prod ─► Rescan
                                                                                            │  any failed health check
                                                                                            ▼
                                                                                   Halt and rollback (pre-patch AMI)
   each instance: pre-patch AMI ─► AWS-RunPatchBaseline Scan, Install ─► fix_beyond_patch.yml (Ansible, via SSM) ─► reboot if needed
                  ─► health.yml ─► (canary) bake, health again          evidence of every step ─► S3 patchproof-artifacts-<acct>
```

- **Fleet changes:**
  - **pp-tools-jenkins** joins the fleet: AL2023 on the current AMI (it is a tool, not a planted target), patch group `tools`, criticality high, 20 GiB root.
  - **Every instance is t3.small.** The plan was t3.small for Jenkins only, but a Patch Manager install on a t3.micro canary thrashed for an hour (issue 35).
  - **Ubuntu's apt mirrors** are reached through the existing public subnet with no inbound rules, so no NAT gateway is needed.
- **SSM Patch Manager** (`terraform/fleet/patching.tf`, [18-patch-baselines](docs/screenshots/18-patch-baselines.png)):
  - One custom baseline per OS family, `patchproof-{al2023,ubuntu,rhel9}-security`, approving security updates of every severity with a 0-day delay. Production would use a delay, such as 7 days for non-KEV patches, with the KEV and Critical SLAs overriding it.
  - Registered to patch groups `canary`, `prod` and `tools` through the `PatchGroup` tag. There are no maintenance windows: Jenkins decides when to patch.
  - **One exception, kernel only:** the Ubuntu baseline also approves `linux-aws`, `linux-image-aws` and `linux-headers-aws` from every pocket (`approved_patches_enable_non_security`). Ubuntu publishes kernel fixes to `-updates` before `-security` (issue 40). Everything else comes only from `-security`.
- **Ansible** (`ansible/`, collections pinned in `requirements.yml`, yamllint and ansible-lint at the production profile):
  - The bundle is zipped to the artifacts bucket and run by `AWS-ApplyAnsiblePlaybooks` (SourceType S3), never over SSH.
  - `fix_beyond_patch.yml` does what Patch Manager can't:
    - checks the AL2023 release lock and moves the release only when needed;
    - includes Ubuntu phased updates (a config change, not a package);
    - raises a unit's package to its fixed version where the baseline won't;
    - removes kernels that are not running.
    Every task is idempotent and names the unit it closes.
  - `health.yml` checks the `pp_web` service, `/health` 200, SSM online and the EC2 status checks. `restart_app.yml` restarts the app. `rollback_verify.yml` checks health and the package digest after a rollback. `bad_change.yml` is used only by the drill.
- **Rollback:**
  - Before an instance is touched, the pipeline runs `sync`, then `CreateImage NoReboot=true`. The image is crash-consistent, and there is no outage before the change.
  - The AMI is tagged `Project=patchproof-vuln-remediation, Purpose=prepatch, Instance, Run`.
  - Rollback is `CreateReplaceRootVolumeTask` from that AMI, so the instance ID, tags and Terraform state stay the same. `ignore_changes = [ami]` keeps Terraform from replacing a rolled-back instance (issue 37).
  - `down` and `leftovers` delete the pre-patch AMIs and their snapshots by tag.
- **Jenkins** (`jenkins/`, configured as code, [20-jenkins-casc](docs/screenshots/20-jenkins-casc.png)):
  - The official `jenkins/jenkins:2.580.3-lts-jdk21`, pinned by digest. Every plugin is pinned in `plugins.txt`, and the build fails if the installed set differs.
  - JCasC (`jenkins.yaml`): one admin user, matrix authorization, CSRF on, no inbound agent port, no setup wizard, 2 executors on the built-in node, and one pipeline job reading `jenkins/Jenkinsfile` from this public repository. A lab setting: production would run builds on agents.
  - **The admin password** is generated into the SSM SecureString `/patchproof/jenkins/admin-password`. It is never in Git or a log.
  - **No AWS keys and no GitHub token are stored in Jenkins.** The pipeline uses the instance role.
  - CI builds the image, smoke-tests it, makes an SBOM (Syft) and a Grype report, then pushes it to ECR, where Inspector scans it. The host runs the newest image in that repository, so what runs is what was scanned.
  - Reached only by `AWS-StartPortForwardingSession` (`bash scripts/p3.sh jenkins-tunnel`, [21-jenkins-login-tunnel](docs/screenshots/21-jenkins-login-tunnel.png)).
- **The Jenkins instance role** (`terraform/fleet/jenkins.tf`):
  - `ssm:SendCommand` only for `AWS-RunPatchBaseline`, `AWS-ApplyAnsiblePlaybooks` and `AWS-RunShellScript`, only on instances tagged `Project=patchproof` with PatchGroup `canary` or `prod` (never `tools`, so Jenkins cannot patch itself).
  - `ec2:CreateImage`, `CreateTags` and `CreateReplaceRootVolumeTask` on PatchProof instances.
  - Read-only on Inspector, the findings table and the intel bucket; read and write on the artifacts bucket.
  - No IAM actions.
- **The pipeline** (`jenkins/Jenkinsfile`, helper `scripts/remediate.py`). Parameters: `SCOPE` (default `P1,P2 canary,prod`), `BAKE_MINUTES` (5) and `INJECT_BAD_CHANGE` (false).
  1. **Preflight:** caller identity, SSM online for every target, and the in-scope units, packages and KEV CVEs from `units/latest.json`.
  2. **Change request:** the plan is written as JSON to the artifacts bucket.
  3. **Approval gate:** an `input` step, admin only. It shows the plan, the AMIs it will create and the SLA dates. Approve re-reads the plan by its S3 VersionId and checks its SHA-256. The approver, the time and the SHA go to `runs/<build>/approval.json`: the change-control evidence for Phase 4.
  4. **Canary:** one instance at a time, then a bake of `BAKE_MINUTES`, then health again.
  5. **Prod:** the same steps, one instance at a time. Prod is never touched after a halt.
  6. **Halt and rollback:** on the first failed check, the instance is rolled back and verified, and the build fails with the failing line quoted.
  7. **Rescan:** the pipeline waits up to 240 min for Inspector's `lastScannedAt` after each patch (issue 38), then saves before/after counts per instance and tier.
  - `INJECT_BAD_CHANGE=true` applies a bad release on the first canary: the app is moved to the wrong port.
- **Container:** both stages of the app image moved to a patched base, `python:3.13.18-slim-trixie` (Debian 13.8), pinned by digest. CI rebuilt, scanned and pushed it, and the old image was retired from ECR.

### Cost per hour (fleet up, us-east-1 on-demand)

| Item | $/h |
|---|---|
| 5 × t3.small Linux (2 Amazon Linux, 2 Ubuntu, the Jenkins host) | 0.1040 |
| 1 × t3.small RHEL 9 (includes the RHEL fee, about $0.029/h) | 0.0496 |
| 6 public IPv4 addresses | 0.0300 |
| 70 GiB gp3 (5 × 10 GiB, Jenkins 20 GiB) | 0.0077 |
| Inspector EC2 scanning (6 instances) | 0.0104 |
| Pre-patch AMI snapshots, DynamoDB, Lambda, EventBridge, ECR, S3 | ≈ 0 |
| **Total** | **≈ $0.20/h** |

- **Jenkins' own share:** about $0.030/h (the t3.small $0.0208, its IPv4 address $0.005, 20 GiB of gp3 and its Inspector scanning).
- **Moving the 5 targets from t3.micro to t3.small** added $0.052/h.
- **Phase 3's runs took about 20 h of fleet time,** about $4 at this rate.

## How to run Phase 3

```bash
bash scripts/p3.sh rebuild            # bootstrap plan + fleet plan: Plan lines only, applies nothing
bash scripts/p3.sh rebuild-apply      # apply both, CI pushes both images, fleet-check, scan-wait, feeds, enrich, score, units
bash scripts/p3.sh baseline           # the "before": open findings per instance and tier, KEV, units, open issues
bash scripts/p3.sh jenkins-up         # wait for Jenkins healthy; prints the port-forward command
bash scripts/p3.sh jenkins-tunnel     # localhost:8080 -> Jenkins, in its own terminal
bash scripts/p3.sh jenkins-password   # admin password to the clipboard (never printed)
bash scripts/p3.sh ansible-bundle     # lint, zip and upload the playbooks
bash scripts/p3.sh run-bad            # drill: INJECT_BAD_CHANGE=true, stops at the approval gate
bash scripts/p3.sh rollback-proof     # the halt, the rollback, the canary healthy, prod unchanged
bash scripts/p3.sh run                # the real run, stops at the approval gate
bash scripts/p3.sh run-followup 'P1 prod'   # a follow-up run on a narrower scope
bash scripts/p3.sh after [run-followup]     # rescan (finishes a timed-out Rescan stage), re-score, before/after, MTTR
bash scripts/p3.sh tickets            # GitHub Issues sync, then an idempotence rerun
bash scripts/p3.sh image              # the rebuilt app image: Grype and Inspector before/after, old image retired
bash scripts/p3.sh patch-jenkins      # the tools group (Jenkins itself), outside its own pipeline
bash scripts/p3.sh ui                 # links for the screenshots
bash scripts/p3.sh down               # evidence copied, pre-patch AMIs and the password deleted, fleet destroyed
bash scripts/p3.sh leftovers          # everything Phase 3 could leave behind
```

## Phase 3 results

Run on 2026-12-24 and 2026-12-25 in us-east-1. Every number below comes from the run logs (`p3-*.log`, `p3-*.json`, `p3-*.txt`).

### Rebuild and baseline ([19-before-baseline](docs/screenshots/19-before-baseline.png))

- **Plans:** bootstrap `0 to add, 1 to change, 0 to destroy`, and fleet `72 to add, 0 to change, 0 to destroy`. Both were applied.
- **Checks:** fleet-check passed 6 of 6 Online in SSM, 0 inbound rules, IMDSv2 required, EBS encrypted, 6 of 6 healthy. Jenkins answered `/login` 200 (issues 31–32).
- **Inspector coverage:** 7 of 7 resources in 5 min 32 s. Backfill: 15,727 findings as 28,463 items in 6 min 49 s. Reconcile: 0 differences.
- **Baseline:** **15,369 open findings** (P1 367, P2 6,028, P3 5,944, P4 3,030), **437 units** (P1 25, P2 191, P3 205, P4 16), and **8 KEV CVEs in 12 findings** (46 finding × package items). 0 open PatchProof issues.

### Drill: a patch that breaks the app ([22-approval-gate](docs/screenshots/22-approval-gate.png), [23-bad-change-halt](docs/screenshots/23-bad-change-halt.png), [24-rollback-proof](docs/screenshots/24-rollback-proof.png))

Build #4, `INJECT_BAD_CHANGE=true`. Builds #1–#3 failed for reasons fixed in issues 33–35.

- **Canary pp-canary-al2023:**
  - Pre-patch AMI ami-0c709115add588837, then the patch install (451 s). Package digest `cd76f2…` (500 packages, kernel 6.1.186) → `1dd82f…` (503, kernel 6.1.193).
  - The fix pass removed the old kernel, then a reboot; health `ok`.
  - The bad change moved the app to port 8089, and the next health check failed: `Connection refused` on 8080 after 6 attempts.
- **HALT at 05:55:52Z. Prod: NOT_EXECUTED.**
- **Rollback:** `replacevol-010ea88aa89ebf837`; the task took 30 s, 51 s in all from the halt. Verified: SSM Online, EC2 status ok, health ok.
  - The package digest is back to `cd76f2…`, the pre-patch value.
  - The other 4 targets' packages were unchanged since preflight.

### The real run: canary then prod ([25-pipeline-green](docs/screenshots/25-pipeline-green.png))

**Build #5** (`P1,P2 canary,prod`, 201 units):
- **Change control:** plan SHA-256 `fca43c1d…`; approved by admin at 06:10:33Z, with the SHA checked.
- **Canary 2,980 s, then Prod 6,055 s:** every instance through pre-patch AMI → scan → install → fix pass → reboot → health `ok`. Both canaries passed the 5-minute bake.

| Instance | Install (s) | Kernel before → after | Patched at |
|---|---|---|---|
| pp-canary-al2023 | 451 | 6.1.186 → 6.1.193 | 06:25:04Z |
| pp-canary-ubuntu24 | 751 | 7.0.0-1012 → 7.0.0-1021 | 06:54:51Z |
| pp-prod-al2023 | 451 | 6.1.186 → 6.1.193 | 07:17:55Z |
| pp-prod-rhel9 | 1,353 | 5.14.0-570.132 → 5.14.0-741.38 | 08:08:21Z |
| pp-prod-ubuntu22 | 922 | 6.8.0-1063 → 6.8.0-1073 | 08:41:09Z |

- **Build #5 ended FAILURE in Rescan:** Inspector rescanned pp-prod-rhel9 and pp-prod-ubuntu22 about 3 h after their patch, past the 120-minute wait (issue 38). The wait is now 240 min, and `after` finishes a timed-out Rescan stage itself.
  - **Owner's choice:** keep the 240-minute timeout and the `after` fallback; no separate rescan job.
- **AL2023 release lock:** `AWS-RunPatchBaseline` moved AL2023 from release 2023.12.20260917 to 2023.12.20261219 by itself (`moved=False` in the fix pass), so the `--releasever` fix was not needed.

**Build #6** (`P1 prod`): one unit, U-4fe4b6843f, the ubuntu22 kernel.
- Approved at 15:47:25Z; **every stage SUCCESS**. Prod took 1,222 s; Rescan 11,141 s, inside the new limit.
- Kernel 6.8.0-1073 → **6.8.0-1076** through the kernel-only exception.
- It closed **394 more findings** (1 critical, 98 high, 8 with a public exploit), all fixed only in 1076.

### Before and after ([26-before-after](docs/screenshots/26-before-after.png))

| Resource | Before | After | P1 | KEV findings |
|---|---|---|---|---|
| pp-canary-al2023 | 1,386 | **0** | 2 → 0 | 0 → 0 |
| pp-canary-ubuntu24 | 5,824 | 195 | 272 → 4 | 1 → 0 |
| pp-prod-al2023 | 1,386 | **0** | 69 → 0 | 0 → 0 |
| pp-prod-rhel9 | 1,619 | **0** | 16 → 0 | 7 → 0 |
| pp-prod-ubuntu22 | 4,983 | **14** | 6 → 0 | 4 → 0 |
| pp-tools-jenkins | 0 | 0 | 0 | 0 |
| app image | 68 (788ccd21ca8a) | 32 (078a25e999de) | 2 → 2 | 0 |
| Jenkins image | 103 | 103 | 0 | 0 |
| **Total** | **15,369** | **344 (−97.8 %)** | **367 → 6** | **12 → 0** |

- **The table matches Inspector:** 344 ACTIVE fleet-wide, and reconcile shows 0 differences (after the issue 42 fix).
- **Units:** 437 before, 47 after. **393 closed:** P1 23 of 25, P2 173 of 191, P3 182 of 205, P4 15 of 16.
- **MTTR:**
  - From detection to Inspector closing a unit's last finding: **6.26 h** across 393 units (P1 6.01, P2 6.67, P3 5.90, P4 6.32).
  - From build #5's approval to the close: 1.26 h on average.
  - **Within SLA:** 380 of 385 units closed by build #5. The 5 misses are KEV units whose CISA due dates had passed before this fleet existed.

### KEV to zero ([27-kev-to-zero](docs/screenshots/27-kev-to-zero.png))

- **All 6 KEV units closed. KEV report: `0 of 311 open CVEs in the fleet are KEV-listed`.**
- **The last three were in the ubuntu22 kernel:** CVE-2026-53362, -53266 and -52910. Inspector's `list-findings` shows them **CLOSED** at 08:37:08–14Z, both before and after the findings-table fix (`p3-kev-inspector-{before,after}-fix.txt`).
  - Package `linux-aws-6.8`, last observed on 1063, fixed in 1069 or 1066: build #5's 1073 kernel closed them.
  - The table had kept their `linux-image-aws` items open (issue 42). After the fix, all 6 items are CLOSED.
- **The planted-package drill was not run separately.** The fleet's older AMIs already carried 8 KEV CVEs, which served as the KEV drill. Detection to close for the KEV units: 5.14 h to 6.88 h, or 14.41 h for the kernel unit that ended in build #6.

### GitHub Issues ([28-issues-closed](docs/screenshots/28-issues-closed.png))

- **First sync** (after build #5): 41 issues closed, 39 of them because their unit had no open findings left. 15 were created and 1 reopened: image units that rose into the top 20 P2 while the image was still old.
- **Second sync** (after build #6, the image rebuild and the table fix): 7 closed, including **#3, the KEV kernel on prod ubuntu22**, and 6 app-image units (glibc, zlib, apt, shadow, openssl, pcre2). 1 created: #63, sqlite3 CVEs published after the baseline.
- **Both idempotence reruns:** `Writes: none`. **48 of 63 PatchProof issues are closed** (46 as completed, 2 as not planned: #38 and #42 were rescored to P3 and moved into tracking issue #8), including every KEV issue (#1–#6). **15 open:** 14 unit issues and the tracking issue.

### Container image ([29-image-rebuild](docs/screenshots/29-image-rebuild.png))

| | Grype matches | Critical | High | Inspector findings | Critical | High |
|---|---|---|---|---|---|---|
| Old: python:3.13.15-slim-trixie (788ccd21ca8a) | 352 | 4 | 119 | 68 | 2 | 26 |
| New: python:3.13.18-slim-trixie (078a25e999de) | 212 | 2 | 64 | 32 | 2 | 6 |

- **Grype:** 143 matches (66 CVEs) left, including glibc, openssl, pcre2, apt and python. 3 new ones appeared, all in `libsqlite3-0`.
- **Inspector:** 55 CVEs left the report.
- **Still open on the new image:** perl (2 critical), util-linux, dpkg and sqlite3. Debian has no fix for perl or util-linux yet (`NotAvailable`), so these go to the Phase 4 POA&M.

### Jenkins patched outside its own pipeline ([30-jenkins-self-patch](docs/screenshots/30-jenkins-self-patch.png))

- **pp-tools-jenkins had 0 findings** (ACTIVE 0, CLOSED 0). It was launched on 2026-12-25 from a current AL2023 AMI.
- **`AWS-RunPatchBaseline` Install on the tools group:** Success in 173 s, 0 missing, 0 failed, no reboot.
- **Nothing to patch:** the package digest was the same before and after (`c73dc569…`, 510 packages). Jenkins was healthy afterwards. The rescan wait was stopped, because no package had changed.

### Carried to the Phase 4 POA&M

| Item | Open | Why it is open | Plan |
|---|---|---|---|
| Jenkins image `patchproof-jenkins:2.580.3-788ccd21ca8a` | 103 findings (3 critical, 42 high) | Upstream `jenkins/jenkins:lts-jdk21` still points to the digest we pin (2.580.3, built 2026-11-25): there is no newer base | Rebuild in place, not in Phase 3: (1) `apt-get upgrade` in the root layer, which takes Debian's fixed glibc, openssl, shadow, zlib and libzstd (about 40 findings); (2) upgrade pip in `/opt/pp` with a hash-pinned version (6); (3) remove `/usr/local/bin/git-lfs`, which the pipeline does not use and which carries every Go finding: golang.org/x/net, x/crypto, x/text, go/stdlib and klauspost/compress (22). Then let CI push, restart `pp-jenkins` (it pulls the newest image; Jenkins home is a host volume) and retire the old image. Expected: about 103 → 35. The rest wait for a new Jenkins LTS (spring-security-web, commons-lang in `jenkins.war`, org.json in the plugin manager) or for Debian (expat, perl, git, util-linux, gnutls28, cyrus-sasl2, dpkg: `NotAvailable`) |
| pp-canary-ubuntu24 | 195 (P1 4) | Kernel 7.0.0-1024 is `(pending)` in Ubuntu's data and in no repository yet; the other fixes are pending too | Patch when published |
| pp-prod-ubuntu22 | 14 (medium 11, low 3) | Fixes `(pending)` (glib2.0, git, sqlite3, libtirpc, openssl, gnutls28, libyaml, appstream) or only in Ubuntu Pro ESM (`python3-xmltodict`) | Patch when published; ESM is out of scope |
| App image 078a25e999de | 32 (2 critical) | perl and util-linux `NotAvailable` in Debian 13; sqlite3 CVEs published after the baseline | Rebuild when Debian ships fixes |


### Teardown ([31-teardown](docs/screenshots/31-teardown.png))

- **`bash scripts/p3.sh down`:**
  - It first copied the artifacts bucket (approvals, plans, run state, rescans) to `../.pp-logs/p3-artifacts`: 199 evidence files.
  - It deregistered the 8 pre-patch AMIs (builds #3–#6) and deleted their snapshots, then deleted the SSM parameter `/patchproof/jenkins/admin-password`.
  - The fleet destroy ended `Resources: 0 added, 0 changed, 72 destroyed`. The Inspector enabler took 3 min 25 s, within its 15-minute timeout.
- **`leftovers` found everything empty** (`p3-teardown.txt`):
  - no instances, VPCs, network interfaces, Elastic IPs, volumes, ECR repositories, DynamoDB tables, Lambda functions, EventBridge rules, log groups, instance profiles, SSM nodes still Online, or intel bucket;
  - from Phase 3: no pre-patch AMIs or snapshots, no running root-volume tasks, no custom patch baselines or patch groups, no `/patchproof/` parameters, no artifacts bucket and no `patchproof-jenkins` role;
  - ECR scanning is back to `BASIC`, and Inspector is `DISABLED`.
  - Its root-volume check needed a fix first (issue 44).
- **Only the bootstrap stack is left:** the state bucket, its KMS key, `patchproof-github-ci` and `patchproof-github-tickets`, at about $1/month.
- **GitHub Issues are kept as evidence:** 48 of 63 are closed: 46 as fixed, and 2 (#38, #42) as not planned because their units were rescored to P3 and moved into the tracking issue (issue 47). The 15 still open got the `lab-torn-down` label and **stay open**, because they are the Phase 4 POA&M items.
  - Phase 2's `lab-torn-down` labels are gone from the closed issues. That is correct: the daily sync on 2026-12-25 reopened those issues, because the rebuilt fleet had the same vulnerabilities, and reopening removes the label. Phase 3 then closed them as fixed.
- `tickets.yml` still runs daily. With the intel bucket gone, it skips and makes no changes.

## Phase 4: evidence and reporting

The fleet is gone, so Phase 4 builds the assessor's package from the evidence Phases 1–3 saved. The only thing it runs in AWS is a short-lived CloudWatch dashboard.

### The evidence model ([32-evidence-manifest](docs/screenshots/32-evidence-manifest.png))

```
../.pp-logs/  (465 run logs, never edited; outside the repo)
     │  scripts/evidence.py inventory
     ├─► docs/evidence/manifest.json   one row per file: path, phase, step, size, written, SHA-256
     └─► docs/evidence/<file>          76 masked copies (account ID, IPs, SSO id, hosted zone hidden);
            │                          the manifest holds both the original's and the copy's SHA-256
            │  sla.py · poam.py · oscal.py · cost.py   read ONLY these copies, so CI reruns every report
            ├─► docs/sla-report.md, docs/poam.md + poam.csv, docs/cost-report.md, docs/controls.md
            └─► oscal/*.json   back-matter: one resource per evidence file, with its SHA-256
```

- **Files:** p1 26 files (4 copied), p2 64 (5), p3 358 (54), p4 17 (13), counted after the Phase 4 teardown. The leak scan finds 0 account IDs, IPv4 addresses, SSO ids or hosted zone ids in `docs/evidence/`, and a test repeats it in CI.
- **Units still open after build #6:** Phase 3 saved only the top 15 locally, so the full list (47 units) was rebuilt from the GitHub issues plus one P4 unit from `p3-compare-run-followup.json`. The counts per tier match exactly (issue 45).
- **Change control:** the `plan_sha256` in each approval (builds #3–#6) equals the SHA-256 of the committed plan copy. A test checks this.

### How to run Phase 4

```bash
# offline: rerun every report from docs/evidence (no AWS, no network)
bash scripts/p4.sh reports      # inventory, sla, poam, oscal, validate
# AWS (owner's SSO): the dashboard and the cost report
bash scripts/p4.sh dash-plan    # prices (free Price List), Plan line, plan-check, existing dashboards: STOP
bash scripts/p4.sh dash-apply   # create patchproof-sla
bash scripts/p4.sh publish      # 1 PutMetricData request: the SLA series at each run's real time
bash scripts/p4.sh dash-check   # GetMetricData: every point against sla.json
bash scripts/p4.sh cost         # Cost Explorer (at most 5 requests at $0.01), then docs/cost-report.md
bash scripts/p4.sh ui           # dashboard URL and GitHub links
bash scripts/p4.sh down         # destroy the dashboard (the metrics cannot be deleted; they expire)
bash scripts/p4.sh leftovers    # Phase 1-3 checks plus the dashboard; saved to ../.pp-logs/p4-teardown.txt
```

### SLA on two clocks ([33-sla-report](docs/screenshots/33-sla-report.png))

The two clocks are never mixed ([docs/sla-report.md](docs/sla-report.md)):

- **Policy clock:** the unit's due date from scoring rule 2026-12-24.1. For KEV, that is CISA's due date.
- **Detection clock:** when PatchProof first saw the unit, plus the tier's SLA days: P1 7, P2 14, P3 90, P4 180. The rule sets no days for P3 and P4, so those are FedRAMP's Moderate and Low SLAs. This clock measures how fast PatchProof acts once it can see a finding.

| Scope | Closed | MTTR mean | Median | p90 | Within SLA (policy) | Within SLA (detection) |
|---|---:|---:|---:|---:|---:|---:|
| Overall | 393 | 6.26 h | 5.56 h | 6.88 h | 387/393 (98.5%) | 393/393 (100%) |
| P1 | 23 | 6.01 h | 5.56 h | 6.22 h | 17/23 (73.9%) | 23/23 |
| P2 | 173 | 6.67 h | 5.56 h | 6.88 h | 173/173 | 173/173 |
| P3 | 182 | 5.90 h | 6.21 h | 6.88 h | 182/182 | 182/182 |
| P4 | 15 | 6.32 h | 6.88 h | 6.88 h | 15/15 | 15/15 |

- **Policy misses:** all 6 are KEV units. Their CISA due dates (2025-02-13 to 2026-11-10) had passed before Inspector first saw them on this fleet (2026-12-25T01:42:09Z).
- **Open after build #6:** 47 units, 0 overdue on either clock. The earliest due date is 2026-12-28.
- **KEV timeline:** 12 rows, each running detected → ranked → approved → patched → Inspector CLOSED. 0 KEV CVEs are open after build #6.

### POA&M ([34-poam](docs/screenshots/34-poam.png))

[`docs/poam.md`](docs/poam.md), [`docs/poam.csv`](docs/poam.csv) (FedRAMP template column names) and [`oscal/poam.json`](oscal/poam.json) all list the same **29 items**, as of the after-build-#6 scan on 2026-12-25. The fleet no longer exists, and the POA&M header says so.

- **Items:**
  - 14 single units (every open P1 and P2 unit);
  - 11 groups of P3 and P4 units, by asset and package family;
  - 4 asset roll-ups (the Jenkins image, canary-ubuntu24, prod-ubuntu22 and the app image).
  
  All 15 open `lab-torn-down` GitHub issues are linked.
- **Reasons:** generation stops if an item has none.

| Reason | Items | Rule |
|---|---:|---|
| Vendor dependency | 18 | Fix `(pending)` or `NotAvailable`, or bundled in `jenkins.war`. Names the vendor tracker (Ubuntu, Debian, Jenkins advisories, PyPI) and the date checked |
| Operational requirement | 9 | Fix available in the Jenkins image. Waits on the image rebuild plan, whose 4 steps are the milestones |
| Risk accepted | 2 | Fixed only in Ubuntu Pro ESM, which is out of scope: `ansible` (canary-ubuntu24) and `python3-xmltodict` (prod-ubuntu22). **Accepted by the system owner on 2026-12-25** ([`p4-risk-acceptance.json`](docs/evidence/p4-risk-acceptance.json)), expiring 2027-02-23. Compensating controls: no inbound rules, SSM only, IMDSv2 |
| False positive | 0 | Allowed only with proof. None claimed |

- **Closed:** 393 units and 48 issues: 46 completed, and 2 not planned (rescored to P3 and moved into the tracking issue, issue 47).

### OSCAL ([35-oscal-validate](docs/screenshots/35-oscal-validate.png), [36-oscal-poam-item](docs/screenshots/36-oscal-poam-item.png))

- **Version:** OSCAL **1.2.3** (NIST release v1.2.3, 2026-08-07).
  - The 4 JSON schemas are stored in [`oscal/schemas/`](oscal/schemas/), with `SHA256SUMS` that match NIST's published asset digests. Nothing is fetched at run time.
  - UUIDs are UUIDv5 from a fixed PatchProof namespace, so a rerun changes only `last-modified`.
- **Documents:** all generated by `scripts/oscal.py`, never hand-edited.
  - [`ssp.json`](oscal/ssp.json): an SSP **extract** for the remediation controls. It has 10 implemented requirements (RA-5, RA-5(2), SI-2, SI-2(2), CM-3, CM-4, CM-6, CA-5, CA-7 and SA-11) and 8 inventory items.
  - [`assessment-plan.json`](oscal/assessment-plan.json): what was assessed and how (Inspector, Grype, the drills, the approval gate).
  - [`assessment-results.json`](oscal/assessment-results.json): 3 results (baseline, after build #5, after build #6), 36 observations, and 29 risks. The 2 accepted risks are `deviation-approved`.
  - [`poam.json`](oscal/poam.json): 29 items. Each points to its risk and observation, with 21 back-matter resources carrying the evidence hashes.
- **Validation:** all 4 documents pass both checks, locally (`bash scripts/p4.sh validate`) and in CI on every push.
  - `check-jsonschema` 0.40.0 (hash-pinned) against the vendored schemas: `ok`.
  - NIST's `oscal-cli` 3.2.0 (SHA-256 checked, run in a digest-pinned JRE): `valid`, schema and Metaschema constraints.
- **Own reference check:** `oscal-cli` does not check POA&M-to-observation references, so a test checks every UUID reference (issue 48).
- **Control mapping:** [`docs/controls.md`](docs/controls.md) is generated from `ssp.json`. It gives each control, what PatchProof does, the evidence file and the screenshots.

### SLA dashboard ([37-sla-dashboard](docs/screenshots/37-sla-dashboard.png))

- **Stack:** `terraform/reporting/` holds one `aws_cloudwatch_dashboard`, with its state in the bootstrap bucket. No IAM role: the owner's SSO role publishes.
  - **Plan and apply:** `Plan: 1 to add, 0 to change, 0 to destroy`, applied.
  - **Plan check:** `sla.py plan-check` confirmed the planned dashboard reads exactly the 42 published metrics (issue 51).
  - **Free tier:** the account had 0 dashboards, so `patchproof-sla` was within the free 3.
- **Metrics:** namespace `PatchProof/SLA`, with dimensions Tier and PatchGroup, plus Clock or Measure where needed.
  - Series: OpenFindings, KEVOpen, KEVOpenCVEs, OpenUnits, OverdueUnits, MTTRHours, PctWithinSLA.
  - 42 metrics and 62 points went out in 1 PutMetricData request at 2026-12-26T00:32:21Z.
  - Each point carries its run's real time, 2026-12-24T08:40:56Z to 2026-12-25T20:35:49Z. PutMetricData accepts time stamps up to 2 weeks old (API reference, checked 2026-12-25).
- **Read-back (`dash-check`):** 0 points readable right after publishing. 33 of 62 matched `sla.json` at 00:58:04Z and 43 of 62 at 00:59:39Z, always with 0 mismatched.
  - The back-dated points became readable a few at a time (43 within 27 minutes of publishing), not all at once (issue 53).
- **Screenshot 37 was taken while points were still arriving:**
  - the KEV-open single value shows `--`;
  - the open-findings trend is partial;
  - at the 00:58Z check, none of the 6 KEV points could be read yet.
  
  The numbers the dashboard does show match `sla.json`; `p4-dash-check.json` has the point-by-point comparison (issue 54).
- **Cost:** 42 metrics × $0.30 per metric-month, billed only in the hour they were sent, comes to about $0.02. GetMetricData costs $0.01 per 1,000 metrics; the dashboard is free.
  - The custom metrics cannot be deleted. With no new data they bill nothing, leave the console list after 2 weeks and expire after 15 months.

### Cost report ([38-cost-report](docs/screenshots/38-cost-report.png))

[`docs/cost-report.md`](docs/cost-report.md), from `scripts/cost.py`:

- **Expected: $6.17.** Fleet hours from the run logs, priced from the AWS Price List (public offer files plus the free Query API for EC2 and EBS; issue 52).
  - p1 50.0 instance-h (t3.micro; 1 RHEL), p2 24.2, p3 119.0 (resized to t3.small; Jenkins t3.small).
  - Public IPv4 addresses, gp3 root volumes, 8 pre-patch AMI snapshots (upper bound), Inspector EC2 hours, 5 ECR initial scans, and the bootstrap KMS key.
- **Actual (Cost Explorer, 2026-12-23 to 2026-12-26): $7.77, account-wide.** The `Project` tag is not an active cost allocation tag (3 requests, $0.03).
  - **$2.92 is other projects'** (usage PatchProof never had: NAT gateway, EKS, t3.medium and Spot nodes, a load balancer). All of 2026-12-23 ($0.87) is before PatchProof's bootstrap.
  - **$3.49 falls in the usage types the model prices.** t3.micro is $1.48 against $1.51 expected. t3.small is $0.76 against $2.53, because Cost Explorer had not yet received all of 2026-12-25 (Phase 3).
  - **$1.36 is PatchProof's or shared usage the model does not price** (DynamoDB writes $0.72, data transfer, KMS requests; issue 55).
- **Idle cost per hour, fleet up:** p1 $0.12, p2 $0.12, p3 $0.20. **The bootstrap stack between phases: about $1.00/month** (its KMS key).

### Teardown ([40-teardown](docs/screenshots/40-teardown.png))

- **`bash scripts/p4.sh down`:** the destroy plan was `Plan: 0 to add, 0 to change, 1 to destroy`, and the apply ended `Resources: 0 added, 0 changed, 1 destroyed` (the `patchproof-sla` dashboard, in 1 s).
- **`bash scripts/p4.sh leftovers`** found everything empty ([`p4-teardown.txt`](docs/evidence/p4-teardown.txt)):
  - the Phase 1–3 checks all came back empty again (no instances, VPCs, volumes, ECR repositories, tables, functions, rules, log groups, pre-patch AMIs, snapshots, patch baselines, parameters or buckets). ECR scanning is `BASIC`, and Inspector is `DISABLED`;
  - Phase 4: no dashboard, and no resources in the reporting state.
- **Still listed: the 42 `PatchProof/SLA` custom metrics.** CloudWatch metrics cannot be deleted. They bill only in hours when data is sent, so nothing more, and they leave the list 2 weeks after their last data point and expire after 15 months.
- **Only the bootstrap stack is left:** the state bucket, its KMS key, `patchproof-github-ci` and `patchproof-github-tickets`, at about $1/month.
- **GitHub Issues stay as evidence:** 48 closed, and 15 open with `lab-torn-down` (the POA&M items).

### How an assessor checks this

1. **Pick a claim.** For example, "KEV 8 CVEs → 0" in the summary above, or a row in [`docs/sla-report.md`](docs/sla-report.md). The report names its source file (`p3-kev-after-run-followup.json`).
2. **Open the masked copy** in [`docs/evidence/`](docs/evidence/README.md). The index says what each file proves and which README claim it supports.
3. **Check its hash:** `sha256sum docs/evidence/p3-kev-after-run-followup.json` must equal `masked_sha256` in [`manifest.json`](docs/evidence/manifest.json). The same hash is in the OSCAL back-matter (`oscal/poam.json`, `oscal/assessment-results.json`).
4. **Rerun the report offline:** `bash scripts/p4.sh reports` regenerates the SLA report, POA&M and OSCAL from those copies; `git diff` shows only `last-modified`. CI does the same on every push (pytest reproduces each report).
5. **Follow it to the control:** [`docs/controls.md`](docs/controls.md) maps the claim to its control (here RA-5 and SI-2), its evidence file and its screenshot. For change control, compare `plan_sha256` in `p3-artifacts/runs/build-5/approval.json` with the SHA-256 of `build-5/plan.json`.

## Phase 5: Kubernetes workloads (EKS)

The same loop for containers on Kubernetes. Trivy Operator scans every running workload on a small EKS cluster. Its reports go into the same findings table and are scored by the same KEV and EPSS rule (2026-12-24.1) under the same SLAs. A fix is a rebuilt image on a patched base, signed with cosign and rolled out by Argo CD, and Kyverno refuses any app image that isn't signed.

### Design

```
k8s-image workflow (main) ── docker build ── Syft SBOM ── Grype ── push to ECR ── cosign sign + attest (AWS KMS key)
        │                                                                              └─ opens the digest-bump PR
        ▼  owner merges the PR (the change approval)
deploy/ (Git) ── Argo CD (app of apps) ── EKS patchproof-k8s ── Kyverno admission: signed by the KMS key, our ECR only
                                              │
                         Trivy Operator ── VulnerabilityReports ── collector CronJob (5 min) ── S3 trivy/<cluster>/latest.json
                                                                                          └─ ingest Lambda ── patchproof-findings
Inspector (ECR) scans the same image digest ─────────────────────────────────────────────────┘ (two sources, never merged)
```

- **Cluster (`terraform/eks/`):** EKS 1.37, the newest version in standard support (released 2026-09-30, standard support ends 2027-11-30, platform eks.11). terraform-aws-modules/eks 20.37.2 with aws 5.100.0 (the module's 20.x line needs aws < 6). 2 × t3.medium AL2023 nodes (memory requests 22–24% per node with everything running), IMDSv2 hop limit 1, encrypted EBS, secrets encryption with KMS, Pod Identity for AWS access (`enable_irsa = false`, no stored keys). The API endpoint is public but limited to the owner's /32.
- **Network:** 2 public subnets, a public IPv4 per node and **no inbound CIDR rule**: $0.010/h. One NAT gateway would cost $0.045/h plus $0.045/GB. Eight interface endpoints in 2 AZs would cost $0.16/h and still couldn't reach quay.io, ghcr.io or GitHub. An S3 gateway endpoint is free. CLAUDE.md's "no inbound rules" can't hold literally on EKS: the 10 inbound security group rules come only from the cluster or node security group (kubelet 10250, the webhooks, node to node, CoreDNS). None comes from the internet.
- **Copied from `../orbitwatch-eks-platform` (read only, never changed):** the EKS module pattern, the Argo CD values pattern, the Kyverno install values, `disallow-latest-tag` and the verify-images pattern. Also two lessons kept: no CPU limits, and `down` removes Kyverno's webhooks itself.
- **Platform (`deploy/`, an app of apps):** Argo CD chart 10.20.14 (v3.6.7), installed by `p5.sh platform` with Helm. Kyverno chart 3.10.0 (v1.20.0). Trivy Operator chart 0.39.0 in filesystem mode. The collector CronJob and the Kyverno policies are installed from this repo. Every image in our manifests and in the three rendered vendor charts is pinned by digest (17 references, checked in CI by `scripts/k8s-lint.sh`).
- **Policies in `pp-app`:**
  - `verify-image-signatures` (Deny): the app image must carry a cosign signature made with the KMS key `alias/patchproof-k8s-cosign`. The pod is pinned to the verified digest.
  - `restrict-registries` (Deny): only this account's ECR registry. It reads the host from a ConfigMap, so no account ID is in Git.
  - `disallow-latest-tag` and `require-run-as-non-root` (Deny).
  - `verify-sbom-attestation` (Audit only).
- **Signing:** KMS, not keyless (the owner's choice), so no public Rekor entry names the account's registry. cosign v3.1.7 signs with `--key awskms:///alias/patchproof-k8s-cosign` and an empty signing config, so nothing goes to the transparency log. Kyverno verifies with the KMS public key (`ctlog.insecureIgnoreTlog`). The key policy lets only `patchproof-github-ci` sign; Kyverno's role may only read the public key.
- **App (`app/k8s/`):** a multi-stage Dockerfile with two pinned bases, `base-old` (python:3.11.5-slim-bookworm: glibc 2.36-9+deb12u1, KEV CVE-2023-4911) and `base-patched` (python:3.11.18-slim-bookworm). The chart runs 2 replicas, a PDB (minAvailable 1), a rolling update with maxUnavailable 0 and maxSurge 1, probes, a NetworkPolicy and the restricted pod security profile.
- **Findings:** the collector is a CronJob, not a Lambda. In the cluster it reads the reports with a read-only ClusterRole and writes one S3 object with `s3:PutObject` on one prefix. A Lambda would need EKS API access through an endpoint that only the owner's /32 can reach. Items are keyed by cluster, namespace, workload, container, image digest, package and CVE, `source=trivy-operator`, with patch groups `k8s-rebuild` (our image) and `k8s-platform` (vendor images). The mapping tests use a real snapshot from the cluster ([`tests/fixtures/trivy-snapshot.json`](tests/fixtures/trivy-snapshot.json), masked).
- **Pinned tools:** cosign v3.1.7 (installer v4.1.4 by SHA), Syft v1.58.0, Grype v0.124.0, helm 4.3.1, kubeconform v0.8.0 and kyverno-cli v1.20.0 (10 policy tests). CI adds a `kubernetes` job and the eks stack to the Terraform matrix.

### Cost ([41-eks-cost-and-versions](docs/screenshots/41-eks-cost-and-versions.png))

Priced before the plan from the AWS Price List ([`p5-cost-estimate.json`](docs/evidence/p5-cost-estimate.json)):

| While the cluster runs | Qty × rate | $/h |
|---|---|---:|
| EKS control plane (1.37, standard support) | 1 × $0.10 | 0.1000 |
| Nodes: 2 × t3.medium | 2 × $0.0416 | 0.0832 |
| EBS gp3: 2 × 20 GiB | 40 GiB × $0.08/GB-month | 0.0044 |
| Public IPv4, one per node | 2 × $0.005 | 0.0100 |
| NAT gateway, interface endpoints, load balancer | none | 0 |
| KMS keys: EKS secrets and cosign signing | 2 × $1/month, prorated | 0.0027 |
| Inspector EC2 scanning of the nodes | 2 × $0.00174 | 0.0035 |
| Control-plane logs, about 0.1 GB/h (an estimate: the least certain line) | 0.1 × $0.50/GB | 0.0500 |
| **Total** | | **$0.2538/h** |

- **One-time:** Inspector ECR initial scans of 3 images, up to 3 rescans, and the 2 KMS keys during their 7-day deletion wait: $0.76 at most.
- **Expected for the phase: $2.54** (7 h); worst case $3.55 (11 h). An EKS version in extended support would cost $0.60/h for the control plane alone.
- **Measured ([`p5-cost-inputs.json`](docs/evidence/p5-cost-inputs.json)):** the cluster stack ran **2.88 h**, from the apply's start (02:47:21Z) to the end of the destroy (05:40:15Z), with 3 images scanned. **Expected (model) for Phase 5: $1.49**: $0.73 for the hours, plus at most $0.76 one-time (scans and the KMS keys' 7-day deletion wait).
- **Cost Explorer ([`p5-cost-ce.json`](docs/evidence/p5-cost-ce.json), 2 requests, $0.02):** queried at 05:55Z, it had no Phase 5 costs yet: $0.00 for 2026-12-26, marked estimated (it can lag by up to 24 hours, as in Phase 4). To update it after 2026-12-27: `python scripts/cost.py p5-actual --refresh`, then `python scripts/cost.py report`. See [docs/cost-report.md](docs/cost-report.md#phase-5-eks).

### How to run Phase 5

```bash
bash scripts/p5.sh cost                                  # the hourly cost table, before anything is built
bash scripts/p5.sh plan                                  # Plan STOP: bootstrap 0/1/0, eks 86/0/0
bash scripts/p5.sh apply; bash scripts/p5.sh kubeconfig  # ~15 min; kubeconfig in .kube/ (git-ignored)
bash scripts/p5.sh platform; bash scripts/p5.sh scan-wait
bash scripts/p5.sh deploy-old                            # CI builds base-old, signs it, p5.sh merges the setup PR
for s in detect collect score rank unsigned-test; do bash scripts/p5.sh $s; done
bash scripts/p5.sh fix                                   # CI builds base-patched; STOP: the owner merges the PR
for s in sync-wait verify tickets timeline reports; do bash scripts/p5.sh $s; done
bash scripts/p5.sh ui                                    # Argo CD on https://localhost:8080 (password to the clipboard)
bash scripts/p5.sh down; bash scripts/p5.sh leftovers
```

Every step tees to `../.pp-logs/p5-<step>.log` and masks the account ID, IPs, node names, the EKS endpoint, the OIDC id and the SSO id on screen.

### Results

All times are 2026-12-26 UTC.

- **Plan and apply:** bootstrap `Plan: 0 to add, 1 to change, 0 to destroy` (the CI role gets ECR push on `patchproof-k8s-app` and `ecr:ListImageReferrers`). eks `Plan: 86 to add, 0 to change, 0 to destroy`, applied in about 15 minutes.
- **Cluster and platform ([42-cluster-and-platform](docs/screenshots/42-cluster-and-platform.png)):** 2 nodes Ready on v1.37.4, the 4 add-ons ACTIVE, 3 Pod Identity associations, and 5 Argo CD apps Synced and Healthy. `scan-wait`: Trivy reports for 12 of 12 running containers, including the operator itself ([`p5-scan-wait.json`](docs/evidence/p5-scan-wait.json)).
- **Old image deployed, signed:** CI run 51890326395 built `base-old`, Grype counted 858 matches with 2 for CVE-2023-4911 ([`p5-grype-old.txt`](docs/evidence/p5-grype-old.txt)), signed and attested it with the KMS key, and opened PR #64. Argo CD synced it in 17 s, and Kyverno admitted digest `sha256:3562a44a…`. `cosign verify` and `verify-attestation` pass locally against the KMS key ([46-signed-image](docs/screenshots/46-signed-image.png), [`p5-cosign-verify-old.json`](docs/evidence/p5-cosign-verify-old.json)).
- **Detection ([43-trivy-report](docs/screenshots/43-trivy-report.png)):** the pods were running at 03:31:49Z, and Trivy's report listed CVE-2023-4911 in `libc6` and `libc-bin` 2.36-9+deb12u1 (fixed in deb12u3) at 03:32:15Z: **0.4 min** ([`p5-detect.json`](docs/evidence/p5-detect.json)).
- **Collect and score:** 18 reports, 1,546 vulnerability items and 92 units. After the EPSS refresh: 1,107 open findings (P1 9, P2 124, P3 865, P4 109) under rule 2026-12-24.1 ([`p5-score.json`](docs/evidence/p5-score.json)). The cross-check on the old digest found 311 CVEs in both Trivy and Inspector, 130 in Trivy only and 13 in Inspector only, and both had the KEV CVE ([`p5-crosscheck-old.json`](docs/evidence/p5-crosscheck-old.json)). They stay two sources.
- **Ranking ([44-k8s-rank](docs/screenshots/44-k8s-rank.png)):** CVE-2023-4911 (High, CVSS 7.8, KEV) is **risk rank 3 against severity rank 71**, tier P1, score 84. The top non-exploited Critical, CVE-2023-45853 (zlib1g, CVSS 9.8), is risk rank 35 (severity rank 2), tier P2. Its unit U-90c11a8d51 is **#1 of 92** (12th by severity alone). Tickets opened 21 issues, #65–#85 (#85 is the k8s tracking issue); #65 has the `kev` label ([`p5-rank.json`](docs/evidence/p5-rank.json)).
- **Unsigned image refused ([45-kyverno-refuses-unsigned](docs/screenshots/45-kyverno-refuses-unsigned.png)):** a locally built image was pushed under another tag and set on the Deployment. The new ReplicaSet's pods were refused: *"Policy verify-image-signatures failed: image is not signed with the PatchProof cosign KMS key"*. The 2 running pods were unchanged, Argo CD put the Deployment back to Git, and the unsigned image was deleted ([`p5-unsigned-test.json`](docs/evidence/p5-unsigned-test.json)).
- **Fix ([47-digest-bump-pr](docs/screenshots/47-digest-bump-pr.png)):** the k8s-image run (03:51:43–03:54:13Z) built `base-patched`. Grype counted 421 matches (Critical 5, High 91, Medium 200, Low 28, Negligible 91, Unknown 6), **0 for CVE-2023-4911** ([`p5-grype-patched.txt`](docs/evidence/p5-grype-patched.txt)). The run signed and attested the image with the KMS key and opened PR #89, CI 11/11 green. The owner merged it at 04:08:44Z: that merge is the change approval.
- **Rollout ([48-argocd-synced](docs/screenshots/48-argocd-synced.png)):** Argo CD synced at 04:09:12Z (28 s after the merge), and the new pods were healthy at 04:09:36Z. At least 2 pods were available in all 224 samples, so there was no downtime ([`p5-sync-wait.json`](docs/evidence/p5-sync-wait.json), [`p5-rollout.json`](docs/evidence/p5-rollout.json)).
- **Verify ([49-trivy-clean-and-timeline](docs/screenshots/49-trivy-clean-and-timeline.png)):**
  - Trivy's report on the new pods had no CVE-2023-4911 at 04:09:42Z.
  - Inspector found 82 findings on the new digest, without the CVE.
  - The old image was deleted from ECR, and Inspector closed its 100 findings within 3 minutes.
  - The unit left the units file at 04:13:45Z, and issue #65 closed by itself at 04:14:54Z ([`p5-verify-after.json`](docs/evidence/p5-verify-after.json), [`p5-tickets-closed.json`](docs/evidence/p5-tickets-closed.json)).
  - The cross-check on the new digest found 72 CVEs in both sources, 146 in Trivy only and 10 in Inspector only.

#### Drill timeline ([`p5-timeline.json`](docs/evidence/p5-timeline.json))

| Step | At (UTC) | Min from previous | Min from start |
|---|---|---:|---:|
| Old pods running | 03:31:49 | | 0.0 |
| Detected: Trivy report shows CVE-2023-4911 | 03:32:15 | 0.4 | 0.4 |
| Ranked: scored into the units file | 03:39:28 | 7.2 | 7.7 |
| Fix PR opened (rebuilt, signed, attested) | 03:54:08 | 14.7 | 22.3 |
| PR merged (the change approval) | 04:08:44 | 14.6 | 36.9 |
| Argo CD synced the merge | 04:09:12 | 0.5 | 37.4 |
| New pods healthy (2 of 2, PDB held) | 04:09:36 | 0.4 | 37.8 |
| Trivy clean | 04:09:42 | 0.1 | 37.9 |
| Unit closed (old image retired, Inspector closed) | 04:13:45 | 4.0 | 41.9 |
| GitHub Issue closed | 04:14:54 | 1.1 | **43.1** |

The 14.6 minutes between PR and merge are the human approval. Two times to read carefully:
- **Detection:** the unit's detection time in the SLA report is 03:29:00Z, before the pods ran. Inspector scanned the image in ECR as soon as CI pushed it, and that is the unit's earliest `first_seen`.
- **Closing:** the unit's last finding closed at 04:11:12Z (Inspector's `updatedAt`). The timeline uses 04:13:45Z, when the units file no longer had the unit.

#### SLA, POA&M and OSCAL (the Phase 4 generators, extended)

- **Before and after:** at the merge (rebuilt from the table, [`p5-before.json`](docs/evidence/p5-before.json)) there were 1,189 open findings, with 2 KEV findings in 1 KEV CVE. After the drill ([`p5-after.json`](docs/evidence/p5-after.json)) there were 642, with 0 KEV. The old image's 324 and 223 of the pod's 441 are gone. Units: 92 before, **25 closed** (P1 3, P2 10, P3 12), 68 open.
- **SLA, both clocks ([docs/sla-report.md](docs/sla-report.md#phase-5-kubernetes-workloads-eks)):** k8s MTTR mean 0.69 h, median 0.70 h, p90 0.70 h. The detection clock is 25 of 25 within SLA. The policy clock is 24 of 25: the one miss is the KEV unit, whose CISA due date (2023-12-12) is years before the cluster existed, as for Phase 3's KEV units. 0 open units are overdue. The Phase 3/4 numbers are unchanged.
- **POA&M ([docs/poam.md](docs/poam.md#phase-5-kubernetes-workloads-eks)):** 16 k8s items for the 68 open units: 10 unit items (P2) and 6 group items (P3, P4). 13 are vendor dependency and 3 are operational requirement. All 11 open k8s issues are linked from their items. The reasons:
  - **No fix from Debian, Ubuntu or Alpine yet:** vendor dependency, linked to the distro's tracker.
  - **Argo CD and Trivy vendor images:** vendor dependency. They are pinned by digest and PatchProof does not rebuild them, so a fix arrives with a chart release.
  - **App image with a fix available:** operational requirement. The drill's patched base fixed only glibc, so the rest waits for the next rebuild, which needs the cluster that the teardown rule removes.
  - The drill item **PP-K-DRILL is closed** with its evidence.
- **OSCAL ([oscal/](oscal/), [docs/controls.md](docs/controls.md)):** the SSP has 5 new components (EKS, Trivy Operator, Argo CD, Kyverno, cosign) and k8s parts on RA-5, SI-2 and CM-3. Three new controls, claimed only as far as they are true:
  - **SI-7, implemented:** only signed app images run, at their verified digest, and every other image is pinned by digest.
  - **CM-7(5), partial:** the allow list covers `pp-app` only, not the platform namespaces.
  - **SR-11, partial:** the SBOM attestation is signed and verified, but Kyverno only audits it, and vendor images are authenticated by digest only.

  The assessment results add a fourth result, the k8s drill, with 5 observations and the k8s POA&M items as risks. All 4 documents are valid against the NIST 1.2.3 schemas and `oscal-cli` 3.2.0, locally and in CI.
- **Evidence:** 103 Phase 5 run logs are in the manifest, and 34 masked copies are in `docs/evidence/`. The leak scan is clean.

### Teardown ([50-teardown](docs/screenshots/50-teardown.png))

- **`bash scripts/p5.sh down`:** it deleted the Argo CD apps first (so no load balancer or volume was orphaned), removed Kyverno's webhooks and uninstalled Argo CD. Then it destroyed the eks stack: 86 resources, the same number the apply created.
  - The first destroy stopped after 82 ([`p5-destroy.txt`](docs/evidence/p5-destroy.txt)). A leftover VPC CNI ENI held the public subnet and the node security group (issue 73).
  - The retry destroyed the last 4: subnet, node security group, VPC and the Inspector enabler ([`p5-destroy2.txt`](docs/evidence/p5-destroy2.txt)).
  - A rerun of `down` needed issue 74's fix; it found the state empty.
  - The repository setting "Allow GitHub Actions to create and approve pull requests" is off again.
- **`bash scripts/p5.sh leftovers` found everything empty ([`p5-teardown.txt`](docs/evidence/p5-teardown.txt)):**
  - the Phase 1–4 checks;
  - no EKS cluster or node group, no ENIs, VPC, load balancers, PVC or cluster volumes, log groups or `patchproof-k8s` roles, and nothing in the eks state;
  - Inspector `DISABLED`, ECR scanning `BASIC`, and no local kubeconfig.
- **KMS:** both Phase 5 keys are `PendingDeletion`: the cluster's secrets key and the cosign signing key both go on 2027-01-01 MST (2027-01-02 UTC, after the 7-day wait).
- **Only the bootstrap stack is left:** the state bucket, its KMS key, `patchproof-github-ci` and `patchproof-github-tickets`, at about $1/month.
- **GitHub Issues stay as evidence:** 25 k8s issues, 14 closed and 11 open (POA&M items).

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
| 27 | 3 | Jenkins 2.580.3 would not boot with the JCasC line `crumbIssuer: standard: excludeClientIPFromCrumb: false` (`UnknownAttributesException`: DefaultCrumbIssuer has no attributes). Caught by the local smoke test before any AWS spend | `crumbIssuer: standard` |
| 28 | 3 | hadolint in the jenkins-image workflow failed `jenkins/Dockerfile`: DL3066 (non-numeric USER), DL3003 (`cd` in RUN), DL4006 (a pipe without pipefail). The local checks had not run hadolint on this Dockerfile | `USER 0` / `USER 1000`, `WORKDIR` instead of `cd`, `SHELL ["/bin/bash","-o","pipefail","-c"]` |
| 29 | 3 | The Jenkins smoke test passed locally but got 401 in CI: `mktemp -d` makes a 0700 directory owned by the runner (uid 1001), so the container's uid 1000 could not read `/run/secrets/adminPassword` (Windows mounts ignore modes, which hid it locally) | `chmod 0755` on the secrets directory in `smoke_test.sh` |
| 30 | 3 | On ansible-core 2.12 (Ubuntu 22.04's apt package), `package_facts` failed with "Could not detect a supported package manager": it needs `python3-apt`. Check mode also skips `script` tasks, so their `stdout` was undefined | The tooling step installs `python3-apt`; `changed_when` uses `default('')` |
| 31 | 3 | `rebuild-apply` waited the full 20 minutes at "Jenkins /login n/a", though Jenkins had been up since 4 minutes after launch (SSM diagnostics: `pp-jenkins` active, container `healthy`, `curl /login` 200 on the host; its first restarts were only waiting for CI to push the image). `aws ... --output text` adds a newline after the command output's own, so `on_host` ended with a blank line and `\| tail -1` read "" instead of `200`. The timeout's log dump then crashed the Windows CLI (`'charmap' codec can't encode`) on systemd's `└─` characters | `on_host` drops trailing blank lines (this also fixes the build-queue and approval-gate reads that use `tail -1`); `lib.sh` exports `PYTHONUTF8=1 PYTHONIOENCODING=utf-8`. No Terraform change; the remaining rebuild steps were resumed |
| 32 | 3 | Then fleet-check passed the Jenkins host with an empty health line: Jenkins answers `/health` with an empty 302 (a redirect to sign-in), so `curl -f /health` succeeded and the `/login` fallback never ran. The check passed without testing anything. Separately, the on-screen account-ID mask turned 12 digits inside the Jenkins image's sha256 into `<acct>` | The probe now needs the app's `"status": "ok"` body or else `jenkins /login 200` exactly (tested on both host kinds). The mask skips digits that sit inside hex strings |
| 33 | 3 | Jenkins build #1 (the bad-change drill) failed in Preflight, before the approval gate and before any change: `ParamValidationError: Unknown parameter in aggregationRequest: "awsEc2InstanceAggregation"`. The API key is `ec2InstanceAggregation` (the response key has the same name, which the tests had checked). The `patch-jenkins` CLI calls had the same mistake | One `ec2_aggregation_request()` builds the request. A new test validates it, and every `--aggregation-request` in `p3.sh`, against botocore's inspector2 model; the old key fails that test. Rerun as build #2 |
| 34 | 3 | Build #2 was approved at the gate ("Approved by PatchProof admin"), then `remediate.py approve` failed with `AccessDenied ... s3:GetObjectVersion`: it re-reads `runs/<run>/plan.json` by the version ID saved at the change request (so the plan that runs is exactly the one approved), and a GET with `versionId` needs `s3:GetObjectVersion`, which the Jenkins role did not have. Canary, Prod and Rollback were skipped, so nothing changed. `rollback-proof` then reported "Drill evidence saved" although there was no halt | `s3:GetObjectVersion` added to the Jenkins role's `Evidence` statement (`Plan: 0 to add, 1 to change, 0 to destroy`, applied; a versioned GET of `runs/build-2/plan.json` from the Jenkins container then worked). A test checks that the `Evidence` statement grants it whenever `remediate.py` reads by version ID. `rollback-proof` now fails when the run has no halt evidence. Drill rerun as build #3 |
| 35 | 3 | Build #3 (bad-change drill, approved) sat in `AWS-RunPatchBaseline` Install on pp-canary-al2023 for an hour. The SSM agent went `ConnectionLost` 1.7 min into the install. The console showed no reboot: systemd re-executed itself at 04:21 (its package was being upgraded), then nothing. CloudWatch showed CPU at 85 % with credits at 0, about 265 EBS reads/s and zero network: the 916 MB t3.micro was swapping into its 1 GiB swap file during a full AL2023 upgrade (new kernel and many packages). EC2 status checks stayed `ok` throughout. The pipeline's own 3,600 s wait then marked it `TimedOut`, halted the canary and rolled it back: replace-root-volume task `succeeded` in 271 s, health ok, package digest back to the pre-patch `cd76f2…` (500 packages, kernel 6.1.186), the four other targets `UNCHANGED`, prod not touched. So the drill proved halt and rollback on a real failure, not on the planted port change | The fleet default is now `t3.small` (2 GiB; about +$0.0104/h per instance, +$0.05/h for the five), in place, with the same instance IDs: `Plan: 0 to add, 5 to change, 0 to destroy`, applied. Build #4 on t3.small: the same install took 451 s with SSM Online throughout |
| 36 | 3 | Build #3's rollback check passed, but its evidence was empty (`verify_evidence: {}`). I first blamed only the 24,000-character limit of `get_command_invocation`, and read stdout from S3 when it was cut. Build #4 showed the evidence still empty, and also a blank halt reason (`health.yml failed: `). `AWS-ApplyAnsiblePlaybooks` has two steps (`downloadContent`, `runShellScript`), and without a `PluginName` the API returns no output at all for it. With the step named, it returns only the first 24,000 of 29,000–77,000 characters, and the `PP-EVIDENCE` lines come at the end. So every playbook step had recorded no evidence | `remediate.py` reads stdout from the command's S3 output whenever the API copy is empty or cut, and stderr the same way for a failed step. A halt reason now quotes Ansible's `fatal:` line, not the PLAY RECAP. Both paths are tested. Build #4's outputs were recovered from S3 into `p3-build4-playbook-evidence.txt`: the health failure is `Connection refused` on `127.0.0.1:8080/health` after 6 attempts (the bad release moved the app to 8089) |
| 37 | 3 | After the rollback, the next fleet plan wanted to **replace** pp-canary-al2023 (`ami ... forces replacement`): a root-volume replacement changes the AMI EC2 reports for the instance. The `fleet` output also failed (`Invalid index`), because it looked up the launch-AMI details using the live AMI | `aws_instance.fleet` gets `ignore_changes = [ami]`; the pinned launch AMI is still checked by its precondition. The output uses the configured AMI and adds `root_image` (the pre-patch AMI after a rollback). The restored root volume had lost its `Name` tag; the plan puts it back |
| 38 | 3 | Build #5 (the real run, approved) patched all 5 targets, canary then prod, with every step `Success` and health `ok`. It then ended `FAILURE` in Rescan: `Inspector did not rescan ['pp-prod-rhel9', 'pp-prod-ubuntu22'] within 120 min`. Inspector rescanned them at 11:04:25Z and 11:40:02Z, about 3 h after their patch, so the run never wrote its `rescan.json` | The Jenkinsfile now waits 240 min (`rescan --timeout 240`). For build #5, `p3.sh after` runs the Rescan stage itself when `runs/build-N/rescan.json` is missing: the same `remediate.py rescan` on the run's `state.json`, with the owner's credentials. `after` now waits 800 checks instead of 600 |
| 39 | 3 | `after` reported `build #5 is still running after 600 checks` about 3.4 h into its wait, though the build was still progressing. The SSO token expired at about 09:32Z: the CLI kept working on cached role credentials, but `terraform output` (`InvalidGrantException`) returned an empty Jenkins id. Every later check sent SSM `instanceIds: []`, so the remaining checks failed instantly | `jid` reads the id once per step, keeps it, and says why when it is empty. `jsh` stops on an empty id. `wait_build` stops after 10 checks in a row with no answer, naming the likely cause (`aws sso login --sso-session portfolio`) |
| 40 | 3 | After build #5, the findings table still showed 3 KEV CVEs (CVE-2026-53266, -53362, -52910) and the 4,616-finding kernel unit U-4fe4b6843f open on pp-prod-ubuntu22, so I took the unit's target (6.8.0-1076, only in `jammy-updates`; `-security` stops at 1073) as the missing fix. **Correction:** Inspector had closed all 3 KEV findings at 08:37Z, after build #5's 1073 kernel: they were fixed in 1066 and 1069 (`list-findings`: CLOSED, `linux-aws-6.8`, last observed on 1063). The table's stale `linux-image-aws` items made them look open (issue 42), so the exception was not needed for these CVEs. It still closed something: Inspector closed **394 other findings** on ubuntu22 during build #6 (1 critical, 98 high, 11 medium, 284 untriaged; 8 with a public exploit), all `linux-image-aws` fixed only in 6.8.0-1076 | A narrow exception on the Ubuntu baseline: `approved_patches = [linux-aws, linux-image-aws, linux-headers-aws]` with `approved_patches_enable_non_security = true`; everything else still comes only from `-security`. Plan 0/2/0 (the second change re-adds the Name tag the build #4 rollback dropped from the canary's root volume), applied. Follow-up build #6 (scope `P1 prod`) installed 6.8.0-1076. **Kept:** Ubuntu ships kernel fixes to `-updates` first, and 394 real findings closed only on that kernel. The exception is limited to the 3 kernel meta packages and is written in `patching.tf` |
| 41 | 3 | `p3.sh image` printed empty Inspector tables for both the old and the new image, then retired the old one. Its JMESPath read `responses[].ecrContainerAggregation`, but the API's key is `awsEcrContainerAggregation` (an empty result, no error) | All 3 queries (`baseline`, `image`, `patch-jenkins`) now use `awsEcrContainerAggregation`; baseline's image numbers came from the findings table, so they stand. For this run, the counts came from `list-findings` filtered by image tag; Inspector keeps a deleted image's findings. Old image 788ccd21ca8a: 68 (2 critical, 26 high, 30 medium, 10 low). New image 078a25e999de: 32 (2 critical, 6 high, 24 medium) |
| 42 | 3 | After build #6, the before/after still showed pp-prod-ubuntu22 at 4,630 open findings with 3 KEV, while Inspector listed 14 open (344 fleet-wide). Reconcile: 2,280 findings with a different status, all on ubuntu22. The table holds one item per (finding, package). The kernel findings had two packages while open (`linux-image-aws`, `linux-aws-6.8`), but Inspector's CLOSED events at 08:37Z listed only `linux-aws-6.8`. So only that item closed, and the `linux-image-aws` item stayed OPEN (4,613 findings). No event was lost: EventBridge had 0 failed invocations, and the Lambda had 0 errors and 0 dropped async events (it was throttled at the account's 10-concurrency limit, but the retries caught up) | `write()` now queries a new `finding-arn-index` (KEYS_ONLY plus `status`) for the finding's other items. It closes any item whose package the event no longer lists (`closed_reason: package no longer listed in the finding`, with the event's `updatedAt`), whether the finding is ACTIVE or CLOSED. Backfill runs on the 16-thread pool. Plan 0/3/0 applied (the index build took 8 min 27 s). The backfill closed 4,616 stale items in 10 min 1 s, and reconcile shows 0 differences. Inspector itself showed the 3 KEV findings CLOSED both before and after the fix (`p3-kev-inspector-{before,after}-fix.txt`) |
| 43 | 3 | `patch-jenkins` would have stopped its rescan wait at 90 min (Inspector took about 3 h after builds #5 and #6). It also compared `lastScannedAt`, printed by the CLI in local time (`-07:00`), with a UTC start time as strings | The wait compares epoch seconds (`date -d`), lasts up to 240 min, reports progress every 15 min, and stops with a message if there is still no rescan |
| 44 | 3 | `leftovers` failed on its replace-root-volume check: `unknown filter 'task-state'`. `DescribeReplaceRootVolumeTasks` filters only by `instance-id` | The check lists every task and keeps `pending`, `in-progress` and `failing` in `--query`. Tested after `down`: the 2 tasks (builds #3 and #4 rollbacks) are `succeeded`, and none is running |
| 45 | 4 | The POA&M needed the full list of units still open after build #6, but Phase 3 saved only the top 15 locally (`p3-after-run-followup-units.json` has the tier counts) | `evidence.py github` saves all 63 PatchProof issues once (`p4-github-issues.json`, with a SHA-256 per body) and rebuilds the units from the 15 open issues (14 unit issues plus 32 rows in tracking issue #8). That covers 46 of 47 units. The 47th, the P4 unit U-f06356c2d1 (libzstd, `image-rebuild-jenkins`), comes from `p3-compare-run-followup.json`. The rebuilt tier counts (P1 2, P2 12, P3 32, P4 1) match the saved counts exactly (`p4-units-after.json`, `matches_expected: true`) |
| 46 | 4 | The first masking pass hid too much. SSM command IDs (UUIDs whose last group is 12 digits) were masked as account IDs, and rpm versions such as `0:4.16.1.3-29` were masked as IP addresses. Masked JSON was also re-serialized, so every copy's SHA-256 changed even when nothing was masked | Account IDs are not masked after a UUID's 4-hex group. Dotted quads after an `N:` epoch or before a `-N` release are not masked. Files with nothing to mask are copied byte for byte: 59 of the 65 copies match their originals' SHA-256 in `manifest.json` |
| 47 | 4 | CLAUDE.md and this README said "48 of 63 closed as fixed". GitHub shows 46 closed as completed and 2 (#38, #42) as not planned: the sync closed them when their units were rescored to P3 and moved into tracking issue #8 | Wording corrected above. Both units are still open and are POA&M items |
| 48 | 4 | NIST's oscal-cli 3.2.0 does not check that a POA&M item's `related-observations` point to an observation that exists. A test document with a broken reference still validated | `tests/test_phase4.py` checks every UUID reference (observations, risks, subjects, back-matter) in all 4 documents |
| 49 | 4 | `pip install --require-hashes -r requirements-reports.txt` failed in the local Python 3.12 venv: `typing-extensions` had no hash. The lock had been compiled for 3.13 (CI, the Lambda runtime), which doesn't need it | Recompiled with `uv pip compile --universal --python-version 3.12 --generate-hashes`, so the lock covers 3.12 (local) and 3.13 (CI) |
| 50 | 4 | `oscal-cli.sh` failed on Windows with `curl: (23) Failure writing output`: MSYS2's curl was given a `/c/...` path with `MSYS_NO_PATHCONV=1` set | The script converts paths with `cygpath -m` when it exists. The CLI also moved from `usnistgov/oscal-cli` to `metaschema-framework/oscal-cli`; 3.2.0 is downloaded from Maven Central and its SHA-256 is checked before use |
| 51 | 4 | The dashboard's MTTR and %-within-SLA widgets came out as one long list of strings, not metric lines. Terraform's `flatten()` flattens recursively, so it also flattened each `[namespace, metric, dimension, value, ...]` line. `terraform validate` passed; rendering the body (`terraform console`) and comparing it with the published metrics found it | `setproduct()` builds the lines. `sla.py plan-check` runs in `dash-plan` and fails unless the planned dashboard reads exactly the 42 metrics that `publish` writes; a test keeps `flatten(` out of `terraform/reporting/main.tf` |
| 52 | 4 | AWS's pricing pages did not render their price tables to a fetch (EC2, EBS, S3, PrivateLink, CloudWatch dashboards), and the EC2 offer file is 485 MB | `cost.py prices` takes every price from the AWS Price List: the public offer files for CloudWatch, VPC, Inspector, ECR, KMS and Cost Explorer, and the free Query API for EC2 and EBS. It saves each price with its SKU and publication date (`p4-prices.json`). Dashboards are priced in the `aws-other` offer file, not `us-east-1` |
| 53 | 4 | The SLA points are back-dated (2026-12-24 to 2026-12-25). PutMetricData takes time stamps up to 2 weeks old, but AWS documents that "data points with time stamps from 24 hours ago or longer can take at least 48 hours to become available for GetMetricData" | `publish` lists the run times that are 24 h old or more, and `dash-check` reports each point as matched, mismatched or pending; only a mismatch fails it |
| 54 | 4 | Screenshot 37 shows `--` in the KEV-open widget and only part of the open-findings trend. It was taken while the back-dated points were still becoming readable: at the 00:58:04Z `dash-check`, 33 of 62 points were readable and none of the 6 KEV points | Not a data error: every readable point matched `sla.json` (0 mismatched), and 43 of 62 were readable at 00:59:39Z. Noted here, and `p4-dash-check.json` keeps the point-by-point read-back. Next time: publish, wait until `dash-check` shows every point matched, then take the screenshot |
| 55 | 4 | Cost Explorer's actual ($7.77) is account-level: the `Project` tag is not an active cost-allocation tag, so the figure includes another project's NAT gateway, EKS cluster and nodes, and its 2026-12-23 costs | `cost.py report` compares expected and actual by usage type and puts each usage type in a class: modeled, PatchProof or shared but not modeled, or other projects. Other projects come to $2.92. Activating the `Project` tag would let Cost Explorer filter by project, but only for costs from the day it is activated |
| 56 | 5 | The first eks plan was `Plan: 87 to add`: the EKS module also created an IAM OIDC provider for IRSA, which PatchProof doesn't use (Pod Identity only) | `enable_irsa = false`: `Plan: 86 to add, 0 to change, 0 to destroy` |
| 57 | 5 | terraform-aws-modules/eks 20.x needs aws < 6, so the findings module in the eks stack is on aws 5.100.0, whose DynamoDB GSI has no `key_schema` block. Issue 2's deprecation fix can't apply there, and the module is shared with the fleet stack | The shared findings module went back to the GSI `hash_key` (deprecated in aws 6.x, still supported), so the fleet stack shows issue 2's deprecation warning again. It's a warning, not an error. ECR's IMMUTABLE tags have no exclusion filter in 5.100 either, but cosign stores signatures as OCI referrers of the digest, so no tag is needed (it worked in both CI runs) |
| 58 | 5 | `aws sso login` printed the SSO start-URL id into the local `p5-cost.log` | Masked in that file; `PP_EXTRA_MASK` in `p5.sh` now masks `d-<id>` on screen, along with node IPs and names, public IPs, the EKS endpoint and the OIDC id. The evidence copies were already masked |
| 59 | 5 | The kubeconfig was written to `C:\c\VMs\...`, outside the repo: with `MSYS_NO_PATHCONV=1`, the Windows `aws` and `kubectl` read `/c/...` as `C:\c\...`. It worked only because both made the same mistake | `KUBECONFIG` is set from `pwd -W` (a `C:/` path); the file moved into the git-ignored `.kube/` |
| 60 | 5 | Trivy Operator's cluster SBOM (KBOM) scan job stays in `ErrImageNeverPull` until its 10-minute timeout: in filesystem mode it can't pull the pseudo-image `k8s.io/kubernetes:1.37.3-eks-…` | Left as is. It isn't a workload, and turning it off would also turn off the workload SBOMs the collector needs for Debian source-package names |
| 61 | 5 | `scan-wait`'s coverage check skipped the whole `trivy-system` namespace, so the operator's own pod never needed a report | It skips only the Job-owned scan pods; the rerun showed 12 of 12 containers covered, the operator included (a tested helper) |
| 62 | 5 | cosign 3 refuses `--tlog-upload=false` without a signing config | The workflow runs `cosign signing-config create` (empty: no transparency log) and signs with `--signing-config`; tested against a local registry first. Verification uses `--insecure-ignore-tlog=true`, and Kyverno uses `ctlog.insecureIgnoreTlog` |
| 63 | 5 | The first unsigned-test design expected `kubectl set image` to be refused, but the policy checks pods, so the Deployment change was accepted | The refusal comes when the new ReplicaSet creates a pod: the step saves those `FailedCreate` events, checks that the running pods are unchanged and lets Argo CD restore the Deployment |
| 64 | 5 | A commit pushed to main broke shellcheck (SC2155 on `export KUBECONFIG=$(...)`), so PR #64's checks failed at first. A later edit hit SC2337 (`grep -q` in a pipe) | Assign, then export; `gh pr update-branch 64` |
| 65 | 5 | `docker login` to ECR on Windows failed: "The stub received bad data" (the credential store refuses ECR's long tokens). With a plain config, `docker build --provenance` then failed: buildx was missing | `ecr_login` writes a temporary `DOCKER_CONFIG` (a trap deletes it) with `cliPluginsExtraDirs` pointing at `~/.docker/cli-plugins` |
| 66 | 5 | `score` only rescored, so the Trivy items had no EPSS: 785 findings with `no_epss` | `score` invokes the ingest Lambda with `{"refresh": true}` (enrich and score) after the feeds; 29 findings have no EPSS afterwards (EPSS has no score for them) |
| 67 | 5 | The fixture write failed: `tests/fixtures/` didn't exist | `k8s.py fixture` creates the folder. The fixture keeps `602401143452`, AWS's public EKS add-on registry account, not the lab's |
| 68 | 5 | A pull request opened with GITHUB_TOKEN gets its `pull_request` CI run held as `action_required`, and the `workflow_dispatch` CI run that the bump job starts is not listed in the PR's check rollup. `fix` waited forever for checks it couldn't see | `pr_checks` reads the head commit's check runs (`commits/<sha>/check-runs`) and needs every one `success` or `skipped`. The repository setting "Allow GitHub Actions to create and approve pull requests" is on for the phase and turned off by `down` |
| 69 | 5 | The oscal-cli download from Maven Central got HTTP 429 in CI | `curl --retry 5 --retry-all-errors --retry-delay 10` in `oscal-cli.sh` |
| 70 | 5 | The SLA report needs every k8s unit as it stood before the fix, but the units file in S3 is overwritten on every score | The intel bucket is versioned: `p5.sh reports` takes the last version before the merge (`p5-units-before.json`). `report3.py status --as-of` rebuilds the table at the merge from each item's `first_seen` and close time (`p5-before.json`; tested) |
| 71 | 5 | The Grype counts were only in the GitHub run summaries, not in a local log | Saved from the run logs (`gh run view --log`) as `p5-grype-old.txt` and `p5-grype-patched.txt`, with masked copies |
| 72 | 5 | CI's `oscal` job failed once on the README commit: oscal-cli could not fetch NIST's Moderate baseline profile from raw.githubusercontent.com (`FODC0002: Unable to retrieve the resource`). The documents had validated on the push before, and a rerun of the job passed | A retry was not enough: the next push failed the same way 3 times in a row. `oscal-cli.sh` now downloads the profile and the SP 800-53 catalog once from a pinned oscal-content commit (`f0de6d8d8c05`, curl retries, SHA-256 checked) into its cache, in oscal-content's folder layout, and validates a temporary copy of the documents whose `import-profile` href points at the local profile. The committed documents keep NIST's URL |
| 73 | 5 | The first `down` destroyed 82 of the 86 resources, then waited 20 minutes on `aws_subnet.public[0]` and ended with `DependencyViolation` on that subnet and the node security group. An ENI the VPC CNI had created for a node (`aws-K8S-i-0c05572f10a49f675`, status `available`) outlived the node and still held both. It was gone when the retry ran, and the retry destroyed the last 4 (`p5-destroy2.txt`: subnet, node security group, VPC, Inspector enabler) | `down` now destroys in three parts: `module.eks` first (the cluster and nodes); then `cni_enis` waits up to 10 minutes while any `aws-K8S-*` ENI in the VPC is still attached and deletes the available ones (`p5-destroy-enis.txt`); then everything else. The retry after a stop stays as a second guard |
| 74 | 5 | A rerun of `down` failed at plan: `No value for required variable "api_allowed_cidrs"`. The first run had in fact finished (state empty, 82 + 4 = 86 destroyed, repository setting off) and removed `p5.auto.tfvars`. The failed rerun also overwrote `p5-destroy-plan.txt`, so the first destroy's Plan line is lost; the count comes from the two destroy outputs | When `p5.auto.tfvars` is missing, `down` passes a placeholder `api_allowed_cidrs=["127.0.0.1/32"]` (it passes the /32 validation and a destroy doesn't use it; tested: `No changes. No objects need to be destroyed.`). With nothing in state, it says so and skips the destroy, leaving the earlier files alone. Before a destroy, it keeps the earlier destroy files with their timestamp (`keep`). The rerun then passed |
| 75 | 5 | `leftovers`' node-group check wrote the CLI's error detail (`Additional error details: clusterName: …`) into `p5-teardown.txt` when the cluster no longer existed | stderr goes to `/dev/null`, and the check prints `none (the cluster does not exist)` |
| 76 | 5 | `cost.py p5-inputs` failed on its first run: `TypeError: 'str' object cannot be interpreted as an integer`. It passed datetimes to `hours()`, which takes ISO strings | It passes the ISO strings it saves: 2.8817 h (02:47:21Z to 05:40:15Z) |
