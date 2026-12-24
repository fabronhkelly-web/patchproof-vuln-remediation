# PatchProof risk scoring rule

Rule version **2026-12-24.1**. Code: [`lambda/findings/scoring.py`](../lambda/findings/scoring.py) (one pure function, `score()`). Tests: [`tests/test_scoring.py`](../tests/test_scoring.py). Every number on this page is a constant in that file, and a test fails if this page and the code disagree.

## What it does

Each open finding gets four outputs:

- a **risk score** from 0 to 100,
- a **tier** from P1 to P4,
- a **due date**, with the rule that set it (`due_basis`),
- a one-line **reason**, for example `KEV + internet-facing + high criticality + CVSS 5.5`.

The score answers "how bad would it be, and how likely is it to happen here?" The due date answers "by when, at the latest?" Both are recomputed every day, after fresh CISA KEV and FIRST EPSS data arrive.

## Inputs

| Input | Where it comes from |
|---|---|
| Severity, CVSS base score and vector | Amazon Inspector (highest CVSS v3.x; the vendor's rating) |
| KEV listing, CISA due date, ransomware use | CISA Known Exploited Vulnerabilities catalog, fetched daily |
| EPSS probability | Inspector's EPSS where present, otherwise FIRST's EPSS API |
| EPSS percentile | FIRST's EPSS API, fetched daily |
| Public exploit available | Inspector `exploitAvailable` |
| Exposure (`internet` / `internal`) | The instance's `Exposure` tag (for the image, the ECR repository's tag) |
| Criticality (`high` / `medium` / `low`) | The instance's `Criticality` tag |
| Fix available | Inspector `fixAvailable` |
| First seen | Inspector `firstObservedAt` (deadlines count from this day) |

## The score: impact + threat + context, capped at 100

**Impact (0–40).** CVSS base score × 4. An **untriaged** finding (no CVSS yet; 5,411 of them in the Phase 1 baseline) is scored as CVSS 5.0, a Moderate impact. It is flagged `untriaged`, not ranked last.

**Threat (0–45).** This term measures whether the vulnerability is being exploited, or is likely to be.

- **Listed in CISA KEV: 40 points**, plus 5 if KEV marks it as used in ransomware campaigns.
- Not in KEV: EPSS points plus 10 for a public exploit, capped at 35. Nothing short of KEV reaches KEV's 40.
- EPSS points are the larger of the probability band and the percentile band:

| Weight | Points |
|---|---|
| KEV listed | 40 |
| KEV: known ransomware use | 5 |
| Public exploit (not KEV) | 10 |
| Non-KEV threat cap | 35 |
| EPSS ≥ 0.5 | 25 |
| EPSS ≥ 0.1 | 18 |
| EPSS ≥ 0.01 | 8 |
| EPSS percentile ≥ 0.99 | 18 |
| EPSS percentile ≥ 0.95 | 12 |
| EPSS percentile ≥ 0.9 | 6 |

**Context (0–20).** What the asset is.

| Weight | Points |
|---|---|
| Exposure: internet | 10 |
| Exposure: internal | 3 |
| Exposure: unknown (treated as internet) | 10 |
| Criticality: high | 10 |
| Criticality: medium | 6 |
| Criticality: low | 2 |
| Criticality: unknown | 6 |

**Tier from the score.**

| Tier | Score |
|---|---|
| P1 | ≥ 70 |
| P2 | ≥ 50 |
| P3 | ≥ 30 |
| P4 | < 30 |

## The due date: the earliest deadline that applies wins

Several deadlines can apply to one finding. The earliest one is used, so no single rule can make a due date later than another rule allows.

| Deadline | Days from first seen | Basis |
|---|---|---|
| Critical | 15 | PatchProof policy. It was CISA BOD 19-02's Critical timeline, but BOD 26-04 revoked BOD 19-02 in June 2026; it is kept as an internal SLA |
| High | 30 | FedRAMP Continuous Monitoring Strategy Guide (High: 30 days) |
| Moderate | 90 | FedRAMP Continuous Monitoring Strategy Guide (Moderate: 90 days) |
| Low | 180 | FedRAMP Continuous Monitoring Strategy Guide (Low: 180 days) |
| Informational | 180 | Treated as Low |
| Untriaged (no CVSS) | 90 | Treated as Moderate, flagged `untriaged` |
| KEV | 14, or CISA's `dueDate` if sooner | CISA BOD 26-04. CISA sets each KEV entry's `dueDate` from Table 1, and every KEV row in Table 1 is 14 days or less |
| BOD 26-04 Table 1 | 3, 14 or 60 | CISA BOD 26-04 (10 June 2026), Table 1 below |
| Tier P1 | 7 | A tier can pull a due date earlier, never later |
| Tier P2 | 14 | A tier can pull a due date earlier, never later |

A deadline this close also raises the tier: due within 7 days means at least P1, and within 14 days at least P2. So a tier never looks less urgent than its own due date.

If CISA's due date has already passed when the finding is first seen, the finding is **overdue on arrival** and flagged `cisa_due_passed`. This is deliberate: a KEV deadline binds from the day CISA lists the CVE, not from the day a scanner notices it.

### CISA BOD 26-04 Table 1

BOD 26-04 ("Prioritizing Security Updates Based on Risk", 10 June 2026) supersedes BOD 19-02 and BOD 22-01. Its timelines use four inputs.

| Row | Publicly exposed | In KEV | Automatable | Technical impact | Days |
|---|---|---|---|---|---|
| 1 | Yes | Yes | Yes | Total | 3 + forensic triage |
| 2 | Yes | Yes | Yes | Partial | 3 |
| 3 | Yes | Yes | No | Total | 3 + forensic triage |
| 4 | Yes | Yes | No | Partial | 14 |
| 5 | Yes | No | Yes | Total | 3 |
| 6 | Yes | No | Yes | Partial | 14 |
| 7 | Yes | No | No | Total | 14 |
| 8 | Yes | No | No | Partial | 60 |
| 9 | No | Yes | Yes | Total | 3 + forensic triage |
| 10 | No | Yes | Yes | Partial | 14 |
| 11 | No | Yes | No | Total | 14 |
| 12 | No | Yes | No | Partial | 14 |
| 13 | No | No | Yes | Total | 60 |
| 14 | No | No | Yes | Partial | 60 |
| 15 | No | No | No | Total | Fix on system upgrade |
| 16 | No | No | No | Partial | Fix on system upgrade |

**How PatchProof fills in the four inputs.** Two of them are estimates, and the score output says so (`ssvc_estimate`).

- **Publicly exposed:** the `Exposure` tag. `internet` means yes; an unknown exposure also counts as yes. In this lab no instance accepts an inbound connection; the tag models the asset's production role.
- **In KEV:** the daily KEV catalog.
- **Automatable (estimate):** taken from the CVSS vector. It counts as yes when the vector is network-reachable, low complexity, with no privileges and no user interaction (`AV:N/AC:L/PR:N/UI:N`).
- **Technical impact (estimate):** taken from the CVSS vector. It counts as total when confidentiality and integrity impact are both high (`C:H/I:H`).
- **No vector:** BOD 26-04's own default for undocumented CVEs applies: automatable "no", impact "total".
- **Forensic triage:** the "& forensic triage" rows are flagged `forensic_triage`.
- **Fix on system upgrade:** rows 15 and 16 set no deadline of their own, so the severity SLA applies.

CISA's own SSVC data (Vulnrichment) would replace these estimates. It is a candidate for a later rule version.

## Flags

A flag never changes the score silently. Each one is written on the finding and counted in the reports.

| Flag | Meaning |
|---|---|
| `untriaged` | No CVSS yet: scored and timed as Moderate |
| `no_epss` / `no_epss_percentile` | FIRST has no score for this CVE yet (EPSS points are 0) |
| `no_fix` | No vendor fix: the unit's action is "mitigate, or accept with a POA&M entry"; the due date still stands |
| `exposure_unknown` | No `Exposure` tag: treated as internet-facing |
| `cisa_due_passed` | KEV due date was already past when first seen |
| `forensic_triage` | BOD 26-04 row 1, 3 or 9 |
| `kev_data_stale` / `epss_data_stale` | The last successful feed fetch is older than 48 h (KEV) or 72 h (EPSS). The last good copy is used and the reason line says so |

If no KEV copy has ever been stored, enrichment and scoring refuse to run. The rule never scores with silently missing data.

## Worked example: a KEV Medium outranks a non-exploited Critical

These two cases are `scoring.EXAMPLES` and are checked by the tests.

| | KEV Medium, internet-facing | Critical, not exploited, internal |
|---|---|---|
| Severity, CVSS | Medium, 5.5 (`AV:L`, `C:H/I:N`) | Critical, 9.8 (`AV:L`, `C:H/I:H`) |
| Threat data | KEV, EPSS 0.03 | not KEV, EPSS 0.0042, no public exploit |
| Asset | internet, high criticality | internal, medium criticality |
| Impact + threat + context | 22 + 40 + 20 | 39.2 + 0 + 9 |
| **Score, tier** | **82, P1** | **48, P3** |
| Due (first seen 2026-12-24) | 2026-12-31, P1 tier (7 days) | 2027-01-08, Critical SLA (15 days) |
| Reason | `KEV + internet-facing + high criticality + CVSS 5.5` | `internal + medium criticality + CVSS 9.8 + no exploitation signal` |

Severity alone would put the Critical first. The rule puts the KEV first, because it is being exploited in the wild and sits on an internet-facing, high-criticality asset. The Critical still keeps its 15-day deadline: the rule ranks it lower, but it never gives it more time.

## Properties the tests check

- The named cases: KEV Medium vs non-exploited Critical, no fix available, untriaged, unknown exposure, ransomware, BOD 26-04 rows, the boundary values of every band and tier, and stale data.
- **Monotonic:** over a grid of every input combination, adding KEV, internet exposure, higher criticality, higher EPSS or a public exploit never lowers the score, never lowers the tier and never makes the due date later.
- The score is always between 0 and 100, and the due date is never later than the severity SLA.
- This page shows the same weights and deadlines as the code.

## From findings to work: remediation units

Findings are grouped into **remediation units**, one per action that fixes them:

- the key is (patch group or image) × platform × package family × fixable;
- every kernel package (`kernel*`, `linux-*`) is one family, so one kernel update on one patch group is one unit, even when it closes thousands of findings;
- binary packages built from one source package are one unit too: within a patch group and platform, units with the same target version and exactly the same CVEs are merged (`libgcc` + `libgomp` + `libstdc++`, the five `nss*` packages). In the Phase 2 fleet this cut 702 units to 413;
- a unit takes its tier and reason from its worst finding and its due date from its earliest one;
- each unit lists its KEV CVEs and its top 20 CVEs.

### GitHub Issues: capped at about 60

The `tickets` workflow turns units into GitHub Issues in this public repository. It is capped so that the issue list stays a short to-do list, not a copy of the scanner:

| What | Issue |
|---|---|
| Every **P1** unit | Its own issue |
| The **20 highest-scoring P2** units | Their own issue |
| Hard cap on those | **60** issues in all (the most urgent kept: tier, then due date, then score) |
| Every other **P2 and P3** unit | A row in **one tracking issue**, "Remediation backlog" (label `tracking`): unit, tier, score, due date, action, findings, KEV CVEs |
| **P4** units | No issue (still in the findings table, the units file and the reports) |

Each issue carries a stable key in its first line (`<!-- patchproof-unit: U-… -->`, or `<!-- patchproof-tracking: backlog -->`). A rerun updates an issue only if its title, body or labels changed, and never opens a second one.

- **A unit leaves the cap** (it falls out of the top 20 P2, or becomes P3): its issue is closed as *not planned*, with a comment, and the unit appears in the tracking table.
- **A unit's findings all close:** its issue is closed as *completed*.
- **A unit comes back:** the same issue is reopened.
- **Per run:** at most 60 writes; `p2.sh tickets` runs the workflow again until nothing is deferred. See [`scripts/tickets.py`](../scripts/tickets.py).
