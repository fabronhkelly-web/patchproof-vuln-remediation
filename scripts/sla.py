"""PatchProof Phase 4 SLA metrics, from the masked evidence in docs/evidence/ (scoring rule 2026-12-24.1).

report   docs/sla-report.md, docs/evidence/sla.json and two charts (docs/sla-open-findings.png,
         docs/sla-mttr.png). Offline.
publish  (Phase 4 step E) put the SLA series as CloudWatch custom metrics. Owner's SSO credentials.
check    (step E) read the metrics back with GetMetricData and compare them with sla.json.

Two clocks, never mixed:
- policy clock: the unit's due date from the scoring rule (docs/scoring.md). For KEV that is CISA's due
  date, which in this lab came before the fleet existed, so every KEV unit misses it on arrival;
- detection clock: Inspector's first observation of the unit's findings plus the tier's SLA days
  (TIER_SLA_DAYS): how fast PatchProof acts once it can see a finding.
"""

import argparse
import hashlib
import json
import statistics
import subprocess  # noqa: S404  (the AWS CLI, with fixed arguments and a request file)
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence"
DOCS = ROOT / "docs"
RULE = "2026-12-24.1"
TIERS = ("P1", "P2", "P3", "P4")
# Detection clock. P1 and P2 are the rule's own tier limits (scoring.TIER_MAX_DAYS). The rule sets no tier
# limit for P3 and P4, so the detection clock uses the FedRAMP Moderate (90) and Low (180) SLAs for them.
TIER_SLA_DAYS = {"P1": 7, "P2": 14, "P3": 90, "P4": 180}

SRC = {
    "compare": "p3-compare-run-followup.json",
    "after_units": "p4-units-after.json",
    "after": "p3-after-run-followup.json",
    "units_before": "p3-units-before.json",
    "kev_before": "p3-kev-before.json",
    "kev_after": "p3-kev-after-run-followup.json",
    "kev_inspector": "p3-kev-inspector-after-fix.txt",
    "plan5": "p3-artifacts/runs/build-5/plan.json",
    "approval5": "p3-artifacts/runs/build-5/approval.json",
    "approval6": "p3-artifacts/runs/build-6/approval.json",
    "p1": "p1-baseline.json",
    "p2": "p2-score.json",
    "p3_baseline": "p3-baseline.json",
    "p3_after5": "p3-after.json",
    "manifest": "manifest.json",
}
# Phase 5 (EKS): optional, so the report builds from Phase 1-4 evidence alone
K8S_SRC = {
    "compare": "p5-compare.json",
    "after_units": "p5-units-after.json",
    "after": "p5-after.json",
    "before": "p5-before.json",
    "timeline": "p5-timeline.json",
    "rank": "p5-rank.json",
}
INSTANCE_FILES = {
    "pp-canary-al2023": "p3-artifacts/runs/build-5/canary/pp-canary-al2023.json",
    "pp-canary-ubuntu24": "p3-artifacts/runs/build-5/canary/pp-canary-ubuntu24.json",
    "pp-prod-al2023": "p3-artifacts/runs/build-5/prod/pp-prod-al2023.json",
    "pp-prod-rhel9": "p3-artifacts/runs/build-5/prod/pp-prod-rhel9.json",
    "pp-prod-ubuntu22": "p3-artifacts/runs/build-5/prod/pp-prod-ubuntu22.json",
}


def ts(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


def z(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def hours(a, b):
    return round((b - a).total_seconds() / 3600, 2) if a and b else None


def load(rel, evid=EVID):
    return json.loads((Path(evid) / rel).read_text(encoding="utf-8"))


# --- the pure parts (tested) -------------------------------------------------------------------
def p90(values):
    """90th percentile, linear between closest ranks (the 'inclusive' method); one value is its own p90."""
    v = sorted(values)
    if not v:
        return None
    if len(v) == 1:
        return v[0]
    return statistics.quantiles(v, n=10, method="inclusive")[8]


def policy_due_end(due_date):
    """A due date is met by closing on that day (UTC): the deadline is the end of the day."""
    d = datetime.fromisoformat(due_date).replace(tzinfo=timezone.utc)
    return d + timedelta(days=1)


def detection_due(detected_at, tier):
    return ts(detected_at) + timedelta(days=TIER_SLA_DAYS[tier])


def closed_rows(compare_units):
    out = []
    for c in compare_units:
        if c["state"] != "closed":
            continue
        closed = ts(c["closed_at"])
        out.append(
            {
                "unit_id": c["unit_id"],
                "tier": c["tier"],
                "patch_group": c["patch_group"],
                "kev": c["kev"],
                "hours": c["hours_to_close"],
                "policy_in_sla": closed < policy_due_end(c["due_date"]),
                "detection_in_sla": closed <= detection_due(c["detected_at"], c["tier"]),
            }
        )
    return out


def open_rows(after_units, as_of):
    out = []
    for u in after_units:
        start = u.get("detected_at") or u.get("first_recorded_at")
        out.append(
            {
                "unit_id": u["unit_id"],
                "tier": u["tier"],
                "patch_group": u["patch_group"],
                "kev": u["kev"],
                "policy_overdue": as_of >= policy_due_end(u["due_date"]),
                "detection_overdue": as_of > detection_due(start, u["tier"]),
                "detection_start_saved": bool(u.get("detected_at")),
            }
        )
    return out


def stats(closed, opened):
    h = [r["hours"] for r in closed if r["hours"] is not None]
    n = len(closed)

    def pct(k):
        return round(100 * sum(r[k] for r in closed) / n, 1) if n else None

    return {
        "open_units": len(opened),
        "closed_units": n,
        "overdue_policy": sum(r["policy_overdue"] for r in opened),
        "overdue_detection": sum(r["detection_overdue"] for r in opened),
        "mttr_mean_h": round(statistics.fmean(h), 2) if h else None,
        "mttr_median_h": round(statistics.median(h), 2) if h else None,
        "mttr_p90_h": round(p90(h), 2) if h else None,
        "within_sla_policy": sum(r["policy_in_sla"] for r in closed),
        "within_sla_detection": sum(r["detection_in_sla"] for r in closed),
        "pct_within_sla_policy": pct("policy_in_sla"),
        "pct_within_sla_detection": pct("detection_in_sla"),
    }


def breakdown(closed, opened):
    by_tier = {t: stats([r for r in closed if r["tier"] == t], [r for r in opened if r["tier"] == t]) for t in TIERS}
    groups = sorted({r["patch_group"] for r in closed + opened})
    by_group = {
        g: stats([r for r in closed if r["patch_group"] == g], [r for r in opened if r["patch_group"] == g])
        for g in groups
    }
    return {"by_tier": by_tier, "by_patch_group": by_group, "overall": stats(closed, opened)}


def inspector_closed(text):
    """p3-kev-inspector-after-fix.txt (Inspector list-findings, tab-separated: CVE, status, package,
    installed, fixed in, updatedAt in the CLI's local offset): {cve: closed time in UTC} for CLOSED rows."""
    out = {}
    for line in text.splitlines():
        p = line.strip().split("\t")
        if len(p) >= 6 and p[0].startswith("CVE-") and p[1] == "CLOSED":
            out[p[0]] = z(datetime.fromisoformat(p[5]))
    return out


def kev_timeline(plan, approval, compare_units, patch_started, insp_closed, cisa_due):
    """One row per KEV CVE x resource in the approved build #5 plan. patch_started: the instance's
    patch_started_at (AWS-RunPatchBaseline Install began; Inspector can close findings before the pipeline
    finishes the instance's reboot and health checks, so the end of the change is not the comparison point)."""
    cmp_by = {c["unit_id"]: c for c in compare_units}
    ranked = plan["units_file"]["generated_at"]
    rows = []
    for u in plan["units"]:
        for cve in u.get("kev_cves") or []:
            for res in u["resources"]:
                c = cmp_by.get(u["unit_id"], {})
                if cve in insp_closed and res == "pp-prod-ubuntu22":
                    closed, basis = insp_closed[cve], "Inspector CLOSED (the CVE's own finding)"
                else:
                    closed, basis = c.get("closed_at"), "unit closed (its last finding)"
                steps = [c.get("detected_at"), ranked, approval["approved_at"], patch_started.get(res), closed]
                t = [ts(s) for s in steps]
                rows.append(
                    {
                        "cve": cve,
                        "resource": res,
                        "unit_id": u["unit_id"],
                        "cisa_due": cisa_due.get(cve),
                        "unit_due": u["due_date"],
                        "detected": steps[0],
                        "ranked": steps[1],
                        "approved": steps[2],
                        "patch_started": steps[3],
                        "closed": steps[4],
                        "closed_basis": basis,
                        "h_detected_ranked": hours(t[0], t[1]),
                        "h_ranked_approved": hours(t[1], t[2]),
                        "h_approved_patch": hours(t[2], t[3]),
                        "h_patch_closed": hours(t[3], t[4]),
                        "h_detected_closed": hours(t[0], t[4]),
                    }
                )
    rows.sort(key=lambda r: (r["cve"], r["resource"]))
    return rows


def run_totals(doc):
    t = doc.get("totals") or {}
    return {k: t.get(k) for k in ("open", *TIERS, "kev_findings", "kev_cves")}


def k8s_section(evid=EVID):
    """Phase 5's k8s units on both clocks and the drill timeline; None when the Phase 5 evidence is absent."""
    if not all((Path(evid) / K8S_SRC[k]).is_file() for k in ("compare", "after_units", "after")):
        return None
    compare = load(K8S_SRC["compare"], evid)
    after = load(K8S_SRC["after"], evid)
    as_of = ts(after["at"])
    units = [c for c in compare["units"] if c["patch_group"].startswith("k8s-")]
    after_doc = load(K8S_SRC["after_units"], evid)
    det = {c["unit_id"]: c["detected_at"] for c in units if c.get("detected_at")}
    # units-file entries: KEV from kev_cves; detection from the compare file (else the units file's time)
    after_units = [
        {
            **u,
            "kev": bool(u.get("kev_cves")),
            "detected_at": det.get(u["unit_id"]),
            "first_recorded_at": det.get(u["unit_id"]) or after_doc.get("generated_at"),
        }
        for u in after_doc["units"]
        if u["patch_group"].startswith("k8s-")
    ]
    closed, opened = closed_rows(units), open_rows(after_units, as_of)
    rank = load(K8S_SRC["rank"], evid) if (Path(evid) / K8S_SRC["rank"]).is_file() else {}
    drill_id = (rank.get("drill_unit") or {}).get("unit_id")
    drill = next((c for c in units if c["unit_id"] == drill_id), None)
    if drill:
        drill = {
            **drill,
            "policy_in_sla": next((r["policy_in_sla"] for r in closed if r["unit_id"] == drill_id), None),
            "detection_in_sla": next((r["detection_in_sla"] for r in closed if r["unit_id"] == drill_id), None),
            "detection_due": z(detection_due(drill["detected_at"], drill["tier"])) if drill["detected_at"] else None,
        }
    tl = load(K8S_SRC["timeline"], evid) if (Path(evid) / K8S_SRC["timeline"]).is_file() else None
    before = load(K8S_SRC["before"], evid) if (Path(evid) / K8S_SRC["before"]).is_file() else None
    return {
        "as_of": after["at"],
        "sources": {k: f"../.pp-logs/{v} (masked copy docs/evidence/{v})" for k, v in K8S_SRC.items()},
        "units": {"before": len(units), "closed": len(closed), "open": len(opened)},
        "metrics": breakdown(closed, opened),
        "drill_unit": drill,
        "drill_timeline": tl,
        "findings": {
            "before": before and run_totals(before),
            "before_at": before and before["at"],
            "after": run_totals(after),
        },
    }


# --- build the report ----------------------------------------------------------------------------
def build(evid=EVID):
    compare = load(SRC["compare"], evid)
    after_units = load(SRC["after_units"], evid)
    after = load(SRC["after"], evid)
    as_of = ts(after["at"])
    closed = closed_rows(compare["units"])
    opened = open_rows(after_units["units"], as_of)
    metrics = breakdown(closed, opened)
    misses = [r for r in closed if not r["policy_in_sla"]]
    miss_ids = {r["unit_id"] for r in misses}
    miss_due = sorted(c["due_date"] for c in compare["units"] if c["unit_id"] in miss_ids)
    metrics["overall"]["policy_misses_due_range"] = [miss_due[0], miss_due[-1]] if miss_due else None
    metrics["overall"]["policy_misses_first_detected"] = min(
        (c["detected_at"] for c in compare["units"] if c["unit_id"] in miss_ids), default=None
    )
    before_open = {t: sum(1 for c in compare["units"] if c["state"] == "open" and c["tier"] == t) for t in TIERS}
    after_open = {t: sum(1 for u in after_units["units"] if u["tier"] == t) for t in TIERS}
    metrics["overall"]["policy_misses"] = sorted(r["unit_id"] for r in misses)
    metrics["overall"]["policy_misses_all_kev"] = all(r["kev"] for r in misses)

    plan5 = load(SRC["plan5"], evid)
    started = {n: load(f, evid)["patch_started_at"] for n, f in INSTANCE_FILES.items()}
    insp = inspector_closed((Path(evid) / SRC["kev_inspector"]).read_text(encoding="utf-8"))
    cisa = {r[0]: r[2] for r in load(SRC["kev_before"], evid)["rows"]}  # [cve, dateAdded, dueDate, ...]
    kev = kev_timeline(plan5, load(SRC["approval5"], evid), compare["units"], started, insp, cisa)

    manifest = {r["path"]: r for r in load(SRC["manifest"], evid)["files"]}
    p1, p2 = load(SRC["p1"], evid), load(SRC["p2"], evid)
    runs = [
        {
            "run": "Phase 1 baseline",
            "at": manifest[SRC["p1"]]["written"],
            "at_basis": "file written (no time inside)",
            "source": SRC["p1"],
            "open": p1["open_findings"],
            **dict.fromkeys(TIERS),
            "untiered": p1["open_findings"],
            "note": "before the scoring rule existed: no tiers",
        },
        {
            "run": "Phase 2 scored",
            "at": manifest[SRC["p2"]]["written"],
            "at_basis": "file written (no time inside)",
            "source": SRC["p2"],
            "open": p2["open_findings"],
            **p2["tiers"],
        },
    ]
    for name, key, note in (
        ("Before Phase 3", "p3_baseline", ""),
        ("After build #5", "p3_after5", "as the findings table showed it: includes issue 42's stale items"),
        ("After build #6", "after", "the POA&M as-of scan"),
    ):
        d = load(SRC[key], evid)
        runs.append({"run": name, "at": d["at"], "at_basis": "time in the file", "source": SRC[key], **run_totals(d)})
        if note:
            runs[-1]["note"] = note
    return {
        "rule": RULE,
        "as_of": after["at"],
        "tier_sla_days_detection_clock": TIER_SLA_DAYS,
        "sources": {k: f"../.pp-logs/{v} (masked copy docs/evidence/{v})" for k, v in SRC.items() if k != "manifest"},
        "units": {
            "closed": len(closed),
            "open": len(opened),
            "open_detection_start_not_saved": [r["unit_id"] for r in opened if not r["detection_start_saved"]],
        },
        "metrics": metrics,
        "earliest_open_due": min(u["due_date"] for u in after_units["units"]),
        "open_tiers": {
            "before_tier_of_still_open": before_open,
            "after_tier": after_open,
            "still_open_from_before": sum(before_open.values()),
            "new_after_baseline": len(opened) - sum(1 for u in after_units["units"] if u.get("detected_at")),
        },
        "kev_timeline": kev,
        "runs": runs,
        "kev_open_after": load(SRC["kev_after"], evid)["kev_cves"],
        "k8s": k8s_section(evid),
    }


# --- output ----------------------------------------------------------------------------------------
def fmt(v, suffix=""):
    if v is None:
        return "–"
    if isinstance(v, float):
        return f"{v:,.2f}{suffix}" if suffix == " h" else f"{v:,.1f}{suffix}"
    return f"{v:,}{suffix}"


def table(rows, label):
    out = [
        f"| {label} | Open | Closed | Overdue (policy) | Overdue (detection) | MTTR mean | median | p90 |"
        " Within SLA (policy) | Within SLA (detection) |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, s in rows:
        out.append(
            f"| {name} | {s['open_units']} | {s['closed_units']} | {s['overdue_policy']} | {s['overdue_detection']} |"
            f" {fmt(s['mttr_mean_h'], ' h')} | {fmt(s['mttr_median_h'], ' h')} | {fmt(s['mttr_p90_h'], ' h')} |"
            f" {s['within_sla_policy']} of {s['closed_units']} ({fmt(s['pct_within_sla_policy'], ' %')}) |"
            f" {s['within_sla_detection']} of {s['closed_units']} ({fmt(s['pct_within_sla_detection'], ' %')}) |"
        )
    return out


def markdown(d):
    m = d["metrics"]
    o = m["overall"]
    kev_units = sorted({r["unit_id"] for r in d["kev_timeline"]})
    lines = [
        "# PatchProof SLA report",
        "",
        "Generated by `scripts/sla.py report` (`bash scripts/p4.sh sla`) from the masked evidence in"
        " [`docs/evidence/`](evidence/README.md). Do not edit by hand. Machine-readable: [`evidence/sla.json`](evidence/sla.json).",
        "",
        f"- **As of** {d['as_of']}: the after-build-#6 scan (`p3-after-run-followup.json`). The lab fleet was torn"
        " down after that scan, so nothing has changed since: an open unit's age is measured to this time.",
        f"- **Scoring rule** {d['rule']} ([docs/scoring.md](scoring.md)).",
        f"- **Units:** {d['units']['closed']} closed (`p3-compare-run-followup.json`: the 437 units before Phase 3,"
        f" each open or closed, with detection and close times) and {d['units']['open']} open"
        " (`p4-units-after.json`: the after-build-#6 units, 46 read from GitHub Issues and 1 P4 unit from the"
        " compare file).",
        "- **Closed units keep the tier they had before Phase 3; open units have their tier after build #6.**"
        f" Of the units still open, {d['open_tiers']['still_open_from_before']} existed before Phase 3 (tiers then: "
        + ", ".join(f"{t} {n}" for t, n in d["open_tiers"]["before_tier_of_still_open"].items())
        + f") and {d['open_tiers']['new_after_baseline']} appeared after the baseline; after build #6 the 47 are "
        + ", ".join(f"{t} {n}" for t, n in d["open_tiers"]["after_tier"].items())
        + ". Rescoring after the rescan moved some units between P2 and P3.",
        "",
        "## The two clocks",
        "",
        "| Clock | Deadline | What it measures |",
        "|---|---|---|",
        "| **Policy** | The unit's due date from the scoring rule (its earliest finding's). A unit closed on its due"
        " date (UTC) is within SLA. | Compliance with the written rule. For KEV the deadline is CISA's due date,"
        " set when CISA listed the CVE, which in this lab is earlier than the fleet itself, so every KEV unit is"
        " overdue on arrival (`cisa_due_passed`). |",
        f"| **Detection** | Inspector's first observation of the unit's findings plus the tier's SLA days: P1"
        f" {TIER_SLA_DAYS['P1']}, P2 {TIER_SLA_DAYS['P2']}, P3 {TIER_SLA_DAYS['P3']}, P4 {TIER_SLA_DAYS['P4']}."
        " | How fast PatchProof acts once it can see a finding. P1 and P2 are the rule's own tier limits; the rule"
        " sets none for P3 and P4, so this clock uses the FedRAMP Moderate and Low SLAs for them. |",
        "",
        "The clocks are reported side by side and never combined.",
        "",
        "## Overall",
        "",
        *table([("All units", o)], "Scope"),
        "",
        f"- **MTTR** is from detection (earliest `firstObservedAt`) to Inspector closing the unit's last finding:"
        f" mean {fmt(o['mttr_mean_h'], ' h')}, median {fmt(o['mttr_median_h'], ' h')}, p90 {fmt(o['mttr_p90_h'], ' h')}"
        f" over {o['closed_units']} units.",
        f"- **Policy clock:** {o['closed_units'] - o['within_sla_policy']} closed units missed their due date. All"
        f" of them are KEV units: {', '.join(o['policy_misses'])}. Their CISA due dates"
        f" ({o['policy_misses_due_range'][0]} to {o['policy_misses_due_range'][1]}) had passed before Inspector first"
        f" saw them on this fleet ({o['policy_misses_first_detected']}).",
        f"- **Detection clock:** {o['within_sla_detection']} of {o['closed_units']} closed within the tier's days.",
        f"- **Open units:** {o['open_units']}; overdue on the policy clock {o['overdue_policy']}, on the detection"
        f" clock {o['overdue_detection']} (as of {d['as_of'][:10]}). The earliest open due date is"
        f" {d['earliest_open_due']}: the POA&M ([poam.md](poam.md)) gives each open unit its reason and milestones.",
    ]
    if d["units"]["open_detection_start_not_saved"]:
        lines.append(
            f"- **Not saved:** the detection time of {len(d['units']['open_detection_start_not_saved'])} open units"
            f" created after the baseline ({', '.join(d['units']['open_detection_start_not_saved'])}). Their"
            " detection clock starts at the earliest PatchProof record of them instead (`first_recorded_at` in"
            " `p4-units-after.json`), which is no earlier than the real detection, so their age may be understated."
        )
    lines += [
        "",
        "## By tier",
        "",
        *table([(t, m["by_tier"][t]) for t in TIERS], "Tier"),
        "",
        "## By patch group",
        "",
        *table(list(m["by_patch_group"].items()), "Patch group"),
        "",
        "`image-rebuild` is the app image: CI rebuilt it on a patched base in Phase 3, which closed its units"
        " (detected in Phase 2, hence the longer MTTR). `image-rebuild-jenkins` is the Jenkins image: not rebuilt"
        " (its rebuild plan is in the POA&M), so it has no closed units.",
        "",
        "![Open findings by tier across the runs](sla-open-findings.png)",
        "",
        "![MTTR by tier](sla-mttr.png)",
        "",
        "## KEV timeline",
        "",
        f"Every KEV CVE x resource in build #5's approved plan ({len(d['kev_timeline'])} rows, {len(kev_units)} units)."
        " CISA due is the CVE's own (`p3-kev-before.json`). Ranked is the units file the plan was built from;"
        " approved is build #5's approval (`approval.json`, plan SHA-256 checked); patch is when"
        " `AWS-RunPatchBaseline` Install started on the instance (`patch_started_at`; Inspector can close a finding"
        " before the pipeline has finished the reboot and health checks); closed is Inspector's close. For the three"
        " ubuntu22 kernel CVEs that is the CVE's own finding (`p3-kev-inspector-after-fix.txt`); for the others, the"
        " unit's last finding (`p3-compare-run-followup.json`), an upper bound for the CVE.",
        "",
        "| CVE | Resource | CISA due | Detected | Ranked | Approved | Patch | Inspector closed | Detected → ranked |"
        " → approved | → patch | → closed | Detected → closed |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in d["kev_timeline"]:
        hh = [fmt(r[k], " h") for k in ("h_detected_ranked", "h_ranked_approved", "h_approved_patch", "h_patch_closed")]
        lines.append(
            f"| {r['cve']} | {r['resource']} | {r['cisa_due']} | {r['detected'][11:16]} | {r['ranked'][11:16]} |"
            f" {r['approved'][11:16]} | {r['patch_started'][11:16]} | {r['closed'][11:16]}{'*' if 'unit' in r['closed_basis'] else ''} |"
            f" {' | '.join(hh)} | **{fmt(r['h_detected_closed'], ' h')}** |"
        )
    lines += [
        "",
        "All times are 2026-12-25 UTC. `*` = the unit's close (an upper bound for the CVE).",
        f" KEV CVEs open after build #6: **{d['kev_open_after']}** (`p3-kev-after-run-followup.json`).",
        "",
        "## Open findings per run",
        "",
        "| Run | Time (UTC) | Open findings | P1 | P2 | P3 | P4 | KEV findings | KEV CVEs | Source | Note |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in d["runs"]:
        lines.append(
            f"| {r['run']} | {r['at']} | {fmt(r['open'])} | "
            + " | ".join(fmt(r.get(t)) for t in TIERS)
            + f" | {fmt(r.get('kev_findings'))} | {fmt(r.get('kev_cves'))} | `{r['source']}` | {r.get('note', '')} |"
        )
    lines += [
        "",
        "- Phase 1 and Phase 2 files have no time inside them: their time is when the file was written"
        " (`written` in [`evidence/manifest.json`](evidence/manifest.json)).",
        "- Each phase rebuilt the fleet from the same Terraform and tore it down at the end, so the runs are"
        " separate fleets with the same AMIs.",
        "- **After build #5** is the table as it stood: its pp-prod-ubuntu22 kernel items were stale (README issue 42:"
        " the backfill later closed 4,616 of them). A corrected after-build-#5 count was not saved; the after-build-#6"
        " count is after the fix and matches Inspector (reconcile: 0 differences).",
        "",
    ]
    if d.get("k8s"):
        lines += k8s_markdown(d["k8s"])
    return "\n".join(lines)


def k8s_markdown(k):
    m, f = k["metrics"], k["findings"]
    lines = [
        "## Phase 5: Kubernetes workloads (EKS)",
        "",
        "Trivy Operator's reports and Inspector's ECR findings for the same image, in the same findings table and"
        f" under the same rule {RULE}. Units are the `k8s-` patch groups (`k8s-rebuild`: fixed by rebuilding the"
        " image, signing it and rolling it out through Argo CD). The clocks are the ones above; for a Trivy finding"
        " the detection time is the first report that listed it (`first_seen`), and its close is the first collector"
        " snapshot without it (`closed_at`). A unit closes when every source has closed its findings: Trivy for the"
        " pods, Inspector for the image in ECR.",
        "",
        f"- **Before the fix** ({f['before_at'] or '–'}, rebuilt from the table: `p5-before.json`): "
        + (
            f"{fmt(f['before']['open'])} open findings, "
            + ", ".join(f"{t} {fmt(f['before'][t])}" for t in TIERS)
            + f"; KEV findings {fmt(f['before']['kev_findings'])}, KEV CVEs {fmt(f['before']['kev_cves'])}."
            if f["before"]
            else "not saved."
        ),
        f"- **After** ({k['as_of']}, `p5-after.json`): {fmt(f['after']['open'])} open findings, "
        + ", ".join(f"{t} {fmt(f['after'][t])}" for t in TIERS)
        + f"; KEV findings {fmt(f['after']['kev_findings'])}, KEV CVEs {fmt(f['after']['kev_cves'])}.",
        f"- **Units:** {k['units']['before']} before the fix (`p5-compare.json`), {k['units']['closed']} closed,"
        f" {k['units']['open']} open after (`p5-units-after.json`; each has a POA&M item).",
        "",
        *table([("k8s units", m["overall"])], "Scope"),
        "",
        *table([(t, m["by_tier"][t]) for t in TIERS], "Tier"),
        "",
    ]
    du = k.get("drill_unit")
    if du:
        lines += [
            f"**The drill unit** {du['unit_id']} ({du['family']}, {du['tier']}, KEV): detected {du['detected_at']},"
            f" closed {du['closed_at'] or 'not yet'}"
            + (
                f" ({fmt(du['hours_to_close'], ' h')}; {fmt(du['hours_after_approval'], ' h')} after the merge)"
                if du["closed_at"]
                else ""
            )
            + f". Policy clock: due {du['due_date']} (CISA's due date, years before this cluster existed), so"
            f" {'within' if du['policy_in_sla'] else 'missed, as every KEV unit in this lab'}. Detection clock: due"
            f" {du['detection_due']}, {'within' if du['detection_in_sla'] else 'missed' if du['detection_in_sla'] is False else 'open'}.",
            "",
        ]
    tl = k.get("drill_timeline")
    if tl:
        lines += [
            "### k8s drill timeline",
            "",
            f"{tl['cve']} (glibc, KEV) in a signed image running on EKS, from the pod starting to the GitHub Issue"
            " closing (`p5-timeline.json`, from the step files it names).",
            "",
            "| Step | At (UTC) | Minutes from previous | Minutes from start |",
            "|---|---|---|---|",
            *(
                f"| {r['step']} | {r['at'] or '–'} | {fmt(r['minutes_from_previous'])} | {fmt(r['minutes_from_start'])} |"
                for r in tl["rows"]
            ),
            "",
        ]
    return lines


def charts(d, docs=DOCS):
    import matplotlib  # noqa: PLC0415  (only the report needs it)

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt  # noqa: PLC0415

    ink, ink2, grid, surface = "#191919", "#666666", "#e6e6e6", "#ffffff"
    ramp = {"P1": "#0f4a96", "P2": "#2370cd", "P3": "#519ced", "P4": "#84b9f3"}  # ordinal, validated
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "svg.hashsalt": "patchproof"})
    meta = {"Software": None}

    def axes_style(ax):
        for s in ("top", "right", "left"):
            ax.spines[s].set_visible(False)
        ax.spines["bottom"].set_color(ink2)
        ax.tick_params(colors=ink2, length=0)
        ax.grid(axis="y" if ax.name == "rectilinear" else "x", color=grid, linewidth=0.8)
        ax.set_axisbelow(True)

    # 1. open findings by tier across the runs (stacked columns, 2px surface gaps)
    fig, ax = plt.subplots(figsize=(8.6, 4.6), dpi=150)
    fig.patch.set_facecolor(surface)
    runs = d["runs"]
    x = range(len(runs))
    for i, r in enumerate(runs):
        bottom = 0
        if r.get("untiered"):
            ax.bar(i, r["untiered"], width=0.5, color="#bdbdbd", edgecolor=surface, linewidth=2, hatch="///")
            bottom = r["untiered"]
        for t in TIERS:
            v = r.get(t) or 0
            if v:
                ax.bar(i, v, bottom=bottom, width=0.5, color=ramp[t], edgecolor=surface, linewidth=2)
                bottom += v
        ax.text(i, bottom + 250, f"{r['open']:,}", ha="center", va="bottom", color=ink, fontsize=10, fontweight="bold")
    ax.set_xticks(list(x), [f"{r['run']}\n{r['at'][:10]}" for r in runs], color=ink2, fontsize=9)
    ax.set_ylabel("Open findings", color=ink2)
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.set_ylim(0, max(r["open"] for r in runs) * 1.1)
    axes_style(ax)
    handles = [plt.Rectangle((0, 0), 1, 1, color=ramp[t]) for t in TIERS]
    handles.append(plt.Rectangle((0, 0), 1, 1, facecolor="#bdbdbd", hatch="///", edgecolor=surface))
    ax.legend(
        handles,
        [*TIERS, "untiered (Phase 1)"],
        frameon=False,
        ncol=5,
        loc="lower left",
        bbox_to_anchor=(0, 1.0),
        labelcolor=ink2,
        handlelength=1.2,
        borderaxespad=0,
    )
    ax.set_title("Open findings by tier, Phase 1 to after build #6", loc="left", color=ink, fontsize=12, pad=26)
    fig.text(0.01, 0.01, "After build #5 includes 4,616 stale table items (README issue 42).", color=ink2, fontsize=8)
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    fig.savefig(Path(docs) / "sla-open-findings.png", metadata=meta)
    plt.close(fig)

    # 2. MTTR by tier: mean, median, p90 (dot plot; shape + color, legend, values on p90)
    fig, ax = plt.subplots(figsize=(8.6, 3.6), dpi=150)
    fig.patch.set_facecolor(surface)
    marks = (
        ("mttr_median_h", "median", "#257de0", "o"),
        ("mttr_mean_h", "mean", "#f47230", "D"),
        ("mttr_p90_h", "p90", "#00b894", "^"),
    )
    tiers = [t for t in TIERS if d["metrics"]["by_tier"][t]["closed_units"]]
    for yi, t in enumerate(tiers):
        s = d["metrics"]["by_tier"][t]
        vals = [s[k] for k, _, _, _ in marks]
        ax.plot([min(vals), max(vals)], [yi, yi], color="#bdbdbd", linewidth=2, zorder=1)
        for key, _, col, mk in marks:
            ax.scatter(s[key], yi, s=70, color=col, marker=mk, edgecolors=surface, linewidths=2, zorder=3)
        same = "median = " if s["mttr_median_h"] == s["mttr_p90_h"] else ""  # the dots overlap: say so
        ax.text(s["mttr_p90_h"] + 0.1, yi, f"{same}p90 {s['mttr_p90_h']:.2f} h", va="center", color=ink2, fontsize=9)
    ax.set_yticks(
        range(len(tiers)), [f"{t}  ({d['metrics']['by_tier'][t]['closed_units']} units)" for t in tiers], color=ink
    )
    ax.set_xlabel("Hours from detection to Inspector closing the unit's last finding", color=ink2)
    lo = min(d["metrics"]["by_tier"][t][k] for t in tiers for k, _, _, _ in marks)
    hi = max(d["metrics"]["by_tier"][t]["mttr_p90_h"] for t in tiers)
    ax.set_xlim(int(lo) - 0.5, hi + 1.0)  # a dot plot compares positions: the axis need not start at 0
    axes_style(ax)
    ax.grid(axis="x", color=grid)
    ax.grid(axis="y", visible=False)
    leg = [plt.Line2D([], [], color=c, marker=m, linestyle="", markersize=8) for _, _, c, m in marks]
    ax.legend(
        leg,
        [n for _, n, _, _ in marks],
        frameon=False,
        ncol=3,
        loc="lower left",
        bbox_to_anchor=(0, 1.0),
        labelcolor=ink2,
        borderaxespad=0,
    )
    o = d["metrics"]["overall"]
    ax.set_title(
        f"MTTR by tier (all {o['closed_units']} closed units: mean {o['mttr_mean_h']:.2f} h)",
        loc="left",
        color=ink,
        fontsize=12,
        pad=26,
    )
    ax.set_ylim(len(tiers) - 0.5, -0.5)
    fig.tight_layout()
    fig.savefig(Path(docs) / "sla-mttr.png", metadata=meta)
    plt.close(fig)


def cmd_report(args):
    evid, docs = Path(args.evid), Path(args.docs)
    d = build(evid)
    md = markdown(d)
    (evid / "sla.json").write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8")
    (docs / "sla-report.md").write_text(md, encoding="utf-8")
    if not args.no_charts:
        charts(d, docs)
    o = d["metrics"]["overall"]
    print(f"as of {d['as_of']}: {o['closed_units']} closed, {o['open_units']} open units")
    print(
        f"{'':10} {'open':>5} {'closed':>6} {'overdue P/D':>12} {'mean':>6} {'median':>7} {'p90':>6} {'policy':>14} {'detection':>14}"
    )
    for name, s in [*d["metrics"]["by_tier"].items(), ("all", o)]:
        print(
            f"{name:10} {s['open_units']:>5} {s['closed_units']:>6} {s['overdue_policy']:>5} / {s['overdue_detection']:<4}"
            f" {fmt(s['mttr_mean_h']):>6} {fmt(s['mttr_median_h']):>7} {fmt(s['mttr_p90_h']):>6}"
            f" {s['within_sla_policy']:>4} ({fmt(s['pct_within_sla_policy'], '%'):>6})"
            f" {s['within_sla_detection']:>4} ({fmt(s['pct_within_sla_detection'], '%'):>6})"
        )
    print(f"policy-clock misses: {o['policy_misses']} (all KEV: {o['policy_misses_all_kev']})")
    print(
        f"KEV timeline: {len(d['kev_timeline'])} CVE x resource rows; KEV CVEs open after build #6: {d['kev_open_after']}"
    )
    if d.get("k8s"):
        k = d["k8s"]
        print(f"k8s: {k['units']['closed']} closed, {k['units']['open']} open units; overall {k['metrics']['overall']}")
    print(f"wrote {docs / 'sla-report.md'}, {evid / 'sla.json'}" + ("" if args.no_charts else ", 2 charts"))
    return 0


# --- step E: CloudWatch custom metrics ------------------------------------------------------------------
NAMESPACE = "PatchProof/SLA"
LOGDIR = ROOT.parent / ".pp-logs"
CLOCKS = {"Policy": "policy", "Detection": "detection"}
MEASURES = {"Mean": "mttr_mean_h", "Median": "mttr_median_h", "P90": "mttr_p90_h"}
GROUPS = ("canary", "prod", "image-rebuild", "image-rebuild-jenkins")
# PutMetricData accepts time stamps "as much as two weeks before the current date" (API reference, checked
# 2026-12-25). Keep a 1-hour margin. Points 24 h old or more "can take at least 48 hours" to be readable.
MAX_AGE = timedelta(days=14) - timedelta(hours=1)


def datum(name, value, at, unit, tier="ALL", group="ALL", **extra):
    dims = [{"Name": "Tier", "Value": tier}, {"Name": "PatchGroup", "Value": group}]
    dims += [{"Name": k, "Value": v} for k, v in extra.items()]
    return {"MetricName": name, "Dimensions": dims, "Timestamp": at, "Value": float(value), "Unit": unit}


def datums(d):
    """Every data point to publish, from sla.json (pure). Run series at each run's time; the rest at as_of."""
    out = []
    for r in d["runs"]:
        out.append(datum("OpenFindings", r["open"], r["at"], "Count"))
        out += [datum("OpenFindings", r[t], r["at"], "Count", tier=t) for t in TIERS if r.get(t) is not None]
        if r.get("kev_findings") is not None:
            out.append(datum("KEVOpen", r["kev_findings"], r["at"], "Count"))
            out.append(datum("KEVOpenCVEs", r["kev_cves"], r["at"], "Count"))
    at, m = d["as_of"], d["metrics"]
    out += [datum("OpenUnits", m["by_tier"][t]["open_units"], at, "Count", tier=t) for t in TIERS]
    out += [datum("OpenUnits", m["by_patch_group"][g]["open_units"], at, "Count", group=g) for g in GROUPS]
    out += [datum("OverdueUnits", m["overall"][f"overdue_{k}"], at, "Count", Clock=c) for c, k in CLOCKS.items()]
    for t in (*TIERS, "ALL"):
        row = m["overall"] if t == "ALL" else m["by_tier"][t]
        out += [datum("MTTRHours", row[k], at, "None", tier=t, Measure=s) for s, k in MEASURES.items()]
        out += [
            datum("PctWithinSLA", row[f"pct_within_sla_{k}"], at, "Percent", tier=t, Clock=c) for c, k in CLOCKS.items()
        ]
    return out


def metric_key(x):
    dims = x.get("Dimensions") or x.get("dimensions")
    return (x.get("MetricName") or x["metricName"], tuple(sorted((v["Name"], v["Value"]) for v in dims)))


def too_old(points, now):
    return [p for p in points if now - ts(p["Timestamp"]) > MAX_AGE]


def aws_json(*args):
    res = subprocess.run(["aws", *args, "--output", "json"], capture_output=True, text=True, check=False)  # noqa: S603, S607
    if res.returncode:
        raise SystemExit(f"aws {args[0]} {args[1]} failed: {res.stderr.strip()}")
    return json.loads(res.stdout or "{}")


def cmd_publish(args):
    d = load("sla.json", args.evid)
    points = datums(d)
    marker = LOGDIR / "p4-publish.json"
    if marker.exists() and not args.again:
        print(f"{marker.name} exists: already published ({json.loads(marker.read_text())['published_at']}).")
        print("A second publish adds duplicate samples at the same times; use --again only on purpose.")
        return 0
    now = datetime.now(timezone.utc)
    old = too_old(points, now)
    if old:
        raise SystemExit(f"{len(old)} points are older than PutMetricData's 2-week limit: {old[0]['Timestamp']}")
    req = {"Namespace": NAMESPACE, "MetricData": points}
    path = LOGDIR / "p4-publish-request.json"
    body = json.dumps(req, indent=1) + "\n"
    path.write_text(body, encoding="utf-8")
    metrics = sorted({metric_key(p) for p in points})
    print(f"{len(points)} data points, {len(metrics)} custom metrics, namespace {NAMESPACE}: 1 PutMetricData request")
    aws_json("cloudwatch", "put-metric-data", "--cli-input-json", f"file://{path.as_posix()}")
    doc = {
        "published_at": z(now),
        "namespace": NAMESPACE,
        "requests": 1,
        "datums": len(points),
        "metrics": len(metrics),
        "request_file": path.name,
        "request_sha256": hashlib.sha256(body.encode()).hexdigest(),
        "oldest": min(p["Timestamp"] for p in points),
        "newest": max(p["Timestamp"] for p in points),
        "readable_late": sorted({p["Timestamp"] for p in points if now - ts(p["Timestamp"]) >= timedelta(hours=24)}),
    }
    marker.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"published at {doc['published_at']}; oldest point {doc['oldest']}, newest {doc['newest']}")
    if doc["readable_late"]:
        print(
            f"{len(doc['readable_late'])} run time(s) are 24 h old or more: AWS says such points can take at least"
            f" 48 h to be readable ({', '.join(doc['readable_late'])})"
        )
    return 0


def compare(points, results):
    """Each published point: matched, mismatched or pending (not readable yet), against GetMetricData."""
    got = {}
    for r in results:
        for t, v in zip(r["Timestamps"], r["Values"], strict=True):
            got[(r["Id"], ts(t).replace(second=0))] = v
    rows = []
    for p in points:
        k = (p["_id"], ts(p["Timestamp"]).replace(second=0))
        v = got.get(k)
        state = "pending" if v is None else ("matched" if abs(v - p["Value"]) < 1e-6 else "mismatched")
        rows.append(
            {**{x: p[x] for x in ("MetricName", "Timestamp", "Value")}, "dims": p["_dims"], "read": v, "state": state}
        )
    return rows


def dashboard_metrics(body):
    """(metric name, dimensions) for every metric line in a dashboard body."""
    keys = set()
    for w in body.get("widgets", []):
        for line in (w.get("properties") or {}).get("metrics", []):
            parts = [x for x in line if not isinstance(x, dict)]
            ns, name, rest = parts[0], parts[1], parts[2:]
            if ns == NAMESPACE:
                keys.add((name, tuple(sorted(zip(rest[::2], rest[1::2], strict=True)))))
    return keys


def cmd_plan_check(args):
    """The dashboard in a saved Terraform plan (terraform show -json) reads exactly the metrics publish writes."""
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    bodies = [
        json.loads(r["change"]["after"]["dashboard_body"])
        for r in plan.get("resource_changes", [])
        if r["type"] == "aws_cloudwatch_dashboard" and r["change"].get("after")
    ]
    if len(bodies) != 1:
        raise SystemExit(f"expected 1 dashboard in the plan, found {len(bodies)}")
    refs = dashboard_metrics(bodies[0])
    pub = {metric_key(p) for p in datums(load("sla.json", args.evid))}
    print(
        f"dashboard reads {len(refs)} metrics; publish writes {len(pub)} metrics ({len(datums(load('sla.json', args.evid)))} points)"
    )
    for label, keys in (
        ("on the dashboard, never published", refs - pub),
        ("published, not on the dashboard", pub - refs),
    ):
        for k in sorted(keys):
            print(f"  {label}: {k}")
    return 0 if refs == pub else 1


def cmd_check(args):
    d = load("sla.json", args.evid)
    points = datums(d)
    ids = {}
    for p in points:
        k = metric_key(p)
        ids.setdefault(k, f"m{len(ids)}")
        p["_id"] = ids[k]
        p["_dims"] = ", ".join(f"{a}={b}" for a, b in k[1])
    now = datetime.now(timezone.utc)
    queries = [
        {
            "Id": i,
            "MetricStat": {
                "Metric": {
                    "Namespace": NAMESPACE,
                    "MetricName": k[0],
                    "Dimensions": [{"Name": a, "Value": b} for a, b in k[1]],
                },
                "Period": 60,
                "Stat": "Maximum",
            },
            "ReturnData": True,
        }
        for k, i in ids.items()
    ]
    start = min(ts(p["Timestamp"]) for p in points).replace(second=0) - timedelta(minutes=1)
    req = {"MetricDataQueries": queries, "StartTime": z(start), "EndTime": z(now), "ScanBy": "TimestampAscending"}
    path = LOGDIR / "p4-dash-check-request.json"
    results, token, calls = [], None, 0
    while True:
        path.write_text(json.dumps({**req, **({"NextToken": token} if token else {})}, indent=1), encoding="utf-8")
        res = aws_json("cloudwatch", "get-metric-data", "--cli-input-json", f"file://{path.as_posix()}")
        calls += 1
        results += res.get("MetricDataResults", [])
        token = res.get("NextToken")
        if not token:
            break
    merged = {}
    for r in results:
        m = merged.setdefault(r["Id"], {"Id": r["Id"], "Timestamps": [], "Values": []})
        m["Timestamps"] += r["Timestamps"]
        m["Values"] += r["Values"]
    rows = compare(points, list(merged.values()))
    dash = aws_json("cloudwatch", "get-dashboard", "--dashboard-name", args.dashboard)
    refs = dashboard_metrics(json.loads(dash["DashboardBody"]))
    unpublished = sorted(refs - set(ids))
    count = {s: sum(r["state"] == s for r in rows) for s in ("matched", "mismatched", "pending")}
    doc = {
        "checked_at": z(now),
        "get_metric_data_calls": calls,
        "metrics_requested": len(queries) * calls,
        "dashboard": args.dashboard,
        "dashboard_metrics": len(refs),
        "dashboard_metrics_not_published": [list(k) for k in unpublished],
        "counts": count,
        "rows": rows,
    }
    (LOGDIR / "p4-dash-check.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(
        f"GetMetricData: {calls} call(s), {doc['metrics_requested']} metrics requested; dashboard {args.dashboard}: {len(refs)} metrics"
    )
    print(f"{'metric':14} {'dimensions':48} {'time (UTC)':22} {'sla.json':>9} {'CloudWatch':>10}  state")
    for r in rows:
        read = "-" if r["read"] is None else f"{r['read']:g}"
        print(f"{r['MetricName']:14} {r['dims']:48} {r['Timestamp']:22} {r['Value']:>9g} {read:>10}  {r['state']}")
    print(
        f"matched {count['matched']}, mismatched {count['mismatched']}, pending {count['pending']} (of {len(rows)} points)"
    )
    if unpublished:
        print(f"dashboard metrics with no published data: {unpublished}")
    if count["pending"]:
        print("pending = not readable yet: points 24 h old or more can take at least 48 h after publishing (AWS docs)")
    return 1 if count["mismatched"] or unpublished else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("report")
    r.add_argument("--evid", default=str(EVID))
    r.add_argument("--docs", default=str(DOCS))
    r.add_argument("--no-charts", action="store_true")
    p = sub.add_parser("publish")
    p.add_argument("--evid", default=str(EVID))
    p.add_argument("--again", action="store_true", help="publish even though p4-publish.json exists")
    k = sub.add_parser("check")
    k.add_argument("--evid", default=str(EVID))
    k.add_argument("--dashboard", default="patchproof-sla")
    q = sub.add_parser("plan-check")
    q.add_argument("plan", help="terraform show -json output of the reporting plan")
    q.add_argument("--evid", default=str(EVID))
    a = ap.parse_args(argv)
    return {"report": cmd_report, "publish": cmd_publish, "check": cmd_check, "plan-check": cmd_plan_check}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
