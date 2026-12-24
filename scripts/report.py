"""PatchProof reports, called by scripts/p1.sh and scripts/p2.sh.

Phase 1
  plan-fleet <plan.json>   the instances in a saved Terraform plan
  reconcile                Inspector's findings vs the findings table (must match)
  baseline [--grype FILE --image-tag TAG --json-out FILE]
                           counts by severity, resource and package; top 10 CVEs;
                           Inspector vs Grype for the container image
Phase 2 (each takes --json-out FILE)
  feeds                    the stored KEV catalog and EPSS cache: versions, dates, ages
  enrich-check             every finding enriched, and KEV/EPSS values match the stored copies
  score                    every open finding scored: tiers, deadlines, flags, sample reasons
  units                    remediation units by tier, the largest units, the kernel example
  rank                     severity-only top 15 vs risk top 15, and the proof case
  workload                 findings vs units by tier; the 14-day queue, severity-only vs risk
  kev                      KEV-listed CVEs in the fleet: packages and instances
"""

import argparse
import json
import sys
from collections import Counter, defaultdict
from datetime import date
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lambda" / "findings"))
import scoring  # noqa: E402
import units as units_mod  # noqa: E402

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNTRIAGED"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
TABLE = "patchproof-findings"


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def num(x):
    return float(x) if isinstance(x, Decimal) else x


def table(rows, headers):
    """Plain fixed-width table (no third-party packages)."""
    rows = [["" if c is None else str(c) for c in r] for r in rows]
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(headers)]
    line = "  ".join("-" * w for w in widths)
    out = ["  ".join(h.ljust(w) for h, w in zip(headers, widths, strict=True)), line]
    out += ["  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)) for r in rows]
    return "\n".join(out)


def section(title):
    print(f"\n=== {title} " + "=" * max(0, 74 - len(title)))


# --- plan-fleet ---------------------------------------------------------------------
def plan_fleet(path):
    plan = load_json(path)
    rows = []
    for r in plan.get("resource_changes", []):
        if r["type"] == "aws_instance" and "create" in r["change"]["actions"]:
            a = r["change"]["after"]
            t = a["tags"]
            rows.append(
                [
                    r["index"],
                    t["OS"],
                    t["PatchGroup"],
                    t["Criticality"],
                    t["Exposure"],
                    a["instance_type"],
                    a["ami"],
                    t["AmiDate"],
                ]
            )
    print(table(sorted(rows), ["name", "os", "patch_group", "criticality", "exposure", "type", "ami", "ami_date"]))


# --- AWS reads ----------------------------------------------------------------------
def scan_table(dynamodb):
    items = []
    for page in dynamodb.get_paginator("scan").paginate(TableName=TABLE):
        items += page["Items"]
    from boto3.dynamodb.types import TypeDeserializer

    d = TypeDeserializer()
    return [{k: d.deserialize(v) for k, v in it.items()} for it in items]


def inspector_findings(inspector):
    statuses = [{"comparison": "EQUALS", "value": s} for s in ("ACTIVE", "CLOSED", "SUPPRESSED")]
    out = []
    for page in inspector.get_paginator("list_findings").paginate(filterCriteria={"findingStatus": statuses}):
        out += page["findings"]
    return out


def reconcile(session):
    found = inspector_findings(session.client("inspector2"))
    items = scan_table(session.client("dynamodb"))
    insp = {f["findingArn"]: f["status"] for f in found}
    tbl = {}
    for it in items:
        tbl[it["finding_arn"]] = it["status"]
    status_map = {"ACTIVE": "OPEN", "CLOSED": "CLOSED", "SUPPRESSED": "SUPPRESSED"}
    missing = sorted(set(insp) - set(tbl))
    extra = sorted(set(tbl) - set(insp))
    stale = sorted(a for a in set(insp) & set(tbl) if status_map[insp[a]] != tbl[a])
    print(
        table(
            [
                ["Inspector findings (all statuses)", len(insp)],
                ["  of which ACTIVE", sum(1 for s in insp.values() if s == "ACTIVE")],
                ["Table items (one per finding x package)", len(items)],
                ["Distinct findings in the table", len(tbl)],
                ["In Inspector, missing from the table", len(missing)],
                ["In the table, unknown to Inspector", len(extra)],
                ["Status differs", len(stale)],
            ],
            ["check", "count"],
        )
    )
    if missing or stale:
        print("Mismatch: run the backfill again (scripts/p1.sh scan-wait)", file=sys.stderr)
        return 1
    print("Findings table matches Inspector.")
    return 0


# --- baseline -----------------------------------------------------------------------
def grype_cves(match):
    """A Grype match's CVE IDs (GHSA/other IDs are mapped through relatedVulnerabilities)."""
    vid = match["vulnerability"]["id"]
    if vid.startswith("CVE-"):
        return {vid}
    related = {r["id"] for r in match.get("relatedVulnerabilities", []) if r["id"].startswith("CVE-")}
    return related or {vid}


def compare_image(items, grype_path, tag):
    img = [
        it
        for it in items
        if it["resource_type"] == "ECR_IMAGE"
        and it["status"] == "OPEN"
        and (not tag or it["resource_name"].endswith(":" + tag))
    ]
    grype = load_json(grype_path)
    g_pairs, g_sev, g_fix = set(), {}, {}
    for m in grype["matches"]:
        for cve in grype_cves(m):
            g_pairs.add((cve, m["artifact"]["name"]))
            g_sev[cve] = m["vulnerability"]["severity"]
            g_fix[cve] = m["vulnerability"].get("fix", {}).get("state", "unknown")
    i_pairs = {(it["cve"], it["package"]) for it in img}
    i_sev = {it["cve"]: it["severity"] for it in img}
    gc, ic = {c for c, _ in g_pairs}, {c for c, _ in i_pairs}
    both, only_g, only_i = gc & ic, gc - ic, ic - gc

    section(f"Container image patchproof-app:{tag}: Inspector vs Grype (unique CVEs)")
    print(
        table(
            [
                ["Inspector (ECR enhanced scanning)", len(ic), len(i_pairs)],
                ["Grype (CI, from the Syft SBOM)", len(gc), len(g_pairs)],
                ["Found by both", len(both), ""],
                ["Grype only", len(only_g), ""],
                ["Inspector only", len(only_i), ""],
            ],
            ["scanner", "unique CVEs", "CVE x package"],
        )
    )
    print("\nGrype-only CVEs by Grype severity / fix state:")
    print("  severity:", dict(Counter(g_sev[c] for c in only_g).most_common()))
    print("  fix state:", dict(Counter(g_fix[c] for c in only_g).most_common()))
    g_pkg = {}
    for m in grype["matches"]:
        for cve in grype_cves(m):
            g_pkg.setdefault(cve, f"{m['artifact'].get('type', '?')}:{m['artifact']['name']}")
    fixed_only = Counter(g_pkg[c] for c in only_g if g_fix[c] == "fixed")
    print("  'fixed' Grype-only CVEs by package:", dict(fixed_only.most_common()))
    print("Inspector-only CVEs by Inspector severity:", dict(Counter(i_sev[c] for c in only_i).most_common()))
    print("Grype severity of CVEs found by both:", dict(Counter(g_sev[c] for c in both).most_common()))
    agree = sum(1 for c in both if g_sev[c].upper() == i_sev[c])
    print(f"Same severity in both scanners: {agree} of {len(both)}")
    ex_g = sorted(
        only_g,
        key=lambda c: (
            ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"].index(g_sev[c])
            if g_sev[c] in ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]
            else 9
        ),
    )[:8]
    print("Examples, Grype only:", ", ".join(f"{c} ({g_sev[c]}, {g_fix[c]})" for c in ex_g) or "none")
    print("Examples, Inspector only:", ", ".join(f"{c} ({i_sev[c]})" for c in sorted(only_i)[:8]) or "none")
    return {
        "image_tag": tag,
        "inspector_cves": len(ic),
        "grype_cves": len(gc),
        "both": len(both),
        "grype_only": len(only_g),
        "inspector_only": len(only_i),
        "same_severity": agree,
        "grype_only_by_severity": dict(Counter(g_sev[c] for c in only_g)),
        "grype_only_by_fix_state": dict(Counter(g_fix[c] for c in only_g)),
        "inspector_only_by_severity": dict(Counter(i_sev[c] for c in only_i)),
        "grype_only_fixed_by_package": dict(fixed_only),
    }


def baseline(session, grype_path, tag, json_out):
    items = scan_table(session.client("dynamodb"))
    open_items = [it for it in items if it["status"] == "OPEN"]
    by_finding = {it["finding_arn"]: it for it in open_items}
    summary = {
        "table_items": len(items),
        "open_items": len(open_items),
        "open_findings": len(by_finding),
        "open_unique_cves": len({it["cve"] for it in open_items}),
    }

    section("Open findings by severity")
    sev_f = Counter(it["severity"] for it in by_finding.values())
    sev_c = {s: len({it["cve"] for it in open_items if it["severity"] == s}) for s in SEVERITIES}
    rows = [[s, sev_f.get(s, 0), sev_c[s]] for s in SEVERITIES if sev_f.get(s)]
    rows.append(["TOTAL", len(by_finding), summary["open_unique_cves"]])
    print(table(rows, ["severity", "findings", "unique CVEs"]))
    summary["by_severity"] = {s: {"findings": sev_f.get(s, 0), "unique_cves": sev_c[s]} for s in SEVERITIES}

    fix = Counter(it.get("fix_available") or "n/a" for it in by_finding.values())
    epss = [num(it["epss"]) for it in by_finding.values() if it.get("epss") is not None]
    exploit = sum(1 for it in by_finding.values() if it.get("exploit_available") == "YES")
    print(f"\nFix available: {dict(fix)}")
    print(f"Inspector reports a public exploit for {exploit} findings")
    print(
        f"EPSS present on {len(epss)} of {len(by_finding)} findings; EPSS >= 0.1 on {sum(1 for e in epss if e >= 0.1)}"
    )
    kern = [i for i in by_finding.values() if (i.get("package") or "").startswith(("linux-", "kernel", "python3-perf"))]
    untr = [i for i in by_finding.values() if i["severity"] == "UNTRIAGED"]
    top_untr = Counter(i.get("package") for i in untr).most_common(1)
    share = 100 * len(kern) / max(1, len(by_finding))
    print(f"Kernel packages: {len(kern)} of {len(by_finding)} open findings ({share:.1f}%)")
    print(
        f"UNTRIAGED: {len(untr)} findings, {sum(1 for i in untr if i.get('cvss'))} with a CVSS score; "
        f"top package {top_untr[0] if top_untr else '-'}"
    )
    summary.update(
        kernel_findings=len(kern),
        untriaged=len(untr),
        fix_available=dict(fix),
        exploit_available=exploit,
        epss_present=len(epss),
        epss_ge_0_1=sum(1 for e in epss if e >= 0.1),
    )

    section("Open findings by resource")
    res = defaultdict(list)
    for it in by_finding.values():
        res[(it["resource_name"], it["resource_type"], it["patch_group"], it["criticality"], it["exposure"])].append(it)
    rows = []
    for key, its in sorted(res.items(), key=lambda kv: -len(kv[1])):
        c = Counter(i["severity"] for i in its)
        rows.append([*key, c.get("CRITICAL", 0), c.get("HIGH", 0), c.get("MEDIUM", 0), c.get("LOW", 0), len(its)])
    print(table(rows, ["resource", "type", "patch_group", "crit.", "exposure", "CRIT", "HIGH", "MED", "LOW", "total"]))
    summary["by_resource"] = {
        r[0]: {
            "type": r[1],
            "patch_group": r[2],
            "critical": r[5],
            "high": r[6],
            "medium": r[7],
            "low": r[8],
            "total": r[9],
        }
        for r in rows
    }

    section("Top 15 packages by open findings")
    pk = defaultdict(lambda: {"findings": 0, "resources": set(), "cves": set()})
    for it in open_items:
        p = pk[it.get("package") or "(none)"]
        p["findings"] += 1
        p["resources"].add(it["resource_name"])
        p["cves"].add(it["cve"])
    rows = sorted(
        ([n, v["findings"], len(v["cves"]), len(v["resources"])] for n, v in pk.items()), key=lambda r: (-r[1], r[0])
    )[:15]
    print(table(rows, ["package", "findings", "unique CVEs", "resources"]))
    keys = ["package", "findings", "unique_cves", "resources"]
    summary["top_packages"] = [dict(zip(keys, r, strict=True)) for r in rows]

    section("Top 10 CVEs (severity, then CVSS, then EPSS, then reach; KEV comes in Phase 2)")
    cv = defaultdict(list)
    for it in open_items:
        cv[it["cve"]].append(it)
    ranked = sorted(
        cv.items(),
        key=lambda kv: (
            min(SEV_RANK.get(i["severity"], 9) for i in kv[1]),
            -max(num(i.get("cvss")) or 0 for i in kv[1]),
            -max(num(i.get("epss")) or 0 for i in kv[1]),
            -len({i["resource_name"] for i in kv[1]}),
        ),
    )[:10]
    rows = []
    for cve, its in ranked:
        rows.append(
            [
                cve,
                min((i["severity"] for i in its), key=lambda sv: SEV_RANK.get(sv, 9)),  # highest; vendors differ
                max(num(i.get("cvss")) or 0 for i in its),
                f"{max(num(i.get('epss')) or 0 for i in its):.4f}",
                "YES" if any(i.get("exploit_available") == "YES" for i in its) else "NO",
                len({i["resource_name"] for i in its}),
                ",".join(sorted({i["package"] or "" for i in its}))[:40],
            ]
        )
    print(table(rows, ["CVE", "severity", "CVSS", "EPSS", "exploit", "resources", "packages"]))
    summary["top_cves"] = [
        dict(zip(["cve", "severity", "cvss", "epss", "exploit", "resources", "packages"], r, strict=True)) for r in rows
    ]

    if grype_path:
        try:
            summary["image_comparison"] = compare_image(items, grype_path, tag)
        except FileNotFoundError:
            print(f"\n(no Grype report at {grype_path}: comparison skipped)")

    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, default=num)
    return 0


# === Phase 2 ==========================================================================
TIERS = scoring.TIERS
URGENT_DAYS = 14


def write_json(path, doc):
    if path:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, default=num)


def intel_bucket(session):
    return f"patchproof-intel-{session.client('sts').get_caller_identity()['Account']}"


def s3_json(session, key):
    s3 = session.client("s3")
    try:
        return json.loads(s3.get_object(Bucket=intel_bucket(session), Key=key)["Body"].read())
    except s3.exceptions.NoSuchKey:
        return None


def epss_used(it):
    e = it.get("epss") if it.get("epss") is not None else it.get("epss_first")
    return num(e)


def open_findings(items):
    """One row per open finding (an item per package otherwise): the highest-scoring package."""
    best = {}
    for it in items:
        if it.get("status") != "OPEN":
            continue
        k = it["finding_arn"]
        if k not in best or (num(it.get("risk_score")) or 0) > (num(best[k].get("risk_score")) or 0):
            best[k] = it
    return list(best.values())


def severity_key(it):
    """How a severity-only team orders work: severity, then CVSS, then EPSS."""
    return (
        SEV_RANK.get(it["severity"], 9),
        -(num(it.get("cvss")) or 0),
        -(epss_used(it) or 0),
        it["cve"],
        it["resource_name"],
    )


def risk_key(it):
    return (
        scoring.tier_rank(it.get("risk_tier")),
        -(num(it.get("risk_score")) or 0),
        it.get("due_date") or "9999",
        it["cve"],
        it["resource_name"],
    )


def due_days(it):
    if not it.get("due_date") or not it.get("first_seen"):
        return None
    return (date.fromisoformat(it["due_date"]) - date.fromisoformat(it["first_seen"][:10])).days


def proof_pair(findings):
    """The highest-ranked KEV Medium/High vs the top non-exploited Critical (severity-only's favourite)."""
    by_risk = sorted(findings, key=risk_key)
    pos = {id(f): i + 1 for i, f in enumerate(by_risk)}
    # A CVE that no vendor rates Critical anywhere in the fleet, so the comparison is not just
    # one vendor rating the same CVE lower than another (CVE-2026-111497: HIGH on RHEL, CRITICAL on Ubuntu)
    critical_somewhere = {f["cve"] for f in findings if f["severity"] == "CRITICAL"}
    kev = next(
        (
            f
            for f in by_risk
            if f.get("kev") and f["severity"] in ("MEDIUM", "HIGH") and f["cve"] not in critical_somewhere
        ),
        None,
    )
    crit = next(
        (
            f
            for f in sorted(findings, key=severity_key)
            if f["severity"] == "CRITICAL" and not f.get("kev") and f.get("exploit_available") != "YES"
        ),
        None,
    )
    out = {"kev": kev, "critical": crit, "kev_rank": kev and pos[id(kev)], "critical_rank": crit and pos[id(crit)]}
    out["proven"] = bool(kev and crit and out["kev_rank"] < out["critical_rank"])
    if not kev:  # the closest real example: the top KEV finding of any severity
        out["closest_kev"] = next((f for f in by_risk if f.get("kev")), None)
        out["closest_kev_rank"] = out["closest_kev"] and pos[id(out["closest_kev"])]
    return out


def workload_numbers(items):
    """Findings vs units by tier, and the 14-day queue under severity-only vs the risk rule."""
    findings = open_findings(items)
    open_items = [it for it in items if it.get("status") == "OPEN" and it.get("risk_tier")]
    all_units = units_mod.build_units(open_items)
    by_tier = {}
    for t in TIERS:
        fs = [f for f in findings if f.get("risk_tier") == t]
        us = [u for u in all_units if u["tier"] == t]
        by_tier[t] = {"findings": len(fs), "cves": len({f["cve"] for f in fs}), "units": len(us)}
    sev_ids = {f["finding_arn"] for f in findings if f["severity"] in ("CRITICAL", "HIGH")}
    risk_ids = {f["finding_arn"] for f in findings if (due_days(f) is not None and due_days(f) <= URGENT_DAYS)}

    def queue(ids):
        sel = [it for it in open_items if it["finding_arn"] in ids]
        fs = [f for f in findings if f["finding_arn"] in ids]
        return {"findings": len(ids), "cves": len({f["cve"] for f in fs}), "units": len(units_mod.build_units(sel))}

    sev_q, risk_q = queue(sev_ids), queue(risk_ids)
    pulled_in = [f for f in findings if f["finding_arn"] in risk_ids - sev_ids]
    left = [f for f in findings if f["finding_arn"] in sev_ids - risk_ids]
    return {
        "open_findings": len(findings),
        "units": len(all_units),
        "by_tier": by_tier,
        "severity_only_queue": sev_q,
        "risk_queue": risk_q,
        "in_both": len(sev_ids & risk_ids),
        "pulled_in_by_risk": len(pulled_in),
        "pulled_in_reasons": dict(Counter(f.get("due_basis", "?").split(" (")[0] for f in pulled_in).most_common(6)),
        "pulled_in_kev": sum(1 for f in pulled_in if f.get("kev")),
        "left_for_later": len(left),
        "left_for_later_by_due": dict(Counter(f.get("due_basis", "?") for f in left).most_common(6)),
        "finding_reduction_pct": round(100 * (1 - len(risk_ids) / len(sev_ids)), 1) if sev_ids else None,
        "unit_reduction_pct": round(100 * (1 - risk_q["units"] / len(findings)), 1) if findings else None,
    }


def feeds_report(session, json_out):
    kev, epss = s3_json(session, "kev/meta.json"), s3_json(session, "epss/latest.json")
    if not kev:
        print("No KEV catalog stored: run scripts/p2.sh feeds", file=sys.stderr)
        return 1
    import intel  # the same age/stale rule the Lambda uses

    status = intel.Intel(
        {}, kev, (epss or {}).get("cves", {}), {k: v for k, v in (epss or {}).items() if k != "cves"}
    ).status
    ddb = session.client("dynamodb")
    kev_items = sum(p["Count"] for p in ddb.get_paginator("scan").paginate(TableName="patchproof-kev", Select="COUNT"))
    section("CISA KEV")
    print(
        table(
            [
                ["catalogVersion", kev["catalogVersion"]],
                ["dateReleased", kev["dateReleased"]],
                ["entries in the catalog", kev["count"]],
                ["  known ransomware use", kev.get("ransomware_known")],
                ["items in the KEV table", kev_items],
                ["source", kev["source_url"]],
                ["sha256", kev["sha256"][:16] + "..."],
                ["fetched at (age)", f"{kev['fetched_at']} ({status['kev_age_hours']} h)"],
                ["stale (> 48 h)?", status["kev_stale"]],
            ],
            ["KEV", "value"],
        )
    )
    section("FIRST EPSS")
    if epss:
        print(
            table(
                [
                    ["score date", epss.get("score_date")],
                    ["model version (if the API sent one)", epss.get("model_version") or "not in the API response"],
                    ["fleet CVEs asked for", epss.get("requested")],
                    ["CVEs with an EPSS score", epss.get("returned")],
                    ["CVEs FIRST has no score for", len(epss.get("not_found", []))],
                    ["fetched at (age)", f"{epss.get('fetched_at')} ({status['epss_age_hours']} h)"],
                    ["stale (> 72 h)?", status["epss_stale"]],
                ],
                ["EPSS", "value"],
            )
        )
    else:
        print("No EPSS cache stored yet.")
    ok = kev_items == kev["count"] and epss is not None
    print(
        "\nKEV table matches the catalog."
        if kev_items == kev["count"]
        else "\nKEV table count differs from the catalog!"
    )
    write_json(json_out, {"kev": kev, "epss": {k: v for k, v in (epss or {}).items() if k != "cves"}, "status": status})
    return 0 if ok else 1


def enrich_check(session, json_out):
    items = scan_table(session.client("dynamodb"))
    kev_cves = {i["cve"] for i in scan_kev(session)}
    epss = (s3_json(session, "epss/latest.json") or {}).get("cves", {})
    not_enriched = [it for it in items if "kev" not in it]
    kev_wrong = [it for it in items if "kev" in it and bool(it["kev"]) != (it["cve"] in kev_cves)]
    epss_wrong = [
        it
        for it in items
        if it["cve"] in epss
        and (it.get("epss_first") is None or abs(num(it["epss_first"]) - epss[it["cve"]][0]) > 1e-9)
    ]
    findings = open_findings(items)
    src = Counter(f.get("epss_source", "none") for f in findings)
    kev_open = [f for f in findings if f.get("kev")]
    rows = [
        ["table items (all statuses)", len(items)],
        ["items not enriched", len(not_enriched)],
        ["KEV flag differs from the KEV table", len(kev_wrong)],
        ["EPSS differs from the stored EPSS copy", len(epss_wrong)],
        ["open findings", len(findings)],
        ["  KEV-listed", f"{len(kev_open)} findings, {len({f['cve'] for f in kev_open})} CVEs"],
        ["  EPSS from Inspector", src.get("inspector", 0)],
        ["  EPSS from FIRST (Inspector had none)", src.get("first", 0)],
        ["  no EPSS anywhere", src.get("none", 0)],
        ["  with an EPSS percentile", sum(1 for f in findings if f.get("epss_percentile") is not None)],
    ]
    section("Enrichment check")
    print(table(rows, ["check", "count"]))
    bad = len(not_enriched) + len(kev_wrong) + len(epss_wrong)
    print(
        "\nEvery finding is enriched and matches the stored KEV and EPSS copies."
        if not bad
        else "\nMismatch: rerun p2.sh enrich"
    )
    write_json(json_out, {r[0].strip(): r[1] for r in rows})
    return 0 if not bad else 1


def scan_kev(session):
    from boto3.dynamodb.types import TypeDeserializer

    d, out = TypeDeserializer(), []
    for page in session.client("dynamodb").get_paginator("scan").paginate(TableName="patchproof-kev"):
        out += [{k: d.deserialize(v) for k, v in it.items()} for it in page["Items"]]
    return out


def score_report(session, json_out):
    items = scan_table(session.client("dynamodb"))
    findings = open_findings(items)
    unscored = [f for f in findings if not f.get("risk_tier")]
    rules = Counter(f.get("score_rule") for f in findings)
    section(f"Scoring rule {scoring.RULE_VERSION}: open findings by tier")
    rows = []
    for t in TIERS:
        fs = [f for f in findings if f.get("risk_tier") == t]
        scores = [num(f["risk_score"]) for f in fs]
        rows.append([t, len(fs), len({f["cve"] for f in fs}), min(scores, default="-"), max(scores, default="-")])
    rows.append(["unscored", len(unscored), "", "", ""])
    print(table(rows, ["tier", "findings", "unique CVEs", "min score", "max score"]))
    print("\nRule versions on open findings:", dict(rules))
    section("What set the due date")
    basis = Counter(f.get("due_basis", "?") for f in findings)
    print(table([[b, n] for b, n in basis.most_common()], ["due basis", "findings"]))
    section("Flags")
    flags = Counter(fl for f in findings for fl in (f.get("risk_flags") or []))
    print(table([[k, n] for k, n in flags.most_common()], ["flag", "findings"]) if flags else "none")
    section("Highest-scoring finding in each tier")
    rows = []
    for t in TIERS:
        fs = sorted((f for f in findings if f.get("risk_tier") == t), key=risk_key)
        if fs:
            f = fs[0]
            rows.append(
                [
                    t,
                    f["cve"],
                    f["resource_name"],
                    f["severity"],
                    int(num(f["risk_score"])),
                    f["due_date"],
                    f["risk_reason"],
                ]
            )
    print(table(rows, ["tier", "CVE", "resource", "severity", "score", "due", "reason"]))
    ok = not unscored and set(rules) == {scoring.RULE_VERSION}
    print(
        f"\n{len(findings) - len(unscored)} of {len(findings)} open findings scored with rule {scoring.RULE_VERSION}."
    )
    write_json(
        json_out,
        {
            "rule": scoring.RULE_VERSION,
            "open_findings": len(findings),
            "unscored": len(unscored),
            "by_tier": {r[0]: r[1] for r in rows},
            "tiers": {t: sum(1 for f in findings if f.get("risk_tier") == t) for t in TIERS},
            "due_basis": dict(basis),
            "flags": dict(flags),
        },
    )
    return 0 if ok else 1


def units_report(session, json_out):
    doc = s3_json(session, "units/latest.json")
    if not doc:
        print("No units file: run scripts/p2.sh score", file=sys.stderr)
        return 1
    units = doc["units"]
    section(f"Remediation units (generated {doc['generated_at']}, rule {doc['rule_version']})")
    rows = [[t, v["units"], v["findings"]] for t, v in sorted(doc["tier_summary"].items())]
    rows.append(["TOTAL", len(units), sum(u["findings"] for u in units)])
    print(table(rows, ["tier", "units", "findings"]))
    selected = units_mod.select_for_tickets(units)
    backlog = [u for u in units if u["tier"] in ("P2", "P3") and u not in selected]
    print(
        f"\nGitHub Issues: {len(selected)} units get their own issue (every P1 + the top {units_mod.TOP_P2} P2, "
        f"at most {units_mod.MAX_UNIT_ISSUES}); {len(backlog)} P2/P3 units are rows in one tracking issue"
    )
    section("Top 15 units")
    rows = [
        [
            u["unit_id"],
            u["tier"],
            u["score"],
            u["due_date"],
            u["patch_group"],
            u["platform"],
            u["family"],
            u["findings"],
            u["cve_count"],
            len(u["kev_cves"]),
            (u["target_version"] or "-")[:28],
        ]
        for u in units[:15]
    ]
    print(
        table(
            rows,
            ["unit", "tier", "score", "due", "patch group", "platform", "family", "findings", "CVEs", "KEV", "target"],
        )
    )
    section("Largest units: one action, many findings")
    big = sorted(units, key=lambda u: -u["findings"])[:5]
    print(
        table(
            [[u["unit_id"], u["tier"], u["action"][:70], u["findings"], u["cve_count"]] for u in big],
            ["unit", "tier", "action", "findings", "CVEs"],
        )
    )
    kern = [u for u in units if u["family"] == "kernel"]
    if kern:
        k = max(kern, key=lambda u: u["findings"])
        print(
            f"\nKernel example: {k['unit_id']} ({k['patch_group']}, {k['platform']}) is ONE kernel update that closes "
            f"{k['findings']} findings ({k['cve_count']} CVEs) on {', '.join(k['resources'])}."
        )
    write_json(
        json_out,
        {
            "generated_at": doc["generated_at"],
            "tier_summary": doc["tier_summary"],
            "units": len(units),
            "selected_for_issues": len(selected),
            "top": rows,
        },
    )
    return 0


def _row(f, rank):
    return [
        rank,
        f["cve"],
        f["resource_name"],
        f["severity"],
        num(f.get("cvss")) or "-",
        f"{epss_used(f) or 0:.4f}",
        "KEV" if f.get("kev") else "",
        int(num(f.get("risk_score")) or 0),
        f.get("risk_tier"),
    ]


def rank_report(session, json_out):
    findings = [f for f in open_findings(scan_table(session.client("dynamodb"))) if f.get("risk_tier")]
    by_sev, by_risk = sorted(findings, key=severity_key), sorted(findings, key=risk_key)
    risk_pos = {f["finding_arn"]: i + 1 for i, f in enumerate(by_risk)}
    hdr = ["#", "CVE", "resource", "severity", "CVSS", "EPSS", "KEV", "score", "tier"]
    section("Severity only: top 15 (severity, then CVSS, then EPSS)")
    print(
        table([[*_row(f, i + 1), risk_pos[f["finding_arn"]]] for i, f in enumerate(by_sev[:15])], [*hdr, "risk rank"])
    )
    section(f"Risk rule {scoring.RULE_VERSION}: top 15")
    sev_pos = {f["finding_arn"]: i + 1 for i, f in enumerate(by_sev)}
    print(
        table(
            [[*_row(f, i + 1), sev_pos[f["finding_arn"]]] for i, f in enumerate(by_risk[:15])], [*hdr, "severity rank"]
        )
    )
    overlap = len({f["finding_arn"] for f in by_sev[:15]} & {f["finding_arn"] for f in by_risk[:15]})
    print(f"\nIn both top-15 lists: {overlap}")
    pp = proof_pair(findings)
    section("The proof case: a KEV Medium/High (no vendor rates it Critical) above the top non-exploited Critical")
    out = {"overlap_top15": overlap, "proven": pp["proven"]}
    for label, key in (("KEV Medium/High", "kev"), ("non-exploited Critical", "critical")):
        f = pp[key]
        if f:
            print(
                f"{label:24} risk rank {pp[key + '_rank']:>6}  severity rank {sev_pos[f['finding_arn']]:>6}  "
                f"{f['cve']} on "
                f"{f['resource_name']} ({f['package']}), {f['severity']} CVSS {num(f.get('cvss'))}, score "
                f"{int(num(f['risk_score']))} {f['risk_tier']}, due {f['due_date']}\n{'':24} reason: {f['risk_reason']}"
            )
            out[key] = {
                k: f.get(k)
                for k in (
                    "cve",
                    "resource_name",
                    "package",
                    "severity",
                    "cvss",
                    "risk_score",
                    "risk_tier",
                    "due_date",
                    "due_basis",
                    "risk_reason",
                )
            }
            out[key].update(risk_rank=pp[key + "_rank"], severity_rank=sev_pos[f["finding_arn"]])
        else:
            print(f"{label:24} none in this fleet")
    if pp["proven"]:
        print("\nPROVEN with fleet data: the KEV-listed finding ranks above the top non-exploited Critical.")
    else:
        print("\nThe fleet has no such pair, so it is not proven with fleet data.")
        if pp.get("closest_kev"):
            f = pp["closest_kev"]
            print(
                f"Closest real example: the top KEV finding is {f['cve']} ({f['severity']}) at risk rank "
                f"{pp['closest_kev_rank']}: {f['risk_reason']}"
            )
        else:
            print("No finding in the fleet is KEV-listed.")
        a = scoring.score(scoring.EXAMPLES["kev_medium_internet"])
        b = scoring.score(scoring.EXAMPLES["critical_not_exploited_internal"])
        print(
            f"Unit-test case (tests/test_scoring.py): KEV Medium {a['risk_score']} {a['risk_tier']} vs Critical "
            f"{b['risk_score']} {b['risk_tier']}"
        )
    write_json(json_out, out)
    return 0


def workload_report(session, json_out):
    w = workload_numbers(scan_table(session.client("dynamodb")))
    section("Findings vs remediation units by tier (open)")
    rows = [[t, v["findings"], v["cves"], v["units"]] for t, v in w["by_tier"].items()]
    rows.append(["TOTAL", w["open_findings"], "", w["units"]])
    print(table(rows, ["tier", "findings", "unique CVEs", "units (actions)"]))
    section(f"What has to be done in the next {URGENT_DAYS} days")
    s_q, r_q = w["severity_only_queue"], w["risk_queue"]
    print(
        table(
            [
                ["Severity only: every Critical and High is urgent", s_q["findings"], s_q["cves"], s_q["units"]],
                [f"Risk rule: due within {URGENT_DAYS} days of first seen", r_q["findings"], r_q["cves"], r_q["units"]],
            ],
            ["policy", "findings", "unique CVEs", "units"],
        )
    )
    print(f"\nIn both queues: {w['in_both']}")
    print(
        f"Pulled in by the risk rule (not Critical/High): {w['pulled_in_by_risk']}, of which KEV {w['pulled_in_kev']}; "
        f"by deadline: {w['pulled_in_reasons']}"
    )
    print(
        f"Critical/High that are NOT urgent under the risk rule: {w['left_for_later']}; they keep their deadlines: "
        f"{w['left_for_later_by_due']}"
    )
    if w["finding_reduction_pct"] is not None:
        pct = w["finding_reduction_pct"]
        size = f"{pct}% smaller" if pct >= 0 else f"{-pct}% larger"
        print(
            f"\nThe 14-day queue is {size} in findings than 'every Critical and High' "
            f"({r_q['findings']} vs {s_q['findings']}), but it is {r_q['units']} actions instead of "
            f"{s_q['units']}, and it is a different set: it adds KEV and exposed items and defers the rest."
        )
    write_json(json_out, w)
    return 0


def kev_report(session, json_out):
    items = [it for it in scan_table(session.client("dynamodb")) if it.get("status") == "OPEN" and it.get("kev")]
    kev_meta = s3_json(session, "kev/meta.json") or {}
    cves = defaultdict(list)
    for it in items:
        cves[it["cve"]].append(it)
    all_open = {it["cve"] for it in scan_table(session.client("dynamodb")) if it.get("status") == "OPEN"}
    section(f"KEV coverage (catalog {kev_meta.get('catalogVersion')}, {kev_meta.get('count')} entries)")
    print(
        f"{len(cves)} of {len(all_open)} open CVEs in the fleet are KEV-listed ({len(items)} finding x package items)"
    )
    rows = []
    for cve, its in sorted(cves.items(), key=lambda kv: (min(i.get("kev_due_date") or "9" for i in kv[1]), kv[0])):
        rows.append(
            [
                cve,
                its[0].get("kev_date_added"),
                its[0].get("kev_due_date"),
                "Known" if its[0].get("kev_ransomware") else "",
                max((i["severity"] for i in its), key=lambda sv: -SEV_RANK.get(sv, 9)),
                ",".join(sorted({i.get("package") or "" for i in its}))[:40],
                ",".join(sorted({i["resource_name"] for i in its}))[:60],
            ]
        )
    print(
        table(rows, ["CVE", "added", "CISA due", "ransomware", "severity", "packages", "resources"]) if rows else "none"
    )
    by_pkg = Counter(i.get("package") for i in items)
    by_res = Counter(i["resource_name"] for i in items)
    print("\nBy package:", dict(by_pkg.most_common()))
    print("By resource:", dict(by_res.most_common()))
    write_json(
        json_out,
        {
            "kev_cves": len(cves),
            "open_cves": len(all_open),
            "rows": rows,
            "by_package": dict(by_pkg),
            "by_resource": dict(by_res),
        },
    )
    return 0


PHASE2 = {
    "feeds": feeds_report,
    "enrich-check": enrich_check,
    "score": score_report,
    "units": units_report,
    "rank": rank_report,
    "workload": workload_report,
    "kev": kev_report,
}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan-fleet")
    p.add_argument("plan_json")
    sub.add_parser("reconcile")
    b = sub.add_parser("baseline")
    b.add_argument("--grype")
    b.add_argument("--image-tag", default="")
    b.add_argument("--json-out")
    for name in PHASE2:
        sub.add_parser(name).add_argument("--json-out")
    a = ap.parse_args(argv)
    if a.cmd == "plan-fleet":
        plan_fleet(a.plan_json)
        return 0
    import boto3

    session = boto3.Session()
    if a.cmd == "reconcile":
        return reconcile(session)
    if a.cmd in PHASE2:
        return PHASE2[a.cmd](session, a.json_out)
    return baseline(session, a.grype, a.image_tag, a.json_out)


if __name__ == "__main__":
    sys.exit(main())
