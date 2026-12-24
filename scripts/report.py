"""PatchProof Phase 1 reports, called by scripts/p1.sh.

plan-fleet <plan.json>   the instances in a saved Terraform plan
reconcile                Inspector's findings vs the findings table (must match)
baseline [--grype FILE --image-tag TAG --json-out FILE]
                         counts by severity, resource and package; top 10 CVEs;
                         Inspector vs Grype for the container image
"""

import argparse
import json
import sys
from collections import Counter, defaultdict
from decimal import Decimal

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
    a = ap.parse_args(argv)
    if a.cmd == "plan-fleet":
        plan_fleet(a.plan_json)
        return 0
    import boto3

    session = boto3.Session()
    if a.cmd == "reconcile":
        return reconcile(session)
    return baseline(session, a.grype, a.image_tag, a.json_out)


if __name__ == "__main__":
    sys.exit(main())
