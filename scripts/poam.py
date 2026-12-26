"""PatchProof Phase 4 POA&M, from the masked evidence in docs/evidence/ (offline).

Writes docs/poam.md, docs/poam.csv (FedRAMP POA&M template column names where they apply) and
docs/evidence/poam-items.json (read by scripts/oscal.py).

Items:
- every open P1 and P2 unit: its own item;
- P3 and P4 units: grouped by asset and package family (OS package, Go module, Java, Python), split where
  the reason differs, so each item has one reason;
- the 4 asset items carried from Phase 3 (README "Carried to the Phase 4 POA&M"); they roll up the unit
  items for that asset, so their counts are not added to the others.

Every item has a written reason (REASONS); an item without one stops the generation.
"""

import argparse
import csv
import io
import json
import sys
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence"
DOCS = ROOT / "docs"
REPO_URL = "https://github.com/fabronhkelly-web/patchproof-vuln-remediation"

REASONS = ("vendor dependency", "operational requirement", "risk accepted", "false positive")
OWNER = "PatchProof system owner (the lab's owner)"
COMPENSATING = (
    "no inbound security group rules on any instance; management only through AWS Systems Manager (no SSH);"
    " IMDSv2 required; encrypted EBS; and since 2026-12-25 the lab fleet is torn down (no running asset)"
)
# The owner's recorded risk acceptances (docs/evidence/p4-risk-acceptance.json), by unit; filled in main()
ACCEPTED = {}
IMAGES = {"image-rebuild": "patchproof-app", "image-rebuild-jenkins": "patchproof-jenkins"}
# Components bundled inside jenkins.war or the Jenkins image's plugin manager: only a Jenkins release fixes them
JENKINS_BUNDLED = ("org.springframework.security:", "commons-lang:", "org.json:")
# The Jenkins image rebuild plan written in Phase 3 (README "Carried to the Phase 4 POA&M")
JENKINS_PLAN = (
    "apt-get upgrade in the root layer of jenkins/Dockerfile (Debian's fixed glibc, openssl, shadow, zlib, libzstd)",
    "Upgrade pip in /opt/pp to a hash-pinned fixed version",
    "Remove /usr/local/bin/git-lfs (unused by the pipeline; carries every Go finding)",
    "CI builds, scans and pushes the image; restart pp-jenkins (it pulls the newest image); retire the old image",
)

# FedRAMP POA&M template (Rev. 5) column names, where they apply; PatchProof's own columns come after them
CSV_COLUMNS = [
    "POAM ID",
    "Controls",
    "Weakness Name",
    "Weakness Description",
    "Weakness Detector Source",
    "Weakness Source Identifier",
    "Asset Identifier",
    "Point of Contact",
    "Resources Required",
    "Overall Remediation Plan",
    "Original Detection Date",
    "Scheduled Completion Date",
    "Planned Milestones",
    "Milestone Changes",
    "Status Date",
    "Vendor Dependency",
    "Last Vendor Check-in Date",
    "Vendor Dependent Product Name",
    "Original Risk Rating",
    "Adjusted Risk Rating",
    "Risk Adjustment",
    "False Positive",
    "Operational Requirement",
    "Deviation Rationale",
    "Supporting Documents",
    "Comments",
    "CVE",
    "PatchProof Tier",
    "PatchProof Reason",
    "PatchProof Units",
    "GitHub Issue",
]


def load(rel, evid=EVID):
    return json.loads((Path(evid) / rel).read_text(encoding="utf-8"))


# --- the rules (pure, tested) -----------------------------------------------------------------------
def ecosystem(family):
    if family.startswith(("golang.org/", "github.com/", "go/")):
        return "Go module"
    if ":" in family:
        return "Java (Maven)"
    if family in ("pip", "setuptools", "wheel"):
        return "Python package"
    return "OS package"


PLURAL = {
    "OS package": "OS packages",
    "Go module": "Go modules",
    "Java (Maven)": "Java (Maven) components",
    "Python package": "Python packages",
}
SCAN_ASSETS = {}  # patch group -> image resource in the after-build-#6 scan (set by build_items)


def asset_of(unit):
    """The asset as the after-build-#6 scan names it. An image unit's details can come from a units file
    written before the image was rebuilt, so images are named by patch group from the scan, not the unit."""
    if unit["patch_group"] in SCAN_ASSETS:
        return SCAN_ASSETS[unit["patch_group"]]
    if unit["resources"]:
        return unit["resources"][0]
    return IMAGES.get(unit["patch_group"], unit["patch_group"])


def tracker(unit):
    """(vendor, tracker URL) for a unit whose fix the vendor has not shipped."""
    fam, plat = unit["family"], unit["platform"] or ""
    src = "linux-aws" if fam == "kernel" else fam
    if fam.startswith(JENKINS_BUNDLED):
        return (
            "Jenkins project (bundled in jenkins.war, jenkins/jenkins:2.580.3-lts-jdk21)",
            "https://www.jenkins.io/security/advisories/",
        )
    if ecosystem(fam) == "Python package":
        return f"PyPA ({fam})", f"https://pypi.org/project/{fam}/"
    if plat.startswith("ubuntu"):
        return "Canonical (Ubuntu Security)", f"https://ubuntu.com/security/cves?package={src}"
    if plat.startswith("debian"):
        return "Debian Security", f"https://security-tracker.debian.org/tracker/source-package/{src}"
    return None, None


def classify(unit):
    """The written reason for an open unit: (reason, vendor, tracker URL, why). Raises if there is none."""
    target = unit.get("target_version") or ""
    fam = unit["family"]
    if "esm" in target.lower():
        return (
            "risk accepted",
            None,
            None,
            f"The fix ({target}) is published only in Ubuntu Pro Expanded Security Maintenance (ESM), which is out of"
            " scope for this lab (no Ubuntu Pro subscription).",
        )
    if "(pending)" in target or target == "NotAvailable" or fam.startswith(JENKINS_BUNDLED):
        vendor, url = tracker(unit)
        if not vendor:
            raise ValueError(f"{unit['unit_id']}: vendor dependency with no known vendor tracker")
        if fam.startswith(JENKINS_BUNDLED):
            why = (
                f"{fam} ships inside jenkins.war; the fixed version ({target}) reaches the image only through a"
                " Jenkins LTS release, and upstream jenkins/jenkins:lts-jdk21 still points to the pinned 2.580.3."
            )
        elif "(pending)" in target:
            why = f"The vendor lists the fix as pending ({target}); it is in no repository yet."
        else:
            why = "The vendor has no fixed version yet (Inspector: NotAvailable)."
        return "vendor dependency", vendor, url, why
    if unit["patch_group"] == "image-rebuild-jenkins":
        return (
            "operational requirement",
            None,
            None,
            f"A fix is available ({target}). Applying it means rebuilding the Jenkins image and redeploying it on the"
            " lab fleet, which was torn down at the end of Phase 3 under the lab's teardown rule (cost control). The"
            " rebuild plan is scheduled before the due date.",
        )
    raise ValueError(f"{unit['unit_id']}: no written reason for an open unit with fix {target!r}")


def risk_rating(severities, tier):
    order = {"CRITICAL": 3, "HIGH": 3, "MEDIUM": 2, "UNTRIAGED": 2, "LOW": 1, "INFORMATIONAL": 1}
    worst = max((order.get(s, 0) for s in severities), default=0)
    if not worst:
        worst = {"P1": 3, "P2": 3, "P3": 2, "P4": 1}[tier]
    return {3: "High", 2: "Moderate", 1: "Low"}[worst]


def clamp(d, lo, hi):
    return max(lo, min(d, hi))


def milestones(reason, as_of, due, asset, unit_ids, url=None, expiry=None, decided=None):
    """Planned milestones with dates, from the as-of date and the due date (deterministic)."""
    a, d = date.fromisoformat(as_of), date.fromisoformat(due)
    check = clamp(a + timedelta(days=7), a + timedelta(days=1), d - timedelta(days=1))
    close = f"Inspector rescan shows the findings CLOSED; the GitHub issue (or tracking row) closes by itself ({', '.join(unit_ids)})"
    if reason == "vendor dependency":
        how = (
            "rebuild the image in CI on a base with the fix"
            if asset.startswith("patchproof-")
            else ("patch through the Jenkins pipeline (approval gate, canary, then prod)")
        )
        return [
            (check.isoformat(), f"Recheck the vendor tracker: {url}"),
            (
                (d - timedelta(days=1)).isoformat() if d > a + timedelta(days=1) else d.isoformat(),
                f"When the fix is published: {how}",
            ),
            (d.isoformat(), close),
        ]
    if reason == "operational requirement":
        span = max((d - a).days - 1, len(JENKINS_PLAN))
        steps = [
            ((a + timedelta(days=1 + i * span // len(JENKINS_PLAN))).isoformat(), s) for i, s in enumerate(JENKINS_PLAN)
        ]
        return [*steps, (d.isoformat(), close)]
    if reason == "risk accepted":
        return [
            (
                (
                    decided,
                    f"Risk accepted by {OWNER} on {decided} (p4-risk-acceptance.json), with compensating controls",
                )
                if decided
                else (as_of, f"Risk acceptance requested from {OWNER}, with compensating controls")
            ),
            (
                expiry,
                "Acceptance expires: re-review (take ESM, or the fix in the standard archive, or renew the acceptance)",
            ),
        ]
    raise ValueError(reason)


def top_cves(units, n=5):
    seen = {}
    for u in units:
        for c in u.get("top_cves") or []:
            if c["cve"] not in seen or (c.get("score") or 0) > (seen[c["cve"]].get("score") or 0):
                seen[c["cve"]] = c
    return sorted(seen.values(), key=lambda c: (-(c.get("score") or 0), c["cve"]))[:n]


def unit_item(units, poam_id, as_of, kind):
    """One POA&M item for one unit (kind 'unit') or a group of units (kind 'group')."""
    reasons = {classify(u)[0] for u in units}
    if len(reasons) != 1:
        raise ValueError(f"{poam_id}: one item, one reason (got {reasons})")
    first = units[0]
    reason, vendor, url, why = classify(first)
    asset = asset_of(first)
    due = min(u["due_date"] for u in units)
    tiers = sorted({u["tier"] for u in units})
    cves = top_cves(units)
    sev = [c["severity"] for u in units for c in u.get("top_cves") or []]
    rating = risk_rating(sev, tiers[0])
    detected = min((u.get("detected_at") or u.get("first_recorded_at")) for u in units)
    rec = [ACCEPTED[u["unit_id"]] for u in units if u["unit_id"] in ACCEPTED] if reason == "risk accepted" else []
    if rec and len(rec) != len(units):
        raise ValueError(f"{poam_id}: only some units have a recorded acceptance")
    decided = rec[0]["decided_on"] if rec else None
    expiry = (rec[0]["expires"] if rec else due) if reason == "risk accepted" else None
    families = sorted({u["family"] for u in units})
    findings = sum(u["findings"] or 0 for u in units)
    issues = sorted({u["issue"] for u in units if u.get("issue")})
    fixes = "; ".join(f"{u['family']} → {u['target_version']}" for u in units)
    if kind == "unit":
        name = first["action"]
    else:
        name = f"{PLURAL[ecosystem(first['family'])]} on {asset}: {', '.join(families)}"
    item = {
        "poam_id": poam_id,
        "kind": kind,
        "status": "open",
        "name": name,
        "description": (
            f"{findings} open finding(s) in {len(units)} remediation unit(s) on {asset}"
            f" (patch group {first['patch_group']}, {first['platform']}). Fix: {fixes}."
            + (f" Top CVEs: {', '.join(c['cve'] for c in cves)}." if cves else "")
        ),
        "controls": ["RA-5", "SI-2"],
        "source": "Amazon Inspector (ECR enhanced scanning); Grype in CI for the app image"
        if asset.startswith("patchproof-")
        else "Amazon Inspector (EC2, agent-based)",
        "source_ids": [c["cve"] for c in cves] or [u["unit_id"] for u in units],
        "asset": asset,
        "patch_group": first["patch_group"],
        "units": [u["unit_id"] for u in units],
        "findings": findings,
        "tier": tiers[0],
        "kev": any(u["kev"] for u in units),
        "detected": detected,
        "detected_basis": first.get("detected_basis"),
        "due": due,
        "due_basis": first.get("due_basis"),
        "reason": reason,
        "reason_text": why,
        "vendor_dependency": reason == "vendor dependency",
        "vendor": vendor,
        "vendor_tracker": url,
        "vendor_checked": as_of if reason == "vendor dependency" else None,
        "vendor_checked_basis": "Inspector's fix status at the after-build-#6 scan"
        if reason == "vendor dependency"
        else None,
        "risk_original": rating,
        "risk_adjusted": rating,
        "risk_adjustment": ("No", f"Rated by scoring rule 2026-12-24.1 (tier {tiers[0]}); not adjusted."),
        "false_positive": (
            "No",
            "Inspector reported the vulnerable package version on the asset; there is no proof of a false positive.",
        ),
        "operational_requirement": ("Yes", why)
        if reason == "operational requirement"
        else ("No", "No operational need keeps this open."),
        "risk_accepted": reason == "risk accepted",
        "acceptance": {
            "owner": OWNER,
            "decided": decided,
            "statement": rec[0]["statement"] if rec else None,
            "expires": expiry,
            "compensating_controls": COMPENSATING,
        }
        if expiry
        else None,
        "deviation_rationale": deviation(reason, due, decided),
        "milestones": milestones(reason, as_of, due, asset, [u["unit_id"] for u in units], url, expiry, decided),
        "issues": issues,
        "evidence": ["p4-units-after.json", "p3-after-run-followup.json", "p4-github-issues.json"]
        + (["p3-image.log"] if first["patch_group"] == "image-rebuild" else [])
        + (["p4-risk-acceptance.json"] if rec else []),
        "comments": (
            f"Original detection date is the first PatchProof record of this unit ({first.get('detected_basis')});"
            " the scanner's own first-observed time was not saved."
            if (first.get("detected_basis") or "").startswith("not saved")
            else ""
        ),
    }
    return item


def deviation(reason, due, decided=None):
    if reason == "vendor dependency":
        return (
            f"None requested while within the due date ({due}). If the vendor has not shipped a fix by then, a vendor"
            " dependency deviation request is filed and the item stays open as overdue."
        )
    if reason == "risk accepted":
        if decided:
            return (
                f"Risk acceptance approved by the system owner on {decided} for the out-of-scope ESM fix, with an"
                " expiry and compensating controls (p4-risk-acceptance.json)."
            )
        return "Risk acceptance (deviation request) for the out-of-scope ESM fix, with an owner, an expiry and compensating controls."
    return f"None requested: remediation is scheduled before the due date ({due})."


def group_key(u):
    return (asset_of(u), ecosystem(u["family"]), classify(u)[0])


def build_items(after, as_of_scan):
    units = after["units"]
    SCAN_ASSETS.clear()
    SCAN_ASSETS.update(
        {r["patch_group"]: name for name, r in as_of_scan["resources"].items() if r["type"] == "ECR_IMAGE"}
    )
    as_of = after["as_of"][:10]
    for u in units:
        classify(u)  # every open unit must have a reason before anything is written
    singles = [u for u in units if u["tier"] in ("P1", "P2")]
    rest = [u for u in units if u["tier"] in ("P3", "P4")]
    items = [unit_item([u], f"PP-U-{i:02d}", as_of, "unit") for i, u in enumerate(singles, 1)]
    groups = {}
    for u in rest:
        groups.setdefault(group_key(u), []).append(u)
    order = sorted(groups, key=lambda k: (min(u["due_date"] for u in groups[k]), k))
    items += [unit_item(groups[k], f"PP-G-{i:02d}", as_of, "group") for i, k in enumerate(order, 1)]
    items = asset_items(items, as_of_scan, as_of) + items
    for it in items:
        if it["reason"] not in REASONS or not it.get("reason_text"):
            raise ValueError(f"{it['poam_id']}: no written reason")
    return items


ASSETS = (
    ("patchproof-jenkins", "Jenkins image patchproof-jenkins (pp-tools-jenkins' container)", "operational requirement"),
    ("pp-canary-ubuntu24", "pp-canary-ubuntu24 (canary, Ubuntu 24.04)", "vendor dependency"),
    ("pp-prod-ubuntu22", "pp-prod-ubuntu22 (prod, Ubuntu 22.04)", "vendor dependency"),
    ("patchproof-app", "App image patchproof-app (rebuilt on python:3.13.18-slim-trixie)", "vendor dependency"),
)


def asset_items(unit_items, scan, as_of):
    """The 4 assets carried from Phase 3, each rolling up its unit items (counts from the after-build-#6 scan)."""
    out = []
    for i, (prefix, title, reason) in enumerate(ASSETS, 1):
        res = next(k for k in scan["resources"] if k.startswith(prefix))
        r = scan["resources"][res]
        kids = [it for it in unit_items if it["asset"].startswith(prefix)]
        due = min(k["due"] for k in kids)
        sev = ", ".join(f"{k.lower()} {v}" for k, v in sorted(r["severity"].items(), key=lambda kv: -kv[1]))
        by_reason = {}
        for k in kids:
            by_reason.setdefault(k["reason"], []).append(k["poam_id"])
        mix = "; ".join(f"{rs}: {', '.join(ids)}" for rs, ids in sorted(by_reason.items()))
        if reason == "operational requirement":
            why = (
                "Upstream jenkins/jenkins:lts-jdk21 still points to the pinned digest (2.580.3), so there is no newer base."
                " The image must be rebuilt in place (the rebuild plan below), which needs the lab fleet, torn down at"
                " the end of Phase 3. Components bundled in jenkins.war wait for a Jenkins LTS; some Debian packages"
                " have no fix yet."
            )
            ms = milestones(reason, as_of, due, res, [k["poam_id"] for k in kids])
        else:
            why = "The remaining fixes are pending or NotAvailable at the vendor (see the unit items)."
            if any(k["reason"] == "risk accepted" for k in kids):
                why += " One fix is only in Ubuntu Pro ESM: risk accepted."
            vendor_kids = [k for k in kids if k["reason"] == "vendor dependency"]
            ms = [
                (m[0], m[1])
                for m in milestones(
                    "vendor dependency",
                    as_of,
                    due,
                    res,
                    [k["poam_id"] for k in kids],
                    vendor_kids[0]["vendor_tracker"] if vendor_kids else None,
                )
            ]
        out.append(
            {
                "poam_id": f"PP-A-{i:02d}",
                "kind": "asset",
                "status": "open",
                "name": f"Open findings on {title}",
                "description": (
                    f"{r['open']} open findings on {res} after build #6 ({sev}; KEV {r['kev_findings']}),"
                    f" PatchProof tiers {', '.join(f'{t} {n}' for t, n in sorted(r['tiers'].items()))}."
                    f" Rolls up {len(kids)} items: {mix}."
                ),
                "controls": ["RA-5", "SI-2", "CA-5"],
                "source": "PatchProof review of the after-build-#6 scan (Amazon Inspector)",
                "source_ids": [k["poam_id"] for k in kids],
                "asset": res,
                "patch_group": r["patch_group"],
                "units": sorted(u for k in kids for u in k["units"]),
                "findings": r["open"],
                "tier": min(k["tier"] for k in kids),
                "kev": r["kev_findings"] > 0,
                "detected": min(k["detected"] for k in kids),
                "detected_basis": "earliest detection among its unit items",
                "due": due,
                "due_basis": "earliest due date among its unit items",
                "reason": reason,
                "reason_text": why,
                "vendor_dependency": reason == "vendor dependency",
                "vendor": "see the unit items" if reason == "vendor dependency" else None,
                "vendor_tracker": None,
                "vendor_checked": as_of if reason == "vendor dependency" else None,
                "vendor_checked_basis": "Inspector's fix status at the after-build-#6 scan"
                if reason == "vendor dependency"
                else None,
                "risk_original": max((k["risk_original"] for k in kids), key=["Low", "Moderate", "High"].index),
                "risk_adjusted": max((k["risk_adjusted"] for k in kids), key=["Low", "Moderate", "High"].index),
                "risk_adjustment": ("No", "Each unit item keeps its scoring-rule rating; not adjusted."),
                "false_positive": ("No", "No finding on this asset has been shown to be a false positive."),
                "operational_requirement": ("Yes", why)
                if reason == "operational requirement"
                else ("No", "No operational need keeps this open."),
                "risk_accepted": False,
                "acceptance": None,
                "deviation_rationale": deviation(reason, due),
                "milestones": ms,
                "issues": sorted({n for k in kids for n in k["issues"]}),
                "evidence": ["p3-after-run-followup.json", "p4-units-after.json"]
                + (["p3-patch-jenkins.log"] if prefix == "patchproof-jenkins" else [])
                + (["p3-image.log"] if prefix == "patchproof-app" else []),
                "comments": "Roll-up of the unit items for this asset; its finding count is not added to theirs.",
                "children": [k["poam_id"] for k in kids],
            }
        )
    return out


def closed_summary(compare, issues):
    closed_units = [u for u in compare["units"] if u["state"] == "closed"]
    by_tier = {}
    for u in closed_units:
        by_tier[u["tier"]] = by_tier.get(u["tier"], 0) + 1
    closed_issues = [i for i in issues if i["state"] == "closed"]
    reasons = {}
    for i in closed_issues:
        reasons[i["state_reason"] or "none"] = reasons.get(i["state_reason"] or "none", 0) + 1
    return {
        "units": len(closed_units),
        "units_by_tier": dict(sorted(by_tier.items())),
        "issues": len(closed_issues),
        "issues_by_reason": dict(sorted(reasons.items())),
        "issue_numbers": [i["number"] for i in closed_issues],
        "open_issues": sorted(i["number"] for i in issues if i["state"] == "open"),
    }


# --- output -------------------------------------------------------------------------------------------
def yn(pair):
    return f"{pair[0]}: {pair[1]}"


def csv_row(it):
    issue_links = ", ".join(f"{REPO_URL}/issues/{n}" for n in it["issues"])
    return {
        "POAM ID": it["poam_id"],
        "Controls": ", ".join(it["controls"]),
        "Weakness Name": it["name"],
        "Weakness Description": it["description"],
        "Weakness Detector Source": it["source"],
        "Weakness Source Identifier": ", ".join(it["source_ids"]),
        "Asset Identifier": it["asset"],
        "Point of Contact": OWNER,
        "Resources Required": "None beyond the lab (Jenkins pipeline, CI)",
        "Overall Remediation Plan": it["reason_text"],
        "Original Detection Date": it["detected"][:10],
        "Scheduled Completion Date": it["due"],
        "Planned Milestones": "\n".join(f"{d}: {t}" for d, t in it["milestones"]),  # one per line, as in the template
        "Milestone Changes": "",
        "Status Date": STATUS_DATE[0],
        "Vendor Dependency": "Yes" if it["vendor_dependency"] else "No",
        "Last Vendor Check-in Date": it["vendor_checked"] or "",
        "Vendor Dependent Product Name": it["vendor"] or "",
        "Original Risk Rating": it["risk_original"],
        "Adjusted Risk Rating": it["risk_adjusted"],
        "Risk Adjustment": yn(it["risk_adjustment"]),
        "False Positive": yn(it["false_positive"]),
        "Operational Requirement": yn(it["operational_requirement"]),
        "Deviation Rationale": it["deviation_rationale"],
        "Supporting Documents": ", ".join(f"docs/evidence/{e}" for e in it["evidence"]),
        "Comments": it["comments"],
        "CVE": ", ".join(c for c in it["source_ids"] if c.startswith("CVE-")),
        "PatchProof Tier": it["tier"],
        "PatchProof Reason": it["reason"],
        "PatchProof Units": ", ".join(it["units"]),
        "GitHub Issue": issue_links,
    }


STATUS_DATE = ["2026-12-25"]  # set from the as-of scan in main()


def to_csv(items):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    w.writeheader()
    for it in items:
        w.writerow(csv_row(it))
    return buf.getvalue()


def to_markdown(items, closed, as_of_at, after):
    counts = {}
    for it in items:
        counts.setdefault(it["kind"], {}).setdefault(it["reason"], 0)
        counts[it["kind"]][it["reason"]] += 1
    lines = [
        "# PatchProof POA&M (Plan of Action and Milestones)",
        "",
        "Generated by `scripts/poam.py` (`bash scripts/p4.sh poam`) from the masked evidence in"
        " [`docs/evidence/`](evidence/README.md). Do not edit by hand. Also as [`poam.csv`](poam.csv) (FedRAMP POA&M"
        " template column names where they apply) and as OSCAL: [`oscal/poam.json`](../oscal/poam.json).",
        "",
        f"> **As of the after-build-#6 scan, {as_of_at}.** The lab fleet was torn down after that scan (Phase 3"
        " teardown, 2026-12-25). Nothing below is being worked on a live system: the items record what was open when"
        " the evidence was taken, why, and the plan that would close each one.",
        "",
        f"- **{len(items)} items:** {sum(1 for i in items if i['kind'] == 'asset')} asset items (the 4 carried from"
        f" Phase 3, each rolling up its unit items), {sum(1 for i in items if i['kind'] == 'unit')} unit items (every"
        f" open P1 and P2 unit) and {sum(1 for i in items if i['kind'] == 'group')} group items (the"
        f" {sum(len(i['units']) for i in items if i['kind'] == 'group')} open P3 and P4 units, grouped by asset and"
        " package family, split where the reason differs).",
        f"- **{len(after['units'])} open units, {sum(u['findings'] or 0 for u in after['units'])} findings in them**"
        " ([`p4-units-after.json`](evidence/p4-units-after.json)): 46 read from GitHub Issues, 1 P4 unit from"
        " [`p3-compare-run-followup.json`](evidence/p3-compare-run-followup.json).",
        f"- **Every one of the {len(closed['open_issues'])} open GitHub issues** ("
        + ", ".join(f"#{n}" for n in closed["open_issues"])
        + ") is linked from its item.",
        "- **A written reason for every item:** vendor dependency (naming the vendor's tracker), operational"
        " requirement, or risk accepted (with an owner, an expiry and compensating controls). No item is claimed"
        " as a false positive.",
        "",
        "| Reason | Asset items | Unit items | Group items |",
        "|---|---|---|---|",
    ]
    for r in REASONS:
        lines.append(
            f"| {r} | {counts.get('asset', {}).get(r, 0)} | {counts.get('unit', {}).get(r, 0)} | {counts.get('group', {}).get(r, 0)} |"
        )
    lines += [
        "",
        "## Open items",
        "",
        "| POA&M ID | Item | Asset | Tier | Units | Findings | Detected | Due | Reason | Issue |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for it in items:
        iss = ", ".join(f"[#{n}]({REPO_URL}/issues/{n})" for n in it["issues"]) or "– (P4: not ticketed)"
        lines.append(
            f"| [{it['poam_id']}](#{it['poam_id'].lower()}) | {it['name']} | {it['asset']} | {it['tier']} |"
            f" {len(it['units'])} | {it['findings']} | {it['detected'][:10]} | {it['due']} | {it['reason']} | {iss} |"
        )
    lines += ["", "## Item details", ""]
    for it in items:
        lines += [
            f"### {it['poam_id']}",
            "",
            f"**{it['name']}**",
            "",
            f"- **Weakness:** {it['description']}",
            f"- **Source:** {it['source']}. **Controls:** {', '.join(it['controls'])}.",
            (
                f"- **Detected:** detection time not saved; first PatchProof record {it['detected']}"
                f" ({it['detected_basis'].removeprefix('not saved: ')})."
                if (it.get("detected_basis") or "").startswith("not saved")
                else f"- **Detected:** {it['detected']}"
                + (f" ({it['detected_basis']})" if it.get("detected_basis") else "")
                + "."
            ),
            f"- **Scheduled completion (SLA due date):** {it['due']}"
            + (f" ({it['due_basis']})" if it.get("due_basis") else "")
            + ".",
            f"- **Reason: {it['reason']}.** {it['reason_text']}",
        ]
        if it["vendor_dependency"] and it["vendor_tracker"]:
            lines.append(
                f"- **Vendor:** {it['vendor']}, tracker <{it['vendor_tracker']}>; checked {it['vendor_checked']} ({it['vendor_checked_basis']})."
            )
        if it["acceptance"]:
            a = it["acceptance"]
            lines.append(
                f"- **Risk acceptance:** {'accepted on ' + a['decided'] + ' by' if a['decided'] else 'requested from'} {a['owner']}"
                + (
                    f' ("{a["statement"]}", [`p4-risk-acceptance.json`](evidence/p4-risk-acceptance.json))'
                    if a["decided"]
                    else ""
                )
                + f"; expires {a['expires']}; compensating controls: {a['compensating_controls']}."
            )
        lines += [
            f"- **Risk:** original {it['risk_original']}, adjusted {it['risk_adjusted']}. Risk adjustment {yn(it['risk_adjustment'])}"
            f" False positive {yn(it['false_positive'])} Operational requirement {yn(it['operational_requirement'])}",
            f"- **Deviation rationale:** {it['deviation_rationale']}",
            "- **Milestones:**",
            *[f"  - {d}: {t}" for d, t in it["milestones"]],
            f"- **Units:** {', '.join(f'`{u}`' for u in it['units'])}."
            + (
                f" **Issues:** {', '.join(f'[#{n}]({REPO_URL}/issues/{n})' for n in it['issues'])}."
                if it["issues"]
                else ""
            ),
            f"- **Supporting documents:** {', '.join(f'[`{e}`](evidence/{e})' for e in it['evidence'])}.",
            "",
        ]
    lines += [
        "## Closed items",
        "",
        f"- **{closed['units']} remediation units closed** in Phase 3 ("
        + ", ".join(f"{t} {n}" for t, n in closed["units_by_tier"].items())
        + "). Each one's detection and close time is in [`p3-compare-run-followup.json`](evidence/p3-compare-run-followup.json)"
        " (state `closed`, `closed_at` = when Inspector closed the unit's last finding). Not listed here one by one.",
        f"- **{closed['issues']} GitHub issues closed** ("
        + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in closed["issues_by_reason"].items())
        + "): see [`p4-github-issues.json`](evidence/p4-github-issues.json) (state, state reason, closed time) and the"
        " sync logs [`p3-tickets-pass1.txt`](evidence/p3-tickets-pass1.txt) and"
        " [`p3-tickets-rerun.txt`](evidence/p3-tickets-rerun.txt). An issue closes as completed only when its unit"
        " has no open findings left.",
        "- **What closed them:** builds #5 and #6 ([`build-5/rescan.json`](evidence/p3-artifacts/runs/build-5/rescan.json),"
        " [`build-6/rescan.json`](evidence/p3-artifacts/runs/build-6/rescan.json)), approved at the gate with the plan's"
        " SHA-256 ([`build-5/approval.json`](evidence/p3-artifacts/runs/build-5/approval.json),"
        " [`build-6/approval.json`](evidence/p3-artifacts/runs/build-6/approval.json)), and the app image rebuild"
        " ([`p3-image.log`](evidence/p3-image.log)). SLA results: [sla-report.md](sla-report.md).",
        "",
    ]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--evid", default=str(EVID))
    ap.add_argument("--docs", default=str(DOCS))
    a = ap.parse_args(argv)
    evid, docs = Path(a.evid), Path(a.docs)
    after = load("p4-units-after.json", evid)
    scan = load("p3-after-run-followup.json", evid)
    STATUS_DATE[0] = scan["at"][:10]
    ACCEPTED.clear()
    if (evid / "p4-risk-acceptance.json").is_file():
        acc = load("p4-risk-acceptance.json", evid)
        ACCEPTED.update(dict.fromkeys(acc["units"], acc))
    items = build_items(after, scan)
    closed = closed_summary(load("p3-compare-run-followup.json", evid), load("p4-github-issues.json", evid)["issues"])
    linked = {n for it in items for n in it["issues"]}
    missing = [n for n in closed["open_issues"] if n not in linked]
    if missing:
        raise SystemExit(f"open GitHub issues with no POA&M item: {missing}")
    doc = {"as_of": scan["at"], "status_date": STATUS_DATE[0], "items": items, "closed": closed}
    (evid / "poam-items.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    (docs / "poam.csv").write_text(to_csv(items), encoding="utf-8", newline="")
    (docs / "poam.md").write_text(to_markdown(items, closed, scan["at"], after), encoding="utf-8")
    print(f"as of {scan['at']}: {len(items)} items")
    tab = {}
    for it in items:
        tab.setdefault(it["reason"], {}).setdefault(it["kind"], 0)
        tab[it["reason"]][it["kind"]] += 1
    print(f"{'reason':26} {'asset':>6} {'unit':>5} {'group':>6} {'total':>6}")
    for r in REASONS:
        t = tab.get(r, {})
        print(f"{r:26} {t.get('asset', 0):>6} {t.get('unit', 0):>5} {t.get('group', 0):>6} {sum(t.values()):>6}")
    print(f"open GitHub issues linked: {len(closed['open_issues'])} of {len(closed['open_issues'])}")
    print(f"closed: {closed['units']} units, {closed['issues']} issues {closed['issues_by_reason']}")
    print(f"wrote {docs / 'poam.md'}, {docs / 'poam.csv'}, {evid / 'poam-items.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
