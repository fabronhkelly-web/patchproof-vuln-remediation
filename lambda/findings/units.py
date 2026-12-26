"""Remediation units (Phase 2): group open findings into the action that fixes them.

A unit is (patch group or image) x platform x package family x fixable, so one kernel
update on one patch group is one unit even when it closes thousands of findings. Binary
packages built from one source package (brotli + libbrotli1, libgcc + libstdc++ + libgomp)
are updated together, so they are one unit too: within a patch group and platform, units
with the same target version and exactly the same CVEs are merged.
Pure functions: the findings Lambda writes the result to S3 (units/latest.json), the
tickets workflow turns units into GitHub Issues, and report.py prints them.
"""

import hashlib
import re

from scoring import tier_rank

# Packages that one kernel update (and reboot) replaces together
KERNEL_PREFIXES = ("linux-", "kernel", "python3-perf", "bpftool", "perf")
TOP_CVES = 20
MAX_TARGETS = 10


def family(package):
    p = (package or "").lower()
    if not p:
        return "(no package)"
    return "kernel" if p.startswith(KERNEL_PREFIXES) else p


def fixable(item):
    return bool(item.get("fixed_version")) or item.get("fix_available") in ("YES", "PARTIAL")


def unit_key(item):
    # Phase 5: Trivy names Debian BINARY packages (libc6, libc-bin) and Inspector the SOURCE package
    # (glibc); the collector adds Trivy's source name, so both sources land in one unit. Inspector items
    # have no source_package, so every earlier unit keeps its ID.
    return (
        item.get("patch_group") or "unknown",
        (item.get("platform") or "unknown").lower(),
        family(item.get("source_package") or item.get("package")),
        "fix" if fixable(item) else "nofix",
    )


def unit_id(key):
    return "U-" + hashlib.sha256("|".join(key).encode()).hexdigest()[:10]


def version_key(version):
    """Natural sort for package versions: 6.1.10 > 6.1.9; good enough to pick a target."""
    return [
        (0, int(t), "") if t.isdigit() else (1, 0, t)
        for t in re.split(r"[^0-9A-Za-z]+|(?<=\d)(?=\D)|(?<=\D)(?=\d)", str(version))
        if t
    ]


def _num(x):
    return None if x is None else float(x)


class UnitBuilder:
    """Feed scored items one at a time (add), then result(). Only OPEN items count."""

    def __init__(self):
        self.units = {}

    def add(self, item):
        if item.get("status") != "OPEN" or not item.get("risk_tier"):
            return
        key = unit_key(item)
        u = self.units.get(key)
        if u is None:
            u = self.units[key] = {
                "key": key,
                "findings": set(),
                "cves": {},
                "resources": set(),
                "packages": {},
                "worst": None,
                "earliest": None,
            }
        u["findings"].add(item.get("finding_arn") or item.get("finding_id"))
        u["resources"].add(item.get("resource_name") or item.get("resource_id"))
        pkg = item.get("package") or "(none)"
        p = u["packages"].setdefault(pkg, {"findings": 0, "target": None})
        p["findings"] += 1
        fv = item.get("fixed_version")
        if fv and (p["target"] is None or version_key(fv) > version_key(p["target"])):
            p["target"] = fv

        rank = (tier_rank(item["risk_tier"]), -int(item.get("risk_score") or 0), item.get("due_date") or "9999")
        if u["worst"] is None or rank < u["worst"][0]:
            u["worst"] = (rank, item)
        if u["earliest"] is None or (item.get("due_date") or "9999") < u["earliest"]["due_date"]:
            u["earliest"] = {"due_date": item.get("due_date"), "due_basis": item.get("due_basis")}

        cve = item.get("cve")
        c = u["cves"].get(cve)
        if c is None or int(item.get("risk_score") or 0) > c["score"]:
            u["cves"][cve] = {
                "cve": cve,
                "score": int(item.get("risk_score") or 0),
                "tier": item["risk_tier"],
                "severity": item.get("severity"),
                "cvss": _num(item.get("cvss")),
                "epss": _num(item.get("epss") if item.get("epss") is not None else item.get("epss_first")),
                "epss_percentile": _num(item.get("epss_percentile")),
                "kev": bool(item.get("kev")),
                "kev_due_date": item.get("kev_due_date"),
                "kev_ransomware": bool(item.get("kev_ransomware")),
            }

    def result(self):
        groups = {}
        for u in self.units.values():
            patch_group, platform, fam, fix = u["key"]
            if fam in ("kernel", "(no package)"):
                mk = u["key"]
            else:  # same source package: same target version(s) and exactly the same CVEs
                targets = frozenset(p["target"] for p in u["packages"].values())
                mk = (patch_group, platform, fix, targets, frozenset(u["cves"]))
            groups.setdefault(mk, []).append(u)
        out = [finish(merge(g)) for g in groups.values()]
        return sorted(out, key=lambda u: (tier_rank(u["tier"]), u["due_date"] or "9999", -u["score"], u["unit_id"]))


def merge(group):
    """One unit from the units of packages built from the same source.

    It is named (and keyed, for a stable ID) after its member with the most findings,
    then the shortest name: libgcc + libgomp + libstdc++ -> libgcc.
    """
    if len(group) == 1:
        return group[0]
    main = min(group, key=lambda u: (-len(u["findings"]), len(u["key"][2]), u["key"][2]))
    out = {
        "key": main["key"],
        "findings": set().union(*(u["findings"] for u in group)),
        "resources": set().union(*(u["resources"] for u in group)),
        "packages": {k: v for u in group for k, v in u["packages"].items()},
        "cves": {},
        "worst": min((u["worst"] for u in group), key=lambda w: w[0]),
        "earliest": min((u["earliest"] for u in group), key=lambda e: e["due_date"] or "9999"),
    }
    for u in group:
        for cve, c in u["cves"].items():
            if cve not in out["cves"] or c["score"] > out["cves"][cve]["score"]:
                out["cves"][cve] = c
    return out


def finish(u):
    patch_group, platform, fam, fix = u["key"]
    worst = u["worst"][1]
    cves = sorted(u["cves"].values(), key=lambda c: (-c["score"], c["cve"]))
    kev = [c for c in cves if c["kev"]]
    pkgs = sorted(u["packages"].items(), key=lambda kv: (-kv[1]["findings"], kv[0]))
    main_pkg, main = pkgs[0]
    target = main["target"]
    if fam != "kernel" and len(pkgs) > 1:
        fam_text = f"{fam} and {len(pkgs) - 1} related package{'s' if len(pkgs) > 2 else ''}"
    else:
        fam_text = fam
    if fix == "nofix":
        action = (
            f"No vendor fix yet for {fam_text} on {patch_group} ({platform}): mitigate, or accept with a POA&M entry"
        )
    elif patch_group.startswith("image-rebuild"):  # the app image, and from Phase 3 the Jenkins image
        action = f"Rebuild the image on a base with {main_pkg} {target or '(latest)'}"
    elif patch_group == "k8s-rebuild":  # Phase 5: our image on EKS
        action = (
            f"Rebuild the image on a patched base with {fam_text} {target or '(latest)'}, sign it, and roll it out "
            "through Argo CD (the k8s-image workflow's digest pull request)"
        )
    elif patch_group == "k8s-platform":  # Phase 5: vendor images in the cluster (Argo CD, Kyverno, add-ons ...)
        action = (
            f"Move the pinned chart, add-on or image to a release with {fam_text} {target or '(latest)'} "
            f"({', '.join(sorted(u['resources'])[:3])}{' ...' if len(u['resources']) > 3 else ''})"
        )
    elif patch_group == "k8s-nodes":  # Phase 5: the EKS managed node group
        action = f"Roll the node group to an EKS AMI release with {fam_text} {target or '(latest)'}"
    else:
        action = f"Update {fam_text} to {target or 'the latest version'} on patch group {patch_group} ({platform})"
    return {
        "unit_id": unit_id(u["key"]),
        "patch_group": patch_group,
        "platform": platform,
        "family": fam,
        "fixable": fix == "fix",
        "action": action,
        "target_version": target,
        "targets": {k: v["target"] for k, v in pkgs[:MAX_TARGETS]},
        "packages": len(pkgs),
        "package_names": [k for k, _ in pkgs[:MAX_TARGETS]],
        "tier": worst["risk_tier"],
        "score": int(worst.get("risk_score") or 0),
        "reason": worst.get("risk_reason"),
        "due_date": u["earliest"]["due_date"],
        "due_basis": u["earliest"]["due_basis"],
        "findings": len(u["findings"]),
        "cve_count": len(cves),
        "kev_cves": [{k: c[k] for k in ("cve", "kev_due_date", "kev_ransomware", "severity")} for c in kev],
        "resources": sorted(r for r in u["resources"] if r),
        "top_cves": cves[:TOP_CVES],
    }


def build_units(items):
    b = UnitBuilder()
    for it in items:
        b.add(it)
    return b.result()


TOP_P2 = 20
MAX_UNIT_ISSUES = 60


def select_for_tickets(units, top_p2=TOP_P2, cap=MAX_UNIT_ISSUES):
    """Units with their own GitHub Issue: every P1 and the top P2 by score, at most `cap`, most urgent
    first. The same rule as scripts/tickets.py select() (a test checks they agree)."""
    p1 = [u for u in units if u["tier"] == "P1"]
    p2 = sorted((u for u in units if u["tier"] == "P2"), key=lambda u: (-u["score"], u["due_date"] or "", u["unit_id"]))
    urgent = sorted(
        p1 + p2[:top_p2], key=lambda u: (tier_rank(u["tier"]), u["due_date"] or "9999", -u["score"], u["unit_id"])
    )
    return urgent[:cap]


def tier_summary(units):
    out = {}
    for u in units:
        t = out.setdefault(u["tier"], {"units": 0, "findings": 0})
        t["units"] += 1
        t["findings"] += u["findings"]
    return out
