"""PatchProof Phase 3 reports, called by scripts/p3.sh (the owner's credentials, read-only).

status   --json-out F [--units-out U]   open findings per resource: by tier and severity, KEV
                                        findings and CVEs; the units by tier (saves the units file)
compare  --before F --after F --units-before U [--approval-at T] --json-out F
                                        before/after per resource and tier, KEV, units closed, MTTR
run      --run build-N --json-out F     one pipeline run from its evidence in the artifacts bucket:
                                        approval, per-instance steps and timings, halt, rollback
"""

import argparse
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report as r2  # noqa: E402  (Phase 1-2 helpers: scan_table, open_findings, table, section, ...)
import units as units_mod  # noqa: E402  (on the path through report.py)

TIERS = ("P1", "P2", "P3", "P4")


def ts(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


def hours(a, b):
    return round((b - a).total_seconds() / 3600, 2) if a and b else None


# --- pure parts (tested) ----------------------------------------------------------------------
def resource_status(items):
    """Open findings per resource (one row per finding: its highest-scoring package)."""
    out = {}
    for it in r2.open_findings(items):
        name = it.get("resource_name") or it.get("resource_id")
        r = out.setdefault(
            name,
            {
                "type": it.get("resource_type"),
                "patch_group": it.get("patch_group"),
                "open": 0,
                "tiers": Counter(),
                "severity": Counter(),
                "kev_findings": 0,
                "kev_cves": set(),
            },
        )
        r["open"] += 1
        r["tiers"][it.get("risk_tier") or "unscored"] += 1
        r["severity"][it.get("severity")] += 1
        if it.get("kev"):
            r["kev_findings"] += 1
            r["kev_cves"].add(it.get("cve"))
    return {
        n: {**r, "tiers": dict(r["tiers"]), "severity": dict(r["severity"]), "kev_cves": sorted(r["kev_cves"])}
        for n, r in sorted(out.items())
    }


def as_of_items(items, at):
    """The table as it stood at `at` (Phase 5's before-the-fix view, rebuilt afterwards): an item counts as
    open if it was first seen by then and was not closed by then (closed_at for Trivy items, Inspector's
    updatedAt for Inspector items). Pure."""
    t = ts(at)
    out = []
    for it in items:
        seen = ts(it.get("first_seen"))
        if not seen or seen > t:
            continue
        closed = ts(it.get("closed_at") or it.get("inspector_updated_at")) if it.get("status") == "CLOSED" else None
        out.append({**it, "status": "OPEN" if it.get("status") == "OPEN" or (closed and closed > t) else "CLOSED"})
    return out


def unit_items(unit, items):
    """The table items (open or closed) that belong to a unit from an earlier units file."""
    names = set(unit.get("package_names") or [])
    out = []
    for it in items:
        if it.get("patch_group") != unit["patch_group"] or (it.get("platform") or "").lower() != unit["platform"]:
            continue
        if units_mod.fixable(it) != unit["fixable"]:
            continue
        fam = units_mod.family(it.get("package"))
        if (unit["family"] == "kernel" and fam == "kernel") or (
            unit["family"] != "kernel" and it.get("package") in names
        ):
            out.append(it)
    return out


def unit_closures(before_units, after_ids, items, approval_at=None):
    """For every unit in the earlier file: closed or still open; for closed ones, the time to remediate.

    detected = the earliest first_seen of its findings; closed = when Inspector closed the last one
    (its updatedAt), or for a Trivy item (Phase 5) the snapshot that no longer listed it (closed_at).
    MTTR = closed - detected; also closed - approval, the pipeline's own share.
    """
    rows = []
    appr = ts(approval_at)
    for u in before_units:
        its = unit_items(u, items)
        closed = [i for i in its if i.get("status") == "CLOSED"]
        still = u["unit_id"] in after_ids or any(i.get("status") == "OPEN" for i in its)
        detected = min((ts(i.get("first_seen")) for i in its if i.get("first_seen")), default=None)
        # Phase 5: a Trivy item has its own closed_at (the snapshot that no longer listed it)
        closed_at = (
            None
            if still
            else max((ts(i.get("closed_at") or i.get("inspector_updated_at")) for i in closed), default=None)
        )
        rows.append(
            {
                "unit_id": u["unit_id"],
                "tier": u["tier"],
                "patch_group": u["patch_group"],
                "platform": u["platform"],
                "family": u["family"],
                "kev": bool(u.get("kev_cves")),
                "due_date": u.get("due_date"),
                "state": "open" if still else "closed",
                "detected_at": detected.strftime("%Y-%m-%dT%H:%M:%SZ") if detected else None,
                "closed_at": closed_at.strftime("%Y-%m-%dT%H:%M:%SZ") if closed_at else None,
                "hours_to_close": hours(detected, closed_at),
                "hours_after_approval": hours(appr, closed_at),
                "within_sla": (closed_at.date().isoformat() <= u["due_date"])
                if closed_at and u.get("due_date")
                else None,
            }
        )
    return rows


def mttr(rows):
    by = defaultdict(list)
    for r in rows:
        if r["hours_to_close"] is not None:
            by[r["tier"]].append(r["hours_to_close"])
            by["all"].append(r["hours_to_close"])
    return {k: {"units": len(v), "mean_hours": round(sum(v) / len(v), 2)} for k, v in sorted(by.items())}


# --- commands ------------------------------------------------------------------------------------
def status(session, json_out, units_out, as_of=None):
    items = r2.scan_table(session.client("dynamodb"))
    if as_of:
        items = as_of_items(items, as_of)
    res = resource_status(items)
    units_doc = r2.s3_json(session, "units/latest.json") or {"units": []}
    us = units_doc["units"]
    r2.section("Open findings by resource and risk tier (one row per finding)")
    rows = [
        [
            n,
            r["type"],
            r["patch_group"],
            r["open"],
            *(r["tiers"].get(t, 0) for t in TIERS),
            r["kev_findings"],
            len(r["kev_cves"]),
        ]
        for n, r in res.items()
    ]
    tot = [
        "TOTAL",
        "",
        "",
        sum(r["open"] for r in res.values()),
        *(sum(r["tiers"].get(t, 0) for r in res.values()) for t in TIERS),
        sum(r["kev_findings"] for r in res.values()),
        len({c for r in res.values() for c in r["kev_cves"]}),
    ]
    print(r2.table([*rows, tot], ["resource", "type", "group", "open", *TIERS, "KEV findings", "KEV CVEs"]))
    by_tier = Counter(u["tier"] for u in us)
    r2.section(f"Remediation units: {len(us)} (units file {units_doc.get('generated_at')})")
    print(r2.table([[t, by_tier.get(t, 0)] for t in TIERS], ["tier", "units"]))
    doc = {
        "at": as_of or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "at_basis": "rebuilt from item first_seen and close times" if as_of else "scan time",
        "resources": res,
        "totals": dict(zip(["open", *TIERS, "kev_findings", "kev_cves"], tot[3:], strict=True)),
        "units": {"total": len(us), "by_tier": dict(by_tier), "generated_at": units_doc.get("generated_at")},
    }
    r2.write_json(json_out, doc)
    if units_out:
        r2.write_json(units_out, units_doc)
    return 0


def compare(session, before_path, after_path, units_before_path, approval_at, json_out):
    before, after = r2.load_json(before_path), r2.load_json(after_path)
    ub = r2.load_json(units_before_path)["units"]
    ua = r2.s3_json(session, "units/latest.json") or {"units": []}
    after_ids = {u["unit_id"] for u in ua["units"]}
    r2.section("Open findings before -> after, by resource")
    names = sorted(set(before["resources"]) | set(after["resources"]))
    rows = []
    for n in names:
        b, a = before["resources"].get(n, {}), after["resources"].get(n, {})
        rows.append(
            [
                n,
                b.get("open", 0),
                a.get("open", 0),
                a.get("open", 0) - b.get("open", 0),
                *(f"{b.get('tiers', {}).get(t, 0)}->{a.get('tiers', {}).get(t, 0)}" for t in TIERS),
                f"{b.get('kev_findings', 0)}->{a.get('kev_findings', 0)}",
            ]
        )
    print(r2.table(rows, ["resource", "before", "after", "change", *TIERS, "KEV findings"]))
    items = r2.scan_table(session.client("dynamodb"))
    closures = unit_closures(ub, after_ids, items, approval_at)
    closed = [c for c in closures if c["state"] == "closed"]
    r2.section(f"Units: {len(ub)} before, {len(ua['units'])} after; {len(closed)} of the earlier units closed")
    print(
        r2.table(
            [[t, sum(1 for c in closures if c["tier"] == t), sum(1 for c in closed if c["tier"] == t)] for t in TIERS],
            ["tier", "units before", "closed"],
        )
    )
    m = mttr(closures)
    r2.section("Time to remediate (detected -> Inspector closed the last finding), closed units")
    print(r2.table([[k, v["units"], v["mean_hours"]] for k, v in m.items()], ["tier", "units", "mean hours"]))
    kev = [c for c in closures if c["kev"]]
    r2.section(f"KEV units: {len(kev)}; closed {sum(1 for c in kev if c['state'] == 'closed')}")
    print(
        r2.table(
            [
                [
                    c["unit_id"],
                    c["tier"],
                    c["patch_group"],
                    c["family"],
                    c["state"],
                    c["hours_to_close"],
                    c["within_sla"],
                ]
                for c in kev
            ],
            ["unit", "tier", "group", "family", "state", "hours", "in SLA"],
        )
    )
    still = [c for c in closures if c["state"] == "open" and c["tier"] in ("P1", "P2")]
    r2.section(f"P1/P2 units still open: {len(still)} (each needs a reason in the Phase 4 POA&M)")
    print(
        r2.table(
            [
                [c["unit_id"], c["tier"], c["patch_group"], c["platform"], c["family"], c["due_date"]]
                for c in still[:40]
            ],
            ["unit", "tier", "group", "platform", "family", "due"],
        )
    )
    r2.write_json(json_out, {"before": before["totals"], "after": after["totals"], "units": closures, "mttr": m})
    return 0


def run_report(session, run, json_out):
    s3 = session.client("s3")
    bucket = f"patchproof-artifacts-{session.client('sts').get_caller_identity()['Account']}"

    def get(key):
        try:
            return json.loads(s3.get_object(Bucket=bucket, Key=f"runs/{run}/{key}")["Body"].read())
        except s3.exceptions.NoSuchKey:
            return None

    state, approval, halt, rollback = get("state.json"), get("approval.json"), get("halt.json"), get("rollback.json")
    if not state:
        print(f"no evidence for {run} in the artifacts bucket")
        return 1
    plan = state.get("plan", {})
    r2.section(f"Run {run}: scope {state.get('scope')}, bad change {plan.get('inject_bad_change')}")
    print(f"Change request: {plan.get('created_at')}  plan SHA-256 {state.get('plan_sha256')}")
    if approval:
        print(
            f"Approved by {approval['approver']} at {approval['approved_at']} (plan SHA-256 {approval['plan_sha256']})"
        )
    rows = []
    for name, rec in state.get("changes", {}).items():
        for s in rec.get("steps", []):
            ev = " ".join(f"{k}={v}" for k, v in (s.get("evidence") or {}).items() if k not in ("name",))
            rows.append([name, s["step"], s.get("status", "ok"), s.get("seconds", ""), ev[:110]])
    r2.section("Steps (each through SSM Run Command, or an EC2 API call)")
    print(r2.table(rows, ["instance", "step", "status", "s", "evidence"]))
    times = {
        n: (rec.get("started_at"), rec.get("patched_at") or rec.get("finished_at"), rec.get("prepatch_ami"))
        for n, rec in state.get("changes", {}).items()
    }
    print(
        r2.table(
            [[n, a, b, hours(ts(a), ts(b)), ami] for n, (a, b, ami) in times.items()],
            ["instance", "started", "patched/finished", "hours", "pre-patch AMI"],
        )
    )
    if halt:
        r2.section("Halt")
        print(json.dumps(halt, indent=1))
    if rollback:
        r2.section("Rollback")
        keep = (
            "name",
            "task_id",
            "image_id",
            "task_state",
            "task_seconds",
            "ssm_online",
            "ec2_status_ok",
            "verify",
            "verify_evidence",
            "expected_pkg_sha256",
            "total_seconds",
            "untouched_targets",
        )
        print(json.dumps({k: rollback.get(k) for k in keep}, indent=1))
    if halt and rollback:
        print(
            f"Halt detected at {halt['at']}; rollback verified at {rollback.get('finished_at')} "
            f"({hours(ts(halt['at']), ts(rollback.get('finished_at')))} h)"
        )
    r2.write_json(json_out, {"state": state, "approval": approval, "halt": halt, "rollback": rollback})
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("status")
    p.add_argument("--json-out")
    p.add_argument("--units-out")
    p.add_argument("--as-of", help="rebuild the table as it stood at this UTC time (the units file is not rebuilt)")
    p = sub.add_parser("compare")
    p.add_argument("--before", required=True)
    p.add_argument("--after", required=True)
    p.add_argument("--units-before", required=True)
    p.add_argument("--approval-at")
    p.add_argument("--json-out")
    p = sub.add_parser("run")
    p.add_argument("--run", required=True)
    p.add_argument("--json-out")
    a = ap.parse_args(argv)
    import boto3

    session = boto3.Session()
    if a.cmd == "status":
        return status(session, a.json_out, None if a.as_of else a.units_out, a.as_of)
    if a.cmd == "compare":
        return compare(session, a.before, a.after, a.units_before, a.approval_at, a.json_out)
    return run_report(session, a.run, a.json_out)


if __name__ == "__main__":
    sys.exit(main())
