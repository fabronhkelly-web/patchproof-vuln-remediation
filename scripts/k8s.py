"""PatchProof Phase 5 helpers for scripts/p5.sh: the cluster side of the drill.

scan-wait   wait until Trivy Operator has a VulnerabilityReport for every running container
detect      time from the app pod running to Trivy's report showing the planted KEV CVE
rank        the proof case on k8s data: the KEV unit against severity order (report.py's rule, unchanged)
crosscheck  Trivy against Inspector ECR for one image digest: matches, Trivy-only, Inspector-only
verify      the new digest is clean in Trivy and Inspector; the old digest's items are closed
rollout     sample the Deployment's available replicas during the Argo CD rolling update
timeline    the drill timeline from the saved step files (minutes between steps)
fixture     the collector's real snapshot as a test fixture, with the account ID and node names masked

kubectl runs with the caller's KUBECONFIG (p5.sh points it at a project-local file). Every result is
printed and saved as JSON under ../.pp-logs/ (p5-<step>.json). Nothing here changes the cluster.
"""

import argparse
import json
import re
import subprocess  # noqa: S404  (kubectl and the AWS CLI with fixed arguments)
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parents[1]
LOGDIR = ROOT.parent / ".pp-logs"
DRILL_CVE = "CVE-2023-4911"  # glibc "Looney Tunables": KEV since 2023-11-21 (catalog 2026.12.23)
APP_NS, APP = "pp-app", "patchproof-k8s-app"
REPO = "patchproof-k8s-app"
FAKE_ACCOUNT = "111122223333"  # AWS's documentation account ID: the only one allowed in Git
SCAN_JOB_NS = "trivy-system"  # Trivy's scan job pods come and go (the operator itself is checked)


def now():
    return datetime.now(timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def parse(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def minutes(a, b):
    a, b = parse(a) if isinstance(a, str) else a, parse(b) if isinstance(b, str) else b
    return round((b - a).total_seconds() / 60, 1) if a and b else None


def kubectl(*args):
    res = subprocess.run(["kubectl", *args, "-o", "json"], capture_output=True, text=True, check=False)  # noqa: S603, S607
    if res.returncode:
        raise SystemExit(f"kubectl {' '.join(args)} failed: {res.stderr.strip()}")
    return json.loads(res.stdout)


def save(name, doc):
    path = LOGDIR / f"p5-{name}.json"
    path.write_text(json.dumps(doc, indent=1, default=str) + "\n", encoding="utf-8")
    print(f"saved {path}")


def load(name):
    path = LOGDIR / f"p5-{name}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def table(rows, hdr):
    w = [max(len(str(x)) for x in col) for col in zip(hdr, *rows)] if rows else [len(h) for h in hdr]
    line = lambda r: "  ".join(str(x).ljust(n) for x, n in zip(r, w))  # noqa: E731
    return "\n".join([line(hdr), line(["-" * n for n in w]), *(line(r) for r in rows)])


# --- pure helpers (tested) ---------------------------------------------------------------------------------
def owner(obj):
    refs = (obj.get("metadata") or {}).get("ownerReferences") or []
    ctl = [r for r in refs if r.get("controller")] or refs
    return (ctl[0]["kind"], ctl[0]["name"]) if ctl else ("Pod", obj["metadata"]["name"])


def running_containers(pods):
    """(namespace, owner kind, owner name, container) for every running container but Trivy's scan jobs."""
    out = set()
    for p in pods:
        md, st = p["metadata"], p.get("status") or {}
        kind, name = owner(p)
        if st.get("phase") != "Running" or (md["namespace"] == SCAN_JOB_NS and kind == "Job"):
            continue
        for cs in st.get("containerStatuses") or []:
            out.add((md["namespace"], kind, name, cs["name"]))
    return out


def report_keys(reports):
    out = {}
    for r in reports:
        lb = r["metadata"].get("labels") or {}
        k = (
            r["metadata"]["namespace"],
            lb.get("trivy-operator.resource.kind"),
            lb.get("trivy-operator.resource.name"),
            lb.get("trivy-operator.container.name"),
        )
        out[k] = r
    return out


def coverage(pods, reports):
    want, have = running_containers(pods), report_keys(reports)
    return sorted(want & set(have)), sorted(want - set(have))


def summary(rep):
    s = (rep.get("report") or {}).get("summary") or {}
    return {k: s.get(k, 0) for k in ("criticalCount", "highCount", "mediumCount", "lowCount", "unknownCount")}


def drill_hits(rep, cve=DRILL_CVE):
    return [
        {
            "package": v.get("resource"),
            "installed": v.get("installedVersion"),
            "fixed": v.get("fixedVersion"),
            "severity": v.get("severity"),
        }
        for v in (rep.get("report") or {}).get("vulnerabilities") or []
        if v.get("vulnerabilityID") == cve
    ]


def crosscheck(trivy_items, inspector_items):
    """Compare the two sources by CVE and by (CVE, source package). Pure; never merges them."""

    def keyset(items):
        return {(i["cve"], i.get("source_package") or i["package"]) for i in items}

    tc, ic = {i["cve"] for i in trivy_items}, {i["cve"] for i in inspector_items}
    tk, ik = keyset(trivy_items), keyset(inspector_items)
    sev = {}
    for i in trivy_items + inspector_items:
        sev.setdefault(i["cve"], set()).add(i["severity"])
    return {
        "cves": {"both": len(tc & ic), "trivy_only": len(tc - ic), "inspector_only": len(ic - tc)},
        "cve_package": {"both": len(tk & ik), "trivy_only": len(tk - ik), "inspector_only": len(ik - tk)},
        "kev": {
            "trivy": sorted({i["cve"] for i in trivy_items if i.get("kev")}),
            "inspector": sorted({i["cve"] for i in inspector_items if i.get("kev")}),
        },
        "drill_cve": {"trivy": DRILL_CVE in tc, "inspector": DRILL_CVE in ic},
        "trivy_only_sample": sorted(tc - ic)[:15],
        "inspector_only_sample": sorted(ic - tc)[:15],
        "severity_differs": sorted(c for c in tc & ic if len(sev[c]) > 1)[:15],
    }


def mask_snapshot(text, account):
    """The real snapshot as a fixture: the account ID becomes AWS's documentation ID, node names generic."""
    if account:
        text = text.replace(account, FAKE_ACCOUNT)
    nodes = {}

    def node(m):
        return nodes.setdefault(m.group(0), f"ip-192-0-2-{len(nodes) + 1}.ec2.internal")

    text = re.sub(r"ip-\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}\.ec2\.internal", node, text)
    return re.sub(r"\b\d{1,3}(\.\d{1,3}){3}\b", "192.0.2.0", text)


def timeline(steps):
    """steps: list of (label, iso time or None). Adds minutes from the previous step and from the first."""
    rows, prev, first = [], None, None
    for label, at in steps:
        t = parse(at) if at else None
        first = first or t
        rows.append(
            {
                "step": label,
                "at": at,
                "minutes_from_previous": minutes(prev, t) if prev and t else None,
                "minutes_from_start": minutes(first, t) if first and t else None,
            }
        )
        prev = t or prev
    return rows


# --- steps -------------------------------------------------------------------------------------------------
def cmd_scan_wait(a):
    t0 = time.time()
    while True:
        pods = kubectl("get", "pods", "-A")["items"]
        reports = kubectl("get", "vulnerabilityreports", "-A")["items"]
        have, missing = coverage(pods, reports)
        print(f"{iso(now())}  reports for {len(have)} of {len(have) + len(missing)} running containers")
        if not missing and have:
            break
        if time.time() - t0 > a.timeout:
            print("still missing:\n" + "\n".join(f"  {'/'.join(map(str, m))}" for m in missing))
            return 1
        time.sleep(30)
    keys = report_keys(reports)
    rows = [[*k, *summary(keys[k]).values()] for k in have]
    print(table(rows, ["namespace", "kind", "workload", "container", "C", "H", "M", "L", "U"]))
    save(
        "scan-wait",
        {
            "at": iso(now()),
            "waited_s": round(time.time() - t0),
            "covered": len(have),
            "reports": [{"key": list(k), **summary(keys[k])} for k in have],
        },
    )
    return 0


def app_pods(digest=None):
    pods = kubectl("get", "pods", "-n", APP_NS, "-l", f"app.kubernetes.io/name={APP}")["items"]
    out = []
    for p in pods:
        for cs in (p.get("status") or {}).get("containerStatuses") or []:
            if digest and not (cs.get("imageID") or "").endswith(digest):
                continue
            out.append(
                {
                    "pod": p["metadata"]["name"],
                    "uid": p["metadata"]["uid"],
                    "rs": owner(p)[1],
                    "image_id": (cs.get("imageID") or "").rsplit("@", 1)[-1],
                    "ready": cs.get("ready"),
                    "started_at": ((cs.get("state") or {}).get("running") or {}).get("startedAt"),
                }
            )
    return out


def cmd_detect(a):
    t0 = time.time()
    while True:
        pods = [p for p in app_pods(a.digest) if p["started_at"]]
        rs = {p["rs"] for p in pods}
        reps = [
            r
            for r in kubectl("get", "vulnerabilityreports", "-n", APP_NS)["items"]
            if (r["metadata"].get("labels") or {}).get("trivy-operator.resource.name") in rs
        ]
        hits = [(r, drill_hits(r)) for r in reps if drill_hits(r)]
        if hits:
            break
        if time.time() - t0 > a.timeout:
            print(f"no report shows {DRILL_CVE} after {a.timeout} s (pods {len(pods)}, reports {len(reps)})")
            return 1
        print(f"{iso(now())}  pods running {len(pods)}, reports {len(reps)}, {DRILL_CVE} not seen yet")
        time.sleep(20)
    rep, pk = hits[0]
    running = min(p["started_at"] for p in pods)
    created = rep["metadata"]["creationTimestamp"]
    scanned = (rep.get("report") or {}).get("updateTimestamp") or created
    doc = {
        "cve": DRILL_CVE,
        "digest": a.digest,
        "pod_running_at": running,
        "report_created_at": created,
        "report_scanned_at": scanned,
        "seen_by_script_at": iso(now()),
        "minutes_running_to_report": minutes(running, created),
        "report": rep["metadata"]["name"],
        "packages": pk,
        "summary": summary(rep),
        "pods": pods,
    }
    print(
        table(
            [[p["package"], p["installed"], p["fixed"], p["severity"]] for p in pk],
            ["package", "installed", "fixed in", "severity"],
        )
    )
    print(f"\npod running {running}  ->  Trivy report {created}: {doc['minutes_running_to_report']} min")
    save("detect", doc)
    return 0


def cmd_rank(a):
    import boto3
    import report

    session = boto3.Session()
    rc = report.rank_report(session, str(LOGDIR / "p5-rank-findings.json"))
    units = report.s3_json(session, "units/latest.json") or {}
    us = units.get("units") or []  # already in risk order (tier, due date, score)
    report.section("Remediation units, risk order (the units file the tickets workflow reads)")
    rows = [
        [
            i + 1,
            u["tier"],
            u["score"],
            "KEV" if u["kev_cves"] else "",
            u["patch_group"],
            u["family"],
            u["cve_count"],
            u["findings"],
            u["due_date"],
        ]
        for i, u in enumerate(us[:15])
    ]
    print(table(rows, ["#", "tier", "score", "KEV", "patch group", "package", "CVEs", "findings", "due"]))
    drill = next((u for u in us if any(c["cve"] == DRILL_CVE for c in u["kev_cves"])), None)
    out = {
        "units": len(us),
        "tier_summary": units.get("tier_summary"),
        "scope": units.get("scope"),
        "generated_at": units.get("generated_at"),
        "drill_unit": drill,
    }
    if drill:
        sev_order = sorted(us, key=unit_severity_key)
        out["drill_unit_risk_rank"] = us.index(drill) + 1
        out["drill_unit_severity_rank"] = sev_order.index(drill) + 1
        print(
            f"\n{DRILL_CVE} unit {drill['unit_id']} ({drill['family']}): tier {drill['tier']}, risk rank "
            f"{out['drill_unit_risk_rank']} of {len(us)}, severity-only rank {out['drill_unit_severity_rank']}"
        )
    save("rank", {**out, "findings": json.loads((LOGDIR / "p5-rank-findings.json").read_text(encoding="utf-8"))})
    return rc if drill else 1


def unit_severity_key(u):
    """How a severity-only team would order units: the worst severity, then CVSS, then CVE count."""
    import report

    cs = u.get("top_cves") or []
    return (
        min((report.SEV_RANK.get(c.get("severity"), 9) for c in cs), default=9),
        -max((c.get("cvss") or 0 for c in cs), default=0),
        -u["cve_count"],
        u["unit_id"],
    )


def table_items():
    import boto3
    import report

    return report.scan_table(boto3.Session().client("dynamodb"))


def cmd_crosscheck(a):
    items = table_items()
    t = [
        i
        for i in items
        if i.get("source") == "trivy-operator"
        and i.get("image_digest") == a.digest
        and i.get("namespace") == APP_NS
        and i.get("status") == "OPEN"
    ]
    insp = [i for i in items if i.get("resource_id") == f"{REPO}@{a.digest}" and i.get("status") == "OPEN"]
    doc = {"digest": a.digest, "trivy_items": len(t), "inspector_items": len(insp), **crosscheck(t, insp)}
    for k in ("cves", "cve_package"):
        print(
            f"{k:12} both {doc[k]['both']:>4}   Trivy only {doc[k]['trivy_only']:>4}   "
            f"Inspector only {doc[k]['inspector_only']:>4}"
        )
    print(f"KEV: Trivy {doc['kev']['trivy']}  Inspector {doc['kev']['inspector']}")
    print(f"{DRILL_CVE}: Trivy {doc['drill_cve']['trivy']}, Inspector {doc['drill_cve']['inspector']}")
    save(f"crosscheck-{a.label}", doc)
    return 0


def cmd_verify(a):
    reps = kubectl("get", "vulnerabilityreports", "-n", APP_NS)["items"]
    pods = app_pods(a.new)
    rs = {p["rs"] for p in pods}
    new_reps = [r for r in reps if (r["metadata"].get("labels") or {}).get("trivy-operator.resource.name") in rs]
    items = table_items()
    drill = [i for i in items if i["cve"] == DRILL_CVE]
    doc = {
        "new_digest": a.new,
        "old_digest": a.old,
        "at": iso(now()),
        "new_pods": pods,
        "trivy_new_reports": [
            {
                "report": r["metadata"]["name"],
                "created": r["metadata"]["creationTimestamp"],
                "drill_hits": drill_hits(r),
                **summary(r),
            }
            for r in new_reps
        ],
        "table_drill_items": [
            {
                k: i.get(k)
                for k in ("source", "resource_id", "package", "status", "closed_at", "closed_reason", "image_digest")
            }
            for i in drill
        ],
    }
    trivy_clean = bool(new_reps) and not any(r["drill_hits"] for r in doc["trivy_new_reports"])
    open_drill = [i for i in drill if i["status"] == "OPEN"]
    insp_new = [i for i in items if i.get("resource_id") == f"{REPO}@{a.new}"]
    import boto3
    import report

    units = report.s3_json(boto3.Session(), "units/latest.json") or {}
    drill_unit_open = any(c["cve"] == DRILL_CVE for u in units.get("units") or [] for c in u["kev_cves"])
    clean_reports = [r["created"] for r in doc["trivy_new_reports"] if not r["drill_hits"]]
    doc.update(
        trivy_clean_at=min(clean_reports) if clean_reports else None,
        units_generated_at=units.get("generated_at"),
        drill_unit_open=drill_unit_open,
        unit_closed_at=None if drill_unit_open else units.get("generated_at"),
        trivy_clean=trivy_clean,
        inspector_new_items=len(insp_new),
        inspector_new_has_drill=any(i["cve"] == DRILL_CVE for i in insp_new),
        open_drill_items=len(open_drill),
    )
    print(
        table(
            [
                [i["source"], i["resource_id"][-30:], i["package"], i["status"], i.get("closed_at") or ""]
                for i in doc["table_drill_items"]
            ],
            ["source", "resource", "package", "status", "closed at"],
        )
    )
    print(
        f"\nTrivy on the new pods clean of {DRILL_CVE}: {trivy_clean}; Inspector items for the new digest: "
        f"{len(insp_new)} (with {DRILL_CVE}: {doc['inspector_new_has_drill']}); "
        f"open {DRILL_CVE} items: {len(open_drill)}"
    )
    save(f"verify-{a.label}", doc)
    print(f"drill unit still in the units file: {drill_unit_open}")
    return (
        0
        if trivy_clean and insp_new and not doc["inspector_new_has_drill"] and not open_drill and not drill_unit_open
        else 1
    )


def cmd_rollout(a):
    """Sample every 2 s until every ready pod runs the new digest (or the timeout): the PDB/surge evidence."""
    t0, samples = time.time(), []
    while time.time() - t0 < a.timeout:
        try:
            d = kubectl("get", "deploy", APP, "-n", APP_NS)
            pods = app_pods()
        except SystemExit as e:
            print(e)
            time.sleep(5)
            continue
        st = d.get("status") or {}
        ready_new = sum(1 for p in pods if p["ready"] and p["image_id"] == a.new)
        ready = sum(1 for p in pods if p["ready"])
        s = {
            "at": iso(now()),
            "available": st.get("availableReplicas", 0),
            "updated": st.get("updatedReplicas", 0),
            "ready_pods": ready,
            "ready_new": ready_new,
            "pods": len(pods),
        }
        if not samples or {k: v for k, v in s.items() if k != "at"} != {
            k: v for k, v in samples[-1].items() if k != "at"
        }:
            print(json.dumps(s), flush=True)
        samples.append(s)
        if ready_new >= a.replicas and ready == ready_new:
            break
        time.sleep(2)
    changed = [s for s in samples if s["ready_new"] > 0]
    doc = {
        "new_digest": a.new,
        "samples": len(samples),
        "first": samples[0] if samples else None,
        "last": samples[-1] if samples else None,
        "first_new_ready_at": changed[0]["at"] if changed else None,
        "min_available": min((s["available"] for s in samples), default=None),
        "min_ready_pods": min((s["ready_pods"] for s in samples), default=None),
        "done": bool(samples) and samples[-1]["ready_new"] >= a.replicas,
        "series": [s for i, s in enumerate(samples) if i == 0 or s != samples[i - 1]],
    }
    save("rollout", doc)
    return 0 if doc["done"] else 1


def gh_json(*args):
    res = subprocess.run(["gh", *args], capture_output=True, text=True, check=False)  # noqa: S603, S607
    return json.loads(res.stdout) if res.returncode == 0 and res.stdout.strip() else None


def cmd_timeline(a):
    det, rank, fix, sync, ver, tick = (
        load(n) for n in ("detect", "rank", "fix-pr", "sync-wait", "verify-after", "tickets-closed")
    )
    pr = (fix or {}).get("pr") or {}
    steps = [
        ("old pods running", (det or {}).get("pod_running_at")),
        (f"detected: Trivy report shows {DRILL_CVE}", (det or {}).get("report_created_at")),
        ("ranked: scored into the units file", (rank or {}).get("generated_at")),
        ("fix PR opened (CI: rebuilt, signed, attested)", pr.get("createdAt")),
        ("PR merged (the change approval)", pr.get("mergedAt") or (sync or {}).get("merged_at")),
        ("Argo CD synced the merge", (sync or {}).get("synced_at")),
        ("new pods healthy (2 of 2, PDB held)", (sync or {}).get("healthy_at")),
        (f"Trivy clean: new report without {DRILL_CVE}", (ver or {}).get("trivy_clean_at")),
        ("unit closed (old image retired, Inspector closed)", (ver or {}).get("unit_closed_at")),
        ("GitHub Issue closed", (tick or {}).get("closed_at")),
    ]
    rows = timeline(steps)
    print(
        table(
            [
                [
                    r["step"],
                    r["at"] or "-",
                    r["minutes_from_previous"] if r["minutes_from_previous"] is not None else "",
                    r["minutes_from_start"] if r["minutes_from_start"] is not None else "",
                ]
                for r in rows
            ],
            ["step", "at (UTC)", "min from previous", "min from start"],
        )
    )
    save("timeline", {"cve": DRILL_CVE, "rows": rows})
    return 0 if all(r["at"] for r in rows) else 1


def cmd_fixture(a):
    text = Path(a.snapshot).read_text(encoding="utf-8")
    out = mask_snapshot(text, a.account)
    json.loads(out)
    if a.account and a.account in out:
        raise SystemExit("the account ID is still in the fixture")
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(out if out.endswith("\n") else out + "\n", encoding="utf-8")
    print(f"wrote {a.out} ({len(out)} bytes, account ID and node names masked)")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan-wait")
    p.add_argument("--timeout", type=int, default=2400)
    p = sub.add_parser("detect")
    p.add_argument("--digest", required=True)
    p.add_argument("--timeout", type=int, default=1800)
    sub.add_parser("rank")
    p = sub.add_parser("crosscheck")
    p.add_argument("--digest", required=True)
    p.add_argument("--label", default="old")
    p = sub.add_parser("verify")
    p.add_argument("--new", required=True)
    p.add_argument("--old", required=True)
    p.add_argument("--label", default="after")
    p = sub.add_parser("rollout")
    p.add_argument("--new", required=True)
    p.add_argument("--replicas", type=int, default=2)
    p.add_argument("--timeout", type=int, default=7200)
    sub.add_parser("timeline")
    p = sub.add_parser("fixture")
    p.add_argument("snapshot")
    p.add_argument("out")
    p.add_argument("--account", default="")
    a = ap.parse_args(argv)
    return {
        "scan-wait": cmd_scan_wait,
        "detect": cmd_detect,
        "rank": cmd_rank,
        "crosscheck": cmd_crosscheck,
        "verify": cmd_verify,
        "rollout": cmd_rollout,
        "timeline": cmd_timeline,
        "fixture": cmd_fixture,
    }[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
