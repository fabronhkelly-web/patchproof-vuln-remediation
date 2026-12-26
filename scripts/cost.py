"""PatchProof Phase 4 cost report: expected cost from the run logs and AWS prices, against Cost Explorer.

inputs   (offline) fleet hours, sizes, images and pre-patch AMIs per phase, read from the raw run logs in
         ../.pp-logs/, written to ../.pp-logs/p4-cost-inputs.json with each value's source file.
prices   us-east-1 on-demand prices, saved once to ../.pp-logs/p4-prices.json. Small services from AWS's
         public offer files (no sign-in); EC2 and EBS from the Price List Query API (the EC2 offer file
         is 485 MB). Both are free.
actual   Cost Explorer (each request costs $0.01; at most 5), saved once to ../.pp-logs/p4-cost-ce.json.
report   (offline) docs/cost-report.md and docs/evidence/cost.json, from the masked copies in docs/evidence/.
p5-prices, p5-estimate  Phase 5: the EKS, t3.medium, NAT and log prices (../.pp-logs/p5-prices.json), then the
         hourly cost and the expected total, before anything is built (../.pp-logs/p5-cost-estimate.json).

A month is 730 hours here (AWS's own hourly-to-monthly convention) for prices quoted per month.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess  # noqa: S404  (the AWS CLI, fixed arguments)
import sys
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOGDIR = ROOT.parent / ".pp-logs"
EVID = ROOT / "docs" / "evidence"
DOCS = ROOT / "docs"
HOURS_PER_MONTH = 730
START = "2026-12-23"  # the first bootstrap apply of Phase 1 (local 2026-12-23 23:40, UTC 2026-12-24 06:42)
MAX_CE_REQUESTS = 5

# --- inputs: what ran, for how long (every value names its source file) ---------------------------------
# Phase 1's own create plan was not kept (a later plan overwrote p1-fleet-plan.json); its instances come
# from p1-time-to-detect.txt (launch times) and the same Terraform code Phase 2 planned (t3.micro, 10 GiB).
PHASES = {
    "p1": {
        "plan": "p2-fleet-plan.20261224-110227.json",
        "plan_basis": "Phase 1's create plan was overwritten; Phase 2 planned the same code (t3.micro, 10 GiB)",
        "launch": "p1-time-to-detect.txt",
        "end": "p1-destroy.txt",
        "images": ["patchproof-app:28bb86643659"],
    },
    "p2": {
        "plan": "p2-fleet-plan.20261224-110227.json",
        "start": "p2-fleet-apply.20261224-110408.txt",
        "end": "p2-destroy.txt",
        "images": ["patchproof-app:d528c5cebdea"],
    },
    "p3": {
        "plan": "p3-fleet-plan.20261224-183712.json",
        "start": "p3-fleet-apply.20261224-184133.txt",
        # README issue 35: every fleet instance moved to t3.small (applied at this file's time)
        "resize": ("p3-fleet-apply.20261224-223440.txt", "p3-fleet-plan.20261224-222558.json"),
        "end": "p3-destroy.txt",
        "images": [
            "patchproof-app:788ccd21ca8a",
            "patchproof-jenkins:2.580.3-788ccd21ca8a",
            "patchproof-app:078a25e999de",
        ],
        "amis": "p3-artifacts/runs",
    },
}
BOOTSTRAP_SINCE = "p1-bootstrap-apply.log"


def sha256_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def written(p):
    return datetime.fromtimestamp(os.path.getmtime(p), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ts(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def hours(a, b):
    return round((ts(b) - ts(a)).total_seconds() / 3600, 4)


def os_of(name):
    return "RHEL" if "rhel" in name else "Linux"


def plan_instances(plan):
    out = {}
    for r in plan.get("resource_changes", []):
        if r["type"] != "aws_instance":
            continue
        a = r["change"].get("after") or {}
        out[r["index"]] = {
            "type": a.get("instance_type"),
            "root_gib": sum(b.get("volume_size") or 0 for b in a.get("root_block_device") or []),
            "public_ip": bool(a.get("associate_public_ip_address")),
        }
    return out


def p1_launches(text):
    """Launch times from p1-time-to-detect.txt (EC2 rows only)."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"(pp-[a-z0-9-]+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", line)
        if m:
            out[m.group(1)] = m.group(2).replace(" ", "T") + "Z"
    return out


def build_inputs(logdir=LOGDIR):
    logs = Path(logdir)
    src = {}

    def use(rel):
        src[rel] = {"sha256": sha256_file(logs / rel), "written": written(logs / rel)}
        return logs / rel

    phases = {}
    for ph, cfg in PHASES.items():
        plan = plan_instances(json.loads(use(cfg["plan"]).read_text(encoding="utf-8")))
        end = written(use(cfg["end"]))
        segs = []
        if ph == "p1":
            launches = p1_launches(use(cfg["launch"]).read_text(encoding="utf-8"))
            for name, at in sorted(launches.items()):
                segs.append({"instance": name, **plan[name], "os": os_of(name), "start": at, "end": end})
        else:
            start = written(use(cfg["start"]))
            resize_at, resize_plan = None, {}
            if "resize" in cfg:
                resize_at = written(use(cfg["resize"][0]))
                resize_plan = plan_instances(json.loads(use(cfg["resize"][1]).read_text(encoding="utf-8")))
            for name, spec in sorted(plan.items()):
                new = resize_plan.get(name)
                if resize_at and new and new["type"] != spec["type"]:
                    segs.append({"instance": name, **spec, "os": os_of(name), "start": start, "end": resize_at})
                    segs.append(
                        {
                            "instance": name,
                            **{**spec, "type": new["type"]},
                            "os": os_of(name),
                            "start": resize_at,
                            "end": end,
                        }
                    )
                else:
                    segs.append({"instance": name, **spec, "os": os_of(name), "start": start, "end": end})
        for s in segs:
            s["hours"] = hours(s["start"], s["end"])
        amis = []
        if cfg.get("amis"):
            for f in sorted((logs / cfg["amis"]).glob("build-*/*/*.json")):
                d = json.loads(f.read_text(encoding="utf-8"))
                if not d.get("prepatch_ami"):
                    continue
                use(f.relative_to(logs).as_posix())
                gib = plan[d["name"]]["root_gib"]
                # the pre-patch AMI is the first thing the instance's step does (started_at)
                amis.append(
                    {"build": f.parts[-3], "instance": d["name"], "gib": gib, "start": d["started_at"], "end": end}
                )
            for a in amis:
                a["hours"] = hours(a["start"], a["end"])
        phases[ph] = {
            "window": {"start": min(s["start"] for s in segs), "end": end},
            "window_hours": hours(min(s["start"] for s in segs), end),
            "plan": cfg["plan"],
            "plan_basis": cfg.get("plan_basis"),
            "segments": segs,
            "images": cfg["images"],
            "amis": amis,
        }
    since = written(use(BOOTSTRAP_SINCE))
    return {
        "generated_from": "../.pp-logs (raw run logs); times are each file's write time unless named otherwise",
        "phases": phases,
        "bootstrap_since": since,
        "notes": [
            "Instance start = the apply file's write time (the apply finished minutes after the instances started);"
            " end = the destroy file's write time. Phase 1 uses Inspector's launch times.",
            "Pre-patch AMI snapshots are counted at the full root volume size from the instance step's start to the"
            " Phase 3 teardown: an upper bound (EBS snapshots bill only the blocks written).",
        ],
        "sources": src,
    }


def cmd_inputs(args):
    doc = build_inputs(args.logdir)
    (Path(args.logdir) / "p4-cost-inputs.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    for ph, p in doc["phases"].items():
        types = {}
        for s in p["segments"]:
            types[f"{s['type']} {s['os']}"] = round(types.get(f"{s['type']} {s['os']}", 0) + s["hours"], 2)
        print(
            f"{ph}: {p['window']['start']} -> {p['window']['end']} ({p['window_hours']:.2f} h); instance-hours {types}; images {len(p['images'])}; AMIs {len(p['amis'])}"
        )
    print(f"bootstrap since {doc['bootstrap_since']}; wrote {Path(args.logdir) / 'p4-cost-inputs.json'}")
    return 0


# --- prices --------------------------------------------------------------------------------------------
OFFER = "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/{svc}/current/{region}/index.json"
# (key, service, offer region, exact usage type, pick: first price range starting at 0)
OFFER_PRICES = [
    ("cw_metric_month", "AmazonCloudWatch", "us-east-1", "CW:MetricMonitorUsage"),
    ("cw_requests", "AmazonCloudWatch", "us-east-1", "CW:Requests"),
    ("cw_gmd_metrics", "AmazonCloudWatch", "us-east-1", "CW:GMD-Metrics"),
    ("cw_free_metrics", "AmazonCloudWatch", "us-east-1", "Global-CW:MetricMonitorUsage"),
    ("cw_free_requests", "AmazonCloudWatch", "us-east-1", "Global-CW:Requests"),
    ("cw_dashboard_month", "AmazonCloudWatch", "aws-other", "DashboardsUsageHour-Basic"),
    ("cw_free_dashboards", "AmazonCloudWatch", "aws-other", "Global-DashboardsUsageHour-Basic"),
    ("public_ipv4_hour", "AmazonVPC", "us-east-1", "USE1-PublicIPv4:InUseAddress"),
    ("inspector_ec2_hour", "AmazonInspectorV2", "us-east-1", "USE1-EC2-Scanning"),
    ("inspector_ecr_initial", "AmazonInspectorV2", "us-east-1", "USE1-container-image-initial-scan"),
    ("inspector_ecr_rescan", "AmazonInspectorV2", "us-east-1", "USE1-container-image-re-scan"),
    ("ecr_gb_month", "AmazonECR", "us-east-1", "TimedStorage-ByteHrs"),
    ("kms_key_month", "awskms", "us-east-1", "us-east-1-KMS-Keys"),
    ("ce_request", "AWSCostExplorer", "us-east-1", "USE1-APIRequest"),
]
# Price List Query API filters (TERM_MATCH), us-east-1
EC2_PRICES = [
    ("ec2_t3.micro_Linux", {"usagetype": "BoxUsage:t3.micro", "operatingSystem": "Linux"}),
    ("ec2_t3.small_Linux", {"usagetype": "BoxUsage:t3.small", "operatingSystem": "Linux"}),
    ("ec2_t3.micro_RHEL", {"usagetype": "BoxUsage:t3.micro", "operatingSystem": "RHEL"}),
    ("ec2_t3.small_RHEL", {"usagetype": "BoxUsage:t3.small", "operatingSystem": "RHEL"}),
    ("ebs_gp3_gb_month", {"usagetype": "EBS:VolumeUsage.gp3"}),
    ("ebs_snapshot_gb_month", {"usagetype": "EBS:SnapshotUsage"}),
]
EC2_COMMON = {"regionCode": "us-east-1"}
EC2_BOX = {"tenancy": "Shared", "preInstalledSw": "NA", "capacitystatus": "Used"}


def price_dims(product, terms):
    out = []
    for t in terms.values():
        for d in t["priceDimensions"].values():
            out.append(
                {
                    "usd": float(d["pricePerUnit"]["USD"]),
                    "unit": d["unit"],
                    "begin": d.get("beginRange"),
                    "end": d.get("endRange"),
                    "description": d["description"],
                    "effective": t.get("effectiveDate"),
                }
            )
    return out


def first_tier(dims):
    zero = [d for d in dims if d["begin"] in ("0", None)]
    return (zero or dims)[0]


def fetch_offer(svc, region):
    with urllib.request.urlopen(OFFER.format(svc=svc, region=region), timeout=120) as r:  # noqa: S310 (fixed https URL)
        return json.loads(r.read().decode("utf-8"))


def aws_json(*args):
    res = subprocess.run(["aws", *args, "--output", "json"], capture_output=True, text=True, check=False)  # noqa: S603, S607
    if res.returncode:
        raise SystemExit(f"aws {' '.join(args[:2])} failed: {res.stderr.strip()}")
    return json.loads(res.stdout or "{}")


def fetch_prices(offer_prices, ec2_prices):
    """Each price must match exactly one product, or nothing is saved."""
    prices, offers = {}, {}
    for key, svc, region, ut in offer_prices:
        if (svc, region) not in offers:
            offers[(svc, region)] = fetch_offer(svc, region)
        d = offers[(svc, region)]
        hits = [(sku, p) for sku, p in d["products"].items() if p["attributes"].get("usagetype") == ut]
        if len(hits) != 1:
            raise SystemExit(f"{key}: {len(hits)} products with usage type {ut} in {svc}/{region}")
        sku, p = hits[0]
        dims = price_dims(p, d["terms"]["OnDemand"][sku])
        prices[key] = {
            **first_tier(dims),
            "tiers": dims,
            "source": f"offer file {svc}/{region}",
            "publication": d.get("publicationDate"),
            "sku": sku,
            "usagetype": ut,
        }
    for key, f in ec2_prices:
        flt = {**EC2_COMMON, **(EC2_BOX if f["usagetype"].startswith("BoxUsage") else {}), **f}
        filters = [f"Type=TERM_MATCH,Field={k},Value={v}" for k, v in flt.items()]
        res = aws_json(
            "pricing", "get-products", "--region", "us-east-1", "--service-code", "AmazonEC2", "--filters", *filters
        )
        items = [json.loads(x) for x in res.get("PriceList", [])]
        if len(items) != 1:
            names = [i["product"]["attributes"].get("operatingSystem") for i in items]
            raise SystemExit(f"{key}: {len(items)} products for {flt} ({names})")
        it = items[0]
        dims = price_dims(it["product"], it["terms"]["OnDemand"])
        prices[key] = {
            **first_tier(dims),
            "tiers": dims,
            "source": "Price List Query API, AmazonEC2",
            "publication": it.get("publicationDate"),
            "sku": it["product"]["sku"],
            "usagetype": f["usagetype"],
            "filters": flt,
        }
    return prices


def save_prices(path, prices):
    doc = {
        "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "region": "us-east-1",
        "prices": prices,
    }
    path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    for k, v in prices.items():
        print(f"{k:24} ${v['usd']:<12g} per {v['unit']:<20} {v['description'][:70]}")
    print(f"wrote {path}")


def cmd_prices(args):
    path = Path(args.logdir) / "p4-prices.json"
    if path.exists() and not args.refresh:
        print(f"{path.name} already saved ({json.loads(path.read_text())['fetched_at']}); --refresh to fetch again")
        return 0
    save_prices(path, fetch_prices(OFFER_PRICES, EC2_PRICES))
    return 0


# --- Phase 5: the EKS estimate, before anything is built --------------------------------------------------
P5_OFFER_PRICES = [
    ("eks_cluster_hour", "AmazonEKS", "us-east-1", "USE1-AmazonEKS-Hours:perCluster"),
    ("eks_extended_hour", "AmazonEKS", "us-east-1", "USE1-AmazonEKS-Hours:extendedSupport"),
    ("vpc_endpoint_hour", "AmazonVPC", "us-east-1", "USE1-VpcEndpoint-Hours"),
    ("vended_log_gb", "AmazonCloudWatch", "us-east-1", "USE1-VendedLog-Bytes"),
    ("log_storage_gb_month", "AmazonCloudWatch", "us-east-1", "USE1-TimedStorage-ByteHrs"),
]
P5_EC2_PRICES = [
    ("ec2_t3.medium_Linux", {"usagetype": "BoxUsage:t3.medium", "operatingSystem": "Linux"}),
    ("nat_hour", {"usagetype": "NatGateway-Hours"}),
    ("nat_gb", {"usagetype": "NatGateway-Bytes"}),
]
# What the estimate assumes; every one is replaced by a measured value in the Phase 5 cost report
P5_ASSUMPTIONS = {
    "nodes": 2,
    "node_type": "t3.medium",
    "node_gib": 20,
    "public_ipv4": 2,  # one per node; the EKS endpoint's addresses are AWS's
    "audit_log_gb_per_hour": 0.1,  # api + audit + authenticator of a 2-node cluster: the least certain line
    "images_scanned": 3,  # base-old, base-patched, the unsigned test image (Inspector ECR initial scans)
    "image_rescans": 3,
    "pulled_gb": 5,  # images + Trivy DB per scan job: only a NAT gateway would bill it
    "interface_endpoints": 8,  # ecr.api, ecr.dkr, sts, eks-auth, logs, ssm, ssmmessages, ec2messages
    "azs": 2,
    "hours_expected": 7,
    "hours_worst": 11,  # Inspector closing the retired image's findings can take hours (Phase 3: about 3 h)
    "kms_pending_days": 7,
    "kms_keys": 2,  # EKS secrets encryption, cosign signing (asymmetric; signing requests are a few cents)
}


def p5_estimate(p4, p5, a=None):
    """The Phase 5 hourly cost and the expected total (pure). p4, p5: saved price docs."""
    a = {**P5_ASSUMPTIONS, **(a or {})}
    price = {**{k: v["usd"] for k, v in p4["prices"].items()}, **{k: v["usd"] for k, v in p5["prices"].items()}}
    m = HOURS_PER_MONTH
    node = price[f"ec2_{a['node_type']}_Linux"]
    hourly = [
        ("EKS control plane (1.37, standard support)", 1, price["eks_cluster_hour"]),
        (f"EC2 nodes: {a['nodes']} x {a['node_type']}", a["nodes"], node),
        (f"EBS gp3: {a['nodes']} x {a['node_gib']} GiB", a["nodes"] * a["node_gib"], price["ebs_gp3_gb_month"] / m),
        ("Public IPv4: one per node", a["public_ipv4"], price["public_ipv4_hour"]),
        ("NAT gateway / VPC endpoints: none (public subnets, S3 gateway endpoint free)", 0, 0.0),
        ("Load balancer: none (kubectl port-forward)", 0, 0.0),
        ("KMS keys: EKS secrets + cosign signing ($1/month each, prorated)", a["kms_keys"], price["kms_key_month"] / m),
        ("Inspector EC2 scanning of the nodes", a["nodes"], price["inspector_ec2_hour"]),
        (
            f"Control-plane logs: about {a['audit_log_gb_per_hour']} GB/h ingested (estimate)",
            a["audit_log_gb_per_hour"],
            price["vended_log_gb"],
        ),
    ]
    rows = [{"item": i, "qty": q, "rate": r, "usd_per_hour": round(q * r, 5)} for i, q, r in hourly]
    per_hour = round(sum(r["usd_per_hour"] for r in rows), 4)
    once = [
        (
            f"Inspector ECR initial scans: {a['images_scanned']} images",
            a["images_scanned"],
            price["inspector_ecr_initial"],
        ),
        (
            f"Inspector ECR rescans (new CVEs): up to {a['image_rescans']}",
            a["image_rescans"],
            price["inspector_ecr_rescan"],
        ),
        (
            f"KMS keys while pending deletion: {a['kms_keys']} x up to {a['kms_pending_days']} days (upper bound)",
            a["kms_keys"] * a["kms_pending_days"] * 24,
            price["kms_key_month"] / m,
        ),
    ]
    one_time = [{"item": i, "qty": q, "rate": r, "usd": round(q * r, 4)} for i, q, r in once]
    once_usd = round(sum(r["usd"] for r in one_time), 4)
    nat_h = price["nat_hour"]
    endpoints_h = a["interface_endpoints"] * a["azs"] * price["vpc_endpoint_hour"]
    network = {
        "chosen": {
            "option": "public subnets, no inbound rules, a public IPv4 per node",
            "usd_per_hour": round(a["public_ipv4"] * price["public_ipv4_hour"], 4),
        },
        "nat_gateway": {
            "option": "private subnets behind one NAT gateway",
            "usd_per_hour": round(nat_h, 4),
            "plus_per_gb": price["nat_gb"],
            "phase_data_usd": round(a["pulled_gb"] * price["nat_gb"], 4),
        },
        "endpoints": {
            "option": f"private subnets with {a['interface_endpoints']} interface endpoints in {a['azs']} AZs",
            "usd_per_hour": round(endpoints_h, 4),
            "note": "still no route to quay.io, ghcr.io, mirror.gcr.io or GitHub: a NAT gateway would be needed too",
        },
        "extended_support_instead": {
            "option": "an EKS version in extended support",
            "usd_per_hour": round(price["eks_cluster_hour"] + price["eks_extended_hour"], 4),
        },
    }
    return {
        "assumptions": a,
        "hourly": rows,
        "usd_per_hour": per_hour,
        "one_time": one_time,
        "one_time_usd": once_usd,
        "expected": {"hours": a["hours_expected"], "usd": round(per_hour * a["hours_expected"] + once_usd, 2)},
        "worst": {"hours": a["hours_worst"], "usd": round(per_hour * a["hours_worst"] + once_usd, 2)},
        "network": network,
        "bootstrap_month_usd": round(price["kms_key_month"], 2),
    }


def cmd_p5_prices(args):
    path = Path(args.logdir) / "p5-prices.json"
    if path.exists() and not args.refresh:
        print(f"{path.name} already saved ({json.loads(path.read_text())['fetched_at']}); --refresh to fetch again")
        return 0
    save_prices(path, fetch_prices(P5_OFFER_PRICES, P5_EC2_PRICES))
    return 0


def cmd_p5_estimate(args):
    logs = Path(args.logdir)
    p4, p5 = (json.loads((logs / f).read_text(encoding="utf-8")) for f in ("p4-prices.json", "p5-prices.json"))
    e = p5_estimate(p4, p5)
    print(f"Phase 5 hourly cost (us-east-1 on-demand; prices fetched {p5['fetched_at']}):\n")
    w = max(len(r["item"]) for r in e["hourly"] + e["one_time"])
    for r in e["hourly"]:
        print(f"  {r['item']:<{w}}  {r['qty']:>7g} x ${r['rate']:<10.6g} = ${r['usd_per_hour']:.4f}/h")
    print(f"  {'Total while the cluster runs':<{w}}  {'':>21}   ${e['usd_per_hour']:.4f}/h\n")
    for r in e["one_time"]:
        print(f"  {r['item']:<{w}}  {r['qty']:>7g} x ${r['rate']:<10.6g} = ${r['usd']:.4f}")
    print(
        f"\nExpected for the phase: {e['expected']['hours']} h x ${e['usd_per_hour']:.4f} + ${e['one_time_usd']:.2f} = "
        f"${e['expected']['usd']:.2f} (worst case {e['worst']['hours']} h: ${e['worst']['usd']:.2f})"
    )
    print("\nNetwork options per hour:")
    for k, v in e["network"].items():
        extra = (
            f" + ${v['plus_per_gb']}/GB (about ${v['phase_data_usd']:.2f} for the phase)" if "plus_per_gb" in v else ""
        )
        print(
            f"  {k:<26} ${v['usd_per_hour']:.4f}/h{extra}  {v['option']}" + (f" ({v['note']})" if v.get("note") else "")
        )
    (logs / "p5-cost-estimate.json").write_text(json.dumps(e, indent=1) + "\n", encoding="utf-8")
    print(f"\nwrote {logs / 'p5-cost-estimate.json'}")
    return 0


HEADER_TIME = re.compile(r"\| (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) =====")


def cmd_p5_inputs(args):
    """Measured Phase 5 hours: from the apply step's start (its log header, local time) to when the destroy
    output was written (after teardown). Saves p5-cost-inputs.json."""
    logs = Path(args.logdir)
    m = HEADER_TIME.search((logs / "p5-apply.log").read_text(encoding="utf-8", errors="replace"))
    start = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").astimezone(timezone.utc)
    ends = [p for p in (logs / "p5-destroy2.txt", logs / "p5-destroy.txt") if p.is_file()]
    if not ends:
        raise SystemExit("no p5-destroy.txt yet: run after bash scripts/p5.sh down")
    end_file = ends[0]
    end = datetime.fromtimestamp(end_file.stat().st_mtime, timezone.utc)
    images = {
        "old": (logs / "p5-old-digest.txt").read_text().strip(),
        "patched": (logs / "p5-new-digest.txt").read_text().strip(),
        "unsigned": json.loads((logs / "p5-unsigned-test.json").read_text())["unsigned_digest"],
    }
    start_s, end_s = start.strftime("%Y-%m-%dT%H:%M:%SZ"), end.strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {
        "start": start_s,
        "start_basis": "p5-apply.log header (the apply step started: bootstrap, then the eks stack)",
        "end": end_s,
        "end_basis": f"{end_file.name} written (destroy finished)",
        "hours": hours(start_s, end_s),
        "images_scanned": len(set(images.values())),
        "images": images,
    }
    (logs / "p5-cost-inputs.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(doc, indent=1))
    return 0


def p5_model(est, inputs):
    """Phase 5 expected cost from the measured hours and the estimate's rates (pure)."""
    h = inputs["hours"]
    once = [dict(r) for r in est["one_time"]]
    rate = next(r["rate"] for r in once if r["item"].startswith("Inspector ECR initial"))
    for r in once:
        if r["item"].startswith("Inspector ECR initial"):
            r.update(
                item=f"Inspector ECR initial scans: {inputs['images_scanned']} images (measured)",
                qty=inputs["images_scanned"],
                usd=round(inputs["images_scanned"] * rate, 4),
            )
    hourly = [{**r, "usd": round(r["usd_per_hour"] * h, 4)} for r in est["hourly"]]
    total = round(sum(r["usd"] for r in hourly) + sum(r["usd"] for r in once), 2)
    return {
        "hours": h,
        "window": {"start": inputs["start"], "end": inputs["end"]},
        "usd_per_hour": est["usd_per_hour"],
        "hourly": hourly,
        "one_time": once,
        "total_usd": total,
        "estimate_before": {"expected": est["expected"], "worst": est["worst"]},
    }


def p5_actual(ce):
    """Cost Explorer for the Phase 5 days, by service and by usage type (pure)."""
    by_service, by_usage, days = {}, {}, {}
    for r in ce["by_service_daily"]["ResultsByTime"]:
        for g in r.get("Groups", []):
            usd = float(g["Metrics"]["UnblendedCost"]["Amount"])
            by_service[g["Keys"][0]] = by_service.get(g["Keys"][0], 0.0) + usd
            days[r["TimePeriod"]["Start"]] = days.get(r["TimePeriod"]["Start"], 0.0) + usd
    for r in ce["by_usage_daily"]["ResultsByTime"]:
        for g in r.get("Groups", []):
            usd = float(g["Metrics"]["UnblendedCost"]["Amount"])
            by_usage[g["Keys"][0]] = by_usage.get(g["Keys"][0], 0.0) + usd
    est = [r["TimePeriod"]["Start"] for r in ce["by_service_daily"]["ResultsByTime"] if r.get("Estimated")]
    return {
        "by_service": {k: round(v, 4) for k, v in sorted(by_service.items(), key=lambda x: -x[1])},
        "by_usage_type": {k: round(v, 4) for k, v in sorted(by_usage.items(), key=lambda x: -x[1]) if v >= 0.0005},
        "by_day": {k: round(v, 4) for k, v in sorted(days.items())},
        "eks_usd": round(sum(v for k, v in by_usage.items() if "AmazonEKS" in k), 4),
        "t3_medium_usd": round(sum(v for k, v in by_usage.items() if k.endswith("BoxUsage:t3.medium")), 4),
        "total_usd": round(sum(by_service.values()), 2),
        "estimated_days": est,
    }


def cmd_p5_actual(args):
    logs = Path(args.logdir)
    path = logs / "p5-cost-ce.json"
    if path.exists() and not args.refresh:
        print(
            f"{path.name} already saved ({json.loads(path.read_text())['fetched_at']}); --refresh to query again ($0.01 a request)"
        )
        return 0
    inp = json.loads((logs / "p5-cost-inputs.json").read_text())
    start = inp["start"][:10]
    end = (date.fromisoformat(inp["end"][:10]) + timedelta(days=1)).isoformat()
    base = [
        "get-cost-and-usage",
        "--time-period",
        f"Start={start},End={end}",
        "--metrics",
        "UnblendedCost",
        "--granularity",
        "DAILY",
    ]
    by_service = aws_json("ce", *base, "--group-by", "Type=DIMENSION,Key=SERVICE")
    by_usage = aws_json("ce", *base, "--group-by", "Type=DIMENSION,Key=USAGE_TYPE")
    doc = {
        "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "period": {"start": start, "end_exclusive": end},
        "requests": 2,
        "request_cost_usd": 0.02,
        "scope": "account, the Phase 5 days (UTC); the Project tag is not an active cost allocation tag",
        "by_service_daily": by_service,
        "by_usage_daily": by_usage,
    }
    path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    a = p5_actual(doc)
    print(
        f"Cost Explorer {start} to {end} (end exclusive): {money(a['total_usd'])} account-level; EKS {money(a['eks_usd'])},"
        f" t3.medium {money(a['t3_medium_usd'])}; estimated days {a['estimated_days']}"
    )
    print(f"wrote {path}")
    return 0


def p5_markdown(pm, pa, ce):
    lines = [
        "",
        "## Phase 5 (EKS)",
        "",
        "From [`p5-cost-estimate.json`](evidence/p5-cost-estimate.json) (the rates, priced before the plan),"
        " [`p5-cost-inputs.json`](evidence/p5-cost-inputs.json) (measured hours) and"
        + (
            f" [`p5-cost-ce.json`](evidence/p5-cost-ce.json) (Cost Explorer, fetched {ce['fetched_at']})."
            if ce
            else " no Cost Explorer data yet."
        ),
        "",
        f"- **Cluster window:** {pm['window']['start']} to {pm['window']['end']}, **{pm['hours']} h** (estimate before the"
        f" plan: {pm['estimate_before']['expected']['hours']} h expected, {pm['estimate_before']['worst']['hours']} h worst).",
        f"- **Expected (model): {money(pm['total_usd'])}** = {pm['hours']} h x {money(pm['usd_per_hour'])}/h plus one-time"
        f" items (estimate before the plan: {money(pm['estimate_before']['expected']['usd'])} expected,"
        f" {money(pm['estimate_before']['worst']['usd'])} worst).",
    ]
    if pa:
        lines += [
            f"- **Actual (Cost Explorer), {ce['period']['start']} to {ce['period']['end_exclusive']} (end exclusive):"
            f" {money(pa['total_usd'])}**, account-level, so it includes the bootstrap stacks and anything else that ran"
            f" those days. EKS control plane {money(pa['eks_usd'])}, t3.medium nodes {money(pa['t3_medium_usd'])}."
            + (
                f" Cost Explorer marks {', '.join(pa['estimated_days'])} estimated: it can lag by up to 24 hours."
                if pa["estimated_days"]
                else ""
            ),
        ]
    lines += [
        "",
        "| Item | Rate | Expected |",
        "|---|---:|---:|",
        *[f"| {r['item']} | {money(r['usd_per_hour'])}/h | {money(r['usd'])} |" for r in pm["hourly"]],
        *[f"| {r['item']} | | {money(r['usd'])} |" for r in pm["one_time"]],
        f"| **Total** | **{money(pm['usd_per_hour'])}/h** | **{money(pm['total_usd'])}** |",
        "",
    ]
    if pa:
        lines += [
            "| Service (Cost Explorer) | Actual |",
            "|---|---:|",
            *[f"| {k} | {money(v)} |" for k, v in pa["by_service"].items() if v >= 0.005],
            "",
        ]
    return lines


# --- actual (Cost Explorer) ------------------------------------------------------------------------------
TAG = ("Project", "patchproof-vuln-remediation")


def cmd_actual(args):
    path = Path(args.logdir) / "p4-cost-ce.json"
    if path.exists() and not args.refresh:
        print(
            f"{path.name} already saved ({json.loads(path.read_text())['fetched_at']}); --refresh to query again ($0.01 a request)"
        )
        return 0
    n = 0
    calls = []

    def ce(*a):
        nonlocal n
        if n >= MAX_CE_REQUESTS:
            raise SystemExit(f"stopped: {MAX_CE_REQUESTS} Cost Explorer requests already made")
        n += 1
        res = aws_json("ce", *a)
        calls.append({"request": list(a), "response": res})
        return res

    end = (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat()  # End is exclusive
    period = f"Start={START},End={end}"
    tags = ce("list-cost-allocation-tags", "--tag-keys", TAG[0], "--type", "UserDefined")
    active = any(t["TagKey"] == TAG[0] and t["Status"] == "Active" for t in tags.get("CostAllocationTags", []))
    base = ["get-cost-and-usage", "--time-period", period, "--metrics", "UnblendedCost"]
    by_service = ce(*base, "--granularity", "DAILY", "--group-by", "Type=DIMENSION,Key=SERVICE")
    tag_filter = json.dumps({"Tags": {"Key": TAG[0], "Values": [TAG[1]], "MatchOptions": ["EQUALS"]}})
    tagged = None
    if active:
        tagged = ce(*base, "--granularity", "DAILY", "--group-by", "Type=DIMENSION,Key=SERVICE", "--filter", tag_filter)
    by_usage = ce(
        *base,
        "--granularity",
        "MONTHLY",
        "--group-by",
        "Type=DIMENSION,Key=USAGE_TYPE",
        *(["--filter", tag_filter] if active else []),
    )
    doc = {
        "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "period": {"start": START, "end_exclusive": end},
        "requests": n,
        "request_cost_usd": round(n * 0.01, 2),
        "project_tag_active": active,
        "scope": "Project tag" if active else "account (the Project tag is not an active cost allocation tag)",
        "by_service_daily": by_service,
        "by_service_daily_tagged": tagged,
        "by_usage_type": by_usage,
        "cost_allocation_tags": tags,
        "calls": [c["request"] for c in calls],
    }
    path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(
        f"Cost Explorer: {n} requests (${doc['request_cost_usd']:.2f}); Project tag active: {active}; scope: {doc['scope']}"
    )
    print(f"wrote {path}")
    return 0


# --- report (offline, from docs/evidence) --------------------------------------------------------------
# Cost Explorer SERVICE names, grouped the way the model is
SERVICE_GROUP = {
    "Amazon Elastic Compute Cloud - Compute": "EC2 instances",
    "EC2 - Other": "EBS volumes and snapshots",
    "Amazon Virtual Private Cloud": "Public IPv4",
    "Amazon Inspector": "Inspector",
    "Amazon EC2 Container Registry (ECR)": "ECR",
    "AWS Key Management Service": "KMS",
    "Amazon Simple Storage Service": "S3",
    "Amazon DynamoDB": "DynamoDB",
    "AWS Lambda": "Lambda",
    "AmazonCloudWatch": "CloudWatch",
    "Amazon EventBridge": "EventBridge",
    "CloudWatch Events": "EventBridge",
    "AWS Cost Explorer": "Cost Explorer",
    "AWS Systems Manager": "Systems Manager",
    "Tax": "Tax",
}


# Cost Explorer usage types: what the model prices, what PatchProof used but the model does not price, and
# what belongs to the account's other projects (PatchProof never had a NAT gateway, EKS, a load balancer,
# t3.medium or Spot instances, Secrets Manager, or anything outside us-east-1)
USAGE_CLASS = [
    (
        r"AmazonEKS|NatGateway|BoxUsage:t3\.medium|SpotUsage|LoadBalancer|SecretsManager|^us-west-|^USW2-|Route53|HostedZone|DNS-Queries",
        "other projects",
    ),
    (
        r"^BoxUsage:t3\.(micro|small)$|PublicIPv4:InUseAddress|EBS:VolumeUsage\.gp3|EBS:SnapshotUsage|EC2-Scanning$|container-image-(initial-scan|re-scan)$|^us-east-1-KMS-Keys$|^CW:(MetricMonitorUsage|Requests|GMD-Metrics)$",
        "modeled",
    ),
    (
        r"RequestUnits|Requests-Tier|TimedStorage|Lambda|Request$|Events|DataProcessing|TimedStorage-ByteHrs|-Bytes$|CPUCredits|KMS-Requests|APIRequest",
        "PatchProof or shared, not modeled",
    ),
]


def usage_class(usage):
    for rx, cls in USAGE_CLASS:
        if re.search(rx, usage):
            return cls
    return "unclassified"


def usage_of(row):
    g, item = row["group"], row["item"]
    if g == "EC2 instances":
        return "BoxUsage:" + item.split()[0]
    return {
        "Public IPv4": "USE1-PublicIPv4:InUseAddress",
        "KMS": "us-east-1-KMS-Keys",
    }.get(g) or (
        "EBS:VolumeUsage.gp3"
        if item.startswith("gp3")
        else "EBS:SnapshotUsage"
        if "snapshot" in item
        else "USE1-EC2-Scanning"
        if item.startswith("EC2 scanning")
        else "USE1-container-image-initial-scan"
        if item.startswith("ECR initial")
        else "CW:MetricMonitorUsage"
        if "custom metrics" in item
        else "CW:Requests"
        if item.startswith("PutMetricData")
        else "CW:GMD-Metrics"
        if item.startswith("GetMetricData")
        else None
    )


def usage_view(m, ce):
    """Expected against actual by Cost Explorer usage type, with each usage type's class (pure)."""
    act = {}
    for r in ce["by_usage_type"]["ResultsByTime"]:
        for g in r.get("Groups", []):
            act[g["Keys"][0]] = act.get(g["Keys"][0], 0.0) + float(g["Metrics"]["UnblendedCost"]["Amount"])
    exp = {}
    for r in m["rows"]:
        exp[r["usage"]] = exp.get(r["usage"], 0.0) + r["usd"]
    rows = [
        {
            "usage": u,
            "class": usage_class(u),
            "expected": round(exp[u], 4) if u in exp else None,
            "actual": round(act.get(u, 0.0), 4),
        }
        for u in sorted(set(exp) | set(act))
    ]
    tot = {}
    for r in rows:
        tot[r["class"]] = round(tot.get(r["class"], 0.0) + r["actual"], 4)
    return {"rows": rows, "actual_by_class": tot, "expected_modeled": round(sum(exp.values()), 2)}


def load(rel, evid=EVID):
    return json.loads((Path(evid) / rel).read_text(encoding="utf-8"))


def model(inputs, prices, publish=None, dash_check=None, dashboards=None):
    """Expected cost per phase and line item (pure)."""
    price = {k: v["usd"] for k, v in prices["prices"].items()}
    month = HOURS_PER_MONTH
    rows, idle = [], {}
    for ph, p in inputs["phases"].items():
        ec2, ipv4, ebs, insp = {}, 0.0, 0.0, 0.0
        for s in p["segments"]:
            k = f"ec2_{s['type']}_{s['os']}"
            ec2[k] = ec2.get(k, 0.0) + s["hours"]
            ipv4 += s["hours"] if s["public_ip"] else 0
            ebs += s["hours"] * s["root_gib"]
            insp += s["hours"]
        for k, h in sorted(ec2.items()):
            rows.append(
                {
                    "phase": ph,
                    "group": "EC2 instances",
                    "item": f"{k[4:].replace('_', ' ')}: {h:.2f} instance-h",
                    "qty": h,
                    "rate": price[k],
                    "usd": h * price[k],
                }
            )
        rows.append(
            {
                "phase": ph,
                "group": "Public IPv4",
                "item": f"{ipv4:.2f} address-h",
                "qty": ipv4,
                "rate": price["public_ipv4_hour"],
                "usd": ipv4 * price["public_ipv4_hour"],
            }
        )
        rate = price["ebs_gp3_gb_month"] / month
        rows.append(
            {
                "phase": ph,
                "group": "EBS volumes and snapshots",
                "item": f"gp3 root volumes: {ebs:.1f} GiB-h",
                "qty": ebs,
                "rate": rate,
                "usd": ebs * rate,
            }
        )
        if p["amis"]:
            gbh = sum(a["gib"] * a["hours"] for a in p["amis"])
            rate = price["ebs_snapshot_gb_month"] / month
            rows.append(
                {
                    "phase": ph,
                    "group": "EBS volumes and snapshots",
                    "item": f"{len(p['amis'])} pre-patch AMI snapshots: {gbh:.1f} GiB-h (upper bound)",
                    "qty": gbh,
                    "rate": rate,
                    "usd": gbh * rate,
                }
            )
        rows.append(
            {
                "phase": ph,
                "group": "Inspector",
                "item": f"EC2 scanning: {insp:.2f} instance-h",
                "qty": insp,
                "rate": price["inspector_ec2_hour"],
                "usd": insp * price["inspector_ec2_hour"],
            }
        )
        n = len(p["images"])
        rows.append(
            {
                "phase": ph,
                "group": "Inspector",
                "item": f"ECR initial scans: {n} image(s)",
                "qty": n,
                "rate": price["inspector_ecr_initial"],
                "usd": n * price["inspector_ecr_initial"],
            }
        )
        # idle cost per hour: the fleet as it stood at the end of the phase
        last = {}
        for s in p["segments"]:
            if s["end"] == p["window"]["end"]:
                last[s["instance"]] = s
        idle[ph] = {
            "instances": len(last),
            "usd_per_hour": sum(
                price[f"ec2_{s['type']}_{s['os']}"]
                + (price["public_ipv4_hour"] if s["public_ip"] else 0)
                + s["root_gib"] * price["ebs_gp3_gb_month"] / month
                + price["inspector_ec2_hour"]
                for s in last.values()
            ),
        }
    boot_h = hours(inputs["bootstrap_since"], max(p["window"]["end"] for p in inputs["phases"].values()))
    rows.append(
        {
            "phase": "bootstrap",
            "group": "KMS",
            "item": f"1 customer managed key: {boot_h:.1f} h",
            "qty": boot_h,
            "rate": price["kms_key_month"] / month,
            "usd": boot_h * price["kms_key_month"] / month,
        }
    )
    if publish:
        m = publish["metrics"]
        rate = price["cw_metric_month"] / month
        rows.append(
            {
                "phase": "p4",
                "group": "CloudWatch",
                "item": f"{m} custom metrics, 1 hour sent (before the 10-metric free tier)",
                "qty": m,
                "rate": rate,
                "usd": m * rate,
            }
        )
        rows.append(
            {
                "phase": "p4",
                "group": "CloudWatch",
                "item": f"PutMetricData: {publish['requests']} request(s)",
                "qty": publish["requests"],
                "rate": price["cw_requests"],
                "usd": publish["requests"] * price["cw_requests"],
            }
        )
    if dash_check:
        q = dash_check["metrics_requested"]
        rows.append(
            {
                "phase": "p4",
                "group": "CloudWatch",
                "item": f"GetMetricData: {q} metrics requested (dash-check)",
                "qty": q,
                "rate": price["cw_gmd_metrics"],
                "usd": q * price["cw_gmd_metrics"],
            }
        )
    for r in rows:
        r["usd"] = round(r["usd"], 4)
        r["usage"] = usage_of(r)
    total = round(sum(r["usd"] for r in rows), 2)
    dash = None
    if dashboards is not None:
        free = int(float(prices["prices"]["cw_free_dashboards"]["end"]))
        dash = {"before": dashboards["count"], "free": free, "within_free_tier": dashboards["count"] + 1 <= free}
    return {
        "rows": rows,
        "total_usd": total,
        "idle_per_hour": {k: round(v["usd_per_hour"], 4) for k, v in idle.items()},
        "idle_instances": {k: v["instances"] for k, v in idle.items()},
        "bootstrap_month_usd": round(price["kms_key_month"], 2),
        "dashboard": dash,
    }


def actual(ce):
    """Cost Explorer totals by model group and by day (pure)."""
    src = ce["by_service_daily_tagged"] or ce["by_service_daily"]
    groups, days, unmapped, by_service = {}, {}, {}, {}
    for r in src["ResultsByTime"]:
        day = r["TimePeriod"]["Start"]
        for g in r.get("Groups", []):
            svc = g["Keys"][0]
            usd = float(g["Metrics"]["UnblendedCost"]["Amount"])
            grp = SERVICE_GROUP.get(svc)
            if grp is None:
                unmapped[svc] = unmapped.get(svc, 0.0) + usd
                grp = "Other services"
            groups[grp] = groups.get(grp, 0.0) + usd
            by_service[svc] = by_service.get(svc, 0.0) + usd
            days[day] = days.get(day, 0.0) + usd
    estimated = [r["TimePeriod"]["Start"] for r in src["ResultsByTime"] if r.get("Estimated")]
    return {
        "by_group": {k: round(v, 4) for k, v in sorted(groups.items())},
        "by_day": {k: round(v, 4) for k, v in sorted(days.items())},
        "unmapped_services": {k: round(v, 4) for k, v in sorted(unmapped.items())},
        "by_service": {k: round(v, 4) for k, v in sorted(by_service.items(), key=lambda x: -x[1])},
        "total_usd": round(sum(groups.values()), 2),
        "estimated_days": estimated,
    }


def money(v):
    return f"${v:,.2f}" if abs(v) >= 0.01 or v == 0 else f"${v:.4f}"


def markdown(m, a, inputs, prices, ce):
    exp = {}
    for r in m["rows"]:
        exp[r["group"]] = exp.get(r["group"], 0.0) + r["usd"]
    lines = [
        "# PatchProof cost report",
        "",
        f"Generated by `scripts/cost.py report` from [`p4-cost-inputs.json`](evidence/p4-cost-inputs.json) (fleet hours from the run logs),"
        f" [`p4-prices.json`](evidence/p4-prices.json) (us-east-1 on-demand prices, fetched {prices['fetched_at']}) and"
        f" [`p4-cost-ce.json`](evidence/p4-cost-ce.json) (Cost Explorer, fetched {ce['fetched_at']}).",
        "",
        "## Actual against expected",
        "",
        f"- **Actual (Cost Explorer), {ce['period']['start']} to {ce['period']['end_exclusive']} (end exclusive): {money(a['total_usd'])}**, scope: {ce['scope']}.",
        f"- **Expected (model): {money(m['total_usd'])}.**",
        f"- Cost Explorer requests made for this report: **{ce['requests']}** (${ce['request_cost_usd']:.2f} at $0.01 each). They are dated {ce['fetched_at'][:10]} (UTC),"
        " so they are not in these figures yet; the Cost Explorer line below is earlier requests.",
        "- Cost Explorer can lag by up to 24 hours, so the most recent day (Phase 3's teardown day) is incomplete and"
        " the actual is low there"
        + (
            f" (Cost Explorer marks these days estimated: {', '.join(a['estimated_days'])})."
            if a["estimated_days"]
            else "."
        ),
        f"- {START} is before PatchProof's bootstrap ({inputs['bootstrap_since']}): that day's {money(a['by_day'].get(START, 0))} is other projects'.",
    ]
    if not ce["project_tag_active"]:
        lines.append(
            "- The `Project` tag is not an active cost allocation tag, so these are **account-level** costs for those days."
            " They also include other projects' bootstrap stacks in the same account (state buckets, KMS keys)."
        )
    u = usage_view(m, ce)
    c = u["actual_by_class"]
    lines += [
        "",
        f"Of the actual, **{money(c.get('other projects', 0))} is other projects'** (usage PatchProof never had: NAT gateway, EKS,"
        f" t3.medium and Spot nodes, a load balancer, Secrets Manager, us-west-2), **{money(c.get('modeled', 0))} is in usage types the"
        f" model prices** ({money(u['expected_modeled'])} expected), and **{money(c.get('PatchProof or shared, not modeled', 0))} is"
        " PatchProof's or shared usage the model does not price** (DynamoDB, S3 requests, data transfer, CPU credits, KMS requests,"
        " Cost Explorer)" + (f", plus {money(c['unclassified'])} unclassified." if c.get("unclassified") else "."),
        "",
        "| Usage type | Class | Expected | Actual |",
        "|---|---|---:|---:|",
        *[
            f"| `{r['usage']}` | {r['class']} | {money(r['expected']) if r['expected'] is not None else '-'} | {money(r['actual'])} |"
            for r in u["rows"]
            if r["expected"] is not None or r["actual"] >= 0.005
        ],
        f"| **Total** | | **{money(m['total_usd'])}** | **{money(a['total_usd'])}** |",
        "",
        "Usage types under $0.005 with nothing expected are left out of the table; they are in the total.",
        "",
        "Not modeled (no usage counts were saved, so no number is claimed): Lambda, DynamoDB, EventBridge, S3 requests and"
        " storage, ECR storage, CloudWatch Logs, Inspector rescans, data transfer. Cost Explorer's figure for them is the actual.",
        "",
        "### By service (Cost Explorer's names)",
        "",
        "| Service | Actual |",
        "|---|---:|",
        *[f"| {k} | {money(v)} |" for k, v in a["by_service"].items() if v >= 0.005],
        "",
        "## Actual by day",
        "",
        "| Day (UTC) | Actual |",
        "|---|---:|",
        *[f"| {d} | {money(v)} |" for d, v in a["by_day"].items()],
        "",
        "## Expected, line by line",
        "",
        "| Phase | Group | Item | Rate | Cost |",
        "|---|---|---|---:|---:|",
        *[f"| {r['phase']} | {r['group']} | {r['item']} | {r['rate']:.6g} | {money(r['usd'])} |" for r in m["rows"]],
        "",
        "## Idle cost per hour, by phase",
        "",
        "The fleet as it stood at the end of each phase (EC2, public IPv4, gp3 root volumes and Inspector scanning),"
        " plus the bootstrap stack. Nothing else in PatchProof bills by the hour.",
        "",
        "| Phase | Instances | Fleet $/h | With bootstrap $/h |",
        "|---|---:|---:|---:|",
    ]
    boot_h = m["bootstrap_month_usd"] / HOURS_PER_MONTH
    for ph, v in m["idle_per_hour"].items():
        w = inputs["phases"][ph]["window"]
        lines.append(
            f"| {ph} ({w['start']} to {w['end']}) | {m['idle_instances'][ph]} | {money(v)} | {money(v + boot_h)} |"
        )
    lines += [
        "",
        f"**Bootstrap stack, kept between phases: about {money(m['bootstrap_month_usd'])}/month** (the KMS key at"
        f" ${prices['prices']['kms_key_month']['usd']:g}/month; the state bucket's storage and requests round to $0.00).",
    ]
    if m["dashboard"]:
        d = m["dashboard"]
        lines += [
            "",
            f"**Phase 4 dashboard:** the account had {d['before']} dashboard(s) before `dash-apply`; the free tier covers {d['free']}"
            f" (up to 50 metrics each), so `patchproof-sla` {'is within it ($0.00)' if d['within_free_tier'] else 'is billed at $3.00 per month, by the hour'}."
            " Custom metrics cannot be deleted: with no new data they stop billing (they bill only in hours when data is sent),"
            " leave the console list after 2 weeks and expire after 15 months.",
        ]
    lines += ["", "## Prices used (us-east-1, on demand)", "", "| Key | Price | Unit | Source |", "|---|---:|---|---|"]
    for k, v in prices["prices"].items():
        lines.append(
            f"| `{k}` | ${v['usd']:.6g} | {v['unit']} | {v['source']}{', ' + v['publication'] if v.get('publication') else ''} |"
        )
    lines += [
        "",
        "## Method",
        "",
        *[f"- {n}" for n in inputs["notes"]],
        f"- A month is {HOURS_PER_MONTH} hours for prices quoted per month.",
        "",
    ]
    return "\n".join(lines)


def cmd_report(args):
    evid, docs = Path(args.evid), Path(args.docs)
    inputs, prices, ce = load("p4-cost-inputs.json", evid), load("p4-prices.json", evid), load("p4-cost-ce.json", evid)
    opt = {
        k: load(f, evid) if (evid / f).is_file() else None
        for k, f in (
            ("publish", "p4-publish.json"),
            ("dash_check", "p4-dash-check.json"),
            ("dashboards", "p4-dashboards.json"),
        )
    }
    m = model(inputs, prices, **opt)
    a = actual(ce)
    doc = {
        "expected": m,
        "actual": a,
        "by_usage_type": usage_view(m, ce),
        "requests": ce["requests"],
        "scope": ce["scope"],
    }
    md = markdown(m, a, inputs, prices, ce)
    if (evid / "p5-cost-estimate.json").is_file() and (evid / "p5-cost-inputs.json").is_file():
        pm = p5_model(load("p5-cost-estimate.json", evid), load("p5-cost-inputs.json", evid))
        ce5 = load("p5-cost-ce.json", evid) if (evid / "p5-cost-ce.json").is_file() else None
        pa = p5_actual(ce5) if ce5 else None
        doc["phase5"] = {"expected": pm, "actual": pa}
        md += "\n".join(p5_markdown(pm, pa, ce5))
        print(
            f"phase 5: {pm['hours']} h, expected {money(pm['total_usd'])}"
            + (f", actual {money(pa['total_usd'])} (account)" if pa else "")
        )
    (evid / "cost.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    (docs / "cost-report.md").write_text(md, encoding="utf-8")
    print(
        f"expected {money(m['total_usd'])}, actual {money(a['total_usd'])} ({ce['scope']}); Cost Explorer requests: {ce['requests']}"
    )
    print(
        "idle $/h: "
        + ", ".join(f"{k} {money(v)}" for k, v in m["idle_per_hour"].items())
        + f"; bootstrap {money(m['bootstrap_month_usd'])}/month"
    )
    print(f"wrote {docs / 'cost-report.md'}, {evid / 'cost.json'}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("inputs")
    i.add_argument("--logdir", default=str(LOGDIR))
    for name in ("prices", "actual", "p5-prices", "p5-actual"):
        p = sub.add_parser(name)
        p.add_argument("--logdir", default=str(LOGDIR))
        p.add_argument("--refresh", action="store_true")
    sub.add_parser("p5-estimate").add_argument("--logdir", default=str(LOGDIR))
    sub.add_parser("p5-inputs").add_argument("--logdir", default=str(LOGDIR))
    r = sub.add_parser("report")
    r.add_argument("--evid", default=str(EVID))
    r.add_argument("--docs", default=str(DOCS))
    a = ap.parse_args(argv)
    return {
        "inputs": cmd_inputs,
        "prices": cmd_prices,
        "actual": cmd_actual,
        "report": cmd_report,
        "p5-prices": cmd_p5_prices,
        "p5-estimate": cmd_p5_estimate,
        "p5-inputs": cmd_p5_inputs,
        "p5-actual": cmd_p5_actual,
    }[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
