"""Normalize Amazon Inspector findings into the PatchProof findings table.

Ways in:
  * EventBridge: one "Inspector2 Finding" event per created or updated finding. Once
                 threat data exists (Phase 2) the item is also enriched and scored.
  * Backfill:    {"backfill": true} pages through inspector2 ListFindings (every status)
                 and writes them all. This is also the recovery path if an event was
                 ever lost, so the function needs no dead-letter queue.
  * Phase 2 passes over the whole table (threaded UpdateItem, changed items only):
                 {"enrich": true}   KEV + EPSS attributes
                 {"score": true}    risk score, tier, due date, reason; then the
                                    remediation units to s3://<intel>/units/latest.json
                 {"refresh": true}  both, in one pass (the daily schedule runs this)

One item per (finding, vulnerable package). Every write is UpdateItem SET of the
attributes it owns, so attributes written by the other paths are kept.
"""

import json
import logging
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from decimal import Decimal

import boto3
import intel as intel_mod
import scoring
import units as units_mod

log = logging.getLogger()
log.setLevel(logging.INFO)

TABLE_NAME = os.environ.get("TABLE_NAME", "patchproof-findings")
WORKERS = int(os.environ.get("WRITE_WORKERS", "16"))
# finding_arn -> every (finding, package) item of that finding (KEYS_ONLY plus status)
FINDING_INDEX = "finding-arn-index"
GONE_REASON = "package no longer listed in the finding"
CONTEXT_TAGS = {"PatchGroup": "patch_group", "Criticality": "criticality", "Exposure": "exposure"}  # tag -> field
STATUS_MAP = {"ACTIVE": "OPEN", "CLOSED": "CLOSED", "SUPPRESSED": "SUPPRESSED"}
RESOURCE_KIND = {"AWS_EC2_INSTANCE": "EC2", "AWS_ECR_CONTAINER_IMAGE": "ECR_IMAGE"}
# How Inspector writes times in EventBridge events. The first is what the live events
# actually carry ("Thu Dec 24 07:06:10.934 UTC 2026", seen in this project's Lambda logs);
# the others are accepted too, so a format change never stops ingestion.
EVENT_TIME_FORMATS = (
    "%a %b %d %H:%M:%S.%f UTC %Y",
    "%a %b %d %H:%M:%S UTC %Y",
    "%b %d, %Y, %I:%M:%S %p",
)


# --- small helpers ----------------------------------------------------------------
def parse_time(text):
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        pass
    for fmt in EVENT_TIME_FORMATS:
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def to_iso(value):
    """datetime (API) or string (event) -> 'YYYY-MM-DDTHH:MM:SSZ' in UTC. None stays None.

    An unknown string format is kept as it is (and logged) rather than failing the finding.
    """
    if value is None:
        return None
    if isinstance(value, str):
        parsed = parse_time(value)
        if parsed is None:
            log.warning("unknown time format, stored raw: %r", value)
            return value
        value = parsed
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def dec(value):
    """DynamoDB takes Decimal, not float."""
    return None if value is None else Decimal(str(value))


def package_version(pkg):
    """Version as the package manager shows it: [epoch:]version[-release]."""
    version = pkg.get("version") or ""
    if pkg.get("release"):
        version = f"{version}-{pkg['release']}"
    if pkg.get("epoch"):
        version = f"{pkg['epoch']}:{version}"
    return version or None


def best_cvss(cvss_list):
    """Highest CVSS v3.x base score (NVD preferred when tied); falls back to any version.

    Returns (score, version, vector).
    """
    if not cvss_list:
        return None, None, None
    v3 = [c for c in cvss_list if str(c.get("version", "")).startswith("3")] or cvss_list
    best = max(v3, key=lambda c: (c.get("baseScore") or 0, c.get("source") == "NVD"))
    return best.get("baseScore"), best.get("version"), best.get("scoringVector")


# --- resource context (PatchGroup / Criticality / Exposure) -------------------------
class TagLookup:
    """Finds the risk-context tags for a finding's resource, with a per-invocation cache.

    EC2 findings usually carry the instance tags already; ECR images have no tags of their
    own, so the repository's tags are used.
    """

    def __init__(self, ec2=None, ecr=None):
        self._ec2, self._ecr, self._cache = ec2, ecr, {}

    @property
    def ec2(self):
        self._ec2 = self._ec2 or boto3.client("ec2")
        return self._ec2

    @property
    def ecr(self):
        self._ecr = self._ecr or boto3.client("ecr")
        return self._ecr

    def for_resource(self, finding, resource):
        tags = dict(resource.get("tags") or {})
        kind = resource.get("type")
        if kind == "AWS_ECR_CONTAINER_IMAGE":
            repo = resource["details"]["awsEcrContainerImage"]["repositoryName"]
            partition = finding.get("findingArn", "arn:aws").split(":")[1]
            arn = f"arn:{partition}:ecr:{resource['region']}:{finding['awsAccountId']}:repository/{repo}"
            tags = {**self._lookup(arn, self._ecr_tags), **tags}
        elif kind == "AWS_EC2_INSTANCE" and not all(t in tags for t in [*CONTEXT_TAGS, "Name"]):
            tags = {**self._lookup(resource["id"], self._ec2_tags), **tags}
        return tags

    def _lookup(self, key, fetch):
        if key not in self._cache:
            try:
                self._cache[key] = fetch(key)
            except Exception:  # missing permission or resource already gone: keep going
                log.warning("tag lookup failed for %s", key, exc_info=True)
                self._cache[key] = {}
        return self._cache[key]

    def _ec2_tags(self, instance_id):
        out = self.ec2.describe_tags(Filters=[{"Name": "resource-id", "Values": [instance_id]}])
        return {t["Key"]: t["Value"] for t in out.get("Tags", [])}

    def _ecr_tags(self, repo_arn):
        out = self.ecr.list_tags_for_resource(resourceArn=repo_arn)
        return {t["Key"]: t["Value"] for t in out.get("tags", [])}


def resource_fields(resource, tags):
    kind = RESOURCE_KIND.get(resource.get("type"), resource.get("type"))
    details = resource.get("details") or {}
    if kind == "ECR_IMAGE":
        img = details["awsEcrContainerImage"]
        rid = f"{img['repositoryName']}@{img['imageHash']}"
        image_tags = img.get("imageTags") or ["untagged"]
        name = f"{img['repositoryName']}:{image_tags[0]}"
        platform = img.get("platform")
    else:
        rid = resource.get("id")
        name = tags.get("Name", rid)
        platform = (details.get("awsEc2Instance") or {}).get("platform")
    # The OS decides the patch action, so it is part of a remediation unit's key
    return {"resource_id": rid, "resource_type": kind, "resource_name": name, "platform": platform or "unknown"}


# --- the normalized schema ----------------------------------------------------------
def normalize(finding, tags_for):
    """Inspector finding -> list of table items (one per vulnerable package).

    tags_for(finding, resource) returns that resource's tags.
    """
    resource = (finding.get("resources") or [{}])[0]
    tags = tags_for(finding, resource)
    pvd = finding.get("packageVulnerabilityDetails") or {}
    cvss, cvss_version, cvss_vector = best_cvss(pvd.get("cvss"))
    fid = finding["findingArn"].rsplit("/", 1)[-1]

    base = {
        "source": "inspector",
        "finding_arn": finding["findingArn"],
        "finding_type": finding.get("type"),
        "cve": pvd.get("vulnerabilityId") or finding.get("title") or finding.get("type") or "UNKNOWN",
        "title": finding.get("title"),
        "severity": finding.get("severity", "UNTRIAGED"),
        "cvss": dec(cvss),
        "cvss_version": cvss_version,
        "cvss_vector": cvss_vector,
        "inspector_score": dec(finding.get("inspectorScore")),
        "epss": dec((finding.get("epss") or {}).get("score")),
        "exploit_available": finding.get("exploitAvailable"),
        "fix_available": finding.get("fixAvailable"),
        **resource_fields(resource, tags),
        **{field: tags.get(tag, "unknown") for tag, field in CONTEXT_TAGS.items()},
        "first_seen": to_iso(finding.get("firstObservedAt")),
        "last_seen": to_iso(finding.get("lastObservedAt")),
        "inspector_updated_at": to_iso(finding.get("updatedAt")),
        "status": STATUS_MAP.get(finding.get("status"), finding.get("status")),
    }

    packages = pvd.get("vulnerablePackages") or []
    if not packages:  # e.g. a network-reachability finding: no package
        return [
            {
                **base,
                "finding_id": fid,
                "package": None,
                "package_version": None,
                "fixed_version": None,
                "package_manager": None,
            }
        ]
    return [
        {
            **base,
            "finding_id": f"{fid}#{p.get('name', 'unknown')}",
            "package": p.get("name"),
            "package_version": package_version(p),
            "fixed_version": p.get("fixedInVersion"),
            "package_manager": p.get("packageManager"),
        }
        for p in packages
    ]


def update_attrs(table, finding_id, attrs):
    """UpdateItem SET of exactly these attributes; everything else on the item is kept."""
    names = {f"#a{i}": k for i, k in enumerate(attrs)}
    values = {f":v{i}": v for i, v in enumerate(attrs.values())}
    table.update_item(
        Key={"finding_id": finding_id},
        UpdateExpression="SET " + ", ".join(f"#a{i} = :v{i}" for i in range(len(attrs))),
        ExpressionAttributeNames=names,
        ExpressionAttributeValues=values,
    )


def sibling_ids(table, finding_arn):
    """(finding_id, status) of every stored item of one finding, through the finding_arn index."""
    from boto3.dynamodb.conditions import Key

    kw = {
        "IndexName": FINDING_INDEX,
        "KeyConditionExpression": Key("finding_arn").eq(finding_arn),
        "ProjectionExpression": "finding_id, #s",
        "ExpressionAttributeNames": {"#s": "status"},
    }
    while True:
        page = table.query(**kw)
        for it in page.get("Items", []):
            yield it["finding_id"], it.get("status")
        if "LastEvaluatedKey" not in page:
            return
        kw["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def write(table, items, now=None, stats=None):
    """Store one finding's items, and close its items for packages the finding no longer lists.

    A finding is stored as one item per vulnerable package. Inspector can drop a package from a
    finding: a CLOSED event for a kernel finding listed only linux-aws-6.8, so its linux-image-aws
    item stayed OPEN (4,613 findings on pp-prod-ubuntu22 after build #5). Such an item is closed
    with the event's time: that package is no longer vulnerable here, whatever the finding's status.
    """
    now = now or to_iso(datetime.now(timezone.utc))
    for item in items:
        attrs = {k: v for k, v in item.items() if k != "finding_id"}
        attrs["ingested_at"] = now
        update_attrs(table, item["finding_id"], attrs)
    if items and items[0].get("finding_arn"):
        keep = {i["finding_id"] for i in items}
        for fid, status in sibling_ids(table, items[0]["finding_arn"]):
            if fid in keep or status == "CLOSED":
                continue
            update_attrs(
                table,
                fid,
                {
                    "status": "CLOSED",
                    "closed_reason": GONE_REASON,
                    "inspector_updated_at": items[0].get("inspector_updated_at"),
                    "ingested_at": now,
                },
            )
            if stats is not None:
                stats["package_gone_closed"] = stats.get("package_gone_closed", 0) + 1
    return len(items)


# --- Phase 2: enrichment and scoring -------------------------------------------------
def score_fields(item, intel):
    """The scoring rule's output as table attributes (score as a number DynamoDB takes)."""
    out = scoring.score(item, intel.status)
    out["risk_score"] = Decimal(out["risk_score"])
    return out


def enrich_and_score(items, intel):
    """Event path: add KEV/EPSS and the score to freshly normalized items, in place."""
    now = to_iso(datetime.now(timezone.utc))
    for it in items:
        it.update(intel.enrich_fields(it))
        it.update(score_fields(it, intel))
        it["enriched_at"] = it["scored_at"] = now


def _same(old, new):
    if isinstance(old, Decimal) and isinstance(new, (int, float, Decimal)):
        return old == Decimal(str(new))
    return old == new


def _thread_table_factory(name):
    local = threading.local()

    def get():
        if getattr(local, "table", None) is None:
            local.table = boto3.resource("dynamodb").Table(name)  # resources are not thread-safe
        return local.table

    return get


def scan_pages(table):
    kwargs = {}
    while True:
        page = table.scan(**kwargs)
        yield page.get("Items", [])
        if "LastEvaluatedKey" not in page:
            return
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def table_pass(table, intel, do_enrich, do_score, writer=None, workers=WORKERS):
    """One pass over every item: compute, write only what changed, collect the units."""
    writer = writer or (lambda: table)
    now = to_iso(datetime.now(timezone.utc))
    builder = units_mod.UnitBuilder()
    counts = {"items": 0, "changed": 0, "errors": 0}
    tiers = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = []
        for page in scan_pages(table):
            for it in page:
                counts["items"] += 1
                new = {}
                try:
                    if do_enrich:
                        new.update(intel.enrich_fields(it))
                    if do_score:
                        new.update(score_fields({**it, **new}, intel))
                except Exception:
                    counts["errors"] += 1
                    log.exception("could not enrich/score %s", it.get("finding_id"))
                    continue
                changed = {k: v for k, v in new.items() if not _same(it.get(k), v)}
                if changed:
                    if do_enrich:
                        changed["enriched_at"] = now
                    if do_score:
                        changed["scored_at"] = now
                    counts["changed"] += 1
                    futures.append(
                        pool.submit(lambda fid, a: update_attrs(writer(), fid, a), it["finding_id"], changed)
                    )
                merged = {**it, **new}
                if do_score:
                    builder.add(merged)
                    if merged.get("status") == "OPEN":
                        tiers[merged["risk_tier"]] = tiers.get(merged["risk_tier"], 0) + 1
        for f in futures:
            f.result()  # raise the first write error, if any
    return counts, tiers, (builder.result() if do_score else None)


def put_units(s3, bucket, units, intel, now=None):
    doc = {
        "generated_at": now or to_iso(datetime.now(timezone.utc)),
        "rule_version": scoring.RULE_VERSION,
        "intel": intel.status,
        "tier_summary": units_mod.tier_summary(units),
        "units": units,
    }
    body = json.dumps(doc, default=lambda x: float(x) if isinstance(x, Decimal) else str(x)).encode()
    s3.put_object(Bucket=bucket, Key="units/latest.json", Body=body, ContentType="application/json")
    return len(body)


# --- entry points --------------------------------------------------------------------
def backfill(inspector, table, lookup, writer=None, workers=WORKERS):
    """Every finding of every status, written on a thread pool (each write also queries the
    finding's other items, so serially it would come near Lambda's 15-minute limit)."""
    writer = writer or (lambda: table)
    pages = inspector.get_paginator("list_findings").paginate(
        filterCriteria={"findingStatus": [{"comparison": "EQUALS", "value": s} for s in STATUS_MAP]},
        PaginationConfig={"PageSize": 100},
    )
    findings, stats, lock = 0, {}, threading.Lock()

    def one(f):
        local = {}
        n = write(writer(), normalize(f, lookup.for_resource), stats=local)
        with lock:
            for k, v in local.items():
                stats[k] = stats.get(k, 0) + v
        return n

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = []
        for page in pages:
            for f in page.get("findings", []):
                findings += 1
                futures.append(pool.submit(one, f))
        items = sum(f.result() for f in futures)
    return {"mode": "backfill", "findings": findings, "items": items, **stats}


def _event_intel(s3, kev_table):
    """Threat data for the event path; None (finding stored unscored) if there is none yet."""
    try:
        return intel_mod.cached(
            s3 or boto3.client("s3"), kev_table or boto3.resource("dynamodb").Table(intel_mod.KEV_TABLE)
        )
    except intel_mod.IntelMissingError:
        return None
    except Exception:  # never lose a finding because the threat data could not be read
        log.warning("threat data unavailable: finding stored unscored", exc_info=True)
        return None


def handler(event, context, table=None, inspector=None, lookup=None, s3=None, kev_table=None, intel=None):
    injected = table is not None
    table = table or boto3.resource("dynamodb").Table(TABLE_NAME)
    lookup = lookup or TagLookup()
    if event.get("backfill"):
        writer = None if injected else _thread_table_factory(TABLE_NAME)
        result = backfill(inspector or boto3.client("inspector2"), table, lookup, writer)
    elif event.get("detail-type") == "Inspector2 Finding":
        items = normalize(event["detail"], lookup.for_resource)
        intel = intel or _event_intel(s3, kev_table)
        if intel:
            enrich_and_score(items, intel)
        stats = {}
        n = write(table, items, stats=stats)
        result = {"mode": "event", "findings": 1, "items": n, "scored": intel is not None, **stats}
    elif event.get("enrich") or event.get("score") or event.get("refresh"):
        mode = (
            "refresh"
            if event.get("refresh") or (event.get("enrich") and event.get("score"))
            else ("enrich" if event.get("enrich") else "score")
        )
        s3 = s3 or boto3.client("s3")
        intel = intel or intel_mod.load(s3, kev_table or boto3.resource("dynamodb").Table(intel_mod.KEV_TABLE))
        writer = None if injected else _thread_table_factory(TABLE_NAME)
        counts, tiers, units = table_pass(
            table, intel, mode in ("enrich", "refresh"), mode in ("score", "refresh"), writer
        )
        result = {"mode": mode, **counts, "intel": intel.status}
        if units is not None:
            result.update(open_by_tier=tiers, units=len(units), rule=scoring.RULE_VERSION)
            result["units_bytes"] = put_units(s3, intel_mod.INTEL_BUCKET, units, intel)
    else:
        result = {"mode": "ignored", "findings": 0, "items": 0}
    log.info(json.dumps(result, default=str))
    return result
