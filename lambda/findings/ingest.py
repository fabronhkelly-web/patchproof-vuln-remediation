"""Normalize Amazon Inspector findings into the PatchProof findings table.

Two ways in, one code path:
  * EventBridge: one "Inspector2 Finding" event per created or updated finding.
  * Backfill:    invoke with {"backfill": true} to page through inspector2 ListFindings
                 (every status) and write them all. This is also the recovery path if
                 an event was ever lost, so the function needs no dead-letter queue.

One item per (finding, vulnerable package). Only the attributes below are SET on each
write, so fields that later phases add to an item (KEV, scores, due dates) are kept.
"""

import json
import logging
import os
from datetime import datetime, timezone
from decimal import Decimal

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

TABLE_NAME = os.environ.get("TABLE_NAME", "patchproof-findings")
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
    """Highest CVSS v3.x base score (NVD preferred when tied); falls back to any version."""
    if not cvss_list:
        return None, None
    v3 = [c for c in cvss_list if str(c.get("version", "")).startswith("3")] or cvss_list
    best = max(v3, key=lambda c: (c.get("baseScore") or 0, c.get("source") == "NVD"))
    return best.get("baseScore"), best.get("version")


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
    if kind == "ECR_IMAGE":
        img = resource["details"]["awsEcrContainerImage"]
        rid = f"{img['repositoryName']}@{img['imageHash']}"
        image_tags = img.get("imageTags") or ["untagged"]
        name = f"{img['repositoryName']}:{image_tags[0]}"
    else:
        rid = resource.get("id")
        name = tags.get("Name", rid)
    return {"resource_id": rid, "resource_type": kind, "resource_name": name}


# --- the normalized schema ----------------------------------------------------------
def normalize(finding, tags_for):
    """Inspector finding -> list of table items (one per vulnerable package).

    tags_for(finding, resource) returns that resource's tags.
    """
    resource = (finding.get("resources") or [{}])[0]
    tags = tags_for(finding, resource)
    pvd = finding.get("packageVulnerabilityDetails") or {}
    cvss, cvss_version = best_cvss(pvd.get("cvss"))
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


def write(table, items, now=None):
    now = now or to_iso(datetime.now(timezone.utc))
    for item in items:
        attrs = {k: v for k, v in item.items() if k != "finding_id"}
        attrs["ingested_at"] = now
        names = {f"#a{i}": k for i, k in enumerate(attrs)}
        values = {f":v{i}": v for i, v in enumerate(attrs.values())}
        table.update_item(
            Key={"finding_id": item["finding_id"]},
            UpdateExpression="SET " + ", ".join(f"#a{i} = :v{i}" for i in range(len(attrs))),
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
    return len(items)


# --- entry points --------------------------------------------------------------------
def backfill(inspector, table, lookup):
    pages = inspector.get_paginator("list_findings").paginate(
        filterCriteria={"findingStatus": [{"comparison": "EQUALS", "value": s} for s in STATUS_MAP]},
        PaginationConfig={"PageSize": 100},
    )
    findings = items = 0
    for page in pages:
        for f in page.get("findings", []):
            findings += 1
            items += write(table, normalize(f, lookup.for_resource))
    return {"mode": "backfill", "findings": findings, "items": items}


def handler(event, context, table=None, inspector=None, lookup=None):
    table = table or boto3.resource("dynamodb").Table(TABLE_NAME)
    lookup = lookup or TagLookup()
    if event.get("backfill"):
        result = backfill(inspector or boto3.client("inspector2"), table, lookup)
    elif event.get("detail-type") == "Inspector2 Finding":
        items = write(table, normalize(event["detail"], lookup.for_resource))
        result = {"mode": "event", "findings": 1, "items": items}
    else:
        result = {"mode": "ignored", "findings": 0, "items": 0}
    log.info(json.dumps(result))
    return result
