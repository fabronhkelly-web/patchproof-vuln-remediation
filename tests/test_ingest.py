"""Tests for the findings Lambda: normalization, tag lookup, writes, backfill."""

import copy
import json
import sys
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lambda" / "findings"))
import ingest  # noqa: E402

ACCOUNT = "111122223333"
ARN = f"arn:aws:inspector2:us-east-1:{ACCOUNT}:finding/0a1b2c3d4e5f60718293a4b5c6d7e8f9"

# An EC2 finding as EventBridge delivers it ("detail"). Times use the format the live
# events carry, copied from this project's Lambda logs: "Thu Dec 24 07:06:10.934 UTC 2026".
EC2_EVENT = {
    "version": "0",
    "source": "aws.inspector2",
    "detail-type": "Inspector2 Finding",
    "detail": {
        "awsAccountId": ACCOUNT,
        "findingArn": ARN,
        "type": "PACKAGE_VULNERABILITY",
        "title": "CVE-2026-1234 - openssl-libs",
        "severity": "HIGH",
        "status": "ACTIVE",
        "inspectorScore": 7.5,
        "exploitAvailable": "NO",
        "fixAvailable": "YES",
        "epss": {"score": 0.00042},
        "firstObservedAt": "Wed Dec 23 04:11:55.934 UTC 2026",
        "lastObservedAt": "Wed Dec 23 16:11:55.120 UTC 2026",
        "updatedAt": "Wed Dec 23 16:12:00 UTC 2026",
        "packageVulnerabilityDetails": {
            "vulnerabilityId": "CVE-2026-1234",
            "source": "NVD",
            "cvss": [
                {"baseScore": 5.0, "scoringVector": "AV:N/AC:L", "source": "NVD", "version": "2.0"},
                {"baseScore": 7.5, "scoringVector": "CVSS:3.1/AV:N", "source": "NVD", "version": "3.1"},
            ],
            "vulnerablePackages": [
                {
                    "name": "openssl-libs",
                    "version": "3.0.8",
                    "release": "1.amzn2023.0.14",
                    "epoch": 1,
                    "arch": "X86_64",
                    "packageManager": "OS",
                    "fixedInVersion": "1:3.0.8-1.amzn2023.0.16",
                }
            ],
        },
        "resources": [
            {
                "id": "i-0123456789abcdef0",
                "type": "AWS_EC2_INSTANCE",
                "region": "us-east-1",
                "partition": "aws",
                "tags": {"Name": "pp-prod-al2023", "PatchGroup": "prod", "Criticality": "high", "Exposure": "internet"},
                "details": {"awsEc2Instance": {"imageId": "ami-0d3ea3be63e250129", "platform": "AMAZON_LINUX_2023"}},
            }
        ],
    },
}

# An ECR image finding as ListFindings returns it: times are datetimes, no tags, two packages.
ECR_FINDING = {
    "awsAccountId": ACCOUNT,
    "findingArn": f"arn:aws:inspector2:us-east-1:{ACCOUNT}:finding/ffeeddccbbaa99887766554433221100",
    "type": "PACKAGE_VULNERABILITY",
    "title": "CVE-2026-9999 - libssl3t64, openssl",
    "severity": "MEDIUM",
    "status": "CLOSED",
    "exploitAvailable": "YES",
    "fixAvailable": "NO",
    "firstObservedAt": datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc),
    "lastObservedAt": datetime(2026, 12, 22, 10, 0, 0, tzinfo=timezone.utc),
    "updatedAt": datetime(2026, 12, 22, 10, 0, 1, tzinfo=timezone.utc),
    "packageVulnerabilityDetails": {
        "vulnerabilityId": "CVE-2026-9999",
        "cvss": [{"baseScore": 6.1, "source": "DEBIAN_CVE", "version": "3.1"}],
        "vulnerablePackages": [
            {
                "name": "libssl3t64",
                "version": "3.5.1",
                "release": "1~deb13u1",
                "packageManager": "OS",
                "fixedInVersion": "NotAvailable",
            },
            {
                "name": "openssl",
                "version": "3.5.1",
                "release": "1~deb13u1",
                "packageManager": "OS",
                "fixedInVersion": "NotAvailable",
            },
        ],
    },
    "resources": [
        {
            "id": f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/patchproof-app/sha256:abc123",
            "type": "AWS_ECR_CONTAINER_IMAGE",
            "region": "us-east-1",
            "details": {
                "awsEcrContainerImage": {
                    "repositoryName": "patchproof-app",
                    "imageHash": "sha256:abc123",
                    "imageTags": ["1a2b3c4d5e6f"],
                }
            },
        }
    ],
}


class FakeTable:
    def __init__(self, stored=None):
        self.calls, self.queries = [], []
        self.stored = dict(stored or {})  # finding_id -> {"finding_arn", "status"}: answers query()

    def update_item(self, **kw):
        self.calls.append(kw)
        attrs = {
            a: kw["ExpressionAttributeValues"][k.replace("#a", ":v")] for k, a in kw["ExpressionAttributeNames"].items()
        }
        rec = self.stored.setdefault(kw["Key"]["finding_id"], {})
        rec.update({k: attrs[k] for k in ("finding_arn", "status") if k in attrs})

    def query(self, **kw):
        assert kw["IndexName"] == ingest.FINDING_INDEX
        arn = kw["KeyConditionExpression"].get_expression()["values"][1]
        self.queries.append(arn)
        items = [
            {"finding_id": f, "status": r.get("status")} for f, r in self.stored.items() if r.get("finding_arn") == arn
        ]
        return {"Items": items}

    def item(self, n=0):
        """Rebuild the written item from the update expression."""
        kw = self.calls[n]
        out = dict(kw["Key"])
        for name_key, attr in kw["ExpressionAttributeNames"].items():
            out[attr] = kw["ExpressionAttributeValues"][name_key.replace("#a", ":v")]
        return out


class FakeEcr:
    def __init__(self):
        self.calls = 0

    def list_tags_for_resource(self, resourceArn):  # noqa: N803 (boto3 argument name)
        self.calls += 1
        assert resourceArn == f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/patchproof-app"
        return {
            "tags": [
                {"Key": "PatchGroup", "Value": "image-rebuild"},
                {"Key": "Criticality", "Value": "high"},
                {"Key": "Exposure", "Value": "internet"},
            ]
        }


class FakeEc2:
    def __init__(self, fail=False):
        self.calls, self.fail = 0, fail

    def describe_tags(self, Filters):  # noqa: N803
        self.calls += 1
        if self.fail:
            raise RuntimeError("AccessDenied")
        return {
            "Tags": [
                {"Key": "Name", "Value": "pp-canary-ubuntu24"},
                {"Key": "PatchGroup", "Value": "canary"},
                {"Key": "Criticality", "Value": "medium"},
                {"Key": "Exposure", "Value": "internet"},
            ]
        }


# --- normalize ----------------------------------------------------------------------
def test_ec2_event_is_normalized_to_the_schema():
    lookup = ingest.TagLookup(ec2=FakeEc2(), ecr=FakeEcr())
    [item] = ingest.normalize(EC2_EVENT["detail"], lookup.for_resource)
    assert item["finding_id"] == "0a1b2c3d4e5f60718293a4b5c6d7e8f9#openssl-libs"
    assert item["cve"] == "CVE-2026-1234"
    assert item["package"] == "openssl-libs"
    assert item["package_version"] == "1:3.0.8-1.amzn2023.0.14"
    assert item["fixed_version"] == "1:3.0.8-1.amzn2023.0.16"
    assert item["severity"] == "HIGH"
    assert item["cvss"] == Decimal("7.5") and item["cvss_version"] == "3.1"  # v3 wins over v2
    assert item["epss"] == Decimal("0.00042")
    assert item["resource_id"] == "i-0123456789abcdef0"
    assert item["resource_type"] == "EC2"
    assert item["resource_name"] == "pp-prod-al2023"
    assert (item["patch_group"], item["criticality"], item["exposure"]) == ("prod", "high", "internet")
    assert item["first_seen"] == "2026-12-23T04:11:55Z"
    assert item["last_seen"] == "2026-12-23T16:11:55Z"
    assert item["status"] == "OPEN"
    assert lookup.ec2.calls == 0  # tags came with the finding


def test_every_schema_field_is_present():
    [item] = ingest.normalize(EC2_EVENT["detail"], lambda f, r: r.get("tags", {}))
    required = {
        "finding_id",
        "cve",
        "package",
        "package_version",
        "fixed_version",
        "severity",
        "cvss",
        "epss",
        "resource_id",
        "patch_group",
        "criticality",
        "exposure",
        "first_seen",
        "status",
    }
    assert required <= item.keys()


def test_ecr_finding_uses_repository_tags_and_splits_packages():
    ecr = FakeEcr()
    lookup = ingest.TagLookup(ec2=FakeEc2(), ecr=ecr)
    items = ingest.normalize(ECR_FINDING, lookup.for_resource)
    items += ingest.normalize(ECR_FINDING, lookup.for_resource)  # second call hits the cache
    assert ecr.calls == 1
    a, b = items[:2]
    assert {a["finding_id"], b["finding_id"]} == {
        "ffeeddccbbaa99887766554433221100#libssl3t64",
        "ffeeddccbbaa99887766554433221100#openssl",
    }
    assert a["resource_id"] == "patchproof-app@sha256:abc123"
    assert a["resource_type"] == "ECR_IMAGE"
    assert a["resource_name"] == "patchproof-app:1a2b3c4d5e6f"
    assert (a["patch_group"], a["criticality"], a["exposure"]) == ("image-rebuild", "high", "internet")
    assert a["status"] == "CLOSED"
    assert a["fixed_version"] == "NotAvailable"
    assert a["epss"] is None  # Inspector had no EPSS for this one
    assert a["first_seen"] == "2026-12-20T10:00:00Z"


def test_ec2_without_tags_looks_them_up():
    f = copy.deepcopy(EC2_EVENT["detail"])
    f["resources"][0].pop("tags")
    ec2 = FakeEc2()
    [item] = ingest.normalize(f, ingest.TagLookup(ec2=ec2, ecr=FakeEcr()).for_resource)
    assert ec2.calls == 1
    assert item["resource_name"] == "pp-canary-ubuntu24" and item["patch_group"] == "canary"


def test_failed_tag_lookup_marks_context_unknown_instead_of_failing():
    f = copy.deepcopy(EC2_EVENT["detail"])
    f["resources"][0].pop("tags")
    [item] = ingest.normalize(f, ingest.TagLookup(ec2=FakeEc2(fail=True), ecr=FakeEcr()).for_resource)
    assert (item["patch_group"], item["criticality"], item["exposure"]) == ("unknown", "unknown", "unknown")
    assert item["resource_name"] == "i-0123456789abcdef0"


def test_finding_without_packages_still_makes_one_item():
    f = {
        "findingArn": ARN,
        "type": "NETWORK_REACHABILITY",
        "title": "Port 22 is reachable",
        "severity": "MEDIUM",
        "status": "ACTIVE",
        "resources": [{"id": "i-1", "type": "AWS_EC2_INSTANCE", "tags": {}}],
    }
    [item] = ingest.normalize(f, lambda f, r: {})
    assert item["finding_id"] == ARN.rsplit("/", 1)[-1]
    assert item["cve"] == "Port 22 is reachable" and item["package"] is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Thu Dec 24 07:06:10.934 UTC 2026", "2026-12-24T07:06:10Z"),  # live EventBridge format
        ("Thu Dec 24 07:06:10 UTC 2026", "2026-12-24T07:06:10Z"),
        ("Dec 3, 2026, 9:05:01 PM", "2026-12-03T21:05:01Z"),
        ("2026-12-03T21:05:01.123Z", "2026-12-03T21:05:01Z"),
        (datetime(2026, 12, 3, 21, 5, 1), "2026-12-03T21:05:01Z"),
        (None, None),
        ("next Tuesday-ish", "next Tuesday-ish"),  # unknown: kept raw, never raises
    ],
)
def test_time_formats(value, expected):
    assert ingest.to_iso(value) == expected


# --- write / handler / backfill ------------------------------------------------------
def test_write_sets_attributes_and_never_replaces_the_item():
    table = FakeTable()
    items = ingest.normalize(EC2_EVENT["detail"], lambda f, r: r["tags"])
    assert ingest.write(table, items, now="2026-12-23T17:00:00Z") == 1
    call = table.calls[0]
    assert call["UpdateExpression"].startswith("SET ")  # update, not put: later-phase fields survive
    written = table.item()
    assert written["finding_id"] == items[0]["finding_id"]
    assert written["ingested_at"] == "2026-12-23T17:00:00Z"
    assert all(not isinstance(v, float) for v in written.values())


def test_write_closes_items_for_packages_the_finding_no_longer_lists():
    # build #5: open with linux-image-aws and linux-aws-6.8; the CLOSED event lists only linux-aws-6.8
    detail = json.loads(json.dumps(EC2_EVENT["detail"]))
    arn = detail["findingArn"]
    fid = arn.rsplit("/", 1)[-1]
    table = FakeTable(
        {
            f"{fid}#linux-image-aws": {"finding_arn": arn, "status": "OPEN"},
            f"{fid}#gone-before": {"finding_arn": arn, "status": "CLOSED"},
            "other#pkg": {"finding_arn": "arn:other", "status": "OPEN"},
        }
    )
    detail["status"] = "CLOSED"
    items = ingest.normalize(detail, lambda f, r: r["tags"])
    stats = {}
    ingest.write(table, items, now="2026-12-25T08:38:16Z", stats=stats)
    assert table.queries == [arn]
    assert stats == {"package_gone_closed": 1}  # the already-CLOSED item and other findings are left alone
    closed = table.item(len(table.calls) - 1)
    assert closed["finding_id"] == f"{fid}#linux-image-aws"
    assert closed["status"] == "CLOSED" and closed["closed_reason"] == ingest.GONE_REASON
    assert closed["inspector_updated_at"] == items[0]["inspector_updated_at"]
    assert table.stored["other#pkg"]["status"] == "OPEN"


def test_write_closes_a_dropped_package_even_while_the_finding_stays_active():
    detail = json.loads(json.dumps(EC2_EVENT["detail"]))
    arn = detail["findingArn"]
    fid = arn.rsplit("/", 1)[-1]
    table = FakeTable({f"{fid}#fixed-pkg": {"finding_arn": arn, "status": "OPEN"}})
    items = ingest.normalize(detail, lambda f, r: r["tags"])
    assert items[0]["status"] == "OPEN"
    ingest.write(table, items)
    assert table.stored[f"{fid}#fixed-pkg"]["status"] == "CLOSED"
    assert table.stored[items[0]["finding_id"]]["status"] == "OPEN"


def test_handler_event_path(monkeypatch):
    # No threat data stored yet (before the first feeds run): the finding is stored unscored
    monkeypatch.setattr(ingest, "_event_intel", lambda s3, kev_table: None)
    table = FakeTable()
    out = ingest.handler(EC2_EVENT, None, table=table, lookup=ingest.TagLookup(ec2=FakeEc2(), ecr=FakeEcr()))
    assert out == {"mode": "event", "findings": 1, "items": 1, "scored": False}
    assert "risk_score" not in table.item()


def test_handler_ignores_other_events():
    out = ingest.handler({"detail-type": "Something Else"}, None, table=FakeTable(), lookup=ingest.TagLookup())
    assert out["mode"] == "ignored"


def test_backfill_pages_through_every_status():
    class Paginator:
        def __init__(self):
            self.kwargs = None

        def paginate(self, **kw):
            self.kwargs = kw
            return [{"findings": [EC2_EVENT["detail"]]}, {"findings": [ECR_FINDING]}]

    class Inspector:
        def __init__(self):
            self.p = Paginator()

        def get_paginator(self, name):
            assert name == "list_findings"
            return self.p

    insp, table = Inspector(), FakeTable()
    out = ingest.handler(
        {"backfill": True}, None, table=table, inspector=insp, lookup=ingest.TagLookup(ec2=FakeEc2(), ecr=FakeEcr())
    )
    assert out == {"mode": "backfill", "findings": 2, "items": 3}
    statuses = {c["value"] for c in insp.p.kwargs["filterCriteria"]["findingStatus"]}
    assert statuses == {"ACTIVE", "CLOSED", "SUPPRESSED"}
