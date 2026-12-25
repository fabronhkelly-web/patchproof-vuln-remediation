"""Phase 2: enrichment and scoring in the findings Lambda, units, feeds, tickets, reports."""

import copy
import io
import json
import sys
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lambda" / "findings"))
sys.path.insert(0, str(ROOT / "lambda" / "feeds"))
sys.path.insert(0, str(ROOT / "scripts"))
import feeds  # noqa: E402
import ingest  # noqa: E402
import intel  # noqa: E402
import report  # noqa: E402
import scoring  # noqa: E402
import tickets  # noqa: E402
import units  # noqa: E402
from test_ingest import EC2_EVENT, ECR_FINDING, FakeEc2, FakeEcr, FakeTable  # noqa: E402

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
CVE = "CVE-2026-1234"


# --- fakes --------------------------------------------------------------------------------
class NoSuchKeyError(Exception):
    pass


class FakeS3:
    class exceptions:  # noqa: N801 (boto3's shape)
        NoSuchKey = NoSuchKeyError

    def __init__(self, objects=None):
        self.objects = dict(objects or {})
        self.puts = []

    def get_object(self, Bucket, Key):  # noqa: N803
        if Key not in self.objects:
            raise NoSuchKeyError(Key)
        body = self.objects[Key]
        return {"Body": io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode())}

    def put_object(self, Bucket, Key, Body, ContentType=None):  # noqa: N803
        self.objects[Key] = Body
        self.puts.append(Key)


class ScanTable:
    """DynamoDB table with scan pages (2 items a page), update_item and a batch writer."""

    def __init__(self, items=(), key="finding_id"):
        self.items = {i[key]: copy.deepcopy(i) for i in items}
        self.key, self.updates, self.deleted = key, 0, []

    def scan(self, ExclusiveStartKey=None, ProjectionExpression=None, **kw):  # noqa: N803
        keys = sorted(self.items)
        start = keys.index(ExclusiveStartKey[self.key]) + 1 if ExclusiveStartKey else 0
        page = keys[start : start + 2]
        out = {"Items": [copy.deepcopy(self.items[k]) for k in page]}
        if start + 2 < len(keys):
            out["LastEvaluatedKey"] = {self.key: page[-1]}
        return out

    def update_item(self, Key, UpdateExpression, ExpressionAttributeNames, ExpressionAttributeValues):  # noqa: N803
        self.updates += 1
        it = self.items.setdefault(Key[self.key], dict(Key))
        for n, attr in ExpressionAttributeNames.items():
            it[attr] = ExpressionAttributeValues[n.replace("#a", ":v")]

    def batch_writer(self):
        table = self

        class W:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def put_item(self, Item):  # noqa: N803
                table.items[Item[table.key]] = Item

            def delete_item(self, Key):  # noqa: N803
                table.items.pop(Key[table.key], None)
                table.deleted.append(Key[table.key])

        return W()


def make_intel(kev=None, epss=None, age_h=1):
    fetched = (NOW - timedelta(hours=age_h)).strftime("%Y-%m-%dT%H:%M:%SZ")
    kev = {CVE: {"date_added": "2026-12-20", "due_date": "2027-01-03", "ransomware": True}} if kev is None else kev
    epss = {CVE: [0.2, 0.96]} if epss is None else epss
    return intel.Intel(
        kev,
        {"catalogVersion": "2026.12.23", "fetched_at": fetched},
        epss,
        {"score_date": "2026-12-24", "fetched_at": fetched},
        now=NOW,
    )


# --- findings Lambda --------------------------------------------------------------------
def lookup():
    return ingest.TagLookup(ec2=FakeEc2(), ecr=FakeEcr())


def test_normalize_keeps_platform_and_cvss_vector():
    item = ingest.normalize(EC2_EVENT["detail"], lookup().for_resource)[0]
    assert item["platform"] == "AMAZON_LINUX_2023"
    assert item["cvss_vector"] == "CVSS:3.1/AV:N"
    ecr = ingest.normalize(ECR_FINDING, lookup().for_resource)[0]
    assert ecr["platform"] in ("DEBIAN_13", "unknown")


def test_event_is_enriched_and_scored_when_threat_data_exists():
    table = FakeTable()
    out = ingest.handler(EC2_EVENT, None, table=table, lookup=lookup(), intel=make_intel())
    assert out["scored"] is True
    item = table.item()
    assert item["kev"] is True and item["kev_ransomware"] is True and item["kev_due_date"] == "2027-01-03"
    assert item["epss"] == Decimal("0.00042") and item["epss_first"] == Decimal(
        "0.2"
    )  # Inspector's kept, FIRST's added
    assert item["epss_source"] == "inspector" and item["epss_percentile"] == Decimal("0.96")
    assert item["risk_tier"] == "P1" and isinstance(item["risk_score"], Decimal)
    assert item["score_rule"] == scoring.RULE_VERSION and item["risk_reason"].startswith("KEV (ransomware use)")


def test_intel_load_refuses_without_a_kev_copy():
    with pytest.raises(intel.IntelMissingError):
        intel.load(FakeS3(), ScanTable([], key="cve"), bucket="b")


def test_intel_load_and_staleness():
    s3 = FakeS3({"kev/meta.json": {"catalogVersion": "v", "fetched_at": "2026-12-20T00:00:00Z"}})
    kev = ScanTable(
        [{"cve": CVE, "date_added": "2026-12-20", "due_date": "2027-01-03", "ransomware": False}], key="cve"
    )
    got = intel.load(s3, kev, bucket="b")
    assert CVE in got.kev and got.epss == {}
    assert got.status["kev_stale"] is True and got.status["epss_stale"] is True  # 4+ days old; no EPSS at all
    fresh = make_intel(age_h=2)
    assert fresh.status["kev_stale"] is False and fresh.status["kev_age_hours"] == 2.0


def seeded_items():
    base = ingest.normalize(EC2_EVENT["detail"], lookup().for_resource)[0]
    items = []
    for i, (cve, pkg) in enumerate(
        [(CVE, "openssl-libs"), ("CVE-2026-2000", "kernel"), ("CVE-2026-2001", "kernel-tools")]
    ):
        it = {**base, "finding_id": f"f{i}", "finding_arn": f"arn:f{i}", "cve": cve, "package": pkg}
        it["fixed_version"] = {"kernel": "6.1.150-1", "kernel-tools": "6.1.150-1"}.get(pkg, it["fixed_version"])
        items.append(it)
    items.append({**items[0], "finding_id": "closed", "finding_arn": "arn:closed", "status": "CLOSED"})
    return items


def test_table_pass_writes_changes_only_and_builds_units():
    table = ScanTable(seeded_items())
    counts, tiers, us = ingest.table_pass(table, make_intel(), True, True, workers=2)
    assert counts == {"items": 4, "changed": 4, "errors": 0}
    assert sum(tiers.values()) == 3  # open only
    assert all("risk_tier" in i and "kev" in i and "scored_at" in i for i in table.items.values())
    fams = {u["family"]: u for u in us}
    assert set(fams) == {"openssl-libs", "kernel"}
    assert fams["kernel"]["findings"] == 2 and fams["kernel"]["packages"] == 2  # kernel + kernel-tools: one unit
    # a second pass with the same data writes nothing
    before = table.updates
    counts2, _, _ = ingest.table_pass(table, make_intel(), True, True, workers=2)
    assert counts2["changed"] == 0 and table.updates == before


def test_refresh_mode_puts_the_units_file(monkeypatch):
    monkeypatch.setattr(intel, "INTEL_BUCKET", "bucket")
    table, s3 = ScanTable(seeded_items()), FakeS3()
    out = ingest.handler({"refresh": True}, None, table=table, s3=s3, intel=make_intel())
    assert out["mode"] == "refresh" and out["units"] == 2 and out["errors"] == 0
    doc = json.loads(s3.objects["units/latest.json"])
    assert doc["rule_version"] == scoring.RULE_VERSION and len(doc["units"]) == 2
    assert doc["units"][0]["tier"] == "P1" and doc["units"][0]["kev_cves"][0]["cve"] == CVE


def test_enrich_mode_does_not_score():
    table = ScanTable(seeded_items())
    out = ingest.handler({"enrich": True}, None, table=table, s3=FakeS3(), intel=make_intel())
    assert out["mode"] == "enrich" and "units" not in out
    assert all("kev" in i and "risk_tier" not in i for i in table.items.values())


# --- units ------------------------------------------------------------------------------
def scored(**kw):
    it = {
        "status": "OPEN",
        "finding_arn": "a",
        "finding_id": "a",
        "cve": CVE,
        "package": "openssl",
        "fixed_version": "3.0.9",
        "fix_available": "YES",
        "patch_group": "prod",
        "platform": "UBUNTU_22_04",
        "resource_name": "pp-prod-ubuntu22",
        "severity": "HIGH",
        "cvss": Decimal("7.5"),
        "risk_score": Decimal("40"),
        "risk_tier": "P3",
        "due_date": "2027-01-20",
        "due_basis": "High SLA (30 days)",
        "risk_reason": "r",
    }
    it.update(kw)
    return it


def test_units_group_kernel_packages_and_pick_the_highest_target():
    us = units.build_units(
        [
            scored(finding_arn="1", package="linux-image-aws", fixed_version="6.8.0-1040.42", cve="CVE-1"),
            scored(finding_arn="2", package="linux-aws", fixed_version="6.8.0-1009.10", cve="CVE-2"),
            scored(finding_arn="3", package="linux-image-aws", fixed_version="6.8.0-1100.1", cve="CVE-3"),
            scored(finding_arn="4", status="CLOSED", package="linux-image-aws"),
        ]
    )
    assert len(us) == 1
    u = us[0]
    assert u["family"] == "kernel" and u["findings"] == 3 and u["target_version"] == "6.8.0-1100.1"
    assert u["unit_id"] == units.unit_id(("prod", "ubuntu_22_04", "kernel", "fix"))  # stable across runs


def test_unit_takes_worst_tier_earliest_due_and_lists_kev():
    us = units.build_units(
        [
            scored(finding_arn="1", cve="CVE-1"),
            scored(
                finding_arn="2",
                cve="CVE-2",
                risk_tier="P1",
                risk_score=Decimal(82),
                kev=True,
                kev_due_date="2027-01-03",
                due_date="2026-12-31",
                risk_reason="KEV + internet-facing",
            ),
            scored(finding_arn="3", cve="CVE-3", due_date="2026-12-30"),
        ]
    )
    u = us[0]
    assert (u["tier"], u["score"], u["due_date"], u["reason"]) == ("P1", 82, "2026-12-30", "KEV + internet-facing")
    assert [c["cve"] for c in u["kev_cves"]] == ["CVE-2"] and u["top_cves"][0]["cve"] == "CVE-2"


def test_no_fix_is_its_own_unit_and_image_action():
    us = units.build_units(
        [
            scored(finding_arn="1"),
            scored(finding_arn="2", fixed_version=None, fix_available="NO", cve="CVE-9"),
            scored(finding_arn="3", patch_group="image-rebuild", platform="DEBIAN_13", package="libssl3t64"),
        ]
    )
    actions = sorted(u["action"].split(" ")[0] for u in us)
    assert actions == ["No", "Rebuild", "Update"]


def test_jenkins_image_is_its_own_rebuild_unit():
    """Phase 3: both images are Debian 13, but the Jenkins image never merges into the app image's unit."""
    app = scored(finding_arn="1", patch_group="image-rebuild", platform="DEBIAN_13", package="libc6")
    jen = scored(finding_arn="2", patch_group="image-rebuild-jenkins", platform="DEBIAN_13", package="libc6")
    us = units.build_units([app, jen])
    assert len(us) == 2 and {u["patch_group"] for u in us} == {"image-rebuild", "image-rebuild-jenkins"}
    assert all(u["action"].startswith("Rebuild the image") for u in us)
    assert units.unit_id(units.unit_key(app)) != units.unit_id(units.unit_key(jen))


def test_version_key_is_natural():
    assert units.version_key("6.1.10") > units.version_key("6.1.9")
    assert units.version_key("1:3.0.8-1.amzn2023.0.16") > units.version_key("1:3.0.8-1.amzn2023.0.14")


def test_select_for_tickets():
    us = [
        {"unit_id": f"U{i:03}", "tier": t, "score": 90 - i, "due_date": "2027-01-01"}
        for i, t in enumerate(["P1"] * 3 + ["P2"] * 30 + ["P3"] * 5 + ["P4"])
    ]
    sel = units.select_for_tickets(us)
    assert len(sel) == 23 and [u["tier"] for u in sel].count("P2") == 20  # every P1 + the 20 top P2
    own, backlog = tickets.select(us)
    assert [u["unit_id"] for u in own] == [u["unit_id"] for u in sel]  # both modules use the same rule
    assert len(backlog) == 15 and {u["tier"] for u in backlog} == {"P2", "P3"}  # 10 P2 + 5 P3; P4 never
    many = [{"unit_id": f"U{i:03}", "tier": "P1", "score": 90, "due_date": "2027-01-01"} for i in range(70)]
    assert len(units.select_for_tickets(many)) == 60 and len(tickets.select(many)[0]) == 60  # hard cap


def kev_doc(n=1200, version="2026.12.23", released="2026-12-23T17:48:01.4745Z"):
    vulns = [
        {
            "cveID": f"CVE-2026-{1000 + i}",
            "vendorProject": "v",
            "product": "p",
            "vulnerabilityName": "n",
            "dateAdded": "2026-12-01",
            "dueDate": "2026-12-15",
            "knownRansomwareCampaignUse": "Known" if i % 5 == 0 else "Unknown",
        }
        for i in range(n)
    ]
    return {
        "title": "CISA Catalog",
        "catalogVersion": version,
        "dateReleased": released,
        "count": n,
        "vulnerabilities": vulns,
    }


def test_validate_kev():
    assert feeds.validate_kev(kev_doc())
    bad = [
        {**kev_doc(), "count": 5},
        kev_doc(n=10),
        {k: v for k, v in kev_doc().items() if k != "catalogVersion"},
    ]
    for doc in bad:
        with pytest.raises(ValueError):
            feeds.validate_kev(doc)
    broken = kev_doc()
    broken["vulnerabilities"][3]["dueDate"] = "soon"
    with pytest.raises(ValueError):
        feeds.validate_kev(broken)
    with pytest.raises(ValueError, match="older"):
        feeds.validate_kev(kev_doc(), {"dateReleased": "2026-12-24T00:00:00Z", "count": 1200})
    with pytest.raises(ValueError, match="down from"):
        feeds.validate_kev(kev_doc(n=1100), {"dateReleased": "2026-12-01", "count": 1300})


def test_refresh_kev_updates_then_reports_unchanged(monkeypatch):
    monkeypatch.setattr(feeds, "INTEL_BUCKET", "b")
    s3, table = FakeS3(), ScanTable([{"cve": "CVE-1999-0001"}], key="cve")
    raw = json.dumps(kev_doc()).encode()
    out = feeds.refresh_kev(s3, table, get=lambda url, timeout: raw)
    assert out["status"] == "updated" and out["count"] == 1200 and out["removed"] == 1
    assert len(table.items) == 1200 and table.items["CVE-2026-1000"]["ransomware"] is True
    assert "kev/known_exploited_vulnerabilities.json" in s3.objects
    again = feeds.refresh_kev(s3, table, get=lambda url, timeout: raw)
    assert again["status"] == "unchanged"


def test_refresh_kev_falls_back_to_the_mirror_then_to_the_last_good_copy(monkeypatch):
    monkeypatch.setattr(feeds, "INTEL_BUCKET", "b")
    s3, table = FakeS3(), ScanTable([], key="cve")
    raw = json.dumps(kev_doc()).encode()

    def cisa_down(url, timeout):
        if "cisa.gov" in url:
            raise OSError("connection reset")
        return raw

    assert feeds.refresh_kev(s3, table, get=cisa_down)["source"].startswith("https://raw.githubusercontent.com/cisagov")

    def all_down(url, timeout):
        raise OSError("down")

    stale = feeds.refresh_kev(s3, table, get=all_down)
    assert stale["status"] == "stale" and stale["count"] == 1200 and stale["age_hours"] is not None
    assert feeds.refresh_kev(FakeS3(), table, get=all_down)["status"] == "missing"


def epss_api(urls):
    def get(url, timeout=30):
        urls.append(url)
        cves = url.split("cve=")[1].split("&")[0].replace("%2C", ",").split(",")
        data = [
            {"cve": c, "epss": "0.01", "percentile": "0.5", "date": "2026-12-24"} for c in cves if not c.endswith("9")
        ]
        return json.dumps({"status": "OK", "data": data}).encode()

    return get


def test_refresh_epss_batches_caches_and_records_not_found(monkeypatch):
    monkeypatch.setattr(feeds, "INTEL_BUCKET", "b")
    items = [{"finding_id": f"f{i}", "cve": f"CVE-2026-{10000 + i}"} for i in range(250)] + [
        {"finding_id": "g", "cve": "GHSA-x"}
    ]
    s3, urls = FakeS3(), []
    out = feeds.refresh_epss(s3, ScanTable(items), get=epss_api(urls), sleep=lambda s: None, today="2026-12-24")
    assert out["status"] == "fetched" and out["requests"] == 3 and out["cves"] == 250  # 100 per request; GHSA skipped
    assert out["not_in_epss"] == 25 and out["score_date"] == "2026-12-24"
    assert set(s3.objects) == {"epss/epss-2026-12-24.json", "epss/latest.json"}
    again = feeds.refresh_epss(s3, ScanTable(items), get=epss_api(urls), sleep=lambda s: None, today="2026-12-24")
    assert again["status"] == "cached" and len(urls) == 3  # nothing asked twice on the same day


def test_refresh_epss_keeps_the_last_good_copy(monkeypatch):
    monkeypatch.setattr(feeds, "INTEL_BUCKET", "b")
    s3 = FakeS3({"epss/latest.json": {"score_date": "2026-12-22", "fetched_at": "2026-12-22T06:00:00Z", "cves": {}}})

    def down(url, timeout=30):
        raise OSError("down")

    out = feeds.refresh_epss(s3, ScanTable([{"finding_id": "a", "cve": CVE}]), get=down, sleep=lambda s: None)
    assert out["status"] == "stale" and out["score_date"] == "2026-12-22"


def test_http_get_refuses_plain_http():
    with pytest.raises(ValueError):
        feeds.http_get("http://example.com")


# --- tickets ------------------------------------------------------------------------------
def unit(uid, tier="P1", score=80, kev=True, fixable=True, findings=10, pg="prod"):
    return {
        "unit_id": uid,
        "tier": tier,
        "score": score,
        "patch_group": pg,
        "platform": "amazon_linux_2023",
        "family": "openssl",
        "fixable": fixable,
        "action": "Update openssl to 3.0.9 on patch group prod (amazon_linux_2023)",
        "target_version": "3.0.9",
        "targets": {"openssl": "3.0.9"},
        "packages": 1,
        "reason": "KEV + internet-facing",
        "due_date": "2026-12-31",
        "due_basis": "P1 tier (7 days)",
        "findings": findings,
        "cve_count": 1,
        "kev_cves": [{"cve": CVE, "kev_due_date": "2027-01-03", "kev_ransomware": False, "severity": "MEDIUM"}]
        if kev
        else [],
        "resources": ["pp-prod-al2023"],
        "top_cves": [
            {
                "cve": CVE,
                "score": score,
                "tier": tier,
                "severity": "MEDIUM",
                "cvss": 5.5,
                "epss": 0.03,
                "epss_percentile": 0.87,
                "kev": kev,
            }
        ],
    }


def doc_of(*us):
    return {
        "generated_at": "2026-12-24T07:00:00Z",
        "rule_version": scoring.RULE_VERSION,
        "units": list(us),
        "tier_summary": {},
    }


def as_issues(actions, start=1):
    """What GitHub would hold after applying create actions."""
    return [
        {"number": start + i, "state": "open", "title": a["title"], "body": a["body"], "labels": list(a["labels"])}
        for i, a in enumerate(x for x in actions if x["op"] == "create")
    ]


A, B = "U-" + "a" * 10, "U-" + "b" * 10


def own(actions):
    return [a for a in actions if a["unit"] != "tracking"]


def test_tickets_create_then_rerun_is_a_no_op():
    doc = doc_of(unit(A), unit(B, tier="P4", score=10, kev=False))
    done, deferred = tickets.plan(doc, [])
    assert [(a["op"], a["unit"]) for a in done] == [("create", A), ("create", "tracking")] and not deferred
    a = done[0]  # P4 gets no issue
    assert a["title"] == "[P1] Patch openssl on prod (amazon_linux_2023)"
    assert set(a["labels"]) == {"patchproof", "tier:P1", "patch-group:prod", "due:2026-12-31", "kev"}
    assert f"<!-- patchproof-unit: {A} -->" in a["body"] and CVE in a["body"]
    assert done[1]["labels"] == ["patchproof", "tracking"] and tickets.TRACKING_KEY in done[1]["body"]
    assert tickets.plan(doc, as_issues(done)) == ([], [])


def test_tickets_backlog_goes_to_one_tracking_issue():
    us = [unit(f"U-{i:010x}", tier="P1" if i < 2 else ("P2" if i < 27 else "P3"), score=95 - i) for i in range(32)]
    done, _ = tickets.plan(doc_of(*us), [], max_writes=100)
    creates = own(done)
    assert len(creates) == 22  # 2 P1 + the 20 highest-scoring P2
    track = next(a for a in done if a["unit"] == "tracking")
    assert track["title"] == "Remediation backlog: 10 P2/P3 units without their own issue (tracking)"
    rows = [ln for ln in track["body"].split("\n") if ln.startswith("| `U-")]
    assert len(rows) == 10 and rows[0].startswith("| `U-0000000016` | P2 |")  # 5 P2 + 5 P3, most urgent first
    # idempotent with the tracking issue too
    assert tickets.plan(doc_of(*us), as_issues(done), max_writes=100) == ([], [])


def test_unit_moving_to_the_backlog_closes_its_issue_and_joins_the_table():
    us = [unit(f"U-{i:010x}", tier="P2", score=80 - i) for i in range(20)]
    issues = as_issues(tickets.plan(doc_of(*us), [], max_writes=100)[0])
    newcomer = unit("U-" + "f" * 10, tier="P2", score=99)  # pushes the 20th P2 out of the top 20
    done, _ = tickets.plan(doc_of(*us, newcomer), issues, max_writes=100)
    ops = sorted((a["op"], a["unit"]) for a in done)
    assert ops == [("close", "U-0000000013"), ("create", "U-ffffffffff"), ("update", "tracking")]
    close = next(a for a in done if a["op"] == "close")
    assert close["state_reason"] == "not_planned" and "tracking issue" in close["comment"]


def test_tickets_update_keeps_other_labels():
    issues = as_issues(tickets.plan(doc_of(unit(A)), [])[0])
    issues[0]["labels"].append("owner-note")
    done, _ = tickets.plan(doc_of(unit(A, tier="P2", score=60)), issues)
    assert done[0]["op"] == "update" and "tier:P2" in done[0]["labels"] and "owner-note" in done[0]["labels"]
    assert "tier:P1" not in done[0]["labels"]


def test_tickets_close_when_the_unit_disappears_or_drops_to_p4():
    issues = as_issues(tickets.plan(doc_of(unit(A), unit(B)), [])[0])
    gone = own(tickets.plan(doc_of(unit(B)), issues)[0])
    assert [(a["op"], a["number"], a["state_reason"]) for a in gone] == [("close", 1, "completed")]
    assert "no open findings left" in gone[0]["comment"]
    simulated = own(tickets.plan(doc_of(unit(A), unit(B)), issues, drop=[A])[0])
    assert "Simulated" in simulated[0]["comment"]
    lower = own(tickets.plan(doc_of(unit(A, tier="P4", score=20), unit(B)), issues)[0])
    assert lower[0]["op"] == "close" and lower[0]["state_reason"] == "not_planned" and "P4" in lower[0]["comment"]


def test_tickets_reopen_when_the_unit_comes_back():
    issues = as_issues(tickets.plan(doc_of(unit(A)), [])[0])
    issues[0]["state"] = "closed"
    done, _ = tickets.plan(doc_of(unit(A)), issues)
    assert done[0]["op"] == "reopen" and done[0]["number"] == 1


def test_tickets_cap_defers_the_rest_most_urgent_first():
    us = [unit("U-" + f"{i:010x}", tier="P1", score=90 - i) for i in range(10)]
    done, deferred = tickets.plan(doc_of(*us), [], max_writes=4)
    assert len(done) == 4 and len(deferred) == 7 and [a["unit"] for a in done] == [u["unit_id"] for u in us[:4]]


def test_tickets_duplicates_are_closed():
    issues = as_issues(tickets.plan(doc_of(unit(A)), [])[0])
    issues.append({**issues[0], "number": 7})
    done, _ = tickets.plan(doc_of(unit(A)), issues)
    assert done == [
        {"op": "close", "unit": "dup", "number": 7, "comment": "Duplicate of #1.", "state_reason": "not_planned"}
    ]


def test_tickets_teardown_labels_and_closes_open_issues_only():
    issues = as_issues(tickets.plan(doc_of(unit(A), unit(B)), [])[0])  # A, B and the tracking issue
    issues[1]["state"] = "closed"
    issues.append({"number": 9, "state": "open", "title": "unrelated", "body": "hello", "labels": []})
    done = tickets.plan_teardown(issues, "2026-12-30")
    assert [a["number"] for a in done] == [1, 3] and all("lab-torn-down" in a["labels"] for a in done)


def test_no_fix_label_and_title():
    a = tickets.plan(doc_of(unit(A, fixable=False, kev=False)), [])[0][0]
    assert "no-fix" in a["labels"] and a["title"].startswith("[P1] No fix yet:")


def finding(arn, sev, cvss, score, tier, kev=False, exploit="NO", due="2027-01-20", first="2026-12-24"):
    return {
        "finding_arn": arn,
        "finding_id": arn,
        "status": "OPEN",
        "cve": f"CVE-{arn}",
        "resource_name": "r",
        "package": "p",
        "patch_group": "prod",
        "platform": "x",
        "severity": sev,
        "cvss": Decimal(str(cvss)),
        "risk_score": Decimal(score),
        "risk_tier": tier,
        "kev": kev,
        "exploit_available": exploit,
        "due_date": due,
        "first_seen": first,
        "due_basis": "x (n days)",
        "risk_reason": "why",
    }


def test_proof_pair_found_with_fleet_data():
    fs = [
        finding("c1", "CRITICAL", 9.8, 48, "P3"),
        finding("c2", "CRITICAL", 9.1, 58, "P2", exploit="YES"),
        finding("k1", "MEDIUM", 5.5, 82, "P1", kev=True),
        finding("h1", "HIGH", 7.5, 39, "P3"),
    ]
    pp = report.proof_pair(fs)
    assert pp["kev"]["finding_arn"] == "k1" and pp["critical"]["finding_arn"] == "c1"
    assert pp["proven"] and pp["kev_rank"] == 1 and pp["critical_rank"] == 3


def test_proof_pair_says_so_when_the_fleet_has_no_kev():
    pp = report.proof_pair([finding("c1", "CRITICAL", 9.8, 48, "P3")])
    assert not pp["proven"] and pp["kev"] is None and pp["closest_kev"] is None


def test_workload_numbers():
    items = [
        finding("c1", "CRITICAL", 9.8, 48, "P3", due="2027-01-08"),  # 15 days: not in the 14-day queue
        finding("h1", "HIGH", 7.5, 39, "P3"),
        finding("k1", "MEDIUM", 5.5, 82, "P1", kev=True, due="2026-12-31"),  # 7 days
        finding("l1", "LOW", 2.0, 10, "P4", due="2027-06-22"),
    ]
    w = report.workload_numbers(items)
    assert w["severity_only_queue"]["findings"] == 2 and w["risk_queue"]["findings"] == 1
    assert w["pulled_in_by_risk"] == 1 and w["pulled_in_kev"] == 1 and w["left_for_later"] == 2
    assert w["by_tier"]["P3"]["findings"] == 2 and w["finding_reduction_pct"] == 50.0


def test_packages_from_one_source_are_one_unit():
    us = units.build_units(
        [
            scored(finding_arn="1", package="brotli", fixed_version="1.1.0-2ubuntu0.1", cve="CVE-1"),
            scored(finding_arn="2", package="libbrotli1", fixed_version="1.1.0-2ubuntu0.1", cve="CVE-1"),
            scored(
                finding_arn="3", package="libbrotli1", fixed_version="1.1.0-2ubuntu0.1", cve="CVE-1", resource_name="x"
            ),
            # same version but different CVEs: a different source package, kept apart
            scored(finding_arn="4", package="zlib1g", fixed_version="1.1.0-2ubuntu0.1", cve="CVE-2"),
            # same package and CVE on another patch group: another action
            scored(
                finding_arn="5", package="brotli", fixed_version="1.1.0-2ubuntu0.1", cve="CVE-1", patch_group="canary"
            ),
        ]
    )
    by = {(u["patch_group"], u["family"]): u for u in us}
    assert set(by) == {("prod", "libbrotli1"), ("prod", "zlib1g"), ("canary", "brotli")}
    u = by[("prod", "libbrotli1")]  # named after the member with the most findings
    assert u["findings"] == 3 and u["packages"] == 2 and sorted(u["package_names"]) == ["brotli", "libbrotli1"]
    assert u["action"].startswith("Update libbrotli1 and 1 related package to 1.1.0-2ubuntu0.1")
    assert u["unit_id"] == units.unit_id(("prod", "ubuntu_22_04", "libbrotli1", "fix"))


def test_proof_pair_skips_a_kev_cve_another_vendor_rates_critical():
    fs = [
        finding("c1", "CRITICAL", 9.8, 48, "P3"),
        {**finding("k1", "HIGH", 9.8, 92, "P1", kev=True), "cve": "CVE-X"},  # HIGH here...
        {**finding("k2", "CRITICAL", 9.8, 95, "P1", kev=True), "cve": "CVE-X"},  # ...CRITICAL elsewhere
        finding("k3", "HIGH", 8.8, 88, "P1", kev=True),
    ]
    pp = report.proof_pair(fs)
    assert pp["kev"]["finding_arn"] == "k3" and pp["proven"]
