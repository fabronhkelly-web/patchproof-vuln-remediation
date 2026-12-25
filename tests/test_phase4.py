"""Phase 4: evidence masking and inventory, after-build-#6 units, SLA clocks, POA&M reasons, OSCAL documents.

The reports are regenerated here from the committed masked evidence (docs/evidence/) and compared with the
committed outputs, so CI proves that every report is reproducible offline.
"""

import csv
import hashlib
import importlib.util
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ev = load("evidence", "scripts/evidence.py")
sla = load("sla", "scripts/sla.py")
poam = load("poam", "scripts/poam.py")
oscal = load("oscal", "scripts/oscal.py")

FAKE_ACCT = "4" * 6 + "1" * 6


def js(rel):
    return json.loads((EVID / rel).read_text(encoding="utf-8"))


# --- masking ----------------------------------------------------------------------------------------
def test_mask_account_ids_arns_and_buckets():
    text = f"arn:aws:iam::{FAKE_ACCT}:role/x bucket patchproof-artifacts-{FAKE_ACCT} id={FAKE_ACCT}-EC2:ECR"
    assert ev.find_account_ids(text) == {FAKE_ACCT}
    out = ev.mask_text(text, {FAKE_ACCT})
    assert FAKE_ACCT not in out and out.count("<acct>") == 3
    assert ev.leaks(out) == []


def test_mask_leaves_hashes_uuids_and_versions_alone():
    sha = "a" + "1" * 12 + "b" * 51
    cmd = "df25f7cf-3944-4532-84f9-880542641662"  # an SSM command id: its last group is 12 digits
    versions = "0:4.16.1.3-29.amzn2023 ubuntu0.24.04.1 1:2.34.1-1ubuntu1.21"
    text = f"{sha} {cmd} {versions} 127.0.0.1:8080"
    assert ev.mask_text(text) == text
    assert ev.leaks(text) == []


def test_mask_ip_sso_zone_and_numeric_json():
    text = "from 10.42.7.9/32 start https://d-0123456789.awsapps.com zone hostedzone/Z0123456789ABCDEFGHIJ"
    out = ev.mask_text(text)
    assert "<ip>/32" in out and "d-<sso>" in out and "hostedzone/<zone>" in out
    assert ev.leaks(text) and not ev.leaks(out)
    assert ev.mask_json({"AccountId": int(FAKE_ACCT), "n": 5}) == {"AccountId": "<acct>", "n": 5}


def test_masked_bytes_keeps_clean_files_identical():
    raw = b'{\n "a": 1\n}\n'
    assert ev.masked_bytes("x.json", raw, set()) is raw
    bare = f'{{"AccountId": {FAKE_ACCT}}}'.encode()
    assert json.loads(ev.masked_bytes("x.json", bare, {FAKE_ACCT})) == {"AccountId": "<acct>"}


def test_committed_evidence_has_no_account_ip_or_sso_id():
    """The guard for the repo: docs/evidence/ must never hold a 12-digit account ID, an IPv4 or an SSO id."""
    assert ev.scan_dir(EVID) == []
    for p in [
        *(ROOT / "oscal").glob("*.json"),
        ROOT / "docs" / "poam.md",
        ROOT / "docs" / "poam.csv",
        ROOT / "docs" / "sla-report.md",
    ]:
        assert ev.leaks(p.read_text(encoding="utf-8")) == [], p.name


# --- inventory -------------------------------------------------------------------------------------
def test_manifest_rows_and_masked_copy_hashes():
    m = js("manifest.json")
    rows = {r["path"]: r for r in m["files"]}
    assert m["totals"]["files"] == len(m["files"]) and m["totals"]["copied"] == len(ev.SELECTED)
    assert not any(re.match(r"p4-.*\.log$", p) for p in rows)
    for rel in ev.SELECTED_PATHS:
        r = rows[rel]
        assert r["masked_sha256"] == hashlib.sha256((EVID / rel).read_bytes()).hexdigest(), rel
        assert set(r) >= {"path", "phase", "step", "size", "sha256", "written"}
    assert sum(s["files"] for s in m["by_phase"].values()) == m["totals"]["files"]


def test_approved_plan_sha_matches_the_committed_plan():
    """Change control: the SHA-256 recorded at the approval gate is the committed plan file's SHA-256."""
    for b in (3, 4, 5, 6):
        a = js(f"p3-artifacts/runs/build-{b}/approval.json")
        plan = (EVID / f"p3-artifacts/runs/build-{b}/plan.json").read_bytes()
        assert hashlib.sha256(plan).hexdigest() == a["plan_sha256"], b


def test_step_and_phase_names():
    assert ev.step_of("p3-fleet-plan.20261224-183709.txt") == "fleet-plan"
    assert ev.step_of("p3-artifacts/runs/build-5/canary/pp-canary-al2023.json") == "build-5/canary"
    starts = {"p1": 10, "p2": 20, "p3": 30}
    assert ev.phase_of("scan-abc/grype.json", 25, starts) == "p2"
    assert ev.phase_of("p4-units-after.json", 0, starts) == "p4"


# --- after-build-#6 units ----------------------------------------------------------------------------
def issue(number, body, title="", state="open"):
    return {"number": number, "body": body, "title": title, "state": state}


UNIT_BODY = """<!-- patchproof-unit: U-aaaaaaaaaa -->
**Update kernel to 0:7.0.0-1024.25~24.04.1 (pending) on patch group canary (ubuntu_24_04)**

| | |
|---|---|
| Tier, score | **P1**, 60 / 100 |
| Due | **2026-12-28** (BOD 26-04 row 5 (3 days)) |
| Why | EPSS 0.02 (p77) + internet-facing |
| Target version | `0:7.0.0-1024.25~24.04.1 (pending)` |
| Packages | `linux-image-aws` |
| Findings closed by this action | 178 (178 CVEs, 1 packages) |
| Resources | pp-canary-ubuntu24 |

| CVE | Severity | CVSS | EPSS | Percentile | KEV | Score | Tier |
|---|---|---|---|---|---|---|---|
| CVE-2026-1 | HIGH | 9.1 | 0.0163 | 0.776 |  | 60 | P1 |
"""
TRACK_BODY = """<!-- patchproof-tracking: backlog -->
| Unit | Tier | Score | Due | Action | Findings | KEV |
|---|---|---|---|---|---|---|
| `U-bbbbbbbbbb` | P3 | 42 | 2027-02-23 | Update git to 1 (pending) on patch group prod (ubuntu_22_04) | 3 |  |
"""


def test_parse_unit_issue_and_tracking_rows():
    u = ev.parse_unit_issue(issue(8, UNIT_BODY))
    assert (u["unit_id"], u["tier"], u["score"], u["due_date"], u["findings"]) == (
        "U-aaaaaaaaaa",
        "P1",
        60,
        "2026-12-28",
        178,
    )
    assert u["due_basis"] == "BOD 26-04 row 5 (3 days)"
    assert u["resources"] == ["pp-canary-ubuntu24"] and u["top_cves"][0]["cve"] == "CVE-2026-1"
    rows = ev.parse_tracking(issue(46, TRACK_BODY))
    assert rows == [
        {
            "unit_id": "U-bbbbbbbbbb",
            "issue": 46,
            "tier": "P3",
            "score": 42,
            "due_date": "2027-02-23",
            "action": "Update git to 1 (pending) on patch group prod (ubuntu_22_04)",
            "findings": 3,
            "kev": False,
        }
    ]


def test_after_units_merge_github_and_the_untracked_p4():
    issues = [
        issue(8, UNIT_BODY, "[P1] Patch kernel on canary (ubuntu_24_04)"),
        issue(46, TRACK_BODY),
        issue(3, UNIT_BODY.replace("U-aaaaaaaaaa", "U-cccccccccc"), state="closed"),
    ]
    compare = [
        {
            "unit_id": "U-dddddddddd",
            "state": "open",
            "tier": "P4",
            "due_date": "2027-06-23",
            "kev": False,
            "patch_group": "image-rebuild-jenkins",
            "platform": "debian_13",
            "family": "libzstd",
            "detected_at": "2026-12-25T01:46:17Z",
        },
        {"unit_id": "U-eeeeeeeeee", "state": "closed", "tier": "P4", "due_date": "2027-06-23", "kev": False},
    ]
    out = {u["unit_id"]: u for u in ev.after_units(issues, compare, [])}
    assert set(out) == {"U-aaaaaaaaaa", "U-bbbbbbbbbb", "U-dddddddddd"}  # closed issues and closed units are not open
    assert (out["U-aaaaaaaaaa"]["patch_group"], out["U-aaaaaaaaaa"]["family"]) == ("canary", "kernel")  # from the title
    assert (out["U-bbbbbbbbbb"]["patch_group"], out["U-bbbbbbbbbb"]["platform"]) == (
        "prod",
        "ubuntu_22_04",
    )  # action text
    assert out["U-dddddddddd"]["issue"] is None and "not ticketed" in out["U-dddddddddd"]["source"]


def test_committed_after_units_match_the_units_file():
    d = js("p4-units-after.json")
    assert d["matches_expected"] and len(d["units"]) == 47
    assert {t: v["units"] for t, v in d["tier_summary"].items()} == {"P1": 2, "P2": 12, "P3": 32, "P4": 1}
    assert sum(u["source"].startswith("GitHub") for u in d["units"]) == 46
    assert all(u["patch_group"] and u["platform"] and u["family"] for u in d["units"])
    assert all(u.get("detected_at") or u.get("first_recorded_at") for u in d["units"])


# --- SLA --------------------------------------------------------------------------------------------
def utc(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def test_p90_and_policy_due_is_inclusive():
    assert sla.p90([5.0]) == 5.0
    assert sla.p90(list(range(1, 11))) == pytest.approx(9.1)
    assert sla.p90([]) is None
    assert utc("2026-12-28T23:59:59Z") < sla.policy_due_end("2026-12-28") <= utc("2026-12-29T00:00:00Z")


def test_two_clocks_are_kept_apart():
    """A KEV unit closed 6 h after detection misses CISA's (earlier) due date but meets the detection clock."""
    rows = sla.closed_rows(
        [
            {
                "unit_id": "U-1",
                "state": "closed",
                "tier": "P1",
                "patch_group": "prod",
                "kev": True,
                "due_date": "2025-02-13",
                "detected_at": "2026-12-25T01:44:00Z",
                "closed_at": "2026-12-25T07:57:00Z",
                "hours_to_close": 6.2,
            },
            {
                "unit_id": "U-2",
                "state": "closed",
                "tier": "P2",
                "patch_group": "prod",
                "kev": False,
                "due_date": "2027-01-08",
                "detected_at": "2026-12-01T00:00:00Z",
                "closed_at": "2026-12-20T00:00:00Z",
                "hours_to_close": 456.0,
            },
            {
                "unit_id": "U-3",
                "state": "open",
                "tier": "P3",
                "patch_group": "prod",
                "kev": False,
                "due_date": "2027-01-08",
            },
        ]
    )
    by = {r["unit_id"]: r for r in rows}
    assert set(by) == {"U-1", "U-2"}
    assert (by["U-1"]["policy_in_sla"], by["U-1"]["detection_in_sla"]) == (False, True)
    assert (by["U-2"]["policy_in_sla"], by["U-2"]["detection_in_sla"]) == (True, False)  # 19 days > P2's 14
    s = sla.stats(rows, [])
    assert s["pct_within_sla_policy"] == s["pct_within_sla_detection"] == 50.0


def test_open_units_overdue_on_each_clock():
    as_of = utc("2026-12-25T20:35:49Z")
    rows = sla.open_rows(
        [
            {
                "unit_id": "U-1",
                "tier": "P1",
                "patch_group": "canary",
                "kev": False,
                "due_date": "2026-12-24",
                "detected_at": "2026-12-25T01:00:00Z",
            },
            {
                "unit_id": "U-2",
                "tier": "P1",
                "patch_group": "canary",
                "kev": False,
                "due_date": "2026-12-28",
                "first_recorded_at": "2026-12-01T00:00:00Z",
            },
        ],
        as_of,
    )
    assert [(r["policy_overdue"], r["detection_overdue"], r["detection_start_saved"]) for r in rows] == [
        (True, False, True),
        (False, True, False),
    ]


def test_kev_timeline_uses_inspector_close_for_the_cve():
    text = "CVE-2026-53362\tCLOSED\tlinux-aws-6.8\t1063\t1069\t2026-12-25T01:37:08.087000-07:00\n"
    assert sla.inspector_closed(text) == {"CVE-2026-53362": "2026-12-25T08:37:08Z"}


def test_sla_report_reproduces_from_the_committed_evidence():
    d = sla.build(EVID)
    assert json.loads(json.dumps(d)) == js("sla.json")
    o = d["metrics"]["overall"]
    assert (o["closed_units"], o["open_units"]) == (393, 47)
    assert o["policy_misses_all_kev"] and len(o["policy_misses"]) == 6
    assert o["within_sla_detection"] == 393
    assert all(r[k] >= 0 for r in d["kev_timeline"] for k in r if k.startswith("h_"))
    assert d["kev_open_after"] == 0


# --- POA&M ------------------------------------------------------------------------------------------
def unit(**kw):
    u = {
        "unit_id": "U-x",
        "family": "git",
        "platform": "ubuntu_22_04",
        "patch_group": "prod",
        "target_version": "1:2 (pending)",
        "resources": ["pp-prod-ubuntu22"],
        "tier": "P3",
    }
    u.update(kw)
    return u


@pytest.mark.parametrize(
    ("kw", "reason", "vendor"),
    [
        ({"target_version": "0:0.12.0-2ubuntu0.1~esm1", "family": "python-xmltodict"}, "risk accepted", None),
        ({}, "vendor dependency", "Canonical (Ubuntu Security)"),
        ({"family": "kernel"}, "vendor dependency", "Canonical (Ubuntu Security)"),
        (
            {"target_version": "NotAvailable", "platform": "debian_13", "patch_group": "image-rebuild"},
            "vendor dependency",
            "Debian Security",
        ),
        (
            {
                "family": "org.springframework.security:spring-security-web",
                "target_version": "7.1.3",
                "platform": "debian_13",
                "patch_group": "image-rebuild-jenkins",
            },
            "vendor dependency",
            "Jenkins project",
        ),
        (
            {
                "family": "glibc",
                "target_version": "0:2.41-12+deb13u6",
                "platform": "debian_13",
                "patch_group": "image-rebuild-jenkins",
            },
            "operational requirement",
            None,
        ),
    ],
)
def test_every_open_unit_gets_a_written_reason(kw, reason, vendor):
    r, v, url, why = poam.classify(unit(**kw))
    assert r == reason and why
    assert (v or "").startswith(vendor or "")
    if reason == "vendor dependency":
        assert url.startswith("https://")
    if kw.get("family") == "kernel":
        assert url.endswith("package=linux-aws")


def test_a_unit_with_no_reason_stops_generation():
    with pytest.raises(ValueError, match="no written reason"):
        poam.classify(unit(target_version="1:2.34.1-1ubuntu1.21"))  # a fix that a host patch should have applied


def test_milestones_are_dated_before_the_due_date():
    ms = poam.milestones("vendor dependency", "2026-12-25", "2026-12-28", "pp-canary-ubuntu24", ["U-1"], "https://x")
    assert [d for d, _ in ms] == ["2026-12-27", "2026-12-27", "2026-12-28"]
    ms = poam.milestones("operational requirement", "2026-12-25", "2027-01-08", "patchproof-jenkins:x", ["U-1"])
    assert len(ms) == len(poam.JENKINS_PLAN) + 1 and all("2026-12-25" < d <= "2027-01-08" for d, _ in ms)
    assert [d for d, _ in ms] == sorted(d for d, _ in ms)


def test_poam_reproduces_and_covers_every_open_unit_and_issue(tmp_path):
    shutil.copytree(EVID, tmp_path / "evidence")
    (tmp_path / "docs").mkdir()
    assert poam.main(["--evid", str(tmp_path / "evidence"), "--docs", str(tmp_path / "docs")]) == 0
    assert json.loads((tmp_path / "evidence" / "poam-items.json").read_text()) == js("poam-items.json")
    assert (tmp_path / "docs" / "poam.csv").read_text() == (ROOT / "docs" / "poam.csv").read_text()
    assert (tmp_path / "docs" / "poam.md").read_text() == (ROOT / "docs" / "poam.md").read_text()
    d = js("poam-items.json")
    units = {u["unit_id"] for u in js("p4-units-after.json")["units"]}
    covered = {u for it in d["items"] if it["kind"] != "asset" for u in it["units"]}
    assert covered == units  # every open unit is in exactly one unit or group item
    assert sum(len(it["units"]) for it in d["items"] if it["kind"] != "asset") == len(units)
    assert {n for it in d["items"] for n in it["issues"]} >= set(d["closed"]["open_issues"])
    assert len(d["closed"]["open_issues"]) == 15
    for it in d["items"]:
        assert it["reason"] in poam.REASONS and it["reason_text"]
        if it["reason"] == "risk accepted":
            assert (
                it["acceptance"]["owner"]
                and it["acceptance"]["expires"]
                and "IMDSv2" in it["acceptance"]["compensating_controls"]
            )
        if it["reason"] == "vendor dependency" and it["kind"] != "asset":
            assert it["vendor_tracker"] and it["vendor_checked"]


# --- OSCAL ------------------------------------------------------------------------------------------
def oscal_docs():
    return {
        k: json.loads((ROOT / "oscal" / name).read_text(encoding="utf-8")) for k, (name, _, _) in oscal.DOCS.items()
    }


def strip_last_modified(o):
    if isinstance(o, dict):
        return {k: strip_last_modified(v) for k, v in o.items() if k != "last-modified"}
    if isinstance(o, list):
        return [strip_last_modified(v) for v in o]
    return o


def test_oscal_is_reproducible_except_last_modified(tmp_path):
    oscal.generate(EVID, tmp_path, now="2000-01-01T00:00:00Z")
    for k, (name, _, _) in oscal.DOCS.items():
        new = json.loads((tmp_path / name).read_text(encoding="utf-8"))
        assert strip_last_modified(new) == strip_last_modified(oscal_docs()[k]), name


def test_oscal_version_is_the_pinned_release():
    for k, d in oscal_docs().items():
        assert d[oscal.DOCS[k][1]]["metadata"]["oscal-version"] == oscal.OSCAL_VERSION == "1.2.3"


def walk(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield path, k, v
            yield from walk(v, f"{path}/{k}")
    elif isinstance(o, list):
        for v in o:
            yield from walk(v, path)


def test_every_referenced_uuid_exists():
    docs = oscal_docs()
    defined = {v for d in docs.values() for _, k, v in walk(d) if k == "uuid"}
    for name, d in docs.items():
        own = {v for _, k, v in walk(d) if k == "uuid"}
        for path, k, v in walk(d):
            if k.endswith("-uuid") and isinstance(v, str):
                assert v in defined, (name, path, k, v)
            if k == "party-uuids":
                assert set(v) <= own
            if k == "href" and isinstance(v, str) and v.startswith("#"):
                assert v[1:] in own, (name, path, v)  # a back-matter resource in the same document
    p = docs["poam"]["plan-of-action-and-milestones"]
    ar = {v for _, k, v in walk(docs["ar"]) if k == "uuid"}
    for item in p["poam-items"]:
        for r in item["related-risks"]:
            assert r["risk-uuid"] in ar  # the same risk in the assessment results
        for o in item["related-observations"]:
            assert o["observation-uuid"] in ar


def test_back_matter_hashes_match_the_evidence_files():
    n = 0
    for name, d in oscal_docs().items():
        for _, k, v in walk(d):
            if k == "rlinks":
                for rl in v:
                    if rl["href"].startswith("../docs/evidence/"):
                        f = ROOT / "oscal" / rl["href"]
                        assert rl["hashes"][0]["value"] == hashlib.sha256(f.read_bytes()).hexdigest(), (
                            name,
                            rl["href"],
                        )
                        n += 1
    assert n > 20


def test_poam_json_matches_poam_csv():
    p = oscal_docs()["poam"]["plan-of-action-and-milestones"]
    with (ROOT / "docs" / "poam.csv").open(encoding="utf-8", newline="") as f:
        rows = {r["POAM ID"]: r for r in csv.DictReader(f)}
    items = {next(pr["value"] for pr in i["props"] if pr["name"] == "poam-id"): i for i in p["poam-items"]}
    assert set(items) == set(rows)
    risks = {r["uuid"]: r for r in p["risks"]}
    for pid, item in items.items():
        row = rows[pid]
        assert item["title"] == f"{pid}: {row['Weakness Name']}"
        risk = risks[item["related-risks"][0]["risk-uuid"]]
        assert risk["deadline"].startswith(row["Scheduled Completion Date"])
        assert next(pr["value"] for pr in risk["props"] if pr["name"] == "reason") == row["PatchProof Reason"]
        assert len(risk["remediations"][0]["tasks"]) == len(row["Planned Milestones"].splitlines())
        units = sorted(pr["value"] for pr in item["props"] if pr["name"] == "unit")
        assert units == sorted(row["PatchProof Units"].split(", "))


def test_vendored_schemas_match_their_pinned_hashes():
    want = oscal.check_schemas()
    assert set(want) == {s for _, _, s in oscal.DOCS.values()}


@pytest.mark.skipif(
    shutil.which("check-jsonschema") is None
    and not Path(oscal.sys.executable).with_name("check-jsonschema").exists()
    and not Path(oscal.sys.executable).with_name("check-jsonschema.exe").exists(),
    reason="check-jsonschema not installed (requirements-reports.txt)",
)
def test_oscal_documents_validate_against_the_nist_schemas():
    assert oscal.validate() == 0


def test_generated_at_is_not_in_the_future():
    now = datetime.now(timezone.utc)
    for d in oscal_docs().values():
        root = next(iter(d.values()))
        assert utc(root["metadata"]["last-modified"]) <= now
