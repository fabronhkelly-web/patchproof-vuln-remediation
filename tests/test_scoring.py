"""Tests for the risk scoring rule (lambda/findings/scoring.py) and docs/scoring.md."""

import itertools
import sys
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lambda" / "findings"))
import scoring  # noqa: E402

BASE = {
    "finding_id": "t",
    "severity": "HIGH",
    "cvss": 7.5,
    "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",  # local, partial: no BOD 26-04 deadline
    "kev": False,
    "epss": 0.001,
    "epss_percentile": 0.3,
    "exploit_available": "NO",
    "exposure": "internal",
    "criticality": "medium",
    "fix_available": "YES",
    "first_seen": "2026-12-24",
}
DAY0 = date(2026, 12, 24)


def s(**kw):
    return scoring.score({**BASE, **kw})


def days(out):
    return (date.fromisoformat(out["due_date"]) - DAY0).days


# --- the proof case -------------------------------------------------------------------
def test_kev_medium_outranks_non_exploited_critical():
    kev = scoring.score(scoring.EXAMPLES["kev_medium_internet"])
    crit = scoring.score(scoring.EXAMPLES["critical_not_exploited_internal"])
    assert (kev["risk_score"], kev["risk_tier"]) == (82, "P1")
    assert (crit["risk_score"], crit["risk_tier"]) == (48, "P3")
    assert kev["risk_score"] > crit["risk_score"]
    assert kev["risk_reason"] == "KEV + internet-facing + high criticality + CVSS 5.5"
    assert crit["risk_reason"] == "internal + medium criticality + CVSS 9.8 + no exploitation signal"
    # ranked lower, but the Critical keeps its 15-day deadline
    assert (kev["due_date"], kev["due_basis"]) == ("2026-12-31", "P1 tier (7 days)")
    assert (crit["due_date"], crit["due_basis"]) == ("2027-01-08", "Critical SLA (15 days)")


def test_kev_outranks_critical_even_on_the_least_important_asset():
    kev = s(severity="MEDIUM", cvss=4.0, kev=True, exposure="internal", criticality="low")
    crit = s(severity="CRITICAL", cvss=10.0, exposure="internet", criticality="high", epss=0.009)
    assert kev["risk_score"] > crit["risk_score"]


# --- named cases ----------------------------------------------------------------------
CASES = [
    # name, overrides, score, tier, due days, basis, flags subset
    ("baseline high internal", {}, 39, "P3", 30, "High SLA (30 days)", set()),
    ("moderate", {"severity": "MEDIUM", "cvss": 5.0}, 29, "P4", 90, "Moderate SLA (90 days)", set()),
    ("low", {"severity": "LOW", "cvss": 3.0}, 21, "P4", 180, "Low SLA (180 days)", set()),
    ("informational", {"severity": "INFORMATIONAL", "cvss": None}, 9, "P4", 180, "Informational SLA (180 days)", set()),
    (
        "untriaged no cvss",
        {"severity": "UNTRIAGED", "cvss": None, "cvss_vector": None},
        29,
        "P4",
        90,
        "Moderate SLA (90 days, untriaged)",
        {"untriaged"},
    ),
    (
        "untriaged on the internet: BOD 26-04 default (not automatable, total) = row 7",
        {"severity": "UNTRIAGED", "cvss": None, "cvss_vector": None, "exposure": "internet"},
        36,
        "P2",
        14,
        "BOD 26-04 row 7 (14 days)",
        {"untriaged"},
    ),
    (
        "no fix: same score and deadline, flagged",
        {"fix_available": "NO"},
        39,
        "P3",
        30,
        "High SLA (30 days)",
        {"no_fix"},
    ),
    ("public exploit", {"exploit_available": "YES"}, 49, "P3", 30, "High SLA (30 days)", set()),
    ("epss 0.5", {"epss": 0.5, "epss_percentile": 0.99}, 64, "P2", 14, "P2 tier (14 days)", set()),
    ("kev internal", {"kev": True, "kev_due_date": "2027-03-01"}, 79, "P1", 7, "P1 tier (7 days)", set()),
    (
        "kev ransomware",
        {"kev": True, "kev_ransomware": True, "kev_due_date": "2027-03-01"},
        84,
        "P1",
        7,
        "P1 tier (7 days)",
        set(),
    ),
    (
        "kev, CISA due date already passed",
        {"kev": True, "kev_due_date": "2026-12-01"},
        79,
        "P1",
        -23,
        "KEV (CISA due date)",
        {"cisa_due_passed"},
    ),
    (
        "kev, CISA due in 3 days (sooner than 14)",
        {"kev": True, "kev_due_date": "2026-12-27", "severity": "LOW", "cvss": 2.0, "criticality": "low"},
        53,
        "P1",
        3,
        "KEV (CISA due date)",
        set(),
    ),
    (
        "internet, automatable, total, not KEV: BOD 26-04 row 5",
        {
            "exposure": "internet",
            "cvss": 9.8,
            "severity": "CRITICAL",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        },
        55,
        "P1",
        3,
        "BOD 26-04 row 5 (3 days)",
        set(),
    ),
    (
        "kev, automatable, total, internal: row 9 forensic triage",
        {"kev": True, "kev_due_date": "2027-03-01", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        79,
        "P1",
        3,
        "BOD 26-04 row 9 (3 days)",
        {"forensic_triage"},
    ),
    (
        "internal not automatable total: row 15 fix on upgrade, severity SLA applies",
        {"cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
        39,
        "P3",
        30,
        "High SLA (30 days)",
        set(),
    ),
    (
        "exposure unknown counts as internet",
        {"exposure": None},
        46,
        "P3",
        30,
        "High SLA (30 days)",
        {"exposure_unknown"},
    ),
    (
        "no epss",
        {"epss": None, "epss_first": None, "epss_percentile": None},
        39,
        "P3",
        30,
        "High SLA (30 days)",
        {"no_epss"},
    ),
    (
        "epss from FIRST when Inspector has none",
        {"epss": None, "epss_first": 0.2},
        57,
        "P2",
        14,
        "P2 tier (14 days)",
        set(),
    ),
]


@pytest.mark.parametrize(("name", "kw", "score", "tier", "due", "basis", "flags"), CASES, ids=[c[0] for c in CASES])
def test_named_cases(name, kw, score, tier, due, basis, flags):
    out = s(**kw)
    assert (out["risk_score"], out["risk_tier"], days(out), out["due_basis"]) == (score, tier, due, basis), name
    assert flags <= set(out["risk_flags"])


def test_stale_data_is_flagged_and_named_in_the_reason():
    out = scoring.score(BASE, {"kev_stale": True, "epss_stale": True})
    assert {"kev_data_stale", "epss_data_stale"} <= set(out["risk_flags"])
    assert out["risk_reason"].endswith("(KEV and EPSS data stale)")
    assert out["risk_score"] == s()["risk_score"]


def test_reason_strings():
    assert s(kev=True, kev_ransomware=True, exposure="internet", criticality="high")["risk_reason"].startswith(
        "KEV (ransomware use) + internet-facing + high criticality"
    )
    assert s(epss=0.62, epss_percentile=0.991)["risk_reason"].startswith("EPSS 0.62 (p99) + internal")
    assert "untriaged: no CVSS, scored as Moderate" in s(severity="UNTRIAGED", cvss=None)["risk_reason"]
    assert s(fix_available="NO")["risk_reason"].endswith("no fix available")


def test_missing_first_seen_falls_back_then_fails():
    assert s(first_seen=None, ingested_at="2026-12-24T10:00:00Z")["due_date"] == "2027-01-23"
    with pytest.raises(ValueError):
        s(first_seen=None)


# --- boundary values ------------------------------------------------------------------
@pytest.mark.parametrize(
    ("epss", "pct", "points"),
    [(0.5, None, 25), (0.4999, None, 18), (0.1, None, 18), (0.0999, None, 8), (0.01, None, 8), (0.0099, None, 0)]
    + [(0.0, 0.99, 18), (0.0, 0.9899, 12), (0.0, 0.95, 12), (0.0, 0.9499, 6), (0.0, 0.9, 6), (0.0, 0.8999, 0)]
    + [(0.5, 0.3, 25), (0.02, 0.99, 18)],
)
def test_epss_bands(epss, pct, points):
    assert (
        max(scoring.band(epss, scoring.EPSS_PROBABILITY_BANDS), scoring.band(pct, scoring.EPSS_PERCENTILE_BANDS))
        == points
    )


@pytest.mark.parametrize(
    ("cvss", "score", "tier"),
    # internet + high = 20 context, LOW severity and a local vector so no deadline raises the tier
    [(5.0, 40, "P3"), (2.5, 30, "P3"), (2.25, 29, "P4"), (7.5, 50, "P2"), (8.0, 52, "P2"), (12.5, 70, "P1")],
)
def test_tier_thresholds_from_the_score(cvss, score, tier):
    out = s(cvss=cvss, severity="LOW", epss=0.0, epss_percentile=0.0, exposure="internet", criticality="high")
    # BOD 26-04 row 8 (60 days) and the Low SLA keep the deadline far, so the score alone decides
    assert (out["risk_score"], out["risk_tier"]) == (score, tier)
    for total, t in [(70, "P1"), (69, "P2"), (50, "P2"), (49, "P3"), (30, "P3"), (29, "P4"), (0, "P4")]:
        assert next(x for x, floor in scoring.TIER_THRESHOLDS if total >= floor) == t


def test_score_is_capped_at_100():
    out = s(cvss=10.0, severity="CRITICAL", kev=True, kev_ransomware=True, exposure="internet", criticality="high")
    assert out["risk_score"] == 100


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", (True, True, "cvss3")),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", (False, True, "cvss3")),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", (True, False, "cvss3")),
        ("AV:N/AC:L/Au:N/C:C/I:C/A:C", (True, True, "cvss2")),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", (True, True, "cvss4")),
        (None, (False, True, "default")),
    ],
)
def test_ssvc_estimate(vector, expected):
    assert scoring.ssvc_from_vector(vector) == expected


# --- properties over a grid of inputs ---------------------------------------------------
VECTORS = [None, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"]
GRID = list(
    itertools.product(
        [("CRITICAL", 9.8), ("HIGH", 7.5), ("MEDIUM", 5.0), ("LOW", 2.0), ("UNTRIAGED", None)],
        [0.0005, 0.02, 0.2, 0.7],
        [None, 0.5, 0.96, 0.995],
        ["NO", "YES"],
        ["internal", "internet"],
        ["low", "medium", "high"],
        VECTORS,
        [None, "2027-01-02"],
    )
)


def grid_finding(sev, epss, pct, exploit, exposure, crit, vector, kev_due, kev=False):
    return {
        **BASE,
        "severity": sev[0],
        "cvss": sev[1],
        "epss": epss,
        "epss_percentile": pct,
        "exploit_available": exploit,
        "exposure": exposure,
        "criticality": crit,
        "cvss_vector": vector,
        "kev": kev,
        "kev_due_date": kev_due if kev else None,
    }


def not_worse(a, b):
    """b is at least as urgent as a: score, tier and due date."""
    return (
        b["risk_score"] >= a["risk_score"]
        and scoring.tier_rank(b["risk_tier"]) <= scoring.tier_rank(a["risk_tier"])
        and b["due_date"] <= a["due_date"]
    )


def test_adding_kev_never_lowers_anything():
    for args in GRID:
        before = scoring.score(grid_finding(*args))
        after = scoring.score(grid_finding(*args, kev=True))
        assert not_worse(before, after), args


def test_internet_exposure_never_lowers_anything():
    for args in GRID:
        if args[4] == "internal":
            a = list(args)
            a[4] = "internet"
            for kev in (False, True):
                assert not_worse(
                    scoring.score(grid_finding(*args, kev=kev)), scoring.score(grid_finding(*a, kev=kev))
                ), args


def test_higher_criticality_epss_and_exploit_never_lower_anything():
    order = {"crit": ["low", "medium", "high"], "epss": [0.0005, 0.02, 0.2, 0.7], "exploit": ["NO", "YES"]}
    index = {"crit": 5, "epss": 1, "exploit": 3}
    for args in GRID:
        for name, values in order.items():
            i = index[name]
            pos = values.index(args[i])
            if pos + 1 < len(values):
                a = list(args)
                a[i] = values[pos + 1]
                assert not_worse(scoring.score(grid_finding(*args)), scoring.score(grid_finding(*a))), (name, args)


def test_bounds_and_never_later_than_the_severity_sla():
    for args in GRID:
        for kev in (False, True):
            out = scoring.score(grid_finding(*args, kev=kev))
            assert 0 <= out["risk_score"] <= 100
            sev = args[0][0] if args[0][0] in scoring.SEVERITY_SLA_DAYS else scoring.UNTRIAGED_SLA_AS
            assert days(out) <= scoring.SEVERITY_SLA_DAYS[sev]
            if kev:
                assert days(out) <= scoring.KEV_MAX_DAYS
                assert scoring.tier_rank(out["risk_tier"]) <= 1  # KEV is always P1 or P2


def test_bod_table_is_complete_and_kev_rows_are_14_days_or_less():
    assert len(scoring.BOD_26_04) == 16
    assert sorted(r for r, _, _ in scoring.BOD_26_04.values()) == list(range(1, 17))
    for (_, kev, _, _), (_, d, _) in scoring.BOD_26_04.items():
        if kev:
            assert d <= scoring.KEV_MAX_DAYS


# --- the document matches the code ------------------------------------------------------
def test_docs_show_the_same_numbers():
    doc = (ROOT / "docs" / "scoring.md").read_text(encoding="utf-8")
    assert f"Rule version **{scoring.RULE_VERSION}**" in doc
    rows = {
        "KEV listed": scoring.KEV_POINTS,
        "KEV: known ransomware use": scoring.RANSOMWARE_POINTS,
        "Public exploit (not KEV)": scoring.EXPLOIT_POINTS,
        "Non-KEV threat cap": scoring.NON_KEV_THREAT_CAP,
        **{f"EPSS ≥ {f:g}": p for f, p in scoring.EPSS_PROBABILITY_BANDS},
        **{f"EPSS percentile ≥ {f:g}": p for f, p in scoring.EPSS_PERCENTILE_BANDS},
        "Exposure: internet": scoring.EXPOSURE_POINTS["internet"],
        "Exposure: internal": scoring.EXPOSURE_POINTS["internal"],
        "Exposure: unknown (treated as internet)": scoring.EXPOSURE_POINTS["unknown"],
        **{f"Criticality: {k}": v for k, v in scoring.CRITICALITY_POINTS.items()},
    }
    for label, value in rows.items():
        assert f"| {label} | {value} |" in doc, label
    for tier, floor in scoring.TIER_THRESHOLDS[:-1]:
        assert f"| {tier} | ≥ {floor} |" in doc
    for sev, d in scoring.SEVERITY_SLA_DAYS.items():
        name = "Moderate" if sev == "MEDIUM" else sev.title()
        assert f"| {name} | {d} |" in doc, sev
    for tier, d in scoring.TIER_MAX_DAYS.items():
        assert f"| Tier {tier} | {d} |" in doc
    assert f"CVSS base score × {scoring.IMPACT_PER_CVSS_POINT}" in doc
    for (exp, kev, auto, total), (row, d, forensic) in scoring.BOD_26_04.items():
        yn = {True: "Yes", False: "No"}
        cell = "Fix on system upgrade" if d is None else f"{d}{' + forensic triage' if forensic else ''}"
        line = f"| {row} | {yn[exp]} | {yn[kev]} | {yn[auto]} | {'Total' if total else 'Partial'} | {cell} |"
        assert line in doc, line
