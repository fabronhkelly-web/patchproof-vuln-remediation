"""PatchProof risk scoring rule (Phase 2). Pure functions: no AWS calls, no clock.

Written up in docs/scoring.md. Every weight, threshold and deadline is a constant in
this file, and tests/test_scoring.py checks that the document shows the same numbers.

score(finding) -> risk_score 0-100, risk_tier P1-P4, due_date, due_basis, risk_reason,
risk_flags. The finding is one item of the findings table after enrichment (kev,
epss, epss_percentile ... added by the findings Lambda).
"""

from datetime import date, datetime, timedelta

RULE_VERSION = "2026-12-24.1"

# --- 1. Impact: CVSS base score x 4 -> 0-40 ----------------------------------------
IMPACT_PER_CVSS_POINT = 4
# When the vendor has not scored the CVE (UNTRIAGED, no CVSS), the score assumes a
# Moderate impact instead of zero, so an unscored CVE is never silently ranked last.
ASSUMED_CVSS = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5, "INFORMATIONAL": 0.0, "UNTRIAGED": 5.0}

# --- 2. Threat: is it being exploited, or likely to be? -> 0-45 --------------------
KEV_POINTS = 40  # listed in CISA KEV: exploited in the wild
RANSOMWARE_POINTS = 5  # KEV says it is known to be used in ransomware campaigns
EXPLOIT_POINTS = 10  # Inspector: a public exploit exists (not KEV)
NON_KEV_THREAT_CAP = 35  # nothing short of KEV reaches KEV's 40
# EPSS: the larger of the probability band and the percentile band
EPSS_PROBABILITY_BANDS = ((0.5, 25), (0.1, 18), (0.01, 8))
EPSS_PERCENTILE_BANDS = ((0.99, 18), (0.95, 12), (0.90, 6))

# --- 3. Context: the asset -> 0-20 -------------------------------------------------
EXPOSURE_POINTS = {"internet": 10, "internal": 3, "unknown": 10}  # unknown counts as internet
CRITICALITY_POINTS = {"high": 10, "medium": 6, "low": 2, "unknown": 6}

# --- Tiers from the score ----------------------------------------------------------
TIER_THRESHOLDS = (("P1", 70), ("P2", 50), ("P3", 30), ("P4", 0))
TIERS = tuple(t for t, _ in TIER_THRESHOLDS)

# --- Deadlines (days from first seen). The earliest one that applies wins ----------
SEVERITY_SLA_DAYS = {"CRITICAL": 15, "HIGH": 30, "MEDIUM": 90, "LOW": 180, "INFORMATIONAL": 180}
UNTRIAGED_SLA_AS = "MEDIUM"  # no CVSS: the Moderate SLA, flagged
KEV_MAX_DAYS = 14  # KEV: CISA's dueDate or 14 days from first seen, whichever is sooner
TIER_MAX_DAYS = {"P1": 7, "P2": 14}  # a tier can pull a due date earlier, never later
# A deadline this close also raises the tier, so a tier never looks less urgent than its due date
DEADLINE_TIER = (("P1", 7), ("P2", 14))

# CISA BOD 26-04 (10 June 2026), Table 1: (publicly exposed, in KEV, automatable,
# total technical impact) -> (calendar days, forensic triage). None = "fix on system
# upgrade", which sets no deadline of its own here (the severity SLA still applies).
BOD_26_04 = {
    (True, True, True, True): (1, 3, True),
    (True, True, True, False): (2, 3, False),
    (True, True, False, True): (3, 3, True),
    (True, True, False, False): (4, 14, False),
    (True, False, True, True): (5, 3, False),
    (True, False, True, False): (6, 14, False),
    (True, False, False, True): (7, 14, False),
    (True, False, False, False): (8, 60, False),
    (False, True, True, True): (9, 3, True),
    (False, True, True, False): (10, 14, False),
    (False, True, False, True): (11, 14, False),
    (False, True, False, False): (12, 14, False),
    (False, False, True, True): (13, 60, False),
    (False, False, True, False): (14, 60, False),
    (False, False, False, True): (15, None, False),
    (False, False, False, False): (16, None, False),
}  # value: (table row, days, forensic triage)

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNTRIAGED")


# --- helpers -------------------------------------------------------------------------
def _f(x):
    return None if x is None or x == "" else float(x)


def _day(text):
    if not text:
        return None
    if isinstance(text, datetime):
        return text.date()
    if isinstance(text, date):
        return text
    return date.fromisoformat(str(text)[:10])


def band(value, bands):
    if value is None:
        return 0
    for floor, points in bands:
        if value >= floor:
            return points
    return 0


def severity_from_cvss(cvss):
    if cvss is None:
        return None
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW" if cvss > 0 else "INFORMATIONAL"


def ssvc_from_vector(vector):
    """Estimate SSVC Automatable and Technical Impact from a CVSS vector.

    Returns (automatable, total_impact, how). An estimate, not CISA's own SSVC data:
      automatable  = reachable over the network, low complexity, no privileges, no user action
      total impact = high confidentiality AND high integrity impact
    No vector: BOD 26-04's default for undocumented CVEs, automatable "no", impact "total".
    """
    if not vector:
        return False, True, "default"
    m = {}
    for part in str(vector).split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            m[k] = v
    if "Au" in m:  # CVSS v2
        auto = m.get("AV") == "N" and m.get("AC") == "L" and m.get("Au") == "N"
        total = m.get("C") == "C" and m.get("I") == "C"
        return auto, total, "cvss2"
    if "VC" in m:  # CVSS v4
        auto = all(m.get(k) == v for k, v in (("AV", "N"), ("AC", "L"), ("AT", "N"), ("PR", "N"), ("UI", "N")))
        total = m.get("VC") == "H" and m.get("VI") == "H"
        return auto, total, "cvss4"
    auto = all(m.get(k) == v for k, v in (("AV", "N"), ("AC", "L"), ("PR", "N"), ("UI", "N")))
    total = m.get("C") == "H" and m.get("I") == "H"
    return auto, total, "cvss3"


# --- the rule ------------------------------------------------------------------------
def score(finding, intel_status=None):
    """Score one enriched finding. intel_status: {"kev_stale": bool, "epss_stale": bool, ...}."""
    intel_status = intel_status or {}
    flags = []
    severity = (finding.get("severity") or "UNTRIAGED").upper()
    cvss = _f(finding.get("cvss"))
    kev = bool(finding.get("kev"))
    ransomware = kev and bool(finding.get("kev_ransomware"))
    epss = _f(finding.get("epss"))  # Inspector's EPSS where present
    if epss is None:
        epss = _f(finding.get("epss_first"))  # else FIRST's
    pct = _f(finding.get("epss_percentile"))
    exploit = finding.get("exploit_available") == "YES"
    exposure = finding.get("exposure") if finding.get("exposure") in EXPOSURE_POINTS else "unknown"
    criticality = finding.get("criticality") if finding.get("criticality") in CRITICALITY_POINTS else "unknown"
    fix = finding.get("fix_available") or "NO"
    first_seen = _day(finding.get("first_seen")) or _day(finding.get("ingested_at"))
    if first_seen is None:
        raise ValueError(f"finding {finding.get('finding_id')} has no first_seen date")

    # 1. impact
    untriaged = cvss is None
    if untriaged:
        impact_cvss = ASSUMED_CVSS.get(severity, ASSUMED_CVSS["UNTRIAGED"])
        if severity == "UNTRIAGED":
            flags.append("untriaged")
    else:
        impact_cvss = cvss
    impact = impact_cvss * IMPACT_PER_CVSS_POINT

    # 2. threat
    epss_points = max(band(epss, EPSS_PROBABILITY_BANDS), band(pct, EPSS_PERCENTILE_BANDS))
    if kev:
        threat = KEV_POINTS + (RANSOMWARE_POINTS if ransomware else 0)
    else:
        threat = min(NON_KEV_THREAT_CAP, epss_points + (EXPLOIT_POINTS if exploit else 0))
    if epss is None:
        flags.append("no_epss")
    elif pct is None:
        flags.append("no_epss_percentile")

    # 3. context
    context = EXPOSURE_POINTS[exposure] + CRITICALITY_POINTS[criticality]
    if exposure == "unknown":
        flags.append("exposure_unknown")

    total = int(min(100, round(impact + threat + context)))
    score_tier = next(t for t, floor in TIER_THRESHOLDS if total >= floor)

    # deadlines
    sla_sev = severity if severity in SEVERITY_SLA_DAYS else severity_from_cvss(cvss) or UNTRIAGED_SLA_AS
    sla_days = SEVERITY_SLA_DAYS[sla_sev]
    sla_name = "Moderate" if sla_sev == "MEDIUM" else sla_sev.title()
    sla_note = ", untriaged" if severity == "UNTRIAGED" and cvss is None else ""
    candidates = [(first_seen + timedelta(days=sla_days), f"{sla_name} SLA ({sla_days} days{sla_note})")]
    if kev:
        candidates.append((first_seen + timedelta(days=KEV_MAX_DAYS), "KEV (14 days)"))
        cisa_due = _day(finding.get("kev_due_date"))
        if cisa_due:
            candidates.append((cisa_due, "KEV (CISA due date)"))
            if cisa_due < first_seen:
                flags.append("cisa_due_passed")
    auto, total_impact, how = ssvc_from_vector(finding.get("cvss_vector"))
    row, bod_days, forensic = BOD_26_04[(exposure != "internal", kev, auto, total_impact)]
    if bod_days is not None:
        candidates.append((first_seen + timedelta(days=bod_days), f"BOD 26-04 row {row} ({bod_days} days)"))
    if forensic:
        flags.append("forensic_triage")
    due, basis = min(candidates, key=lambda c: c[0])

    days = (due - first_seen).days
    deadline_tier = next((t for t, limit in DEADLINE_TIER if days <= limit), None)
    tier = min(score_tier, deadline_tier or "P4")  # "P1" < "P2": the more urgent one
    if tier in TIER_MAX_DAYS and days > TIER_MAX_DAYS[tier]:
        due, basis = first_seen + timedelta(days=TIER_MAX_DAYS[tier]), f"{tier} tier ({TIER_MAX_DAYS[tier]} days)"

    if fix == "NO":
        flags.append("no_fix")
    if intel_status.get("kev_stale"):
        flags.append("kev_data_stale")
    if intel_status.get("epss_stale"):
        flags.append("epss_data_stale")

    return {
        "risk_score": total,
        "risk_tier": tier,
        "due_date": due.isoformat(),
        "due_basis": basis,
        "risk_reason": reason(
            kev=kev,
            ransomware=ransomware,
            epss=epss,
            pct=pct,
            epss_points=epss_points,
            exploit=exploit,
            exposure=exposure,
            criticality=criticality,
            cvss=cvss,
            severity=severity,
            fix=fix,
            intel_status=intel_status,
        ),
        "risk_flags": sorted(set(flags)),
        "ssvc_estimate": f"automatable={'yes' if auto else 'no'} "
        f"impact={'total' if total_impact else 'partial'} ({how})",
        "score_rule": RULE_VERSION,
    }


def reason(
    *, kev, ransomware, epss, pct, epss_points, exploit, exposure, criticality, cvss, severity, fix, intel_status
):
    """One line naming what drove the score, biggest driver first."""
    parts = []
    if kev:
        parts.append("KEV (ransomware use)" if ransomware else "KEV")
    else:
        if epss_points:
            parts.append(f"EPSS {epss:.2f}" + (f" (p{int(pct * 100)})" if pct is not None else ""))
        if exploit:
            parts.append("public exploit")
    parts.append({"internet": "internet-facing", "internal": "internal", "unknown": "exposure unknown"}[exposure])
    parts.append(f"{criticality} criticality")
    if cvss is None:
        parts.append("untriaged: no CVSS, scored as Moderate" if severity == "UNTRIAGED" else f"{severity.title()}")
    else:
        parts.append(f"CVSS {cvss:g}")
    if not kev and not epss_points and not exploit:
        parts.append("no exploitation signal")
    if fix == "NO":
        parts.append("no fix available")
    old = [k for k in ("kev", "epss") if intel_status.get(f"{k}_stale")]
    if old:
        parts.append(f"({' and '.join(o.upper() for o in old)} data stale)")
    return " + ".join(parts)


def tier_rank(tier):
    return TIERS.index(tier) if tier in TIERS else len(TIERS)


# --- Named examples: used by the tests, docs/scoring.md and `report.py rank` --------
EXAMPLES = {
    "kev_medium_internet": {
        "finding_id": "example-kev-medium",
        "severity": "MEDIUM",
        "cvss": 5.5,
        "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "kev": True,
        "kev_due_date": "2027-01-07",
        "epss": 0.03,
        "epss_percentile": 0.87,
        "exploit_available": "YES",
        "exposure": "internet",
        "criticality": "high",
        "fix_available": "YES",
        "first_seen": "2026-12-24",
    },
    "critical_not_exploited_internal": {
        "finding_id": "example-critical",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        "kev": False,
        "epss": 0.0042,
        "epss_percentile": 0.61,
        "exploit_available": "NO",
        "exposure": "internal",
        "criticality": "medium",
        "fix_available": "YES",
        "first_seen": "2026-12-24",
    },
}
