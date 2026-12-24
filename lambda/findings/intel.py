"""Threat data for enrichment: the KEV catalog and EPSS scores the feeds Lambda stored.

KEV: DynamoDB table keyed by CVE (+ kev/meta.json in the intel bucket for the catalog
version and fetch time). EPSS: epss/latest.json in the intel bucket. Loaded once per
Lambda container and kept for CACHE_SECONDS.

No KEV copy at all means enrichment and scoring stop (IntelMissingError): the rule never
scores with silently missing data. An old copy is used, and reported as stale.
"""

import json
import logging
import os
import time
from datetime import datetime, timezone
from decimal import Decimal

log = logging.getLogger()

INTEL_BUCKET = os.environ.get("INTEL_BUCKET", "")
KEV_TABLE = os.environ.get("KEV_TABLE", "patchproof-kev")
CACHE_SECONDS = 900
STALE_HOURS = {"kev": 48, "epss": 72}


class IntelMissingError(RuntimeError):
    """No threat data has ever been stored: run the feeds Lambda first."""


def _age_hours(iso, now):
    if not iso:
        return None
    t = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    return round((now - t).total_seconds() / 3600, 1)


class Intel:
    def __init__(self, kev, kev_meta, epss, epss_meta, now=None):
        self.kev = kev  # cve -> {"date_added", "due_date", "ransomware"}
        self.kev_meta = kev_meta or {}
        self.epss = epss  # cve -> [epss, percentile]
        self.epss_meta = epss_meta or {}
        now = now or datetime.now(timezone.utc)
        kev_age = _age_hours(self.kev_meta.get("fetched_at"), now)
        epss_age = _age_hours(self.epss_meta.get("fetched_at"), now)
        self.status = {
            "kev_catalog": self.kev_meta.get("catalogVersion"),
            "kev_count": len(kev),
            "kev_age_hours": kev_age,
            "kev_stale": kev_age is None or kev_age > STALE_HOURS["kev"],
            "epss_date": self.epss_meta.get("score_date"),
            "epss_count": len(epss),
            "epss_age_hours": epss_age,
            "epss_stale": epss_age is None or epss_age > STALE_HOURS["epss"],
        }

    def enrich_fields(self, item):
        """The KEV and EPSS attributes for one finding (pure)."""
        cve = item.get("cve")
        k = self.kev.get(cve)
        e = self.epss.get(cve)
        return {
            "kev": k is not None,
            "kev_date_added": k["date_added"] if k else None,
            "kev_due_date": k["due_date"] if k else None,
            "kev_ransomware": bool(k and k.get("ransomware")),
            "kev_catalog": self.status["kev_catalog"],
            "epss_first": Decimal(str(e[0])) if e else None,
            "epss_percentile": Decimal(str(e[1])) if e else None,
            "epss_date": self.status["epss_date"] if e else None,
            "epss_source": "inspector" if item.get("epss") is not None else ("first" if e else "none"),
        }


def _read_json(s3, bucket, key):
    try:
        return json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    except s3.exceptions.NoSuchKey:
        return None


def load(s3, kev_table, bucket=None):
    bucket = bucket or INTEL_BUCKET
    kev_meta = _read_json(s3, bucket, "kev/meta.json")
    if not kev_meta:
        raise IntelMissingError("no KEV catalog stored yet (kev/meta.json): run the feeds Lambda first")
    kev = {}
    kwargs = {"ProjectionExpression": "cve, date_added, due_date, ransomware"}
    while True:
        page = kev_table.scan(**kwargs)
        for it in page.get("Items", []):
            kev[it["cve"]] = it
        if "LastEvaluatedKey" not in page:
            break
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    epss_doc = _read_json(s3, bucket, "epss/latest.json") or {}
    epss = epss_doc.pop("cves", {}) or {}
    if not epss:
        log.warning("no EPSS cache stored yet: EPSS comes from Inspector only and percentiles are missing")
    return Intel(kev, kev_meta, epss, epss_doc)


_cache = {"at": 0.0, "intel": None}


def cached(s3, kev_table):
    if _cache["intel"] is None or time.monotonic() - _cache["at"] > CACHE_SECONDS:
        _cache["intel"] = load(s3, kev_table)
        _cache["at"] = time.monotonic()
    return _cache["intel"]
