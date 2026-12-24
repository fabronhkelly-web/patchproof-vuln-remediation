"""Threat feeds for PatchProof (Phase 2): CISA KEV and FIRST EPSS, refreshed daily.

KEV   downloads the official catalog (cisa.gov; CISA's own GitHub mirror if that fails),
      validates it, keeps the raw file in the versioned intel bucket and writes one item
      per CVE to the KEV table. kev/meta.json records the catalog version and fetch time.
EPSS  asks api.first.org for every CVE in the findings table, 100 per request, one
      request every REQUEST_GAP seconds, cached per UTC day (a rerun only asks for CVEs
      the day's cache does not have yet). epss/latest.json holds the scores.

If a feed fails or does not validate, the last good copy is kept and the result says
how old it is ("status": "stale"). The rule never scores with silently missing data.

Event: {"kev": true, "epss": true, "then_refresh": true}. then_refresh starts the
findings Lambda's {"refresh": true} pass afterwards (the daily schedule sets it).
"""

import hashlib
import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timezone

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

INTEL_BUCKET = os.environ.get("INTEL_BUCKET", "")
KEV_TABLE = os.environ.get("KEV_TABLE", "patchproof-kev")
FINDINGS_TABLE = os.environ.get("FINDINGS_TABLE", "patchproof-findings")
INGEST_FUNCTION = os.environ.get("INGEST_FUNCTION", "patchproof-findings-ingest")

KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
EPSS_URL = "https://api.first.org/data/v1/epss"
USER_AGENT = "patchproof-feeds/1.0 (+https://github.com/fabronhkelly-web/patchproof-vuln-remediation)"
KEV_MIN_COUNT = 1000  # the catalog had 1,867 entries on 2026-12-23; far fewer means a broken file
KEV_MAX_DROP = 0.9  # refuse a catalog with under 90% of the previous count
EPSS_BATCH = 100
REQUEST_GAP = 0.5  # seconds between EPSS requests
RETRIES = 3
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def age_hours(iso, now=None):
    if not iso:
        return None
    now = now or datetime.now(timezone.utc)
    return round((now - datetime.fromisoformat(iso.replace("Z", "+00:00"))).total_seconds() / 3600, 1)


def http_get(url, timeout=30):
    """GET with retries for 429 and 5xx. Only fixed https URLs from this module are opened."""
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-https URL {url}")
    last = None
    for attempt in range(RETRIES):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (https only, checked above)
                return r.read()
        except urllib.error.HTTPError as e:
            last = e
            if e.code != 429 and e.code < 500:
                raise
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
        time.sleep(2 ** (attempt + 1))
    raise last


# --- S3 helpers ------------------------------------------------------------------------
def get_json(s3, key):
    try:
        return json.loads(s3.get_object(Bucket=INTEL_BUCKET, Key=key)["Body"].read())
    except s3.exceptions.NoSuchKey:
        return None


def put_bytes(s3, key, body):
    s3.put_object(Bucket=INTEL_BUCKET, Key=key, Body=body, ContentType="application/json")


def put_json(s3, key, doc):
    put_bytes(s3, key, json.dumps(doc, separators=(",", ":")).encode())


# --- KEV -------------------------------------------------------------------------------
def validate_kev(doc, prev=None):
    """Raise ValueError unless doc looks like a complete, current KEV catalog."""
    for k in ("title", "catalogVersion", "dateReleased", "count", "vulnerabilities"):
        if k not in doc:
            raise ValueError(f"KEV: missing '{k}'")
    vulns = doc["vulnerabilities"]
    if not isinstance(vulns, list) or doc["count"] != len(vulns):
        raise ValueError(f"KEV: count {doc['count']} but {len(vulns)} entries")
    if len(vulns) < KEV_MIN_COUNT:
        raise ValueError(f"KEV: only {len(vulns)} entries (expected at least {KEV_MIN_COUNT})")
    seen = set()
    for v in vulns:
        cve = v.get("cveID", "")
        if not CVE_RE.match(cve):
            raise ValueError(f"KEV: bad cveID {cve!r}")
        if cve in seen:
            raise ValueError(f"KEV: {cve} listed twice")
        seen.add(cve)
        date.fromisoformat(v["dateAdded"])  # ValueError if malformed
        date.fromisoformat(v["dueDate"])
        if v.get("knownRansomwareCampaignUse") not in ("Known", "Unknown"):
            raise ValueError(f"KEV: {cve} has knownRansomwareCampaignUse={v.get('knownRansomwareCampaignUse')!r}")
    if prev:
        if doc["dateReleased"] < prev.get("dateReleased", ""):
            raise ValueError(f"KEV: catalog {doc['dateReleased']} is older than the stored {prev['dateReleased']}")
        if len(vulns) < KEV_MAX_DROP * prev.get("count", 0):
            raise ValueError(f"KEV: {len(vulns)} entries, down from {prev['count']}")
    return True


def kev_item(v):
    return {
        "cve": v["cveID"],
        "date_added": v["dateAdded"],
        "due_date": v["dueDate"],
        "ransomware": v["knownRansomwareCampaignUse"] == "Known",
        "vendor": v.get("vendorProject"),
        "product": v.get("product"),
        "name": v.get("vulnerabilityName"),
        "forensic_triage": v.get("forensicTriage"),
    }


def write_kev_table(kev_table, vulns):
    """Put every entry; delete CVEs CISA removed from the catalog."""
    new = {v["cveID"] for v in vulns}
    old, kwargs = set(), {"ProjectionExpression": "cve"}
    while True:
        page = kev_table.scan(**kwargs)
        old |= {i["cve"] for i in page.get("Items", [])}
        if "LastEvaluatedKey" not in page:
            break
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    with kev_table.batch_writer() as w:
        for v in vulns:
            w.put_item(Item=kev_item(v))
        for cve in old - new:
            w.delete_item(Key={"cve": cve})
    return len(old - new)


def refresh_kev(s3, kev_table, get=http_get):
    prev = get_json(s3, "kev/meta.json")
    errors = []
    for url in KEV_URLS:
        try:
            raw = get(url, timeout=60)
            doc = json.loads(raw)
            validate_kev(doc, prev)
        except Exception as e:  # try the mirror, then fall back to the last good copy
            errors.append(f"{url}: {e}")
            log.warning("KEV source failed: %s: %s", url, e)
            continue
        sha = hashlib.sha256(raw).hexdigest()
        meta = {
            "catalogVersion": doc["catalogVersion"],
            "dateReleased": doc["dateReleased"],
            "count": doc["count"],
            "ransomware_known": sum(1 for v in doc["vulnerabilities"] if v["knownRansomwareCampaignUse"] == "Known"),
            "source_url": url,
            "sha256": sha,
            "fetched_at": now_iso(),
        }
        if prev and prev.get("sha256") == sha:
            status, removed = "unchanged", 0
        else:
            put_bytes(s3, "kev/known_exploited_vulnerabilities.json", raw)
            removed = write_kev_table(kev_table, doc["vulnerabilities"])
            status = "updated"
        put_json(s3, "kev/meta.json", meta)
        return {
            "status": status,
            **{k: meta[k] for k in ("catalogVersion", "dateReleased", "count")},
            "removed": removed,
            "source": url,
        }
    if not prev:
        log.error("KEV: no source worked and there is no stored copy: scoring will refuse to run")
        return {"status": "missing", "errors": errors}
    log.error("KEV: keeping the last good copy, %s hours old", age_hours(prev["fetched_at"]))
    return {
        "status": "stale",
        "catalogVersion": prev["catalogVersion"],
        "count": prev["count"],
        "age_hours": age_hours(prev["fetched_at"]),
        "errors": errors,
    }


# --- EPSS ------------------------------------------------------------------------------
def fleet_cves(findings_table):
    cves, kwargs = set(), {"ProjectionExpression": "cve"}
    while True:
        page = findings_table.scan(**kwargs)
        cves |= {i["cve"] for i in page.get("Items", []) if CVE_RE.match(i.get("cve", ""))}
        if "LastEvaluatedKey" not in page:
            return cves
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def fetch_epss(cves, get=http_get, sleep=time.sleep):
    """{cve: [epss, percentile]}, the score date(s), any model version, request count."""
    scores, dates, models, requests = {}, set(), set(), 0
    ordered = sorted(cves)
    for i in range(0, len(ordered), EPSS_BATCH):
        if requests:
            sleep(REQUEST_GAP)
        batch = ordered[i : i + EPSS_BATCH]
        url = f"{EPSS_URL}?{urllib.parse.urlencode({'cve': ','.join(batch), 'limit': EPSS_BATCH})}"
        doc = json.loads(get(url))
        requests += 1
        if doc.get("status") != "OK":
            raise ValueError(f"EPSS: status {doc.get('status')!r}")
        if doc.get("model_version"):
            models.add(doc["model_version"])
        for row in doc.get("data", []):
            scores[row["cve"]] = [float(row["epss"]), float(row["percentile"])]
            dates.add(row.get("date"))
    return scores, dates - {None}, models, requests


def refresh_epss(s3, findings_table, get=http_get, sleep=time.sleep, today=None):
    today = today or datetime.now(timezone.utc).date().isoformat()
    key = f"epss/epss-{today}.json"
    cached = get_json(s3, key) or {}
    have = set(cached.get("cves", {})) | set(cached.get("not_found", []))
    cves = fleet_cves(findings_table)
    missing = cves - have
    if cached and not missing:
        return {"status": "cached", "score_date": cached["score_date"], "cves": len(cves), "requests": 0}
    try:
        scores, dates, models, requests = fetch_epss(missing, get, sleep)
    except Exception as e:
        prev = get_json(s3, "epss/latest.json")
        log.error("EPSS: fetch failed (%s); keeping the last good copy", e)
        if not prev:
            return {"status": "missing", "error": str(e)}
        return {
            "status": "stale",
            "score_date": prev.get("score_date"),
            "age_hours": age_hours(prev.get("fetched_at")),
            "error": str(e),
        }
    merged = {**cached.get("cves", {}), **scores}
    not_found = sorted((set(cached.get("not_found", [])) | missing) - set(merged))
    doc = {
        "score_date": max(dates | {cached.get("score_date") or ""}) or None,
        "model_version": ",".join(sorted(models | set(filter(None, [cached.get("model_version")])))) or None,
        "fetched_at": now_iso(),
        "requested": len(cves),
        "returned": len(merged),
        "not_found": not_found,
        "cves": merged,
    }
    put_json(s3, key, doc)
    put_json(s3, "epss/latest.json", doc)
    return {
        "status": "fetched",
        "score_date": doc["score_date"],
        "model_version": doc["model_version"],
        "cves": len(cves),
        "asked": len(missing),
        "returned": len(merged),
        "not_in_epss": len(not_found),
        "requests": requests,
    }


# --- entry point -----------------------------------------------------------------------
def handler(event, context, s3=None, kev_table=None, findings_table=None, lam=None, get=http_get):
    s3 = s3 or boto3.client("s3")
    ddb = None if (kev_table and findings_table) else boto3.resource("dynamodb")
    result = {"mode": "feeds"}
    if event.get("kev", True):
        result["kev"] = refresh_kev(s3, kev_table or ddb.Table(KEV_TABLE), get)
    if event.get("epss", True):
        result["epss"] = refresh_epss(s3, findings_table or ddb.Table(FINDINGS_TABLE), get)
    if event.get("then_refresh"):
        (lam or boto3.client("lambda")).invoke(
            FunctionName=INGEST_FUNCTION, InvocationType="Event", Payload=json.dumps({"refresh": True}).encode()
        )
        result["refresh"] = "started"
    log.info(json.dumps(result))
    return result
