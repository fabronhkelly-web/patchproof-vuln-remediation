"""Phase 5: Trivy Operator snapshot -> findings-table items (pure functions, no AWS calls).

The in-cluster collector (deploy/collector/files/collector.py) uploads one snapshot of every
VulnerabilityReport to s3://<intel>/trivy/<cluster>/latest.json; the bucket notification hands it to
ingest.handler, which calls items() here and then writes, closes, enriches and scores exactly as for
Inspector. Field names follow the VulnerabilityReport CRD of Trivy Operator 0.37.0 (chart 0.39.0,
crds/aquasecurity.github.io_vulnerabilityreports.yaml); the tests use a snapshot captured from the
cluster (tests/fixtures/trivy-snapshot.json).

One item per (cluster, namespace, workload, container, image digest, package, CVE). The two sources
are never merged: an image in ECR also has Inspector items (source "inspector"), and each is scored.
"""

import hashlib
import re

SOURCE = "trivy-operator"
SNAPSHOT_SCHEMA = "patchproof-trivy-snapshot/1"
# Trivy's severities; UNKNOWN is Inspector's UNTRIAGED (scored as Moderate, flagged)
SEVERITY = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "UNKNOWN": "UNTRIAGED"}
# CVSS sources in order of preference (Trivy's own "cvsssource" first when it names one of these)
CVSS_SOURCES = ("nvd", "redhat", "ghsa", "bitnami")
OUR_REPOSITORY = "patchproof-k8s-app"
# Risk context. Our app: the ECR repository's tags (PatchGroup k8s-rebuild, read like Inspector's).
# Everything else in the cluster is a vendor image (Argo CD, Kyverno, Trivy, the EKS add-ons, the
# collector's python): fixed by moving the pinned chart, add-on or digest to a patched release.
DEFAULT_APP_CONTEXT = {"patch_group": "k8s-rebuild", "criticality": "high", "exposure": "internal"}
PLATFORM_CONTEXT = {"patch_group": "k8s-platform", "criticality": "high", "exposure": "internal"}
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


def platform(os_info):
    """Inspector's form, so a Trivy and an Inspector finding of one image share a remediation unit.

    debian 12.1 -> DEBIAN_12 (Inspector reports ECR images as DEBIAN_13 etc.); others keep major.minor.
    """
    family = (os_info or {}).get("family") or ""
    name = (os_info or {}).get("name") or ""
    if not family:
        return "unknown"
    parts = re.findall(r"\d+", name)
    keep = parts[:1] if family.lower() in ("debian", "redhat", "rhel", "centos", "rocky", "amazon") else parts[:2]
    return "_".join([family.upper(), *keep]) if keep else family.upper()


def best_cvss(v):
    """(score, version, vector) from Trivy's per-source CVSS map; v3 first, then v4, then v2."""
    cvss = v.get("cvss") or {}
    order = [v.get("cvsssource")] + [s for s in CVSS_SOURCES if s != v.get("cvsssource")] + sorted(cvss)
    for fields in (("V3Score", "V3Vector", "3.1"), ("V40Score", "V40Vector", "4.0"), ("V2Score", "V2Vector", "2.0")):
        for src in order:
            c = cvss.get(src) or {}
            if c.get(fields[0]):
                vector = c.get(fields[1])
                version = fields[2]
                if version == "3.1" and vector and vector.startswith("CVSS:3.0"):
                    version = "3.0"
                return float(c[fields[0]]), version, vector
    if v.get("score"):
        return float(v["score"]), None, None
    return None, None, None


def image_digest(rep):
    digests = rep.get("image_digests") or []
    if digests:
        return digests[0]
    d = (rep.get("artifact") or {}).get("digest") or ""
    return d if DIGEST_RE.fullmatch(d) else "unknown"


def resource_id(cluster, rep, digest):
    return f"{cluster}/{rep['namespace']}/{rep['workload_kind']}/{rep['workload_name']}/{rep['container']}@{digest}"


def context_for(rep, repo_tags):
    """patch_group, criticality, exposure. repo_tags: the app repository's ECR tags (or {})."""
    repo = (rep.get("artifact") or {}).get("repository") or ""
    if repo.rsplit("/", 1)[-1] == OUR_REPOSITORY:
        tags = repo_tags or {}
        return {
            "patch_group": tags.get("PatchGroup", DEFAULT_APP_CONTEXT["patch_group"]),
            "criticality": tags.get("Criticality", DEFAULT_APP_CONTEXT["criticality"]),
            "exposure": tags.get("Exposure", DEFAULT_APP_CONTEXT["exposure"]),
        }
    return dict(PLATFORM_CONTEXT)


def image_name(rep):
    a = rep.get("artifact") or {}
    repo = a.get("repository") or "unknown"
    return f"{repo}:{a.get('tag') or 'untagged'}"


def items(snapshot, repo_tags=None):
    """Snapshot -> list of table items. Raises ValueError on a snapshot of an unknown schema."""
    if snapshot.get("schema") != SNAPSHOT_SCHEMA:
        raise ValueError(f"not a PatchProof Trivy snapshot: schema {snapshot.get('schema')!r}")
    cluster = snapshot["cluster"]
    out = {}
    for rep in snapshot.get("reports") or []:
        digest = image_digest(rep)
        rid = resource_id(cluster, rep, digest)
        ctx = context_for(rep, repo_tags)
        plat = platform(rep.get("os"))
        seen = rep.get("update_timestamp") or snapshot.get("collected_at")
        started = sorted(p["started_at"] for p in rep.get("pods") or [] if p.get("started_at"))
        for v in rep.get("vulnerabilities") or []:
            cve = v.get("vulnerabilityID") or "UNKNOWN"
            pkg = v.get("resource") or "unknown"
            score, version, vector = best_cvss(v)
            fixed = v.get("fixedVersion") or None
            fid = f"trivy#{rid}#{pkg}#{cve}"
            out[fid] = {
                "finding_id": fid,
                "source": SOURCE,
                # One "finding" per (container image, CVE), like an Inspector finding: its packages are siblings
                "finding_arn": f"trivy:{rid}#{cve}",
                "finding_type": "PACKAGE_VULNERABILITY",
                "cve": cve,
                "title": v.get("title") or cve,
                "severity": SEVERITY.get((v.get("severity") or "UNKNOWN").upper(), "UNTRIAGED"),
                "cvss": score,
                "cvss_version": version,
                "cvss_vector": vector,
                "inspector_score": None,
                "epss": None,  # FIRST EPSS is added by the enrichment, as for every finding
                "exploit_available": None,
                "fix_available": "YES" if fixed else "NO",
                "resource_id": rid,
                "resource_type": "K8S_CONTAINER",
                "resource_name": f"{rep['namespace']}/{rep['workload_name']}:{rep['container']}",
                "platform": plat,
                **ctx,
                "last_seen": seen,
                "status": "OPEN",
                "package": pkg,
                "source_package": v.get("sourcePackage") or None,
                "package_version": v.get("installedVersion") or None,
                "fixed_version": fixed,
                "package_manager": (v.get("packageType") or "unknown").upper(),
                # Kubernetes context: the key parts PHASE5.md asks for, kept as their own attributes
                "cluster": cluster,
                "namespace": rep["namespace"],
                "workload_kind": rep["workload_kind"],
                "workload_name": rep["workload_name"],
                "container": rep["container"],
                "image": image_name(rep),
                "image_digest": digest,
                "trivy_report": rep.get("report"),
                "trivy_scanned_at": rep.get("update_timestamp"),
                "pod_started_at": started[0] if started else None,
            }
    return list(out.values())


def first_seen(item, existing):
    """When this exact item was first stored, else when Trivy first reported it (its scan time)."""
    old = (existing or {}).get("first_seen")
    return old or item.get("trivy_scanned_at") or item.get("last_seen")


def snapshot_digest(body):
    return hashlib.sha256(body).hexdigest()
