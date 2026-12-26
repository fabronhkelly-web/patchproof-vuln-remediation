"""PatchProof Phase 5 collector: Trivy Operator reports -> one snapshot in S3 -> the findings Lambda.

Runs as a CronJob in the cluster (deploy/collector). Python standard library only, so the image is
the plain digest-pinned python image and nothing is installed at run time.

  1. Reads, through the Kubernetes API with its own service account (read-only ClusterRole):
       VulnerabilityReports (every namespace), SbomReports (for each package's SOURCE package name,
       which is what Amazon Inspector reports for Debian), ReplicaSets (report -> Deployment) and Pods
       (the image digest each container really runs, and when it started).
  2. Writes ONE object, s3://patchproof-intel-<account>/trivy/<cluster>/latest.json, with the EKS Pod
     Identity credentials of its service account (IAM: s3:PutObject on that prefix only). The bucket
     notification starts the findings Lambda, the only writer of the findings table.

AWS requests are signed here with Signature Version 4 (tests/test_phase5.py checks the signer
against botocore's). The account ID comes from STS GetCallerIdentity, so it is never configured.
"""

import datetime
import hashlib
import hmac
import json
import os
import ssl
import sys
import urllib.parse
import urllib.request

SCHEMA = "patchproof-trivy-snapshot/1"
SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
KEEP_VULN_FIELDS = (
    "vulnerabilityID",
    "resource",
    "installedVersion",
    "fixedVersion",
    "severity",
    "score",
    "cvss",
    "cvsssource",
    "title",
    "publishedDate",
    "lastModifiedDate",
    "target",
    "packageType",
    "class",
    "packagePURL",
    "primaryLink",
)
TITLE_MAX = 200


# --- Signature Version 4 ------------------------------------------------------------------------
def _hmac(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sign(method, url, region, service, creds, body=b"", headers=None, now=None):
    """Headers for a SigV4-signed request (AWS General Reference, "Create a signed AWS API request")."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    day = amz_date[:8]
    u = urllib.parse.urlsplit(url)
    payload_hash = hashlib.sha256(body).hexdigest()
    h = {k.lower(): v.strip() for k, v in (headers or {}).items()}
    h["host"] = u.netloc
    h["x-amz-date"] = amz_date
    h["x-amz-content-sha256"] = payload_hash
    if creds.get("Token"):
        h["x-amz-security-token"] = creds["Token"]
    signed = ";".join(sorted(h))
    path = urllib.parse.quote(u.path or "/", safe="/-_.~")
    query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    )
    canonical = "\n".join([method, path, query, "".join(f"{k}:{h[k]}\n" for k in sorted(h)), signed, payload_hash])
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = _hmac(_hmac(_hmac(_hmac(("AWS4" + creds["SecretAccessKey"]).encode(), day), region), service), "aws4_request")
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    h["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={creds['AccessKeyId']}/{scope}, SignedHeaders={signed}, Signature={signature}"
    )
    return h


def pod_identity_credentials():
    """EKS Pod Identity: the agent on the node (169.254.170.23) hands out the role's credentials."""
    uri = os.environ["AWS_CONTAINER_CREDENTIALS_FULL_URI"]
    with open(os.environ["AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"], encoding="utf-8") as f:
        token = f.read().strip()
    if not uri.startswith(("http://169.254.170.23/", "http://[fd00:ec2::23]/")):
        raise SystemExit(f"unexpected Pod Identity credentials URI: {uri}")
    req = urllib.request.Request(uri, headers={"Authorization": token})  # noqa: S310 (checked above)
    with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 (the link-local agent)
        return json.loads(r.read())


def aws(method, url, region, service, creds, body=b"", headers=None):
    req = urllib.request.Request(url, data=body or None, method=method)  # noqa: S310 (https AWS endpoints)
    for k, v in sign(method, url, region, service, creds, body, headers).items():
        if k != "host":
            req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 (fixed AWS endpoints)
        return r.read()


def account_id(region, creds):
    body = b"Action=GetCallerIdentity&Version=2011-06-15"
    out = aws(
        "POST",
        f"https://sts.{region}.amazonaws.com/",
        region,
        "sts",
        creds,
        body,
        {"content-type": "application/x-www-form-urlencoded; charset=utf-8"},
    ).decode()
    start = out.index("<Account>") + len("<Account>")
    return out[start : out.index("</Account>")]


# --- Kubernetes API (read-only) -----------------------------------------------------------------
class Kube:
    def __init__(self):
        host, port = os.environ["KUBERNETES_SERVICE_HOST"], os.environ["KUBERNETES_SERVICE_PORT"]
        self.base = f"https://{host}:{port}"
        with open(f"{SA_DIR}/token", encoding="utf-8") as f:
            self.token = f.read().strip()
        self.ctx = ssl.create_default_context(cafile=f"{SA_DIR}/ca.crt")

    def list(self, path):
        out, cont = [], None
        while True:
            url = f"{self.base}{path}?limit=200" + (f"&continue={urllib.parse.quote(cont)}" if cont else "")
            req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self.token}"})  # noqa: S310
            with urllib.request.urlopen(req, timeout=60, context=self.ctx) as r:  # noqa: S310 (in-cluster API)
                page = json.loads(r.read())
            out += page.get("items", [])
            cont = (page.get("metadata") or {}).get("continue")
            if not cont:
                return out


# --- the snapshot (pure: tested with captured objects) ------------------------------------------
def _trim(v):
    out = {k: v[k] for k in KEEP_VULN_FIELDS if k in v}
    if out.get("title") and len(out["title"]) > TITLE_MAX:
        out["title"] = out["title"][: TITLE_MAX - 3] + "..."
    return out


def _owner(obj):
    refs = (obj.get("metadata") or {}).get("ownerReferences") or []
    ctl = [r for r in refs if r.get("controller")] or refs
    return (ctl[0]["kind"], ctl[0]["name"]) if ctl else (None, None)


def source_names(sboms):
    """(namespace, report name, package name, version) -> source package name, from SbomReports.

    Trivy puts the source package in a CycloneDX component property, aquasecurity:trivy:SrcName.
    """
    out = {}
    for s in sboms:
        md = s.get("metadata") or {}
        bom = (s.get("report") or {}).get("components") or {}
        for c in bom.get("components") or []:
            props = {p.get("name"): p.get("value") for p in c.get("properties") or []}
            src = props.get("aquasecurity:trivy:SrcName")
            if src and c.get("name"):
                out[(md.get("namespace"), md.get("name"), c["name"], c.get("version"))] = src
                out.setdefault((md.get("namespace"), md.get("name"), c["name"], None), src)
    return out


def build_snapshot(cluster, reports, sboms, replicasets, pods, now):
    rs_owner = {
        (r["metadata"]["namespace"], r["metadata"]["name"]): {
            "owner": _owner(r),
            "replicas": (r.get("status") or {}).get("replicas", 0),
        }
        for r in replicasets
    }
    # (namespace, workload kind, workload name, container) -> the running pods' image digests, start times
    running = {}
    for p in pods:
        md, st = p["metadata"], p.get("status") or {}
        kind, name = _owner(p)
        if kind == "ReplicaSet":
            o = rs_owner.get((md["namespace"], name), {}).get("owner") or (None, None)
            if o[0]:
                kind, name = o
        for cs in st.get("containerStatuses") or []:
            started = ((cs.get("state") or {}).get("running") or {}).get("startedAt")
            key = (md["namespace"], kind, name, cs["name"])
            running.setdefault(key, []).append(
                {
                    "pod": md["name"],
                    "image": cs.get("image"),
                    "image_id": cs.get("imageID"),
                    "ready": bool(cs.get("ready")),
                    "started_at": started,
                    "node": (p.get("spec") or {}).get("nodeName"),
                }
            )
    src = source_names(sboms)
    out = []
    for r in reports:
        md, labels = r["metadata"], r["metadata"].get("labels") or {}
        ns = md.get("namespace")
        kind = labels.get("trivy-operator.resource.kind")
        name = labels.get("trivy-operator.resource.name")
        container = labels.get("trivy-operator.container.name")
        res_kind, res_name = kind, name
        if kind == "ReplicaSet":
            rs = rs_owner.get((ns, name))
            if rs is not None and not rs["replicas"]:
                continue  # an old revision scaled to 0: nothing runs it any more
            if rs and rs["owner"][0]:
                kind, name = rs["owner"]
        rep = r.get("report") or {}
        pods_here = running.get((ns, kind, name, container), [])
        digests = sorted({(p["image_id"] or "").rsplit("@", 1)[-1] for p in pods_here if "@" in (p["image_id"] or "")})
        vulns = []
        for v in rep.get("vulnerabilities") or []:
            t = _trim(v)
            s = src.get((ns, md["name"], v.get("resource"), v.get("installedVersion"))) or src.get(
                (ns, md["name"], v.get("resource"), None)
            )
            if s:
                t["sourcePackage"] = s
            vulns.append(t)
        out.append(
            {
                "namespace": ns,
                "report": md.get("name"),
                "report_created": md.get("creationTimestamp"),
                "resource_kind": res_kind,
                "resource_name": res_name,
                "workload_kind": kind,
                "workload_name": name,
                "container": container,
                "artifact": rep.get("artifact") or {},
                "registry": (rep.get("registry") or {}).get("server"),
                "os": rep.get("os") or {},
                "scanner": rep.get("scanner") or {},
                "summary": rep.get("summary") or {},
                "update_timestamp": rep.get("updateTimestamp"),
                "image_digests": digests,
                "pods": pods_here,
                "vulnerabilities": vulns,
            }
        )
    return {
        "schema": SCHEMA,
        "cluster": cluster,
        "collected_at": now,
        "reports": sorted(out, key=lambda x: (x["namespace"] or "", x["workload_name"] or "", x["container"] or "")),
        "sbom_reports": len(sboms),
        "source_names": len(src),
    }


def main():
    cluster, region = os.environ["CLUSTER_NAME"], os.environ.get("AWS_REGION", "us-east-1")
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    k = Kube()
    snap = build_snapshot(
        cluster,
        k.list("/apis/aquasecurity.github.io/v1alpha1/vulnerabilityreports"),
        k.list("/apis/aquasecurity.github.io/v1alpha1/sbomreports"),
        k.list("/apis/apps/v1/replicasets"),
        k.list("/api/v1/pods"),
        now,
    )
    body = json.dumps(snap, separators=(",", ":")).encode()
    creds = pod_identity_credentials()
    bucket = f"patchproof-intel-{account_id(region, creds)}"
    key = f"trivy/{cluster}/latest.json"
    aws(
        "PUT",
        f"https://{bucket}.s3.{region}.amazonaws.com/{key}",
        region,
        "s3",
        creds,
        body,
        {"content-type": "application/json"},
    )
    vulns = sum(len(r["vulnerabilities"]) for r in snap["reports"])
    print(
        json.dumps(
            {
                "collected_at": now,
                "cluster": cluster,
                "reports": len(snap["reports"]),
                "vulnerabilities": vulns,
                "source_names": snap["source_names"],
                "bytes": len(body),
                "key": key,
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
