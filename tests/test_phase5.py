"""Phase 5: the collector (SigV4, snapshot), the Trivy mapping, the ingest's Trivy path, k8s units, the
tickets scope, and the GitOps files the workflow edits.

The Kubernetes objects below follow the CRDs of Trivy Operator 0.37.0 (chart 0.39.0). Once the cluster
has run, scripts/p5.sh collect saves a real snapshot to tests/fixtures/trivy-snapshot.json and the
tests at the end run on it too (the issue 9 lesson: never only a guessed format).
"""

import copy
import importlib.util
import json
import re
import sys
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lambda" / "findings"))
sys.path.insert(0, str(ROOT / "scripts"))
import ingest  # noqa: E402
import intel  # noqa: E402
import tickets  # noqa: E402
import trivy  # noqa: E402
import units  # noqa: E402

_spec = importlib.util.spec_from_file_location("collector", ROOT / "deploy" / "collector" / "files" / "collector.py")
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)

FIXTURE = ROOT / "tests" / "fixtures" / "trivy-snapshot.json"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
KEV_CVE = "CVE-2023-4911"
D_OLD = "sha256:" + "a" * 64
D_NEW = "sha256:" + "b" * 64
REG = "111122223333.dkr.ecr.us-east-1.amazonaws.com"


# --- Kubernetes objects (CRD shapes) ------------------------------------------------------------
def vuln(cve, pkg, installed, fixed, severity, v3=None, vector=None):
    v = {
        "vulnerabilityID": cve,
        "resource": pkg,
        "installedVersion": installed,
        "fixedVersion": fixed,
        "severity": severity,
        "title": f"{pkg}: {cve}",
        "publishedDate": "2023-10-03T18:15:10Z",
        "lastModifiedDate": "2026-01-01T00:00:00Z",
        "packageType": "debian",
        "target": "patchproof-k8s-app (debian 12.1)",
        "class": "os-pkgs",
    }
    if v3:
        v["cvss"] = {"nvd": {"V3Score": v3, "V3Vector": vector or "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}
        v["cvsssource"] = "nvd"
    return v


def report(ns, rs, container, repo, tag, vulns, os_name="12.1", digest=""):
    return {
        "metadata": {
            "name": f"replicaset-{rs}-{container}",
            "namespace": ns,
            "creationTimestamp": "2026-12-26T11:40:00Z",
            "labels": {
                "trivy-operator.resource.kind": "ReplicaSet",
                "trivy-operator.resource.name": rs,
                "trivy-operator.resource.namespace": ns,
                "trivy-operator.container.name": container,
            },
        },
        "report": {
            "artifact": {"repository": repo, "tag": tag, "digest": digest},
            "registry": {"server": REG},
            "os": {"family": "debian", "name": os_name},
            "scanner": {"name": "Trivy", "vendor": "Aqua Security", "version": "0.77.0"},
            "summary": {"criticalCount": 0, "highCount": 1},
            "updateTimestamp": "2026-12-26T11:41:30Z",
            "vulnerabilities": vulns,
        },
    }


def replicaset(ns, name, deploy, replicas):
    return {
        "metadata": {
            "namespace": ns,
            "name": name,
            "ownerReferences": [{"kind": "Deployment", "name": deploy, "controller": True}],
        },
        "status": {"replicas": replicas},
    }


def pod(ns, name, rs, container, image, digest, started="2026-12-26T11:38:00Z"):
    return {
        "metadata": {
            "namespace": ns,
            "name": name,
            "ownerReferences": [{"kind": "ReplicaSet", "name": rs, "controller": True}],
        },
        "spec": {"nodeName": "ip-10-40-1-1.ec2.internal"},
        "status": {
            "containerStatuses": [
                {
                    "name": container,
                    "image": image,
                    "imageID": f"{image.split('@')[0]}@{digest}",
                    "ready": True,
                    "state": {"running": {"startedAt": started}},
                }
            ]
        },
    }


def sbom(ns, report_name, comps):
    return {
        "metadata": {"namespace": ns, "name": report_name},
        "report": {
            "components": {
                "components": [
                    {
                        "name": n,
                        "version": v,
                        "properties": [{"name": "aquasecurity:trivy:SrcName", "value": s}],
                    }
                    for n, v, s in comps
                ]
            }
        },
    }


APP_VULNS = [
    vuln(KEV_CVE, "libc6", "2.36-9+deb12u1", "2.36-9+deb12u3", "HIGH", 7.8),
    vuln(KEV_CVE, "libc-bin", "2.36-9+deb12u1", "2.36-9+deb12u3", "HIGH", 7.8),
    vuln("CVE-2023-45853", "zlib1g", "1:1.2.13.dfsg-1", "", "CRITICAL", 9.8),
]


def cluster_objects():
    reports = [
        report("pp-app", "patchproof-k8s-app-7d9", "app", "patchproof-k8s-app", "abc-old", APP_VULNS),
        report("pp-app", "patchproof-k8s-app-5c1", "app", "patchproof-k8s-app", "zzz-old", APP_VULNS),
        report(
            "argocd",
            "argocd-server-66f",
            "server",
            "argoproj/argocd",
            "v3.6.7",
            [vuln("CVE-2026-0001", "openssl", "3.0.1", "3.0.2", "MEDIUM", 5.3)],
            os_name="24.04",
        ),
    ]
    reports[2]["report"]["os"] = {"family": "ubuntu", "name": "24.04"}
    rs = [
        replicaset("pp-app", "patchproof-k8s-app-7d9", "patchproof-k8s-app", 2),
        replicaset("pp-app", "patchproof-k8s-app-5c1", "patchproof-k8s-app", 0),  # old revision
        replicaset("argocd", "argocd-server-66f", "argocd-server", 1),
    ]
    img = f"{REG}/patchproof-k8s-app@{D_OLD}"
    pods = [
        pod("pp-app", "patchproof-k8s-app-7d9-x", "patchproof-k8s-app-7d9", "app", img, D_OLD),
        pod("pp-app", "patchproof-k8s-app-7d9-y", "patchproof-k8s-app-7d9", "app", img, D_OLD, "2026-12-26T11:38:05Z"),
        pod("argocd", "argocd-server-66f-z", "argocd-server-66f", "server", "quay.io/argoproj/argocd:v3.6.7", D_NEW),
    ]
    sboms = [
        sbom(
            "pp-app",
            "replicaset-patchproof-k8s-app-7d9-app",
            [("libc6", "2.36-9+deb12u1", "glibc"), ("libc-bin", "2.36-9+deb12u1", "glibc")],
        )
    ]
    return reports, sboms, rs, pods


def snapshot():
    r, s, rs, p = cluster_objects()
    return collector.build_snapshot("patchproof-k8s", r, s, rs, p, "2026-12-26T11:45:00Z")


# --- collector: SigV4 --------------------------------------------------------------------------
CREDS = {"AccessKeyId": "AKIDEXAMPLE", "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "Token": "tok"}


@pytest.mark.parametrize(
    ("method", "url", "service", "body", "headers"),
    [
        ("PUT", "https://b.s3.us-east-1.amazonaws.com/trivy/c/latest.json", "s3", b'{"a":1}', {"content-type": "x"}),
        (
            "POST",
            "https://sts.us-east-1.amazonaws.com/",
            "sts",
            b"Action=GetCallerIdentity&Version=2011-06-15",
            {"content-type": "application/x-www-form-urlencoded; charset=utf-8"},
        ),
    ],
)
def test_sigv4_matches_botocore(method, url, service, body, headers):
    """Same canonical request, string to sign and signature as botocore's own signer, at a fixed time."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    ours = collector.sign(method, url, "us-east-1", service, CREDS, body, headers, now=NOW)
    req = AWSRequest(method=method, url=url, data=body, headers=dict(headers))
    req.context["timestamp"] = "20261226T120000Z"
    req.headers["X-Amz-Date"] = "20261226T120000Z"
    req.headers["X-Amz-Security-Token"] = CREDS["Token"]
    req.headers["X-Amz-Content-SHA256"] = ours["x-amz-content-sha256"]
    auth = SigV4Auth(Credentials(CREDS["AccessKeyId"], CREDS["SecretAccessKey"], CREDS["Token"]), service, "us-east-1")
    canonical = auth.canonical_request(req)
    theirs = auth.signature(auth.string_to_sign(req, canonical), req)
    assert ours["authorization"].endswith(f"Signature={theirs}")
    assert f"SignedHeaders={auth.signed_headers(auth.headers_to_sign(req))}," in ours["authorization"]


def test_sigv4_known_shape():
    h = collector.sign("PUT", "https://b.s3.us-east-1.amazonaws.com/k.json", "us-east-1", "s3", CREDS, b"x", now=NOW)
    assert h["x-amz-date"] == "20261226T120000Z" and h["x-amz-security-token"] == "tok"
    assert h["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261226/us-east-1/s3/aws4_request,")
    assert re.search(r"Signature=[0-9a-f]{64}$", h["authorization"])


def test_pod_identity_uri_is_checked(monkeypatch, tmp_path):
    tok = tmp_path / "t"
    tok.write_text("x")
    monkeypatch.setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://evil.example/creds")
    monkeypatch.setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", str(tok))
    with pytest.raises(SystemExit):
        collector.pod_identity_credentials()


# --- collector: the snapshot ---------------------------------------------------------------------
def test_snapshot_maps_reports_to_deployments_and_running_digests():
    s = snapshot()
    assert s["schema"] == trivy.SNAPSHOT_SCHEMA and s["cluster"] == "patchproof-k8s"
    names = [(r["namespace"], r["workload_kind"], r["workload_name"]) for r in s["reports"]]
    # the scaled-to-0 old ReplicaSet is dropped: nothing runs it
    assert names == [("argocd", "Deployment", "argocd-server"), ("pp-app", "Deployment", "patchproof-k8s-app")]
    app = s["reports"][1]
    assert app["image_digests"] == [D_OLD] and len(app["pods"]) == 2
    assert {v["sourcePackage"] for v in app["vulnerabilities"] if v["resource"].startswith("libc")} == {"glibc"}
    assert "sourcePackage" not in [v for v in app["vulnerabilities"] if v["resource"] == "zlib1g"][0]


# --- trivy.py: the mapping -----------------------------------------------------------------------
def test_platform_matches_inspector_form():
    assert trivy.platform({"family": "debian", "name": "12.1"}) == "DEBIAN_12"
    assert trivy.platform({"family": "ubuntu", "name": "24.04"}) == "UBUNTU_24_04"
    assert trivy.platform({"family": "alpine", "name": "3.22.1"}) == "ALPINE_3_22"
    assert trivy.platform({}) == "unknown"


def test_best_cvss_prefers_v3_and_the_named_source():
    v = {
        "cvsssource": "redhat",
        "cvss": {"nvd": {"V3Score": 9.8, "V3Vector": "CVSS:3.1/AV:N"}, "redhat": {"V3Score": 7.8}},
    }
    assert trivy.best_cvss(v)[0] == 7.8
    assert trivy.best_cvss({"cvss": {"nvd": {"V2Score": 5.0, "V2Vector": "AV:N/AC:L/Au:N"}}}) == (
        5.0,
        "2.0",
        "AV:N/AC:L/Au:N",
    )
    assert trivy.best_cvss({}) == (None, None, None)


def test_items_keys_context_and_fields():
    its = trivy.items(snapshot(), {"PatchGroup": "k8s-rebuild", "Criticality": "high", "Exposure": "internal"})
    app = [i for i in its if i["namespace"] == "pp-app"]
    assert len(app) == 3 and len(its) == 4
    kev = [i for i in app if i["cve"] == KEV_CVE]
    assert {i["package"] for i in kev} == {"libc6", "libc-bin"} and {i["source_package"] for i in kev} == {"glibc"}
    i = kev[0]
    rid = f"patchproof-k8s/pp-app/Deployment/patchproof-k8s-app/app@{D_OLD}"
    assert i["resource_id"] == rid and i["finding_id"] == f"trivy#{rid}#{i['package']}#{KEV_CVE}"
    assert i["finding_arn"] == f"trivy:{rid}#{KEV_CVE}" and i["source"] == "trivy-operator"
    assert (i["patch_group"], i["criticality"], i["exposure"], i["platform"]) == (
        "k8s-rebuild",
        "high",
        "internal",
        "DEBIAN_12",
    )
    assert i["fix_available"] == "YES" and i["fixed_version"] == "2.36-9+deb12u3" and i["cvss"] == 7.8
    assert i["image_digest"] == D_OLD and i["pod_started_at"] == "2026-12-26T11:38:00Z"
    z = [x for x in app if x["cve"] == "CVE-2023-45853"][0]
    assert z["fix_available"] == "NO" and z["fixed_version"] is None and z["severity"] == "CRITICAL"
    argo = [x for x in its if x["namespace"] == "argocd"][0]
    assert argo["patch_group"] == "k8s-platform" and argo["platform"] == "UBUNTU_24_04"


def test_items_rejects_unknown_schema():
    with pytest.raises(ValueError):
        trivy.items({"schema": "something-else"})


# --- ingest: the Trivy path ----------------------------------------------------------------------
def kev_intel():
    return intel.Intel(
        {KEV_CVE: {"date_added": "2023-11-21", "due_date": "2023-12-12", "ransomware": False}},
        {"catalogVersion": "2026.12.23", "fetched_at": "2026-12-26T06:00:00Z"},
        {KEV_CVE: [0.8, 0.99], "CVE-2023-45853": [0.01, 0.6]},
        {"score_date": "2026-12-26", "fetched_at": "2026-12-26T06:00:00Z"},
        now=NOW,
    )


def test_trivy_plan_new_then_unchanged_then_closed():
    snap = snapshot()
    w1, c1 = ingest.trivy_plan(snap, {}, None, kev_intel(), now="2026-12-26T11:46:00Z")
    assert c1["new_items"] == 4 and c1["closed"] == 0 and len(w1) == 4
    kev = [a for a in w1.values() if a["cve"] == KEV_CVE][0]
    assert kev["risk_tier"] == "P1" and kev["kev"] is True and kev["first_seen"] == "2026-12-26T11:41:30Z"
    assert isinstance(kev["cvss"], Decimal) and kev["status"] == "OPEN"
    stored = {fid: {"finding_id": fid, **a} for fid, a in w1.items()}
    # the same snapshot again: nothing to write (bookkeeping attributes alone are no change)
    w2, c2 = ingest.trivy_plan(snap, stored, None, kev_intel(), now="2026-12-26T11:51:00Z")
    assert w2 == {} and c2["unchanged"] == 4
    # the rollout: the app now runs the patched digest with no KEV glibc
    new = copy.deepcopy(snap)
    app = [r for r in new["reports"] if r["namespace"] == "pp-app"][0]
    app["image_digests"] = [D_NEW]
    app["vulnerabilities"] = [v for v in app["vulnerabilities"] if v["vulnerabilityID"] != KEV_CVE]
    new["collected_at"] = "2026-12-26T12:30:00Z"
    w3, c3 = ingest.trivy_plan(new, stored, None, kev_intel(), now="2026-12-26T12:31:00Z")
    assert c3["closed"] == 3 and c3["new_items"] == 1  # 3 old-digest items closed, zlib on the new digest
    closed = [a for a in w3.values() if a.get("status") == "CLOSED"]
    assert {a["closed_at"] for a in closed} == {"2026-12-26T12:30:00Z"}
    assert {a["closed_reason"] for a in closed} == {ingest.TRIVY_GONE_REASON}


class Body:
    def __init__(self, b):
        self.b = b

    def read(self):
        return self.b


class SnapS3:
    def __init__(self, snap):
        self.body = json.dumps(snap).encode()
        self.puts = {}

    def get_object(self, Bucket, Key):  # noqa: N803
        return {"Body": Body(self.body)}

    def put_object(self, Bucket, Key, Body, ContentType=None):  # noqa: N803
        self.puts[Key] = json.loads(Body)


class MemTable:
    def __init__(self):
        self.items = {}

    def scan(self, **kw):
        items = list(self.items.values())
        flt = kw.get("FilterExpression")
        if flt is not None:
            items = [i for i in items if i.get("source") == "trivy-operator" and i.get("cluster") == "patchproof-k8s"]
        return {"Items": copy.deepcopy(items)}

    def update_item(self, Key, UpdateExpression, ExpressionAttributeNames, ExpressionAttributeValues):  # noqa: N803
        it = self.items.setdefault(Key["finding_id"], dict(Key))
        for n, attr in ExpressionAttributeNames.items():
            it[attr] = ExpressionAttributeValues[n.replace("#a", ":v")]


def test_handler_s3_event_writes_scores_and_builds_scoped_units(monkeypatch):
    monkeypatch.setattr(ingest, "UNITS_SCOPE", "k8s-")
    s3, table = SnapS3(snapshot()), MemTable()
    event = {
        "Records": [
            {
                "eventSource": "aws:s3",
                "s3": {"bucket": {"name": "patchproof-intel-x"}, "object": {"key": "trivy/patchproof-k8s/latest.json"}},
            }
        ]
    }
    out = ingest.handler(event, None, table=table, s3=s3, intel=kev_intel(), lookup=ingest.TagLookup(ecr=object()))
    assert out["mode"] == "trivy" and out["written"] == 4 and out["units"] >= 1
    doc = s3.puts["units/latest.json"]
    assert doc["scope"] == {"patch_group_prefix": "k8s-"}
    glibc = [u for u in doc["units"] if u["family"] == "glibc"][0]
    assert glibc["tier"] == "P1" and glibc["patch_group"] == "k8s-rebuild" and glibc["kev_cves"][0]["cve"] == KEV_CVE
    assert "Argo CD" in glibc["action"] and set(glibc["package_names"]) == {"libc6", "libc-bin"}


# --- units: both sources in one unit -------------------------------------------------------------
def test_trivy_and_inspector_items_share_the_glibc_unit():
    trivy_items, _ = ingest.trivy_plan(snapshot(), {}, None, kev_intel())
    its = [{"finding_id": k, **v} for k, v in trivy_items.items()]
    insp = {
        "finding_id": "insp#glibc",
        "finding_arn": "arn:aws:inspector2:us-east-1:111122223333:finding/x",
        "source": "inspector",
        "package": "glibc",
        "patch_group": "k8s-rebuild",
        "platform": "DEBIAN_12",
        "fixed_version": "2.36-9+deb12u3",
        "status": "OPEN",
        "cve": KEV_CVE,
        "resource_name": "patchproof-k8s-app:abc-old",
        "first_seen": "2026-12-26T11:39:00Z",
        "severity": "HIGH",
        "cvss": 7.8,
        "exposure": "internal",
        "criticality": "high",
        "fix_available": "YES",
    }
    insp.update(kev_intel().enrich_fields(insp))
    insp.update(ingest.score_fields(insp, kev_intel()))
    us = units.build_units([*its, insp])
    glibc = [u for u in us if u["family"] == "glibc"]
    # one Trivy finding (libc6 + libc-bin: one container, one CVE) and one Inspector finding, in ONE unit
    assert len(glibc) == 1 and glibc[0]["findings"] == 2 and glibc[0]["packages"] == 3
    assert "patchproof-k8s-app:abc-old" in glibc[0]["resources"]


def test_unit_key_unchanged_without_source_package():
    it = {"patch_group": "prod", "platform": "AMAZON_LINUX_2023", "package": "openssl", "fixed_version": "1"}
    assert units.unit_key(it) == ("prod", "amazon_linux_2023", "openssl", "fix")


# --- tickets: the Phase 5 scope ---------------------------------------------------------------------
def unit(uid, tier, group, score=80):
    return {
        "unit_id": uid,
        "tier": tier,
        "score": score,
        "patch_group": group,
        "platform": "debian_12",
        "family": "glibc",
        "fixable": True,
        "action": "Rebuild",
        "target_version": "2",
        "targets": {},
        "packages": 1,
        "package_names": ["libc6"],
        "reason": "KEV",
        "due_date": "2023-12-12",
        "due_basis": "KEV (CISA due date)",
        "findings": 2,
        "cve_count": 1,
        "kev_cves": [{"cve": KEV_CVE, "kev_due_date": "2023-12-12", "kev_ransomware": False, "severity": "HIGH"}],
        "resources": ["pp-app/patchproof-k8s-app:app"],
        "top_cves": [],
    }


def issue(n, key, labels, state="open"):
    return {"number": n, "state": state, "title": "t", "body": f"<!-- patchproof-unit: {key} -->", "labels": labels}


def test_scoped_sync_leaves_ec2_issues_alone():
    ec2 = issue(9, "U-0000000009", ["patchproof", "tier:P1", "patch-group:prod", "lab-torn-down"])
    ec2_tracking = {"number": 8, "state": "open", "title": "t", "body": tickets.TRACKING_KEY, "labels": ["tracking"]}
    doc = {
        "rule_version": "r",
        "scope": {"patch_group_prefix": "k8s-"},
        "units": [unit("U-aaaaaaaaaa", "P1", "k8s-rebuild")],
    }
    done, _ = tickets.plan(doc, [ec2, ec2_tracking])
    assert [(a["op"], a["unit"]) for a in done] == [("create", "U-aaaaaaaaaa")]  # no backlog: no k8s tracking issue
    # the k8s unit closes when its findings close; the EC2 issues still are not touched
    k8s = issue(70, "U-aaaaaaaaaa", ["patchproof", "tier:P1", "patch-group:k8s-rebuild"])
    done, _ = tickets.plan({**doc, "units": []}, [ec2, ec2_tracking, k8s])
    assert [(a["op"], a["number"], a["state_reason"]) for a in done] == [("close", 70, "completed")]


def test_scoped_backlog_gets_its_own_tracking_issue():
    doc = {
        "rule_version": "r",
        "scope": {"patch_group_prefix": "k8s-"},
        "units": [unit(f"U-{i:010x}", "P3", "k8s-platform", 40) for i in range(3)],
    }
    done, _ = tickets.plan(doc, [])
    assert [a["unit"] for a in done] == ["tracking:k8s-"]
    assert "<!-- patchproof-tracking: backlog:k8s- -->" in done[0]["body"] and "(k8s)" in done[0]["title"]
    assert tickets.issue_key({"body": done[0]["body"]}) == "tracking:k8s-"


def test_titles_for_k8s_groups():
    assert tickets.title_for(unit("U-1", "P1", "k8s-rebuild")).startswith("[P1] Rebuild image:")
    assert tickets.title_for(unit("U-1", "P3", "k8s-platform")).startswith("[P3] Upgrade:")
    assert tickets.title_for(unit("U-1", "P3", "k8s-nodes")).startswith("[P3] Roll nodes:")


# --- the GitOps files the workflow and p5.sh edit --------------------------------------------------
def test_values_digest_line_matches_the_workflow_sed():
    values = (ROOT / "deploy/apps/patchproof-k8s-app/values.yaml").read_text(encoding="utf-8")
    assert re.search(r'^  digest: "sha256:[0-9a-f]{64}"', values, re.M)
    assert re.search(r'^  tag: ".*"', values, re.M)
    wf = (ROOT / ".github/workflows/k8s-image.yml").read_text(encoding="utf-8")
    assert "deploy/apps/patchproof-k8s-app/values.yaml" in wf


def test_no_account_id_in_gitops_files():
    for p in [*(ROOT / "deploy").rglob("*.yaml"), *(ROOT / "app/k8s").rglob("*.yaml")]:
        text = p.read_text(encoding="utf-8")
        ids = set(re.findall(r"(?<![0-9a-f])[0-9]{12}(?![0-9a-f])", text)) - {"111122223333"}
        assert not ids, p


def test_policies_verify_with_the_kms_key_and_no_public_log():
    for name, action in (("verify-image-signatures", "Deny"), ("verify-sbom-attestation", "Audit")):
        pol = (ROOT / f"deploy/policies/{name}.yaml").read_text(encoding="utf-8")
        assert "kms: awskms:///alias/patchproof-k8s-cosign" in pol and f"validationActions: [{action}]" in pol
        assert "keyless:" not in pol and "rekor.sigstore.dev" not in pol and "insecureIgnoreTlog: true" in pol
    wf = (ROOT / ".github/workflows/k8s-image.yml").read_text(encoding="utf-8")
    assert (
        "COSIGN_KEY_ALIAS: alias/patchproof-k8s-cosign" in wf and "--signing-config no-tlog-signing-config.json" in wf
    )
    tf = (ROOT / "terraform/eks/signing.tf").read_text(encoding="utf-8")
    assert 'name          = "alias/${var.cluster_name}-cosign"' in tf and '"kms:Sign"' in tf


# --- the real snapshot, once captured from the cluster ---------------------------------------------
@pytest.mark.skipif(not FIXTURE.exists(), reason="captured by scripts/p5.sh collect after the cluster has run")
def test_real_snapshot_maps():
    snap = json.loads(FIXTURE.read_text(encoding="utf-8"))
    its = trivy.items(snap)
    assert its and all(i["finding_id"].startswith("trivy#") for i in its)
    assert len({i["finding_id"] for i in its}) == len(its)
    app = [i for i in its if i["patch_group"] == "k8s-rebuild"]
    assert app and {i["platform"] for i in app} == {"DEBIAN_12"}
    if any(i["cve"] == KEV_CVE for i in app):
        assert {i["source_package"] for i in app if i["cve"] == KEV_CVE} == {"glibc"}


# --- scripts/k8s.py (the drill helpers) and the Phase 5 cost estimate ------------------------------------
import cost  # noqa: E402
import k8s  # noqa: E402


def _pod(ns, name, owner_kind, owner_name, phase="Running", containers=("app",)):
    return {
        "metadata": {
            "namespace": ns,
            "name": name,
            "uid": name,
            "ownerReferences": [{"kind": owner_kind, "name": owner_name, "controller": True}],
        },
        "status": {"phase": phase, "containerStatuses": [{"name": c, "ready": True} for c in containers]},
    }


def _report(ns, kind, name, container, vulns=()):
    return {
        "metadata": {
            "namespace": ns,
            "name": f"{kind.lower()}-{name}-{container}",
            "creationTimestamp": "2026-12-26T12:05:00Z",
            "labels": {
                "trivy-operator.resource.kind": kind,
                "trivy-operator.resource.name": name,
                "trivy-operator.container.name": container,
            },
        },
        "report": {"summary": {"criticalCount": 1, "highCount": 2}, "vulnerabilities": list(vulns)},
    }


def test_coverage_skips_scan_jobs_and_finished_pods():
    pods = [
        _pod("pp-app", "a-1", "ReplicaSet", "app-rs"),
        _pod("pp-app", "a-2", "ReplicaSet", "app-rs"),
        _pod("trivy-system", "scan-x", "Job", "scan-x"),
        _pod("trivy-system", "op-1", "ReplicaSet", "trivy-operator-rs"),
        _pod("pp-collector", "c-1", "Job", "collect-1", phase="Succeeded"),
        _pod("kyverno", "k-1", "ReplicaSet", "kyverno-rs", containers=("kyverno", "init")),
    ]
    reports = [
        _report("pp-app", "ReplicaSet", "app-rs", "app"),
        _report("kyverno", "ReplicaSet", "kyverno-rs", "kyverno"),
    ]
    have, missing = k8s.coverage(pods, reports)
    assert have == [("kyverno", "ReplicaSet", "kyverno-rs", "kyverno"), ("pp-app", "ReplicaSet", "app-rs", "app")]
    assert missing == [
        ("kyverno", "ReplicaSet", "kyverno-rs", "init"),
        ("trivy-system", "ReplicaSet", "trivy-operator-rs", "app"),
    ]


def test_drill_hits_and_summary():
    rep = _report(
        "pp-app",
        "ReplicaSet",
        "app-rs",
        "app",
        vulns=[
            {
                "vulnerabilityID": KEV_CVE,
                "resource": "libc6",
                "installedVersion": "2.36-9+deb12u1",
                "fixedVersion": "2.36-9+deb12u3",
                "severity": "HIGH",
            },
            {"vulnerabilityID": "CVE-2026-0001", "resource": "zlib1g"},
        ],
    )
    assert k8s.drill_hits(rep) == [
        {"package": "libc6", "installed": "2.36-9+deb12u1", "fixed": "2.36-9+deb12u3", "severity": "HIGH"}
    ]
    assert k8s.summary(rep)["highCount"] == 2 and k8s.summary(rep)["lowCount"] == 0


def test_crosscheck_counts_both_sources_without_merging():
    t = [
        {"cve": KEV_CVE, "package": "libc6", "source_package": "glibc", "severity": "HIGH", "kev": True},
        {"cve": KEV_CVE, "package": "libc-bin", "source_package": "glibc", "severity": "HIGH", "kev": True},
        {"cve": "CVE-1", "package": "zlib1g", "source_package": "zlib", "severity": "LOW"},
    ]
    i = [
        {"cve": KEV_CVE, "package": "glibc", "severity": "HIGH", "kev": True},
        {"cve": "CVE-2", "package": "perl", "severity": "MEDIUM"},
        {"cve": "CVE-1", "package": "zlib", "severity": "MEDIUM"},
    ]
    r = k8s.crosscheck(t, i)
    assert r["cves"] == {"both": 2, "trivy_only": 0, "inspector_only": 1}
    assert r["cve_package"] == {"both": 2, "trivy_only": 0, "inspector_only": 1}
    assert r["drill_cve"] == {"trivy": True, "inspector": True}
    assert r["kev"] == {"trivy": [KEV_CVE], "inspector": [KEV_CVE]}
    assert r["severity_differs"] == ["CVE-1"]


def test_mask_snapshot_hides_account_node_names_and_ips():
    raw = json.dumps(
        {
            "image": "123456789012.dkr.ecr.us-east-1.amazonaws.com/patchproof-k8s-app",
            "node": "ip-10-40-3-17.ec2.internal",
            "other": "ip-10-40-20-5.ec2.internal",
            "again": "ip-10-40-3-17.ec2.internal",
            "ip": "10.40.3.17",
        }
    )
    out = json.loads(k8s.mask_snapshot(raw, "123456789012"))
    assert out["image"].startswith("111122223333.dkr.ecr")
    assert out["node"] == out["again"] == "ip-192-0-2-1.ec2.internal" and out["other"] == "ip-192-0-2-2.ec2.internal"
    assert out["ip"] == "192.0.2.0"


def test_timeline_minutes_and_gaps():
    rows = k8s.timeline(
        [("a", "2026-12-26T12:00:00Z"), ("b", None), ("c", "2026-12-26T12:30:00Z"), ("d", "2026-12-26T13:00:00Z")]
    )
    assert [r["minutes_from_previous"] for r in rows] == [None, None, 30.0, 30.0]
    assert [r["minutes_from_start"] for r in rows] == [0.0, None, 30.0, 60.0]


def _price_doc(**kv):
    return {"fetched_at": "2026-12-26T00:00:00Z", "prices": {k: {"usd": v} for k, v in kv.items()}}


def test_p5_estimate_adds_up():
    p4 = _price_doc(
        ebs_gp3_gb_month=0.08,
        public_ipv4_hour=0.005,
        kms_key_month=1.0,
        inspector_ec2_hour=0.00174,
        inspector_ecr_initial=0.09,
        inspector_ecr_rescan=0.01,
    )
    p5 = _price_doc(
        eks_cluster_hour=0.10,
        eks_extended_hour=0.50,
        vpc_endpoint_hour=0.01,
        vended_log_gb=0.50,
        log_storage_gb_month=0.03,
        nat_hour=0.045,
        nat_gb=0.045,
        **{"ec2_t3.medium_Linux": 0.0416},
    )
    e = cost.p5_estimate(p4, p5)
    assert e["usd_per_hour"] == pytest.approx(
        0.10 + 2 * 0.0416 + 40 * 0.08 / 730 + 0.01 + 2 / 730 + 2 * 0.00174 + 0.05, abs=1e-4
    )
    assert e["one_time_usd"] == pytest.approx(0.27 + 0.03 + 2 * 168 / 730, abs=1e-4)
    assert e["expected"]["usd"] == round(e["usd_per_hour"] * 7 + e["one_time_usd"], 2)
    assert (
        e["network"]["chosen"]["usd_per_hour"]
        < e["network"]["nat_gateway"]["usd_per_hour"]
        < e["network"]["endpoints"]["usd_per_hour"]
    )
    assert e["network"]["extended_support_instead"]["usd_per_hour"] == pytest.approx(0.60)


def test_evidence_masks_phase5_values():
    import evidence

    raw = (
        "endpoint https://0123456789ABCDEF0123456789ABCDEF.gr7.us-east-1.eks.amazonaws.com "
        "issuer https://oidc.eks.us-east-1.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF "
        "node ip-10-40-3-17.ec2.internal at 10.40.3.17, arn:aws:eks:us-east-1:123456789012:cluster/patchproof-k8s"
    )
    assert {k for k, _ in evidence.leaks(raw)} >= {"eks-endpoint", "oidc-id", "node-name", "ipv4", "account-id"}
    out = evidence.mask_text(raw, {"123456789012"})
    assert evidence.leaks(out) == []
    assert "<eks-endpoint>.gr7.us-east-1.eks.amazonaws.com" in out and "/id/<oidc-id>" in out
    assert "ip-<node>.ec2.internal at <ip>" in out and "cluster/patchproof-k8s" in out


# --- G: the Phase 4 generators, extended -------------------------------------------------------------------
EVID = ROOT / "docs" / "evidence"
needs_p5 = pytest.mark.skipif(not (EVID / "p5-compare.json").is_file(), reason="no Phase 5 evidence yet")


def test_as_of_items_rebuilds_the_table_at_a_time():
    import report3

    items = [
        {"id": 1, "status": "OPEN", "first_seen": "2026-12-26T03:00:00Z"},
        {"id": 2, "status": "CLOSED", "first_seen": "2026-12-26T03:00:00Z", "closed_at": "2026-12-26T04:10:00Z"},
        {
            "id": 3,
            "status": "CLOSED",
            "first_seen": "2026-12-26T03:00:00Z",
            "inspector_updated_at": "2026-12-26T03:30:00Z",
        },
        {"id": 4, "status": "OPEN", "first_seen": "2026-12-26T05:00:00Z"},  # not seen yet
    ]
    got = {i["id"]: i["status"] for i in report3.as_of_items(items, "2026-12-26T04:00:00Z")}
    assert got == {1: "OPEN", 2: "OPEN", 3: "CLOSED"}


def k8s_unit(**kw):
    base = {
        "unit_id": "U-0000000000",
        "patch_group": "k8s-rebuild",
        "platform": "debian_12",
        "family": "sqlite3",
        "fixable": False,
        "target_version": "",
        "resources": ["pp-app/patchproof-k8s-app:app"],
    }
    return {**base, **kw}


def test_k8s_units_get_a_reason_that_fits_how_containers_are_fixed():
    import poam

    r = poam.classify(k8s_unit())
    assert r[0] == "vendor dependency" and "debian" in r[2]
    r = poam.classify(k8s_unit(fixable=True, target_version="6.1.0", family="jaraco.context"))
    assert r[0] == "operational requirement" and "teardown" in r[3]
    r = poam.classify(
        k8s_unit(
            patch_group="k8s-platform",
            platform="alpine_3_23",
            family="openssl",
            fixable=True,
            target_version="3.5.10-r0",
            resources=["argocd/argocd-redis:redis"],
        )
    )
    assert r[0] == "vendor dependency" and "argo-cd" in r[2] and "pinned by digest" in r[3]
    r = poam.classify(k8s_unit(patch_group="k8s-platform", platform="alpine_3_23", resources=["trivy-system/x:y"]))
    assert r[0] == "vendor dependency" and "alpinelinux" in r[2]
    with pytest.raises(ValueError):
        poam.classify(k8s_unit(patch_group="k8s-platform", resources=["unknown/x:y"]))


def test_k8s_milestones_name_the_rebuild_not_jenkins():
    import poam

    ms = poam.milestones("operational requirement", "2026-12-26", "2027-01-09", "x", ["U-1"], group="k8s-rebuild")
    text = " ".join(t for _, t in ms)
    assert "Jenkins" not in text and "digest pull request" in text and "Trivy Operator" in text
    ms = poam.milestones(
        "vendor dependency", "2026-12-26", "2027-01-09", "argocd/x", ["U-1"], "u", group="k8s-platform"
    )
    assert "pinned chart" in ms[1][1]


@needs_p5
def test_poam_covers_every_open_k8s_unit_and_issue_and_closes_the_drill():
    d = json.loads((EVID / "poam-items.json").read_text(encoding="utf-8"))
    k = [it for it in d["items"] if it.get("phase") == "p5"]
    after = {u["unit_id"] for u in json.loads((EVID / "p5-units-after.json").read_text())["units"]}
    covered = [u for it in k for u in it["units"]]
    assert set(covered) == after and len(covered) == len(after)
    open_issues = {
        i["number"] for i in json.loads((EVID / "p5-github-issues.json").read_text())["issues"] if i["state"] == "open"
    }
    assert {n for it in k for n in it["issues"]} >= open_issues
    drill = d["k8s"]["drill"]
    assert drill["status"] == "closed" and drill["kev_cves"] == ["CVE-2023-4911"] and drill["trivy_clean"] is True
    assert drill["inspector_new_has_cve"] is False and drill["issue_closed"]


@needs_p5
def test_sla_k8s_section_keeps_the_phase4_numbers_and_has_the_timeline():
    import sla

    d = sla.build(EVID)
    assert d["metrics"]["overall"]["closed_units"] == 393  # Phase 3/4 unchanged
    k = d["k8s"]
    assert k["units"]["closed"] + k["units"]["open"] >= k["units"]["closed"] > 0
    assert k["drill_unit"]["state"] == "closed" and k["drill_unit"]["detection_in_sla"] is True
    steps = [r["step"] for r in k["drill_timeline"]["rows"]]
    assert steps[0] == "old pods running" and steps[-1] == "GitHub Issue closed"
    assert all(r["at"] for r in k["drill_timeline"]["rows"])


def test_p5_cost_model_uses_measured_hours():
    import cost

    est = {
        "hourly": [
            {"item": "a", "qty": 1, "rate": 0.1, "usd_per_hour": 0.1},
            {"item": "b", "qty": 2, "rate": 0.05, "usd_per_hour": 0.1},
        ],
        "one_time": [{"item": "Inspector ECR initial scans: 3 images", "qty": 3, "rate": 0.09, "usd": 0.27}],
        "usd_per_hour": 0.2,
        "expected": {"hours": 7, "usd": 1.67},
        "worst": {"hours": 11, "usd": 2.47},
    }
    m = cost.p5_model(est, {"hours": 4.0, "start": "s", "end": "e", "images_scanned": 2})
    assert m["total_usd"] == round(0.8 + 0.18, 2) and m["one_time"][0]["qty"] == 2
