"""Phase 3: the remediation pipeline helper, the Ansible bundle, Jenkins configuration as code."""

import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rem = load("remediate", "scripts/remediate.py")
ok = load("old_kernels", "ansible/playbooks/files/old_kernels.py")
bundle = load("ansible_bundle", "scripts/ansible_bundle.py")


def unit(uid, tier="P1", group="canary", family="openssl", fixable=True, resources=("pp-canary-al2023",), **kw):
    u = {
        "unit_id": uid,
        "tier": tier,
        "patch_group": group,
        "platform": "AMAZON_LINUX_2023",
        "family": family,
        "fixable": fixable,
        "package_names": [family],
        "resources": list(resources),
        "due_date": "2027-01-05",
        "due_basis": "x",
        "action": f"Update {family}",
        "score": 70,
        "findings": 3,
        "kev_cves": [],
    }
    u.update(kw)
    return u


INSTANCES = [
    {"id": "i-1", "name": "pp-canary-al2023", "os": "al2023", "patch_group": "canary"},
    {"id": "i-2", "name": "pp-canary-ubuntu24", "os": "ubuntu2404", "patch_group": "canary"},
    {"id": "i-3", "name": "pp-prod-al2023", "os": "al2023", "patch_group": "prod"},
]


# --- scope and ExtraVariables ------------------------------------------------------------
def test_parse_scope():
    assert rem.parse_scope("P1,P2 canary,prod") == (["P1", "P2"], ["canary", "prod"])
    for bad in ("P1,P2", "P5 canary", "P1 tools", "P1 prod,canary", ""):
        with pytest.raises(ValueError):
            rem.parse_scope(bad)


def test_extra_vars_match_the_documents_pattern():
    assert rem.extra_vars(pp_run="build-7", pp_fix_packages="", pp_kernel_units=None) == "pp_run=build-7"
    assert rem.extra_vars() == "SSM=True"  # the document's default when there is nothing to pass
    assert (
        rem.extra_vars(pp_fix_packages="libstdc++@U-0a1b,openssl@U-ffff")
        == "pp_fix_packages=libstdc++@U-0a1b,openssl@U-ffff"
    )
    for bad in ("1:3.0.8", "a b", "x;rm"):
        with pytest.raises(ValueError):
            rem.extra_vars(pp_fix_packages=bad)


def test_evidence_fields_from_ansible_and_shell_output():
    out = (
        'ok: [localhost] => {\n    "msg": "PP-EVIDENCE health=ok name=pp-canary-al2023 kernel=6.1.1"\n}\n'
        "PP-EVIDENCE pkg_sha256=ab count=3"
    )
    assert rem.evidence_fields(out) == {
        "health": "ok",
        "name": "pp-canary-al2023",
        "kernel": "6.1.1",
        "pkg_sha256": "ab",
        "count": "3",
    }


# --- units in scope and the plan ---------------------------------------------------------------
def test_instance_work_splits_kernel_and_skips_nofix():
    us = [
        unit("U-1", family="openssl", package_names=["openssl", "openssl-libs"]),
        unit("U-2", family="kernel", package_names=["kernel"]),
        unit("U-3", family="glibc", fixable=False),
        unit("U-4", resources=("pp-prod-al2023",)),
        unit("U-5", family="bad", package_names=["1:weird name"]),
    ]
    w = rem.instance_work(us, "pp-canary-al2023")
    assert w["units"] == ["U-1", "U-2", "U-3", "U-5"]
    assert w["fix_packages"] == "openssl-libs@U-1,openssl@U-1"  # unsafe names dropped, kernel and no-fix left out
    assert w["kernel_units"] == "U-2"
    assert w["os_units"] == "U-1,U-2,U-5"  # every fixable unit; U-3 has no fix


def test_plan_canary_first_only_instances_with_work_and_bad_change_on_first_canary_only():
    doc = {
        "generated_at": "2026-12-24T06:00:00Z",
        "rule_version": "2026-12-24.1",
        "units": [
            unit("U-1"),
            unit("U-2", resources=("pp-canary-ubuntu24",), kev_cves=[{"cve": "CVE-2026-1"}], due_date="2026-12-27"),
            unit("U-3", group="prod", resources=("pp-prod-al2023",)),
            unit("U-4", tier="P3", group="prod", resources=("pp-prod-al2023",)),
            unit("U-5", group="tools", resources=("pp-tools-jenkins",)),
        ],
    }
    pre = {"i-1": {"pkg_sha256": "a" * 64}}
    plan = rem.build_plan(
        "build-1",
        "P1,P2 canary,prod",
        ["P1", "P2"],
        ["canary", "prod"],
        INSTANCES,
        doc,
        {"key": "ansible/b.zip", "sha256": "f" * 64},
        5,
        True,
        None,
        pre,
    )
    assert [s["group"] for s in plan["rollout"]] == ["canary", "prod"]
    canary = plan["rollout"][0]["instances"]
    assert [i["name"] for i in canary] == ["pp-canary-al2023", "pp-canary-ubuntu24"]
    assert [i["bad_change"] for i in canary] == [True, False]
    assert not any(i["bad_change"] for i in plan["rollout"][1]["instances"])
    assert canary[0]["pre_pkg_sha256"] == "a" * 64
    assert canary[0]["prepatch_ami_name"] == "pp-prepatch-pp-canary-al2023-build-1"
    assert {u["unit_id"] for u in plan["units"]} == {"U-1", "U-2", "U-3"}  # P3 and tools are out of scope
    assert plan["kev_cves"] == ["CVE-2026-1"] and plan["earliest_due"] == "2026-12-27"
    text = rem.plan_text(plan)
    assert "BAD CHANGE (drill)" in text and "KEV CVE-2026-1" in text and "CreateReplaceRootVolumeTask" in text
    # the approval is tied to these exact bytes
    assert rem.sha256(rem.canonical(plan)) == rem.sha256(rem.canonical(json.loads(rem.canonical(plan))))


def test_no_bad_change_unless_asked():
    doc = {"units": [unit("U-1")]}
    plan = rem.build_plan("b", "P1 canary", ["P1"], ["canary"], INSTANCES, doc, {}, 0, False, None, {})
    assert not any(i["bad_change"] for s in plan["rollout"] for i in s["instances"])


def test_count_table():
    items = [
        {"resource_id": "i-1", "status": "OPEN", "risk_tier": "P1", "kev": True, "cve": "CVE-1"},
        {"resource_id": "i-1", "status": "OPEN", "risk_tier": "P1", "kev": True, "cve": "CVE-1"},
        {"resource_id": "i-1", "status": "CLOSED", "risk_tier": "P1", "kev": True, "cve": "CVE-2"},
        {"resource_id": "i-1", "status": "OPEN", "risk_tier": "P3", "kev": False, "cve": "CVE-3"},
        {"resource_id": "i-9", "status": "OPEN", "risk_tier": "P1", "kev": True, "cve": "CVE-4"},
    ]
    assert rem.count_table(items, ["i-1", "i-2"]) == {
        "i-1": {"tiers": {"P1": 2, "P3": 1}, "kev_findings": 2, "kev_cves": ["CVE-1"]},
        "i-2": {"tiers": {}, "kev_findings": 0, "kev_cves": []},
    }


def test_shell_scripts_are_posix():
    """Run Command runs AWS-RunShellScript commands with sh (dash on Ubuntu): no bash-only syntax."""
    for script in (rem.ENSURE_TOOLS, rem.REBOOT_IF_NEEDED, rem.PKG_DIGEST.read_text()):
        assert (
            "pipefail" not in script
            and "[[" not in script
            and "${" not in script.replace("${binary:Package}", "").replace("${Version}", "")
        )
    assert "exit 194" in rem.REBOOT_IF_NEEDED  # SSM's reboot-and-resume exit code


# --- old kernels ---------------------------------------------------------------------------------
def test_rpm_old_kernels_only_after_reboot_into_newest():
    lines = [
        "kernel 6.1.150-174.273.amzn2023.x86_64",
        "kernel 6.1.158-180.294.amzn2023.x86_64",
        "kernel-headers 6.1.158-180.294.amzn2023.x86_64",
        "kernel-devel 6.1.150-174.273.amzn2023.x86_64",
        "bash 5.2.15-1.amzn2023.0.2.x86_64",
    ]
    newest, remove = ok.rpm_plan(lines, "6.1.158-180.294.amzn2023.x86_64")
    assert newest == "6.1.158-180.294.amzn2023.x86_64"
    assert remove == ["kernel-6.1.150-174.273.amzn2023.x86_64", "kernel-devel-6.1.150-174.273.amzn2023.x86_64"]
    # still on the old kernel (no reboot yet): remove nothing
    assert ok.rpm_plan(lines, "6.1.150-174.273.amzn2023.x86_64") == ("6.1.158-180.294.amzn2023.x86_64", [])
    # RHEL: kernel-core, natural version order (570.10 > 570.9)
    rhel = [
        "kernel-core 5.14.0-570.9.1.el9_6.x86_64",
        "kernel-core 5.14.0-570.10.1.el9_6.x86_64",
        "kernel-modules 5.14.0-570.9.1.el9_6.x86_64",
    ]
    assert ok.rpm_plan(rhel, "5.14.0-570.10.1.el9_6.x86_64")[1] == [
        "kernel-core-5.14.0-570.9.1.el9_6.x86_64",
        "kernel-modules-5.14.0-570.9.1.el9_6.x86_64",
    ]


def test_deb_old_kernels():
    pkgs = [
        "linux-image-6.8.0-1035-aws",
        "linux-modules-6.8.0-1035-aws",
        "linux-headers-6.8.0-1035-aws",
        "linux-aws-headers-6.8.0-1035",
        "linux-image-6.8.0-1040-aws",
        "linux-modules-6.8.0-1040-aws",
        "linux-aws-headers-6.8.0-1040",
        "linux-image-aws",
        "linux-headers-aws",
        "libc6",
    ]
    newest, remove = ok.deb_plan(pkgs, "6.8.0-1040-aws")
    assert newest == "6.8.0-1040"
    assert remove == [
        "linux-aws-headers-6.8.0-1035",
        "linux-headers-6.8.0-1035-aws",
        "linux-image-6.8.0-1035-aws",
        "linux-modules-6.8.0-1035-aws",
    ]  # meta packages stay
    assert ok.deb_plan(pkgs, "6.8.0-1035-aws") == ("6.8.0-1040", [])


# --- the Ansible bundle ----------------------------------------------------------------------------
PLAYBOOKS = sorted((ROOT / "ansible" / "playbooks").rglob("*.yml"))


def test_playbooks_use_ansible_builtin_only():
    """The fleet runs its OS's ansible-core with no collections installed (ansible/requirements.yml)."""
    module_line = re.compile(r"^\s*-?\s*([a-z_]+\.[a-z_]+\.[a-z_]+):", re.M)
    used = {m for p in PLAYBOOKS for m in module_line.findall(p.read_text())}
    assert used and all(m.startswith("ansible.builtin.") for m in used), used
    assert "collections: []" in (ROOT / "ansible" / "requirements.yml").read_text()


def test_bad_change_is_canary_only_and_rollback_checks_it():
    bad = (ROOT / "ansible/playbooks/bad_change.yml").read_text()
    assert "pp_patch_group == 'canary'" in bad and "50-release.conf" in bad
    assert "50-release.conf" in (ROOT / "ansible/playbooks/rollback_verify.yml").read_text()


def test_bundle_is_reproducible(tmp_path):
    a = bundle.build(ROOT / "ansible", tmp_path / "a.zip")
    b = bundle.build(ROOT / "ansible", tmp_path / "b.zip")
    assert a == b and len(a) == 64  # same files, same bytes, same SHA-256
    names = bundle.members(tmp_path / "a.zip")
    assert "playbooks/health.yml" in names and "playbooks/files/pkg_digest.sh" in names
    assert not any(n.startswith(".") or "/." in n for n in names)


# --- Jenkins configuration as code -----------------------------------------------------------------
def test_jenkins_image_and_plugins_are_pinned():
    df = (ROOT / "jenkins/Dockerfile").read_text()
    assert re.search(r"^FROM jenkins/jenkins:[\d.]+-lts-jdk21@sha256:[0-9a-f]{64}$", df, re.M)
    core = re.search(r"jenkins/jenkins:([\d.]+)-lts", df).group(1)
    plugins = (ROOT / "jenkins/plugins.txt").read_text().splitlines()
    assert f"for Jenkins {core}:" in plugins[0]
    entries = [ln for ln in plugins if ln and not ln.startswith("#")]
    assert entries and all(re.fullmatch(r"[a-z0-9-]+:[^\s:]+", ln) for ln in entries)  # every plugin has a version
    names = {ln.split(":")[0] for ln in entries}
    assert {"configuration-as-code", "job-dsl", "matrix-auth", "workflow-aggregator", "pipeline-utility-steps"} <= names
    reqs = (ROOT / "jenkins/requirements.txt").read_text()
    assert reqs.count("--hash=sha256:") == reqs.count("==")


def test_jcasc_security_settings():
    j = (ROOT / "jenkins/jenkins.yaml").read_text()
    for needle in (
        "slaveAgentPort: -1",
        "allowsSignup: false",
        "globalMatrix:",
        "crumbIssuer:",
        "numExecutors: 2",
        'password: "${adminPassword}"',
        "scriptPath('jenkins/Jenkinsfile')",
    ):
        assert needle in j, needle
    assert not re.search(r"password: \"?[A-Za-z0-9]{8,}", j.replace("${adminPassword}", ""))


def test_jenkinsfile_stages_and_gate():
    jf = (ROOT / "jenkins/Jenkinsfile").read_text()
    stages = re.findall(r"stage\('([^']+)'\)", jf)
    assert stages == ["Preflight", "Change request", "Approval gate", "Canary", "Prod", "Halt and rollback", "Rescan"]
    assert "submitter: 'admin'" in jf and "submitterParameter: 'APPROVER'" in jf
    assert "withCredentials" not in jf and "AWS_ACCESS_KEY" not in jf  # no stored keys


# --- Phase 3 reports -------------------------------------------------------------------------------
r3 = load("report3", "scripts/report3.py")


def item(fid, status="OPEN", **kw):
    it = {
        "finding_arn": fid,
        "status": status,
        "resource_name": "pp-canary-al2023",
        "resource_type": "EC2",
        "patch_group": "canary",
        "platform": "AMAZON_LINUX_2023",
        "package": "openssl",
        "fixed_version": "3.0.9",
        "risk_tier": "P1",
        "risk_score": 80,
        "severity": "HIGH",
        "kev": False,
        "cve": "CVE-1",
        "first_seen": "2026-12-25T10:00:00Z",
        "inspector_updated_at": "2026-12-25T10:00:00Z",
    }
    it.update(kw)
    return it


def test_resource_status_counts_open_findings_once():
    items = [
        item("a", kev=True, cve="CVE-9"),
        item("a", package="openssl-libs", risk_score=10),  # same finding, second package: counted once
        item("b", risk_tier="P3"),
        item("c", status="CLOSED"),
    ]
    s = r3.resource_status(items)["pp-canary-al2023"]
    assert (s["open"], s["tiers"], s["kev_findings"], s["kev_cves"]) == (2, {"P1": 1, "P3": 1}, 1, ["CVE-9"])


def test_unit_closures_and_mttr():
    u_open = {
        "unit_id": "U-1",
        "tier": "P1",
        "patch_group": "canary",
        "platform": "amazon_linux_2023",
        "family": "openssl",
        "fixable": True,
        "package_names": ["openssl"],
        "kev_cves": [],
        "due_date": "2026-12-30",
    }
    u_kernel = {**u_open, "unit_id": "U-2", "family": "kernel", "package_names": ["kernel"], "kev_cves": [{"cve": "C"}]}
    items = [
        item("a", status="CLOSED", inspector_updated_at="2026-12-25T16:30:00Z"),
        item("k1", status="CLOSED", package="kernel", inspector_updated_at="2026-12-25T13:00:00Z"),
        item("k2", status="OPEN", package="kernel-devel"),
    ]
    rows = {r["unit_id"]: r for r in r3.unit_closures([u_open, u_kernel], set(), items, "2026-12-25T15:00:00Z")}
    assert rows["U-1"]["state"] == "closed" and rows["U-1"]["hours_to_close"] == 6.5
    assert rows["U-1"]["hours_after_approval"] == 1.5 and rows["U-1"]["within_sla"] is True
    assert rows["U-2"]["state"] == "open"  # one kernel finding still open
    assert r3.mttr(list(rows.values())) == {
        "P1": {"units": 1, "mean_hours": 6.5},
        "all": {"units": 1, "mean_hours": 6.5},
    }
    # a unit still in the new units file is open even if the items say otherwise
    assert r3.unit_closures([u_open], {"U-1"}, items)[0]["state"] == "open"


def test_inspector_aggregation_request_matches_the_api_model():
    # Build 1 of the bad-change drill failed preflight: "awsEc2InstanceAggregation" is not a request key
    import botocore.session
    from botocore.validate import validate_parameters

    model = botocore.session.get_session().get_service_model("inspector2")
    shape = model.operation_model("ListFindingAggregations").input_shape
    validate_parameters(rem.ec2_aggregation_request(["i-0123456789abcdef0"]), shape)
    for line in Path("scripts/p3.sh").read_text(encoding="utf-8").splitlines():
        m = re.search(r"--aggregation-request '(\{.*?\})'", line)
        if m:
            req = json.loads(m.group(1).replace('\\"', '"').replace("$J", "i-0123456789abcdef0"))
            validate_parameters({"aggregationType": "AWS_EC2_INSTANCE", "aggregationRequest": req}, shape)


def test_versioned_plan_read_is_allowed_by_the_jenkins_role():
    # Build #2 was approved, then approve failed: GetObject with VersionId needs s3:GetObjectVersion
    src = Path("scripts/remediate.py").read_text(encoding="utf-8")
    tf = Path("terraform/fleet/jenkins.tf").read_text(encoding="utf-8")
    if "VersionId=" in src:
        m = re.search(r'Sid\s*=\s*"Evidence".*?Action\s*=\s*\[([^\]]*)\]', tf, re.S)
        assert m and '"s3:GetObjectVersion"' in m.group(1)


def test_truncated_run_command_output_is_detected():
    # Build #3: rollback_verify.yml passed, but its PP-EVIDENCE lines came after the API's 24,000-character cut
    assert rem.is_truncated("x" * 24000)
    assert rem.is_truncated("...\n---Output truncated---")
    assert not rem.is_truncated("PP-EVIDENCE health=ok")
    assert not rem.is_truncated("")
    tail = 'ok: [localhost]\n    "msg": "PP-EVIDENCE rollback_verify=ok pkg_sha256=cd76 packages=500"\n'
    assert rem.evidence_fields("x" * 30000 + tail) == {"rollback_verify": "ok", "pkg_sha256": "cd76", "packages": "500"}


def test_run_reads_s3_when_the_api_returns_no_output(monkeypatch):
    # Build #4: AWS-ApplyAnsiblePlaybooks has two steps, so get_command_invocation without a
    # PluginName returns no StandardOutputContent at all: every playbook's evidence was empty
    a = rem.Aws.__new__(rem.Aws)

    class Ssm:
        class exceptions:  # noqa: N801 (boto3 client attribute name)
            InvocationDoesNotExist = KeyError

        def send_command(self, **kw):
            return {"Command": {"CommandId": "c-1"}}

        def get_command_invocation(self, **kw):
            return {"Status": "Failed"}

    a.ssm = Ssm()
    calls = []

    def full_output(prefix, cid, iid, stream="stdout"):
        calls.append(stream)
        return "fatal: [localhost]: FAILED!\\n" if stream == "stderr" else 'x\\n"msg": "PP-EVIDENCE health=failed"\\n'

    a.full_output = full_output
    a.artifacts = "bucket"
    monkeypatch.setattr(rem.time, "sleep", lambda s: None)
    r = a.run("i-1", "AWS-ApplyAnsiblePlaybooks", {}, "health", "runs/x/ssm/h", timeout=60)
    assert calls == ["stdout", "stderr"]
    assert r["evidence"] == {"health": "failed"}
    assert "FAILED" in r["stderr"]


def test_halt_reason_quotes_the_ansible_fatal_line():
    out = 'TASK [x]\nfatal: [localhost]: FAILED! => {"msg": "refused"}\nPLAY RECAP\nlocalhost : failed=1\n'
    assert rem.failure_text({"stdout": out, "stderr": ""}).startswith("fatal: [localhost]: FAILED!")
    assert rem.failure_text({"stdout": "", "stderr": "boom\n"}) == "boom"
    assert rem.failure_text({"stdout": "", "stderr": ""}) == ""
