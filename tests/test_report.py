"""Tests for the baseline's Inspector-vs-Grype comparison."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import report  # noqa: E402


def item(cve, pkg, sev="HIGH", tag="abc"):
    return {
        "resource_type": "ECR_IMAGE",
        "status": "OPEN",
        "resource_name": f"patchproof-app:{tag}",
        "cve": cve,
        "package": pkg,
        "severity": sev,
    }


def match(vid, pkg, sev="High", fix="fixed", related=()):
    return {
        "vulnerability": {"id": vid, "severity": sev, "fix": {"state": fix}},
        "artifact": {"name": pkg},
        "relatedVulnerabilities": [{"id": r} for r in related],
    }


def test_grype_ghsa_maps_to_cve():
    assert report.grype_cves(match("GHSA-xxxx", "gunicorn", related=["CVE-2026-1"])) == {"CVE-2026-1"}
    assert report.grype_cves(match("CVE-2026-2", "libc6")) == {"CVE-2026-2"}


def test_compare_image(tmp_path, capsys):
    items = [item("CVE-1", "libc6"), item("CVE-2", "openssl", "MEDIUM"), item("CVE-9", "zlib", tag="other")]
    grype = {"matches": [match("CVE-1", "libc6"), match("CVE-3", "libc6", "Negligible", "wont-fix")]}
    path = tmp_path / "grype.json"
    path.write_text(json.dumps(grype))
    out = report.compare_image(items, str(path), "abc")
    assert (out["inspector_cves"], out["grype_cves"], out["both"]) == (2, 2, 1)
    assert out["grype_only"] == 1 and out["inspector_only"] == 1
    assert out["grype_only_by_fix_state"] == {"wont-fix": 1}
    assert out["same_severity"] == 1
    assert "CVE-3 (Negligible, wont-fix)" in capsys.readouterr().out


def test_table_alignment():
    lines = report.table([["a", 1], ["bbb", 22]], ["name", "n"]).splitlines()
    assert lines[0].startswith("name") and len({len(line.rstrip()) <= len(lines[1]) for line in lines}) == 1
