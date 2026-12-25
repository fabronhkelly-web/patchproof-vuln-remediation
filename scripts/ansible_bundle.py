#!/usr/bin/env python3
"""Zip ansible/ for AWS-ApplyAnsiblePlaybooks (SourceType S3) and upload it (scripts/p3.sh ansible-bundle).

The zip is reproducible (sorted names, fixed timestamps), so its SHA-256 identifies the
playbooks exactly. It is uploaded under a content-addressed key,
ansible/patchproof-ansible-<sha12>.zip, and ansible/latest.json points at it. The pipeline
copies that pointer into its plan, so the approved plan names the exact playbook bytes.

    python scripts/ansible_bundle.py [--out build/ansible.zip] [--upload <artifacts bucket>]
"""

import argparse
import hashlib
import json
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def files(src):
    keep = ["ansible.cfg", "requirements.yml"]
    out = [src / k for k in keep if (src / k).is_file()]
    out += [p for p in (src / "playbooks").rglob("*") if p.is_file()]
    return sorted(
        (p for p in out if not any(part.startswith(".") or part == "__pycache__" for part in p.relative_to(src).parts)),
        key=lambda p: p.relative_to(src).as_posix(),
    )


def build(src, out):
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files(Path(src)):
            info = zipfile.ZipInfo(p.relative_to(src).as_posix(), FIXED_TIME)
            info.external_attr = (0o755 if p.suffix in (".py", ".sh") else 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, p.read_bytes().replace(b"\r\n", b"\n"))
    return hashlib.sha256(out.read_bytes()).hexdigest()


def members(path):
    with zipfile.ZipFile(path) as z:
        return z.namelist()


def upload(path, digest, bucket):
    import boto3

    s3 = boto3.client("s3")
    key = f"ansible/patchproof-ansible-{digest[:12]}.zip"
    s3.put_object(
        Bucket=bucket, Key=key, Body=Path(path).read_bytes(), ContentType="application/zip", Metadata={"sha256": digest}
    )
    pointer = {
        "key": key,
        "sha256": digest,
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": members(path),
    }
    s3.put_object(
        Bucket=bucket,
        Key="ansible/latest.json",
        Body=json.dumps(pointer, indent=1).encode(),
        ContentType="application/json",
    )
    return pointer


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "terraform" / "fleet" / "build" / "patchproof-ansible.zip"))
    ap.add_argument("--upload", metavar="BUCKET")
    a = ap.parse_args(argv)
    digest = build(ROOT / "ansible", a.out)
    names = members(a.out)
    print(f"{a.out}: {len(names)} files, sha256 {digest}")
    for n in names:
        print(f"  {n}")
    if a.upload:
        p = upload(a.out, digest, a.upload)
        print(f"uploaded s3://<artifacts>/{p['key']} and ansible/latest.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
