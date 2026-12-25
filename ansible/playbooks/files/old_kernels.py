#!/usr/bin/env python3
"""Remove kernels that are installed but not running (fix_beyond_patch.yml).

Why: Inspector reports vulnerabilities in INSTALLED packages. After a kernel update and a
reboot the old kernel is still installed (dnf keeps up to 3, apt keeps the previous one),
so the old kernel's findings stay open although nothing runs it. Patch Manager never
removes packages; this does, and only when the running kernel is the newest one installed
(otherwise the host has not rebooted into its new kernel yet, and nothing is removed).

Runs on the fleet's system Python (3.9 to 3.12), standard library only.
Prints PP-EVIDENCE lines for the pipeline, then CHANGED or OK for Ansible.
Usage: old_kernels.py [--apply]
"""

import os
import re
import shutil
import subprocess
import sys

RPM_KERNEL = {"kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra", "kernel-devel"}
# linux-image-6.8.0-1035-aws, linux-modules-extra-..., linux-headers-...  (version + flavour)
DEB_FLAVOURED = re.compile(
    r"^linux-(image|image-unsigned|modules|modules-extra|headers|tools|cloud-tools)-(\d+\.\d+\.\d+-\d+)-[a-z0-9]+$"
)
# linux-aws-headers-6.8.0-1035, linux-aws-tools-6.8.0-1035  (flavour first, ABI only)
DEB_ABI = re.compile(r"^linux-[a-z0-9]+-(headers|tools|cloud-tools)-(\d+\.\d+\.\d+-\d+)$")


def version_key(v):
    return [
        (0, int(t), "") if t.isdigit() else (1, 0, t)
        for t in re.split(r"[^0-9A-Za-z]+|(?<=\d)(?=\D)|(?<=\D)(?=\d)", v)
        if t
    ]


def rpm_plan(lines, running):
    """lines: 'NAME VERSION-RELEASE.ARCH'. Returns (newest, removable package NVRAs)."""
    pkgs = []
    for line in lines:
        parts = line.split()
        if len(parts) == 2 and parts[0] in RPM_KERNEL:
            pkgs.append((parts[0], parts[1]))
    boot = [vra for name, vra in pkgs if name in ("kernel", "kernel-core")]
    if not boot:
        return None, []
    newest = max(boot, key=version_key)
    if newest != running:
        return newest, []
    return newest, sorted(f"{name}-{vra}" for name, vra in pkgs if vra != running)


def deb_abi(running):
    m = re.match(r"^(\d+\.\d+\.\d+-\d+)", running)
    return m.group(1) if m else running


def deb_plan(packages, running):
    """packages: installed package names. Returns (newest ABI, removable package names)."""
    abis = {}
    for p in packages:
        m = DEB_FLAVOURED.match(p) or DEB_ABI.match(p)
        if m:
            abis[p] = m.group(2)
    images = [abi for p, abi in abis.items() if p.startswith(("linux-image-", "linux-image-unsigned-"))]
    if not images:
        return None, []
    newest = max(images, key=version_key)
    now = deb_abi(running)
    if newest != now:
        return newest, []
    return newest, sorted(p for p, abi in abis.items() if abi != now)


def out(cmd):
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, universal_newlines=True).stdout.splitlines()


def main(argv):
    apply = "--apply" in argv
    running = os.uname().release
    if shutil.which("dpkg-query"):
        lines = out(["dpkg-query", "-W", "-f=${Package} ${db:Status-Abbrev}\n"])
        installed = [ln.split()[0] for ln in lines if len(ln.split()) > 1 and ln.split()[1].startswith("ii")]
        newest, remove = deb_plan(installed, running)
        cmd = ["apt-get", "purge", "-y", "-q"]
    else:
        lines = out(["rpm", "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\n"])
        newest, remove = rpm_plan(lines, running)
        cmd = ["dnf", "remove", "-y", "-q"]
    if newest is not None and not remove and newest not in (running, deb_abi(running)):
        print(f"PP-EVIDENCE old_kernels=skipped running={running} newest={newest} (reboot first)")
        print("OK")
        return 0
    print(f"PP-EVIDENCE old_kernels={len(remove)} running={running} remove={','.join(remove) or 'none'}")
    if remove and apply:
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        subprocess.run(cmd + remove, check=True, env=env)
        print("CHANGED")
    else:
        print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
