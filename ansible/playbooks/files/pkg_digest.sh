#!/bin/sh
# The installed-package list as one SHA-256. Taken before patching (the pipeline sends this file
# through AWS-RunShellScript) and after a rollback (rollback_verify.yml runs the same file):
# after a good rollback the two digests are equal.
set -eu  # POSIX sh: Run Command runs scripts with sh (dash on Ubuntu)
if command -v dpkg-query > /dev/null 2>&1; then
  list=$(dpkg-query -W -f='${binary:Package}=${Version}\n' | LC_ALL=C sort)
  # shellcheck source=/dev/null
  release=$(. /etc/os-release && echo "$VERSION_ID")
else
  list=$(rpm -qa --qf '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n' | LC_ALL=C sort)
  release=$(rpm -q --qf '%{VERSION}-%{RELEASE}' system-release 2> /dev/null || rpm -q --qf '%{VERSION}-%{RELEASE}' redhat-release)
fi
sha=$(printf '%s\n' "$list" | sha256sum | cut -d' ' -f1)
count=$(printf '%s\n' "$list" | wc -l)
echo "PP-EVIDENCE pkg_sha256=$sha packages=$count kernel=$(uname -r) release=$release"
