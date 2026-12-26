#!/usr/bin/env bash
# Run NIST's OSCAL CLI (now maintained at github.com/metaschema-framework/oscal-cli) on the four PatchProof
# OSCAL documents: schema AND Metaschema constraint validation. Pinned by version and SHA-256 (Maven Central
# publishes the same SHA-256), run in a JRE container pinned by digest, so it behaves the same on the
# workstation (no local Java) and on the CI runner. Used by `p4.sh validate` and the CI job "oscal".
#
# Usage (repo root): bash scripts/oscal-cli.sh            exits non-zero if any document is invalid
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
cd "$(dirname "$0")/.."

VER=3.2.0
SHA256=e001b353ee245da6f4ff0ad930c4dfaa88083c63243ca004bd5f5bcef44e8ec8
URL=https://repo1.maven.org/maven2/dev/metaschema/oscal/oscal-cli-enhanced/$VER/oscal-cli-enhanced-$VER-oscal-cli.zip
JRE=eclipse-temurin@sha256:29a28010cbba870b62ada5c495c258393aef8476c9ba886059de4901024bbd6b # 21-jre
CACHE=${OSCAL_CLI_CACHE:-$HOME/.cache/patchproof/oscal-cli-$VER}

host() { if command -v cygpath > /dev/null; then cygpath -m "$1"; else printf '%s\n' "$1"; fi; } # Docker Desktop wants C:/...

if [ ! -x "$CACHE/bin/oscal-cli" ]; then
  mkdir -p "$CACHE"
  curl -sSfL --retry 5 --retry-all-errors --retry-delay 10 "$URL" -o "$(host "$CACHE")/cli.zip" # a Windows curl needs C:/..., not /c/...
  echo "$SHA256  $CACHE/cli.zip" | sha256sum -c - || { rm -f "$CACHE/cli.zip"; echo "oscal-cli $VER: SHA-256 mismatch" >&2; exit 1; }
  (cd "$CACHE" && unzip -q -o cli.zip && rm cli.zip)
fi
echo "oscal-cli $VER (sha256 ${SHA256:0:12}...) in $JRE"

# The SSP imports NIST's Moderate baseline profile, which imports the SP 800-53 catalog. oscal-cli resolves
# both over the network, and raw.githubusercontent.com refuses CI runners at times (README issue 72). So
# both files come once from a pinned oscal-content commit (curl retries, SHA-256 checked) into the cache,
# with oscal-content's folder layout (the profile names the catalog by a relative path), and oscal-cli
# validates a temporary copy whose import-profile href points at that local profile. The committed
# documents keep NIST's URL.
# The container runs with --network none, so nothing is fetched during validation.
CONTENT_REF=f0de6d8d8c059d374f15e0ae07508d82e370fc1d # usnistgov/oscal-content main, 2026-10-22
CONTENT_URL=https://raw.githubusercontent.com/usnistgov/oscal-content
REV5=nist.gov/SP800-53/rev5
CONTENT_FILES=(
  "json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json e3a0f11237cfaac24dfcf1586e07683f17423757fd84208deb33196b12e8f590"
  "xml/NIST_SP-800-53_rev5_catalog.xml 4181b9b7d7266c147de311290be219e251fc8a82dc210d753f52255f7b288a6d"
)
CONTENT=$CACHE/content-${CONTENT_REF:0:12}
for e in "${CONTENT_FILES[@]}"; do
  rel=${e%% *} sum=${e##* }
  dest=$CONTENT/$REV5/$rel
  if [ ! -f "$dest" ] || ! echo "$sum  $dest" | sha256sum -c --status -; then
    mkdir -p "$(dirname "$dest")"
    curl -sSfL --retry 8 --retry-all-errors --retry-delay 15 "$CONTENT_URL/$CONTENT_REF/$REV5/$rel" -o "$(host "$dest")"
    echo "$sum  $dest" | sha256sum -c --status - || { rm -f "$dest"; echo "oscal-content $rel: SHA-256 mismatch" >&2; exit 1; }
  fi
done
echo "NIST profile and catalog: oscal-content@${CONTENT_REF:0:12} (SHA-256 checked), local"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
for f in ssp assessment-plan assessment-results poam; do
  sed "s#$CONTENT_URL/main/#file:///content/#g" "oscal/$f.json" > "$WORK/$f.json"
done

rc=0
for f in ssp assessment-plan assessment-results poam; do
  if out=$(docker run --rm --network none -v "$(host "$CACHE"):/cli:ro" -v "$(host "$CONTENT"):/content:ro" -v "$(host "$WORK"):/work:ro" \
    -w /work "$JRE" /cli/bin/oscal-cli --no-color validate "$f.json" 2>&1); then s=valid; else s=INVALID; rc=1; fi
  printf '%-26s %s\n' "$f.json" "$s"
  [ "$s" = valid ] || printf '%s\n' "$out" | tail -20
done
exit $rc
