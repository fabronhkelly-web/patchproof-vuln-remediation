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

rc=0
validate() {
  docker run --rm -v "$(host "$CACHE"):/cli:ro" -v "$(host "$PWD"):/repo:ro" -w /repo/oscal "$JRE" \
    /cli/bin/oscal-cli --no-color validate "$1.json" 2>&1
}
for f in ssp assessment-plan assessment-results poam; do
  s=INVALID
  for try in 1 2 3; do
    if out=$(validate "$f"); then s=valid; break; fi
    # FODC0002: the NIST profile the documents import could not be fetched (network), not a document error
    printf '%s\n' "$out" | grep -q 'FODC0002: .*Unable to retrieve the resource' || break
    echo "$f.json: the NIST profile could not be fetched (try $try of 3); retrying in 15 s" >&2
    sleep 15
  done
  [ "$s" = valid ] || rc=1
  printf '%-26s %s\n' "$f.json" "$s"
  [ "$s" = valid ] || printf '%s\n' "$out" | tail -20
done
exit $rc
