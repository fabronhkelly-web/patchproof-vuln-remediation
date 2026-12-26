#!/usr/bin/env bash
# Phase 5 manifest checks, run by CI (the kubernetes job) and locally (needs only docker):
#   1. render the two charts in this repo (the app, the collector) and the three pinned vendor charts with
#      our values (Argo CD, Kyverno, Trivy Operator), with the same helm as p5.sh (4.3.1);
#   2. kubeconform: Kubernetes 1.37.0 schemas plus Argo CD and Kyverno CRD schemas (catalog pinned by commit);
#   3. every container image in every rendered manifest is pinned by digest;
#   4. the Kyverno CLI runs deploy/policy-tests (pinned v1.20.0).
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1

HELM=alpine/helm@sha256:e3f8d5c462d75470fbb1fce79ad5c20063657096d1f98c0fcea869e2600e2e5e                       # 4.3.1
KUBECONFORM=ghcr.io/yannh/kubeconform@sha256:faffaf43f95aa6425306e1ab8d6fcad72acb9049158f38e574c085ea1ec0f64e # v0.8.0
KYVERNO=ghcr.io/kyverno/kyverno-cli@sha256:bd2b8b7c9d550ecf04e0bacaf351adce2f82ce67fd3f291075edcee7f8ab4ab4    # v1.20.0
CRDS=https://raw.githubusercontent.com/datreeio/CRDs-catalog/949aa8790a8382b195262b7b0655f7c91989fb62 # 2026-12-22

ROOT=$(pwd -W 2> /dev/null || pwd)
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
OUTM=$(cd "$OUT" && (pwd -W 2> /dev/null || pwd))
helm() { docker run --rm -v "$ROOT:/repo" -w /repo "$HELM" "$@"; }

echo "--- render"
helm template patchproof-k8s-app app/k8s/chart -n pp-app -f deploy/apps/patchproof-k8s-app/values.yaml \
  --set image.registry=111122223333.dkr.ecr.us-east-1.amazonaws.com > "$OUT/app.yaml"
helm template trivy-collector deploy/collector -n pp-collector > "$OUT/collector.yaml"
helm template argocd argo-cd --repo https://argoproj.github.io/argo-helm --version 10.20.14 -n argocd \
  -f deploy/argocd/values.yaml > "$OUT/vendor-argocd.yaml"
helm template kyverno kyverno --repo https://kyverno.github.io/kyverno --version 3.10.0 -n kyverno \
  -f deploy/apps/kyverno/values.yaml > "$OUT/vendor-kyverno.yaml"
helm template trivy-operator trivy-operator --repo https://aquasecurity.github.io/helm-charts --version 0.39.0 \
  -n trivy-system -f deploy/apps/trivy-operator/values.yaml > "$OUT/vendor-trivy-operator.yaml"
wc -l "$OUT"/*.yaml

echo "--- kubeconform (ours: strict; vendor charts: their CRDs are skipped, every other kind is checked)"
kc() { docker run --rm -v "$ROOT:/repo" -v "$OUTM:/render" -w /repo "$KUBECONFORM" -summary -kubernetes-version 1.37.0 \
  -schema-location default -schema-location "$CRDS/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json" "$@"; }
kc -strict /render/app.yaml /render/collector.yaml deploy/root.yaml deploy/platform deploy/policies \
  deploy/apps/patchproof-k8s-app/application.yaml
kc -skip CustomResourceDefinition /render/vendor-argocd.yaml /render/vendor-kyverno.yaml /render/vendor-trivy-operator.yaml

echo "--- every image pinned by digest"
unpinned=$(grep -hE '^\s*-?\s*image:\s' "$OUT"/*.yaml | grep -v '@sha256:[0-9a-f]\{64\}' || true)
if [ -n "$unpinned" ]; then echo "not pinned by digest:"; echo "$unpinned"; exit 1; fi
echo "$(cat "$OUT"/*.yaml | grep -cE '^\s*-?\s*image:\s') image references, all by digest"
# Trivy Operator starts its scanner from a ConfigMap value, not an image: field
grep -E 'trivy\.(repository|tag):' "$OUT/vendor-trivy-operator.yaml"
grep -q 'trivy.tag: "0.77.0@sha256:' "$OUT/vendor-trivy-operator.yaml" || { echo "the Trivy scanner image is not pinned by digest"; exit 1; }

echo "--- Kyverno CLI tests"
docker run --rm -v "$ROOT:/repo" -w /repo "$KYVERNO" test deploy/policy-tests
