#!/usr/bin/env bash
# The eggrd Helm chart (deploy/helm/eggrd): `helm lint` with each set of values, then
# deploy/helm/eggrd/ci/check_render.py, which renders the matrix and its refusals, checks every
# document with kubeconform, and every rendered edgeguard.toml with this tree's `edgeguard doctor`.
# Run by the monorepo's eggrd-helm.yml and the mirror's ci.yml, so the two cannot drift.
#
#   bash scripts/helm-chart-check.sh
#
# Needs helm (3.x), python3 with PyYAML, cargo, and go (to build kubeconform) unless KUBECONFORM
# names one. Run from anywhere; it works from the crate root.
set -euo pipefail

cd "$(dirname "$0")/.."
chart=deploy/helm/eggrd
KUBECONFORM_VERSION=v0.6.7

helm version --short
python3 -c 'import yaml, tomllib' || { echo "helm-chart-check: needs python3 >= 3.11 with PyYAML" >&2; exit 1; }

kubeconform=${KUBECONFORM:-}
if [ -z "$kubeconform" ]; then
  bin=$(mktemp -d)
  # Fetched through the Go module proxy and checked against the checksum database.
  GOBIN="$bin" go install "github.com/yannh/kubeconform/cmd/kubeconform@${KUBECONFORM_VERSION}"
  kubeconform="$bin/kubeconform"
fi

# The doctor that judges the rendered configs is this tree's, so a key the chart writes and the
# edge does not know fails here, not in a cluster.
cargo build --locked --bin edgeguard
target=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')

helm lint "$chart" -f "$chart/ci/default.yaml"
helm lint "$chart" -f "$chart/ci/plain.yaml"
helm lint "$chart" -f "$chart/ci/default.yaml" -f "$chart/ci/names.yaml"
helm lint "$chart" -f "$chart/ci/default.yaml" -f "$chart/ci/egress.yaml"
helm lint "$chart" -f "$chart/ci/default.yaml" -f "$chart/examples/aws-nlb.yaml"
helm lint "$chart" -f "$chart/ci/default.yaml" -f "$chart/examples/aws-alb.yaml"

python3 "$chart/ci/check_render.py" --helm helm --kubeconform "$kubeconform" --edgeguard "$target/debug/edgeguard"
