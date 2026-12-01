#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
for version in 11.0.5 11.0.6; do
  "$root/gradlew" -p "$root/experiments/cpg-inferred-returns" run \
    "-PcpgVersion=$version" \
    "-PreproOutput=$root/build/reports/cpg-inferred-returns/$version.json" \
    --no-daemon "$@"
done
