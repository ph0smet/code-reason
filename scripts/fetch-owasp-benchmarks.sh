#!/usr/bin/env bash
set -euo pipefail

root="${1:-build/owasp-benchmarks}"
mkdir -p "$root"
root="$(cd "$root" && pwd)"

fetch_pinned() {
  local name="$1" url="$2" revision="$3"
  shift 3
  local target="$root/$name"
  if [[ ! -d "$target/.git" ]]; then
    git init -q "$target"
    git -C "$target" remote add origin "$url"
    git -C "$target" sparse-checkout set --no-cone "$@"
    git -C "$target" fetch --depth 1 origin "$revision"
    git -C "$target" checkout -q --detach "$revision"
  fi
  if [[ "$(git -C "$target" rev-parse HEAD)" != "$revision" ]]; then
    echo "Unexpected revision in $target; use a fresh target directory" >&2
    exit 1
  fi
  echo "$name $revision $target"
}

fetch_pinned java https://github.com/OWASP-Benchmark/BenchmarkJava.git \
  10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17 \
  /expectedresults-1.2.csv /src/main/java/org/owasp/benchmark/testcode/ \
  /src/main/java/org/owasp/benchmark/helpers/
fetch_pinned python https://github.com/OWASP-Benchmark/BenchmarkPython.git \
  f1291485808b66e20ddb6b01b10dc71b3df8c8ba \
  /expectedresults-0.1.csv /app.py /testcode/ /helpers/
