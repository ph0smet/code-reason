#!/usr/bin/env bash
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
root="${1:-$repo/build/real-app-benchmarks}"
output="${2:-$repo/build/real-app-dependencies}"
mkdir -p "$output"
output="$(cd "$output" && pwd)"
# This exports the pinned build's managed versions without running the application or compiling it.
mvn -B -q -f "$root/petclinic/pom.xml" dependency:build-classpath \
  "-Dmdep.outputFile=$output/petclinic-classpath.txt"
# The project environment is distinct from the native JEP bridge environment.
env -u PYTHONPATH python3 -m venv "$output/flaskr"
env -u PYTHONPATH "$output/flaskr/bin/python" -m pip install --only-binary=:all: \
  --report "$output/flaskr-install.json" \
  -r "$repo/src/test/resources/benchmark/flaskr-analysis-requirements.txt"
printf 'PetClinic classpath: %s\nFlaskr environment: %s\n' "$output/petclinic-classpath.txt" "$output/flaskr"
