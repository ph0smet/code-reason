#!/usr/bin/env bash
set -euo pipefail

root="${1:-build/real-app-benchmarks}"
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
  if [[ "$(git -C "$target" config --get core.sparseCheckout || true)" == "true" ]]; then
    # `add` inherits the mode established by `set`; older Git versions reject --no-cone here.
    git -C "$target" sparse-checkout add "$@"
  fi
  echo "$name $revision $target"
}

fetch_pinned petclinic https://github.com/spring-projects/spring-petclinic.git \
  6b2ad3e46f086bcafdb102314a605e837f582e1e /src/main/java/ /pom.xml
fetch_pinned flask https://github.com/pallets/flask.git \
  49943b5a94413a530761350f04e896f76e8d620e /examples/tutorial/flaskr/ /examples/tutorial/pyproject.toml
fetch_pinned fullstack https://github.com/fastapi/full-stack-fastapi-template.git \
  f8c6c147b12bb1c4d3253cc1b06f8b5ef81b10dd /backend/app/ /backend/pyproject.toml
