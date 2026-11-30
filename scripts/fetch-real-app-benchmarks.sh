#!/usr/bin/env bash
set -euo pipefail

root="${1:-build/real-app-benchmarks}"
mkdir -p "$root"
root="$(cd "$root" && pwd)"

fetch_pinned() {
  local name="$1" url="$2" revision="$3" source_path="$4"
  local target="$root/$name"
  if [[ ! -d "$target/.git" ]]; then
    git init -q "$target"
    git -C "$target" remote add origin "$url"
    git -C "$target" sparse-checkout set --no-cone "$source_path"
    git -C "$target" fetch --depth 1 origin "$revision"
    git -C "$target" checkout -q --detach "$revision"
  fi
  if [[ "$(git -C "$target" rev-parse HEAD)" != "$revision" ]]; then
    echo "Unexpected revision in $target; use a fresh target directory" >&2
    exit 1
  fi
  echo "$name $revision $target"
}

fetch_pinned petclinic https://github.com/spring-projects/spring-petclinic.git \
  6b2ad3e46f086bcafdb102314a605e837f582e1e /src/main/java/
fetch_pinned flask https://github.com/pallets/flask.git \
  49943b5a94413a530761350f04e896f76e8d620e /examples/tutorial/flaskr/
