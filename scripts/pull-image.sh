#!/usr/bin/env bash
# Fetches the images the tests need, so that a registry that refuses or hiccups for a moment doesn't fail a whole run:
# scripts/pull-image.sh IMAGE... An image that is here already is not asked for. KELSO_CONTAINER_ENGINE: docker (the default) or podman.
# It writes to stderr only.
set -euo pipefail

engine=${KELSO_CONTAINER_ENGINE:-docker}
for image in "$@"; do
  "$engine" image inspect "$image" >/dev/null 2>&1 && continue
  tries=0
  for pause in 5 10 15 30 end; do
    tries=$((tries + 1))
    "$engine" pull -q "$image" >/dev/null && continue 2
    [ "$pause" = end ] && break
    echo "pull-image: no $image at try $tries; the next one in $pause s" >&2
    sleep "$pause"
  done
  echo "pull-image: the registry didn't give $image in $tries tries over a minute; its last answer is above." \
    "No test has failed: run this again later." >&2
  exit 1
done
