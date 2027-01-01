#!/usr/bin/env bash
# Builds the images of a browser session and of the worker (browser/image) for this machine, as `kelso browser setup`
# does: scripts/browser-image.sh [name of the session's image] [name of the worker's image]
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck disable=SC2046 # one word for each image
KELSO_CONTAINER_ENGINE=docker scripts/pull-image.sh $(sed -n 's/^FROM \([^ ]*@sha256:[^ ]*\).*/\1/p' browser/image/Dockerfile | sort -u)
docker build --build-arg "DAY=$(date -u +%F)" -f browser/image/Dockerfile --target browser -t "${1:-kelso-browser}" .
docker build --build-arg "DAY=$(date -u +%F)" -f browser/image/Dockerfile --target worker -t "${2:-kelso-browserd}" .
