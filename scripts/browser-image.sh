#!/usr/bin/env bash
# Builds the images of a browser session and of the worker (browser/image) for this machine:
# scripts/browser-image.sh [name of the session's image] [name of the worker's image]
set -euo pipefail
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cp browser/image/* "$dir"
(cd browser && CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$dir/" ./cmd/kelso-browser-init ./cmd/kelso-browser-egress ./cmd/kelso-browser-files ./cmd/kelso-browserd)
# shellcheck disable=SC2046 # one word for each image
KELSO_CONTAINER_ENGINE=docker scripts/pull-image.sh $(sed -n 's/^FROM \([^ ]*@sha256:[^ ]*\).*/\1/p' browser/image/Dockerfile | sort -u)
docker build --build-arg "DAY=$(date -u +%F)" --target browser -t "${1:-kelso-browser}" "$dir"
docker build --build-arg "DAY=$(date -u +%F)" --target worker -t "${2:-kelso-browserd}" "$dir"
