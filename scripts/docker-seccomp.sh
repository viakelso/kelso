#!/usr/bin/env bash
# The browser's seccomp profile is Docker's default one, unchanged, and the few rules of chromium.json next to it.
#
#   scripts/docker-seccomp.sh              fails when our copy isn't the pinned version (no network)
#   scripts/docker-seccomp.sh fetch        compares our copy with the pinned version upstream
#   scripts/docker-seccomp.sh fetch TAG    shows what another version changes, and writes it over our copy; then pin it here
#                                          and read whether chromium.json still opens only what Chromium needs
set -euo pipefail
cd "$(dirname "$0")/.."

# The default profile of Docker 29.9.3 (its go.mod names the version).
version=v0.2.4
sha256=785b2429264afba4d594320337cb17f144f3c7d51585f9805eef72e28f4f9334
copy=browser/internal/containers/seccomp/docker-default.json

pinned() { echo "$sha256  $1" | sha256sum -c --quiet -; }

if [ "${1:-}" != fetch ]; then
	pinned "$copy" || { echo "$copy isn't Docker's default profile seccomp/$version" >&2; exit 1; }
	exit
fi
got=$(mktemp)
trap 'rm -f "$got"' EXIT
want=${2:-$version}
curl -fsSL --proto =https -o "$got" "https://raw.githubusercontent.com/moby/profiles/seccomp/$want/seccomp/default.json"
if [ "$want" = "$version" ]; then
	pinned "$got" || { echo "upstream's seccomp/$version isn't what is pinned here" >&2; exit 1; }
	diff -u "$copy" "$got"
	exit
fi
diff -u "$copy" "$got" || true
cp "$got" "$copy"
echo "now pin version=$want sha256=$(sha256sum "$got" | cut -d' ' -f1) in $0"
