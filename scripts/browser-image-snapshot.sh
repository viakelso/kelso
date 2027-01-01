#!/usr/bin/env bash
# Move the browser image's dated package sources; the build verifies Debian's signed indexes afterwards.
set -euo pipefail
[[ $# -le 2 ]] || { echo 'usage: scripts/browser-image-snapshot.sh [DEBIAN_DATE [SECURITY_DATE]]' >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
now=$(date -u +%Y%m%dT%H%M%SZ)
normal=${1:-$now}
security=${2:-$normal}
for stamp in "$normal" "$security"; do
  [[ $stamp =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || { echo 'use a UTC timestamp: YYYYMMDDTHHMMSSZ' >&2; exit 2; }
  # GNU date (Linux) reads a date with -d, the BSD one (macOS) with -j -f.
  if date --version >/dev/null 2>&1; then
    parsed=$(date -u -d "${stamp:0:4}-${stamp:4:2}-${stamp:6:2} ${stamp:9:2}:${stamp:11:2}:${stamp:13:2}Z" +%Y%m%dT%H%M%SZ)
  else
    parsed=$(date -j -u -f %Y%m%dT%H%M%SZ "$stamp" +%Y%m%dT%H%M%SZ)
  fi
  [[ $parsed == "$stamp" ]] || { echo 'invalid snapshot timestamp' >&2; exit 2; }
  # A future date would keep resolving to newer imports rather than fixing the package inputs.
  if [[ $stamp > $now ]]; then echo 'snapshot dates must not be in the future' >&2; exit 2; fi
done
curl --fail --silent --show-error --location --output /dev/null "https://snapshot.debian.org/archive/debian/$normal/dists/trixie/Release"
curl --fail --silent --show-error --location --output /dev/null "https://snapshot.debian.org/archive/debian-security/$security/dists/trixie-security/Release"
file=$root/browser/image/Dockerfile
tmp=$(mktemp "${file}.XXXXXX")
trap 'rm -f "$tmp"' EXIT
sed -E "s/^(ARG DEBIAN_SNAPSHOT=).*/\\1$normal/; s/^(ARG DEBIAN_SECURITY_SNAPSHOT=).*/\\1$security/" "$file" > "$tmp"
cat "$tmp" > "$file" # in place, so that the file keeps its mode
printf 'Debian: %s\nSecurity: %s\nRebuild and run make browser-sign-in before publishing an image.\n' "$normal" "$security"
