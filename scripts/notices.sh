#!/usr/bin/env bash
# notices.sh OUT OS/ARCH...: write the third-party notices of the binaries built for these platforms to OUT.
#
# OUT holds THIRD_PARTY_NOTICES.md (the code copied into this repository), then the licence and notice files of
# everything built into the binaries under cli/cmd, gateway/cmd and broker/cmd: the Go standard library, every linked
# Go module, and the web admin's npm packages. It fails when a dependency has no licence file. scripts/dist.sh and
# scripts/release/build.sh run it; it needs the web packages installed (make web-install).
set -euo pipefail

out=${1:?usage: scripts/notices.sh OUT OS/ARCH...}
shift
[[ $# -gt 0 ]] || { echo "usage: scripts/notices.sh OUT OS/ARCH..." >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd -P)
out=$(cd "$(dirname "$out")" && pwd -P)/$(basename "$out")
work=$(mktemp -d "${TMPDIR:-/tmp}/kelso-notices.XXXXXX")
trap 'rm -rf "$work"' EXIT

# Modules in the workspace are kelso's own (Main).
format='{{with .Module}}{{if not .Main}}{{.Path}}{{"\t"}}{{.Version}}{{"\t"}}{{.Dir}}{{"\t"}}{{$.Dir}}{{end}}{{end}}'
for plat in "$@"; do
	(cd "$root" && CGO_ENABLED=0 GOOS=${plat%/*} GOARCH=${plat#*/} go list -deps -f "$format" ./cli/cmd/... ./gateway/cmd/... ./broker/cmd/...)
done | sort -u >"$work/go"

(cd "$root/web/apps/admin" && pnpm list --prod --depth Infinity --json) >"$work/npm.json"
# Build tools whose own code ends up in the bundle: Tailwind's base stylesheet and Rolldown's module runtime.
tailwind=$root/web/apps/admin/node_modules/tailwindcss
rolldown=("$root"/web/node_modules/.pnpm/rolldown@*/node_modules/rolldown)
[[ ${#rolldown[@]} == 1 ]] || { echo "notices.sh: ${#rolldown[@]} versions of rolldown are installed; run pnpm install in web" >&2; exit 1; }

cd "$root/scripts/release/buildtool"
GOWORK=off GOFLAGS=-mod=readonly CGO_ENABLED=0 go run -trimpath . notices -go-packages "$work/go" \
	-goroot "$(go env GOROOT)" -npm "$work/npm.json" -npm-dir "$tailwind" -npm-dir "${rolldown[0]}" \
	-copied "$root/THIRD_PARTY_NOTICES.md" -out "$out"
