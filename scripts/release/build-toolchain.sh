#!/usr/bin/env bash
# build-toolchain.sh DIR: install the release toolchain pinned in scripts/release/build.env (Go, Node, pnpm) into
# DIR, from the official archives, refusing any whose SHA-256 differs from the pin, and print the directories to put
# first on PATH (one per line; the workflows append them to $GITHUB_PATH). Linux amd64 and arm64 only. The release
# and rebuild workflows use it instead of setup actions, so the bytes of the toolchain that builds a release are
# pinned, not only its version (build.sh checks the versions again).
set -euo pipefail

die() { echo "build-toolchain.sh: $*" >&2; exit 1; }

dir=${1:?usage: scripts/release/build-toolchain.sh DIR}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
# shellcheck source=build.env
. "$root/scripts/release/build.env"

[[ $(uname -s) == Linux ]] || die "Linux only"
case $(uname -m) in
x86_64 | amd64) goarch=amd64 nodearch=x64 go_sha=$KELSO_RELEASE_GO_SHA256_LINUX_AMD64 node_sha=$KELSO_RELEASE_NODE_SHA256_LINUX_AMD64 ;;
aarch64 | arm64) goarch=arm64 nodearch=arm64 go_sha=$KELSO_RELEASE_GO_SHA256_LINUX_ARM64 node_sha=$KELSO_RELEASE_NODE_SHA256_LINUX_ARM64 ;;
*) die "unsupported machine $(uname -m)" ;;
esac

mkdir -p "$dir/dl"
dir=$(cd "$dir" && pwd -P)

# fetch URL FILE SHA256: download URL to FILE and check its SHA-256; the file is removed when it doesn't match.
fetch() {
	curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"
	local got
	got=$(sha256sum "$2" | cut -d' ' -f1)
	if [[ $got != "$3" ]]; then
		rm -f "$2"
		die "$1: sha256 $got, pinned $3"
	fi
}

fetch "https://go.dev/dl/$KELSO_RELEASE_GO.linux-$goarch.tar.gz" "$dir/dl/go.tar.gz" "$go_sha"
fetch "https://nodejs.org/dist/$KELSO_RELEASE_NODE/node-$KELSO_RELEASE_NODE-linux-$nodearch.tar.xz" "$dir/dl/node.tar.xz" "$node_sha"
fetch "https://registry.npmjs.org/pnpm/-/pnpm-$KELSO_RELEASE_PNPM.tgz" "$dir/dl/pnpm.tgz" "$KELSO_RELEASE_PNPM_SHA256"

rm -rf "${dir:?}/go" "${dir:?}/node" "${dir:?}/pnpm" "${dir:?}/bin"
tar -xzf "$dir/dl/go.tar.gz" -C "$dir"
mkdir -p "$dir/node" "$dir/pnpm" "$dir/bin"
tar -xJf "$dir/dl/node.tar.xz" -C "$dir/node" --strip-components=1
tar -xzf "$dir/dl/pnpm.tgz" -C "$dir/pnpm" --strip-components=1
printf '#!/bin/sh\nexec "%s" "%s" "$@"\n' "$dir/node/bin/node" "$dir/pnpm/bin/pnpm.cjs" >"$dir/bin/pnpm"
chmod 0755 "$dir/bin/pnpm"
rm -rf "$dir/dl"

# The versions are what build.sh will check.
[[ $("$dir/go/bin/go" env GOVERSION) == "$KELSO_RELEASE_GO" ]] || die "the Go archive is not $KELSO_RELEASE_GO"
[[ $("$dir/node/bin/node" --version) == "$KELSO_RELEASE_NODE" ]] || die "the Node archive is not $KELSO_RELEASE_NODE"
[[ $(PATH=$dir/node/bin:$PATH "$dir/bin/pnpm" --version) == "$KELSO_RELEASE_PNPM" ]] || die "the pnpm archive is not $KELSO_RELEASE_PNPM"
printf '%s\n' "$dir/bin" "$dir/node/bin" "$dir/go/bin"
