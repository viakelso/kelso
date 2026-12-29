#!/usr/bin/env bash
# fetch.sh BIN: install the pinned gitleaks into BIN/gitleaks (make tools; scripts/check-secrets.sh runs it). It is
# fetched from its release, like shellcheck, rather than built: its dependencies would be a large module of their own.
# The archive must match the SHA-256 pinned here for this platform (the release's gitleaks_<version>_checksums.txt).
set -euo pipefail

version=8.30.1
bin=${1:?usage: tools/gitleaks/fetch.sh BIN}

case "$(uname -s)/$(uname -m)" in
Linux/x86_64) plat=linux_x64 sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
Linux/aarch64 | Linux/arm64) plat=linux_arm64 sha=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;;
Darwin/x86_64) plat=darwin_x64 sha=dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709 ;;
Darwin/arm64) plat=darwin_arm64 sha=b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5 ;;
*) echo "fetch.sh: no pinned gitleaks for $(uname -s)/$(uname -m)" >&2; exit 1 ;;
esac

if [[ -x $bin/gitleaks ]] && [[ $("$bin/gitleaks" version) == "$version" ]]; then
	exit 0
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$tmp/gl.tar.gz" \
	"https://github.com/gitleaks/gitleaks/releases/download/v$version/gitleaks_${version}_$plat.tar.gz"
got=$(if command -v sha256sum >/dev/null; then sha256sum "$tmp/gl.tar.gz"; else shasum -a 256 "$tmp/gl.tar.gz"; fi | cut -d' ' -f1)
[[ $got == "$sha" ]] || { echo "fetch.sh: gitleaks $version $plat: sha256 $got, pinned $sha" >&2; exit 1; }
tar -xzf "$tmp/gl.tar.gz" -C "$tmp" gitleaks
mkdir -p "$bin"
install -m 0755 "$tmp/gitleaks" "$bin/gitleaks"
