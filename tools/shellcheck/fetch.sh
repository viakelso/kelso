#!/usr/bin/env bash
# fetch.sh BIN: install the pinned shellcheck into BIN/shellcheck (make tools; actionlint runs it on the workflows'
# run: blocks, and make release-tool on scripts/release). It is a Haskell binary, so it is fetched from its release
# rather than built like the Go tools; the archive must match the SHA-256 pinned here for this platform.
set -euo pipefail

version=v0.11.0
bin=${1:?usage: tools/shellcheck/fetch.sh BIN}

case "$(uname -s)/$(uname -m)" in
Linux/x86_64) plat=linux.x86_64 sha=b7af85e41cc99489dcc21d66c6d5f3685138f06d34651e6d34b42ec6d54fe6f6 ;;
Linux/aarch64 | Linux/arm64) plat=linux.aarch64 sha=68a8133197a50beb8803f8d42f9908d1af1c5540d4bb05fdfca8c1fa47decefc ;;
Darwin/x86_64) plat=darwin.x86_64 sha=c2c15e08df0e8fbc374c335b230a7ee958c313fa5714817a59aa59f1aa594f51 ;;
Darwin/arm64) plat=darwin.aarch64 sha=339b930feb1ea764467013cc1f72d09cd6b869ebf1013296ba9055ab2ffbd26f ;;
*) echo "fetch.sh: no pinned shellcheck for $(uname -s)/$(uname -m)" >&2; exit 1 ;;
esac

if [[ -x $bin/shellcheck ]] && [[ $("$bin/shellcheck" --version | awk '$1 == "version:" { print $2 }') == "${version#v}" ]]; then
	exit 0
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$tmp/sc.tar.gz" \
	"https://github.com/koalaman/shellcheck/releases/download/$version/shellcheck-$version.$plat.tar.gz"
got=$(if command -v sha256sum >/dev/null; then sha256sum "$tmp/sc.tar.gz"; else shasum -a 256 "$tmp/sc.tar.gz"; fi | cut -d' ' -f1)
[[ $got == "$sha" ]] || { echo "fetch.sh: shellcheck $version $plat: sha256 $got, pinned $sha" >&2; exit 1; }
tar -xzf "$tmp/sc.tar.gz" -C "$tmp"
mkdir -p "$bin"
install -m 0755 "$tmp/shellcheck-$version/shellcheck" "$bin/shellcheck"
