#!/usr/bin/env bash
# dist.sh OUT VERSION: build a local, unsigned kelso release from this checkout into OUT (make dist).
#
# OUT gets what deploy/install.sh reads from a release URL, so `install.sh --release-url file://OUT
# --insecure-skip-verify` installs this build (make local-release builds only what this machine needs):
#
#   kelso-release.txt              the manifest (deploy/README.md, Release manifest), version VERSION
#   <os>_<arch>/kelso-gateway      static binaries (CGO_ENABLED=0, -trimpath), the gateway embedding the web admin
#   <os>_<arch>/kelso-broker
#   <os>_<arch>/kelso
#   compose/compose.yaml, compose/initdb/10-kelso-roles.sh
#   licenses/LICENSE, licenses/NOTICE, licenses/THIRD_PARTY_NOTICES.txt
#   SHA256SUMS                     every file above
#
# Nothing is signed and nothing is published: there is no Sigstore bundle, so the installer needs
# --insecure-skip-verify. Release builds come from the release workflow, which doesn't exist yet.
#
# Environment:
#   KELSO_DIST_PLATFORMS  space-separated os/arch list (default: linux/amd64 linux/arm64 darwin/amd64 darwin/arm64)
#   KELSO_DIST_REGISTRY   optional: also build the linux images of this machine's architecture with deploy/Dockerfile,
#                         push them to this registry (e.g. localhost:5000, your own) and pin them by digest in the
#                         manifest, so `--mode compose` works on other machines too.
#   KELSO_DIST_IMAGES     local: build those images in this machine's Docker and name them in the manifest by their id,
#                         without a registry. The id is the SHA-256 of the image's content, so it pins as a digest does;
#                         only this Docker has the images, and the installer takes an id only with
#                         --insecure-skip-verify.
#                         With neither the manifest has no image lines and only `--mode binary` installs.
set -euo pipefail

out=${1:?usage: scripts/dist.sh OUT VERSION}
version=${2:?usage: scripts/dist.sh OUT VERSION}
platforms=${KELSO_DIST_PLATFORMS:-linux/amd64 linux/arm64 darwin/amd64 darwin/arm64}
registry=${KELSO_DIST_REGISTRY:-}
images=${KELSO_DIST_IMAGES:-}
case $images in '' | local) ;; *) echo "dist.sh: KELSO_DIST_IMAGES is local or empty" >&2; exit 2 ;; esac
[[ -z $images || -z $registry ]] || { echo "dist.sh: KELSO_DIST_IMAGES and KELSO_DIST_REGISTRY exclude each other" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
# The commit kelso-broker version prints (unknown outside a git checkout).
commit=$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)

[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "dist.sh: VERSION is like v0.1.0 or v0.1.0-dev.1" >&2; exit 2; }
[[ -f $root/gateway/internal/webadmin/static/index.html ]] || { echo "dist.sh: the web admin isn't built; run make webadmin (make dist does)" >&2; exit 1; }

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

# OUT is replaced, so it must be a release directory: never /, $HOME, this checkout or a directory above it, and an
# existing non-empty OUT only when it holds an earlier release (kelso-release.txt).
mkdir -p "$(dirname "$out")"
abs=$(cd "$(dirname "$out")" && pwd -P)/$(basename "$out")
case $(basename "$out") in . | .. | /) echo "dist.sh: OUT must name a directory of its own, not $out" >&2; exit 2 ;; esac
for guard in / "${HOME:-/}" "$(cd "$root" && pwd -P)"; do
	guard=${guard%/}
	case "$guard/" in "${abs%/}/"*) echo "dist.sh: refusing to replace $abs (it is or holds $guard/)" >&2; exit 2 ;; esac
done
if [[ -d $abs ]] && [[ -n $(ls -A "$abs") ]] && [[ ! -f $abs/kelso-release.txt ]]; then
	echo "dist.sh: $abs is not empty and holds no earlier release (kelso-release.txt); refusing to replace it" >&2
	exit 2
fi
rm -rf "$abs"
mkdir -p "$abs"
out=$abs
manifest=$out/kelso-release.txt
printf 'kelso-release 1\nversion %s\n' "$version" >"$manifest"

for plat in $platforms; do
	os=${plat%/*} arch=${plat#*/}
	dir=$out/${os}_$arch
	mkdir -p "$dir"
	for b in gateway/cmd/kelso-gateway broker/cmd/kelso-broker cli/cmd/kelso; do
		name=${b##*/}
		x="-X main.version=$version -X main.commit=$commit"
		if [[ $name == kelso ]]; then x="-X viakelso.com/kelso/cli/internal/app.Version=$version"; fi
		(cd "$root/${b%%/*}" && CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
			-ldflags "-s -w $x" -o "$dir/$name" "./${b#*/}")
		printf 'file %s %s %s %s %s\n' "$name" "$os" "$arch" "$(sha256 "$dir/$name")" "${os}_$arch/$name" >>"$manifest"
	done
	echo "built $version for $os/$arch"
done

mkdir -p "$out/compose/initdb"
cp "$root/deploy/compose/compose.yaml" "$out/compose/compose.yaml"
cp "$root/deploy/compose/initdb/10-kelso-roles.sh" "$out/compose/initdb/10-kelso-roles.sh"
printf 'file compose.yaml any any %s compose/compose.yaml\n' "$(sha256 "$out/compose/compose.yaml")" >>"$manifest"
printf 'file 10-kelso-roles.sh any any %s compose/initdb/10-kelso-roles.sh\n' "$(sha256 "$out/compose/initdb/10-kelso-roles.sh")" >>"$manifest"

mkdir -p "$out/licenses"
cp "$root/LICENSE" "$root/NOTICE" "$out/licenses/"
# shellcheck disable=SC2086 # the platforms are words
"$root/scripts/notices.sh" "$out/licenses/THIRD_PARTY_NOTICES.txt" $platforms
# Readable by the images' nonroot user, whatever the umask.
chmod 0755 "$out/licenses"
chmod 0644 "$out/licenses/"*
for f in LICENSE NOTICE THIRD_PARTY_NOTICES.txt; do
	printf 'file %s any any %s licenses/%s\n' "$f" "$(sha256 "$out/licenses/$f")" "$f" >>"$manifest"
done

mode=binary
if [[ -n $registry$images ]]; then
	mode=compose
	arch=$(go env GOARCH)
	[[ -d $out/linux_$arch ]] || { echo "dist.sh: the images need linux/$arch in KELSO_DIST_PLATFORMS" >&2; exit 1; }
	for name in kelso-gateway kelso-broker; do
		tag=${registry:+$registry/}$name:$version
		docker build -q -f "$root/deploy/Dockerfile" --build-arg BINARY="linux_$arch/$name" -t "$tag" "$out" >/dev/null
		if [[ -n $images ]]; then
			id=$(docker image inspect -f '{{.Id}}' "$tag")
			[[ $id =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "dist.sh: docker gave no id for $tag" >&2; exit 1; }
			printf 'image %s %s\n' "$name" "$id" >>"$manifest"
			echo "built the image $tag ($id)"
			continue
		fi
		digest=$(docker push "$tag" | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | tail -n1)
		[[ -n $digest ]] || { echo "dist.sh: docker push $tag printed no digest" >&2; exit 1; }
		printf 'image %s %s@%s\n' "$name" "$registry/$name" "$digest" >>"$manifest"
		echo "pushed $registry/$name@$digest"
	done
fi

(cd "$out" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | sort | while read -r f; do printf '%s  %s\n' "$(sha256 "$f")" "$f"; done) >"$out/SHA256SUMS"
echo "wrote $out (unsigned; install with: deploy/install.sh --release-url file://$out --insecure-skip-verify --mode $mode)"
