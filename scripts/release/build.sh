#!/usr/bin/env bash
# build.sh OUT: build kelso's release from this source tree into OUT, reproducibly
# (docs/design/17-engineering-standards.md, Release). Nothing is signed and nothing is published.
#
# The same source, version and pins give the same bytes, whatever the directory, user, umask, time zone or host:
#
#   - the toolchain pinned in scripts/release/build.env (Go with GOTOOLCHAIN=local, Node, pnpm), checked first;
#   - the web admin built from the frozen pnpm lockfile and embedded in the gateway;
#   - static binaries (CGO_ENABLED=0, -trimpath, -buildvcs=false, an empty build id, the version from
#     KELSO_RELEASE_VERSION) for every command under cli/cmd, gateway/cmd and broker/cmd, per platform;
#   - then scripts/release/buildtool packs them (deterministic archives, OCI images on the pinned base, SBOMs, the
#     provenance statement, kelso-release.txt and SHA256SUMS), every time taken from SOURCE_DATE_EPOCH.
#
# The tree is changed while building (web/node_modules, the gateway's embedded admin), so run it on a fresh checkout
# or an exported copy: make release-dry and make verify-release export the commit first (scripts/release/build-dry.sh,
# build-verify.sh); the release workflow runs it on its own checkout (build-tag.sh).
#
# Environment (required):
#   KELSO_RELEASE_VERSION   vX.Y.Z[-pre]
#   KELSO_RELEASE_COMMIT    the commit this tree is (40 hex)
#   SOURCE_DATE_EPOCH       that commit's time, in seconds
# Environment (optional):
#   KELSO_RELEASE_SOURCE     source URI (default git+https://github.com/viakelso/kelso)
#   KELSO_RELEASE_BUILDER    builder id URI (default urn:kelso:release-builder:local)
#   KELSO_RELEASE_PLATFORMS  os/arch list (default linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64);
#                            kelso-gateway is not built for windows (16 Artefacts)
#   KELSO_RELEASE_IMAGE_REPO the images' repository prefix (default ghcr.io/viakelso); nothing is pushed
#   KELSO_RELEASE_CACHE      the base image cache (default ${XDG_CACHE_HOME:-$HOME/.cache}/kelso-release); fetched
#                            once, by digest, then the build needs no registry
set -euo pipefail

die() { echo "build.sh: $*" >&2; exit 1; }

out=${1:?usage: scripts/release/build.sh OUT}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
# shellcheck source=build.env
. "$root/scripts/release/build.env"

version=${KELSO_RELEASE_VERSION:?KELSO_RELEASE_VERSION is required}
commit=${KELSO_RELEASE_COMMIT:?KELSO_RELEASE_COMMIT is required}
epoch=${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH is required}
source_uri=${KELSO_RELEASE_SOURCE:-git+https://github.com/viakelso/kelso}
builder=${KELSO_RELEASE_BUILDER:-urn:kelso:release-builder:local}
platforms=${KELSO_RELEASE_PLATFORMS:-linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64}
image_repo=${KELSO_RELEASE_IMAGE_REPO:-ghcr.io/viakelso}
cache=${KELSO_RELEASE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/kelso-release}

[[ $version =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]] || die "KELSO_RELEASE_VERSION $version is not vX.Y.Z[-pre]"
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die "KELSO_RELEASE_COMMIT is not a full commit id"
[[ $epoch =~ ^[0-9]+$ ]] || die "SOURCE_DATE_EPOCH is not a number of seconds"
[[ ! -e $out ]] || die "$out exists; give a new directory"
mkdir -p "$(dirname "$out")"
out=$(cd "$(dirname "$out")" && pwd -P)/$(basename "$out")

# The Go environment: the builder's go env file is ignored and everything that can change the output is pinned.
# shellcheck source=build-goenv.sh
. "$root/scripts/release/build-goenv.sh"
# Tools' own user configuration (pnpm's global rc, npm's user config) is not read either.
XDG_CONFIG_HOME=$(dirname "$out")/.$(basename "$out").config
export XDG_CONFIG_HOME
export npm_config_userconfig=$XDG_CONFIG_HOME/npmrc
export npm_config_globalconfig=$XDG_CONFIG_HOME/npmrc-global

# The pinned toolchain, exactly. Any go >= 1.21 selects the pinned Go (fetched and checked against the Go checksum
# database when it isn't installed); its bin directory goes first on PATH and switching is then turned off.
goroot=$(GOTOOLCHAIN=$KELSO_RELEASE_GO go env GOROOT) || die "can't select $KELSO_RELEASE_GO with the go on PATH"
export PATH=$goroot/bin:$PATH GOTOOLCHAIN=local
got=$(go env GOVERSION) || die "no go on PATH"
[[ $got == "$KELSO_RELEASE_GO" ]] || die "go is $got; the release is built with $KELSO_RELEASE_GO (scripts/release/build.env)"
work_go=$(awk '$1 == "toolchain" { print $2 }' "$root/go.work")
[[ $work_go == "$KELSO_RELEASE_GO" ]] || die "go.work pins $work_go but build.env $KELSO_RELEASE_GO; change both together"
got=$(node --version) || die "no node on PATH"
[[ $got == "$KELSO_RELEASE_NODE" ]] || die "node is $got; the release is built with $KELSO_RELEASE_NODE (scripts/release/build.env)"
got=$(pnpm --version) || die "no pnpm on PATH"
[[ $got == "$KELSO_RELEASE_PNPM" ]] || die "pnpm is $got; the release is built with $KELSO_RELEASE_PNPM (scripts/release/build.env)"
grep -q "\"packageManager\": \"pnpm@$KELSO_RELEASE_PNPM\"" "$root/web/package.json" ||
	die "web/package.json's packageManager is not pnpm@$KELSO_RELEASE_PNPM"

work=$(dirname "$out")/.$(basename "$out").work
rm -rf "$work" "$XDG_CONFIG_HOME"
mkdir -p "$work/bin" "$XDG_CONFIG_HOME"
: >"$npm_config_userconfig"
: >"$npm_config_globalconfig"
trap 'rm -rf "$work" "$XDG_CONFIG_HOME"' EXIT
export SOURCE_DATE_EPOCH=$epoch

# The web admin, from the frozen lockfile, into the gateway's embed directory (as make webadmin does).
echo "build.sh: web admin"
# pnpm runs from inside the package directory, never with -C (see web-install in the Makefile).
(cd "$root/web" && pnpm install --frozen-lockfile --prefer-offline) >/dev/null
(cd "$root/web/apps/admin" && pnpm build) >/dev/null
static=$root/gateway/internal/webadmin/static
find "$static" -mindepth 1 -maxdepth 1 ! -name README.md -exec rm -rf {} +
cp -R "$root/web/apps/admin/dist/." "$static/"
(cd "$root/web/apps/admin" && pnpm list --prod --depth Infinity --json) >"$work/npm-admin.json"

# The binaries: every main package under <module>/cmd, per platform.
ldflags="-s -w -buildid= -X main.version=$version -X main.commit=$commit -X viakelso.com/kelso/cli/internal/app.Version=$version"
for mod in cli gateway broker; do
	# -trimpath stays spelled out: the Makefile's GOFLAGS, which has it too, doesn't reach this build (build-goenv.sh), and
	# without it the binaries contain the build directory and are not reproducible.
	mapfile -t cmds < <(cd "$root/$mod" && go list -f '{{if eq .Name "main"}}{{.Dir}}{{end}}' ./cmd/...)
	for dir in "${cmds[@]}"; do
		[[ -n $dir ]] || continue
		name=$(basename "$dir")
		for plat in $platforms; do
			goos=${plat%/*} goarch=${plat#*/}
			[[ $goos/$name != windows/kelso-gateway ]] || continue
			ext=
			[[ $goos != windows ]] || ext=.exe
			mkdir -p "$work/bin/${goos}_$goarch"
			(cd "$root/$mod" && GOOS=$goos GOARCH=$goarch \
				go build -trimpath -buildvcs=false -ldflags "$ldflags" -o "$work/bin/${goos}_$goarch/$name$ext" "./${dir#"$root/$mod/"}")
		done
		echo "build.sh: $name"
	done
done

# The licences and notices of everything built in.
# shellcheck disable=SC2086 # the platforms are words
"$root/scripts/notices.sh" "$work/notices.txt" $platforms

# The packer, built from this tree with the same toolchain.
(cd "$root/scripts/release/buildtool" && GOWORK=off GOFLAGS=-mod=readonly CGO_ENABLED=0 go build -trimpath -o "$work/buildtool" .)
"$work/buildtool" fetch-base -cache "$cache" "$KELSO_RELEASE_BASE"
"$work/buildtool" pack -bin "$work/bin" -out "$out" -version "$version" -commit "$commit" -source "$source_uri" \
	-epoch "$epoch" -builder "$builder" -base "$KELSO_RELEASE_BASE" -cache "$cache" -image-repo "$image_repo" \
	-images kelso-gateway,kelso-broker -npm "kelso-gateway=$work/npm-admin.json" \
	-legal "LICENSE=$root/LICENSE" -legal "NOTICE=$root/NOTICE" -legal "THIRD_PARTY_NOTICES.txt=$work/notices.txt" \
	-file "compose.yaml=compose/compose.yaml:$root/deploy/compose/compose.yaml" \
	-file "10-kelso-roles.sh=compose/initdb/10-kelso-roles.sh:$root/deploy/compose/initdb/10-kelso-roles.sh" \
	-toolchain "go=$KELSO_RELEASE_GO,gofips140=$GOFIPS140,node=$KELSO_RELEASE_NODE,pnpm=$KELSO_RELEASE_PNPM"
echo "build.sh: $version in $out (unsigned)"
