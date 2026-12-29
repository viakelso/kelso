#!/usr/bin/env bash
# build-dry.sh: make release-dry. Builds the release of HEAD twice, from two exported
# copies of the commit in different directories, as a different user name and home, umask, time zone and locale
# (build-lib.sh, rl_build), the second in an empty Go build cache so that it compiles everything again, and compares
# every field of every manifest line. When they are identical it keeps the first build, with its manifest, SBOMs and
# provenance, in dist/releases/<version> (or KELSO_RELEASE_OUT), and then scripts/release/sign-dry.sh <dir> signs it
# with the stand-ins and verifies it. Nothing is published. KELSO_RELEASE_SHARED_GOCACHE=1 shares the
# Go build cache instead (quicker, weaker; for development).
#
# The version is KELSO_RELEASE_VERSION when given, else the v* tag on HEAD, else v0.0.0-dev.<commit time>.g<commit>.
# Only committed content is built: uncommitted changes are left out (and warned about).
set -euo pipefail
# shellcheck source=build-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/build-lib.sh"
rl_init

commit=$(git -C "$rl_root" rev-parse HEAD)
epoch=$(git -C "$rl_root" log -1 --format=%ct "$commit")
version=${KELSO_RELEASE_VERSION:-}
if [[ -z $version ]]; then
	mapfile -t tags < <(git -C "$rl_root" tag --points-at "$commit" --list 'v*')
	case ${#tags[@]} in
	0) version=v0.0.0-dev.$(TZ=UTC git -C "$rl_root" log -1 --format=%cd --date=format-local:%Y%m%d%H%M%S "$commit").g${commit:0:12} ;;
	1) version=${tags[0]} ;;
	*) rl_die "HEAD has several v* tags (${tags[*]}); set KELSO_RELEASE_VERSION" ;;
	esac
fi
final=${KELSO_RELEASE_OUT:-$rl_root/dist/releases/$version}
[[ ! -e $final ]] || rl_die "$final exists; remove it to build $version again"
[[ -z $(git -C "$rl_root" status --porcelain) ]] ||
	echo "release-dry: WARNING: the checkout has uncommitted changes; only commit ${commit:0:12} is built" >&2

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kelso-release-dry.XXXXXX")
trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT

export KELSO_RELEASE_VERSION=$version KELSO_RELEASE_COMMIT=$commit SOURCE_DATE_EPOCH=$epoch
echo "release-dry: building $version (${commit:0:12}) twice"
rl_export "$commit" "$tmp/a/src"
rl_buildtool "$tmp/a/src" "$tmp/buildtool"
rl_build "$tmp/a/src" "$tmp/a/out" a
rl_export "$commit" "$tmp/b/somewhere/else/kelso"
# The second build compiles everything again in an empty Go build cache (KELSO_RELEASE_SHARED_GOCACHE=1: shared).
rl_build "$tmp/b/somewhere/else/kelso" "$tmp/b/out" b "$(rl_fresh_gocache "$tmp/b/gocache")"

if ! "$tmp/buildtool" compare "$tmp/a/out" "$tmp/b/out"; then
	rl_die "the two builds of $version differ; nothing is kept"
fi
mkdir -p "$(dirname "$final")"
mv "$tmp/a/out" "$final"
echo "release-dry: $version kept in $final"
# Signed by the stand-ins and verified as a user would; a failure there fails the dry run.
"$rl_root/scripts/release/sign-dry.sh" "$final"
