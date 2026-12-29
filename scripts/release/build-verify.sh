#!/usr/bin/env bash
# build-verify.sh VERSION [RELEASE_DIR]: make verify-release (17 Release). Rebuilds
# release VERSION from source and compares every digest with the release in RELEASE_DIR (default
# dist/releases/VERSION): it reports every digest equal, or each one that differs, and fails then.
#
# The source is the tag VERSION, which must be the commit the release's manifest names. Without the tag only a dev
# build (a -dev. version) is rebuilt from the manifest's commit, with a warning; a release version then needs
# KELSO_RELEASE_VERIFY_UNTAGGED=1, and the check that it is the tag is skipped. The release's own manifest gives only
# what a rebuild must repeat to be comparable: the source URI, the builder id, the platforms and the image repository.
# The rebuild compiles in an empty Go build cache (KELSO_RELEASE_SHARED_GOCACHE=1: the user's) and also checks the
# given tree against its manifest, so a changed byte in any artefact is reported even when
# the manifest wasn't changed with it. This checks reproducibility; `kelso verify` checks signatures.
set -euo pipefail
# shellcheck source=build-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/build-lib.sh"
rl_init

version=${1:?usage: scripts/release/build-verify.sh VERSION [RELEASE_DIR]}
release=${2:-$rl_root/dist/releases/$version}
manifest=$release/kelso-release.txt
[[ -f $manifest ]] || rl_die "no release manifest at $manifest"
[[ $(head -n1 "$manifest") == "kelso-release 1" ]] || rl_die "$manifest is not a kelso release manifest (format 1)"
field() { awk -v k="$1" '$1 == k { print $2; exit }' "$manifest"; }
[[ $(field version) == "$version" ]] || rl_die "the release in $release is $(field version), not $version"
src_commit=$(awk '$1 == "source" { print $3; exit }' "$manifest")
[[ $src_commit =~ ^[0-9a-f]{40}$ ]] || rl_die "the manifest names no source commit"

if tag_commit=$(git -C "$rl_root" rev-parse -q --verify "refs/tags/$version^{commit}"); then
	[[ $tag_commit == "$src_commit" ]] ||
		rl_die "tag $version is commit $tag_commit, but the release says it was built from $src_commit"
	echo "verify-release: rebuilding tag $version ($tag_commit)"
else
	# Without the tag, a rebuild of the commit the manifest names proves only that the release is consistent with
	# itself, not that it is the tag. That is enough for a dev build, never for a release version.
	if [[ $version != *-dev.* && ${KELSO_RELEASE_VERIFY_UNTAGGED:-} != 1 ]]; then
		rl_die "no tag $version in this clone; fetch tags (git fetch --tags) to check that the release is the tag, or set KELSO_RELEASE_VERIFY_UNTAGGED=1 to rebuild the commit the manifest names without that check"
	fi
	git -C "$rl_root" cat-file -e "$src_commit^{commit}" 2>/dev/null ||
		rl_die "no tag $version and no commit $src_commit in this clone; fetch them first"
	echo "verify-release: WARNING: no tag $version in this clone; rebuilding the commit the manifest names ($src_commit)," \
		"which checks reproducibility but NOT that the release is the tag" >&2
fi

platforms=$(awk '$1 == "file" && $3 != "any" { print $3 "/" $4 }' "$manifest" | sort -u | tr '\n' ' ')
repo=$(awk '$1 == "image" { split($3, r, "@"); sub("/[^/]*$", "", r[1]); print r[1]; exit }' "$manifest")

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kelso-verify-release.XXXXXX")
trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT
rl_export "$src_commit" "$tmp/src"
rl_buildtool "$tmp/src" "$tmp/buildtool"
KELSO_RELEASE_VERSION=$version KELSO_RELEASE_COMMIT=$src_commit \
	SOURCE_DATE_EPOCH=$(git -C "$rl_root" log -1 --format=%ct "$src_commit") \
	KELSO_RELEASE_SOURCE=$(awk '$1 == "source" { print $2; exit }' "$manifest") \
	KELSO_RELEASE_BUILDER=$(field builder) KELSO_RELEASE_PLATFORMS=$platforms \
	KELSO_RELEASE_IMAGE_REPO=${repo:-ghcr.io/viakelso} \
	rl_build "$tmp/src" "$tmp/out" a "$(rl_fresh_gocache "$tmp/gocache")"

if "$tmp/buildtool" compare "$release" "$tmp/out"; then
	echo "verify-release: $version in $release is reproducible: every digest equal"
else
	rl_die "$version in $release does NOT match its rebuild"
fi
