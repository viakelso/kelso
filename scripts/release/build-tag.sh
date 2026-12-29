#!/usr/bin/env bash
# build-tag.sh TAG OUT: the release workflow's build (.github/workflows/release.yml).
# Builds this checkout, which must be exactly tag TAG with no changes, into OUT with scripts/release/build.sh. The
# checkout is changed while building (web/node_modules, the embedded admin), so run it only on a disposable checkout;
# locally, use make release-dry, which builds exported copies.
#
# The builder id and source URI come from the CI environment (GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_REF), or
# from KELSO_RELEASE_BUILDER and KELSO_RELEASE_SOURCE.
set -euo pipefail

die() { echo "build-tag.sh: $*" >&2; exit 1; }

tag=${1:?usage: scripts/release/build-tag.sh TAG OUT}
out=${2:?usage: scripts/release/build-tag.sh TAG OUT}
root=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)

[[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]] || die "tag $tag is not vX.Y.Z[-pre]"
commit=$(git -C "$root" rev-parse HEAD)
# A shallow actions/checkout of a tag (fetch-depth 1, release-build.yml) writes refs/tags/$tag as a lightweight ref
# to the commit, without the tag object. Fetch the tag itself from origin then, so the check below sees the object
# the maintainer signed, not a ref the checkout made.
if [[ $(git -C "$root" cat-file -t "refs/tags/$tag" 2>/dev/null) != tag ]] && git -C "$root" remote get-url origin >/dev/null 2>&1; then
	git -C "$root" fetch -q --no-tags --depth=1 origin "+refs/tags/$tag:refs/tags/$tag" ||
		die "can't fetch tag $tag from origin"
fi
tag_commit=$(git -C "$root" rev-parse -q --verify "refs/tags/$tag^{commit}") || die "no tag $tag in this checkout"
[[ $tag_commit == "$commit" ]] || die "HEAD is $commit, but tag $tag is $tag_commit"
# A release tag is an annotated, signed tag (sign-ssh.sh), and its object names itself: one of another release put
# under refs/tags/$tag (an old release's signed tag, to have its code built as $tag) is refused here too, not only by
# the maintainer's sign-ssh.sh.
[[ $(git -C "$root" cat-file -t "refs/tags/$tag") == tag ]] || die "refs/tags/$tag is not an annotated tag"
named=$(git -C "$root" cat-file tag "refs/tags/$tag" | sed -n '/^$/q; s/^tag //p')
[[ $named == "$tag" ]] || die "refs/tags/$tag holds the tag object of $named, not of $tag"
[[ -z $(git -C "$root" status --porcelain) ]] || die "the checkout has changes; build a clean checkout of $tag"

if [[ -n ${GITHUB_REPOSITORY:-} ]]; then
	server=${GITHUB_SERVER_URL:-https://github.com}
	: "${KELSO_RELEASE_SOURCE:=git+$server/$GITHUB_REPOSITORY}"
	: "${KELSO_RELEASE_BUILDER:=$server/$GITHUB_REPOSITORY/.github/workflows/release.yml@${GITHUB_REF:-refs/tags/$tag}}"
fi
export KELSO_RELEASE_SOURCE KELSO_RELEASE_BUILDER
KELSO_RELEASE_VERSION=$tag KELSO_RELEASE_COMMIT=$commit SOURCE_DATE_EPOCH=$(git -C "$root" log -1 --format=%ct "$commit") \
	"$root/scripts/release/build.sh" "$out"
