#!/usr/bin/env bash
# sign-ssh.sh DIR KEY: the maintainer's signature over a release (ADR-0029 §1; scripts/release/signing.md), run on a
# maintainer's machine, never on the CI system, from a clean checkout of the main branch as fetched (git checkout
# --detach origin/main), not of the release's tag: this script, the tag signers and the verifier it builds are then
# the reviewed ones, whatever the tagged commit holds. DIR is the release workflow's release-signed artifact; KEY is
# the maintainer's private key file (on a hardware token: the sk-ssh-ed25519 handle file ssh-keygen -K wrote), which
# never leaves the machine. Signing vouches for what CI built, so it checks, in order:
#
#   1. the tag: it names the manifest's commit, it carries an SSH signature (git verify-tag) by a key of
#      scripts/release/tag_signers (namespace git; the maintainers' git config and keyrings are not consulted), and
#      the commit is on the main branch (refs/remotes/origin/main, fetched first), so a tag pushed on an unreviewed
#      commit is never signed;
#   2. the release workflow's Sigstore bundle over the manifest, with a kelso-verify built from this checkout (not the
#      release's own build): the workflow at the manifest's tag and commit, the transparency log and the RFC 3161
#      timestamp;
#   3. that CI built what the tag's source builds: scripts/release/build-verify.sh (make verify-release) rebuilds the
#      tagged commit here, with the pinned toolchain (scripts/release/build.env, on PATH), and every digest must equal
#      the release's. This is what makes the SSH signature survive a compromised CI build, not only a stolen CI
#      identity;
#   4. then signs the manifest (ssh-keygen -Y sign -n kelso-release, writing DIR/kelso-release.txt.sig), and checks the
#      whole release as kelso verify does (both signatures, the key's window at the bundle's time, the provenance, the
#      SBOMs, every digest), removing the signature again when anything fails.
#
# For a rehearsal only, each warned about: KELSO_TRUSTED_ROOT and KELSO_ALLOWED_SIGNERS name a trusted root and
# allowed_signers file instead of the built-in ones; KELSO_TAG_SIGNERS a tag signers file instead of the checkout's;
# KELSO_RELEASE_MAIN a full ref (refs/…) instead of refs/remotes/origin/main.
set -euo pipefail

die() { echo "sign-ssh: $*" >&2; exit 1; }
warn() { echo "sign-ssh: WARNING: $*" >&2; }
[[ $# == 2 && -f $1/kelso-release.txt && -f $2 ]] || die "usage: sign-ssh.sh RELEASE_DIR KEY_FILE"
dir=$1 key=$2
root=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
sig=$dir/kelso-release.txt.sig
[[ ! -e $sig ]] || die "$sig exists; this release is signed already"
[[ -f $dir/kelso-release.txt.sigstore.json ]] || die "$dir has no Sigstore bundle: sign only the release workflow's release-signed artifact"
version=$(awk '$1 == "version" { print $2; exit }' "$dir/kelso-release.txt")
commit=$(awk '$1 == "source" { print $3; exit }' "$dir/kelso-release.txt")
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "the manifest names no valid version"
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die "the manifest names no source commit"

# The main branch, by its full ref name: a short name such as origin/main would resolve refs/tags/origin/main first,
# a tag anyone who can push tags can make.
main=refs/remotes/origin/main
if [[ -n ${KELSO_RELEASE_MAIN:-} ]]; then
	[[ $KELSO_RELEASE_MAIN == refs/* ]] || die "KELSO_RELEASE_MAIN is a full ref name (refs/…), not $KELSO_RELEASE_MAIN"
	main=$KELSO_RELEASE_MAIN
	warn "KELSO_RELEASE_MAIN=$main: the release is checked against $main, not refs/remotes/origin/main (a rehearsal only)"
fi
main_commit=$(git -C "$root" show-ref --verify --hash "$main") || die "no $main in this clone; fetch it (git fetch origin main)"
main_commit=$(git -C "$root" rev-parse --verify "$main_commit^{commit}")
[[ -z $(git -C "$root" status --porcelain) ]] || die "the checkout has uncommitted changes; check out $main (git checkout --detach $main)"
[[ $(git -C "$root" rev-parse HEAD) == "$main_commit" ]] ||
	die "this checkout is not $main ($main_commit): run the reviewed script from a checkout of it (git checkout --detach $main)"

# 1. The tag: it names the commit, carries an SSH signature by a listed tag signer, and the commit is on main.
tag_commit=$(git -C "$root" show-ref --verify --hash "refs/tags/$version" >/dev/null &&
	git -C "$root" rev-parse --verify "refs/tags/$version^{commit}") ||
	die "no tag $version in this clone; fetch it (git fetch origin tag $version)"
[[ $tag_commit == "$commit" ]] || die "tag $version is commit $tag_commit, but the release says it was built from $commit"
[[ $(git -C "$root" cat-file -t "refs/tags/$version") == tag ]] || die "tag $version is not an annotated, signed tag"
# The signed tag object names itself and its commit: a signed tag of another release (an old one, on an old main
# commit) put under refs/tags/$version would otherwise pass, and CI would build and sign old code as $version.
header=$(git -C "$root" cat-file tag "refs/tags/$version" | sed '/^$/q')
[[ $(printf '%s\n' "$header" | sed -n 1,3p) == "object $commit"$'\n'"type commit"$'\n'"tag $version" ]] ||
	die "the tag object under refs/tags/$version is not tag $version of commit $commit (its header: $(printf '%s' "$header" | sed -n 1,3p | tr '\n' ' '))"
# git verifies the last signature block of the tag (its last line starting a signature): that must be SSH. The PGP and
# X.509 programs are also turned off for the check, so no keyring of this machine can vouch for the tag.
last=$(git -C "$root" cat-file tag "refs/tags/$version" |
	grep -E -- '^-----BEGIN (PGP SIGNATURE|PGP MESSAGE|SSH SIGNATURE|SIGNED MESSAGE)-----' | tail -n 1) || true
[[ $last == '-----BEGIN SSH SIGNATURE-----'* ]] ||
	die "tag $version carries no SSH signature (a release tag is signed with an SSH key listed in scripts/release/tag_signers)"
signers=$root/scripts/release/tag_signers
if [[ -n ${KELSO_TAG_SIGNERS:-} ]]; then
	signers=$KELSO_TAG_SIGNERS
	warn "KELSO_TAG_SIGNERS=$signers: tag signatures are checked against it, not scripts/release/tag_signers (a rehearsal only)"
fi
grep -qv -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$signers" ||
	die "$signers lists no tag signer yet (a signed commit adds the maintainers' tag signing keys)"
git -C "$root" -c gpg.ssh.allowedSignersFile="$signers" -c gpg.openpgp.program=false -c gpg.x509.program=false \
	verify-tag "refs/tags/$version" ||
	die "tag $version is not signed by a key of $signers"
git -C "$root" merge-base --is-ancestor "$commit" "$main_commit" ||
	die "commit $commit is not on $main: a release is tagged on a reviewed commit of the main branch"
echo "sign-ssh: tag $version is signed by a listed tag signer and names $commit, which is on $main"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kelso-sign-ssh.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
(cd "$root/cli" && CGO_ENABLED=0 go build -trimpath -o "$tmp/kelso-verify" ./cmd/kelso-verify)
opts=()
[[ -z ${KELSO_TRUSTED_ROOT:-} ]] || opts+=(--trusted-root "$KELSO_TRUSTED_ROOT")

# 2. The release workflow's Sigstore bundle.
at=$("$tmp/kelso-verify" bundle ${opts[@]+"${opts[@]}"} "$dir/kelso-release.txt" "$dir/kelso-release.txt.sigstore.json") ||
	die "the release workflow's Sigstore bundle does not verify; not signing"
echo "sign-ssh: the release workflow signed $version at $at"

# 3. A rebuild of the tag here, every digest equal to what CI built.
"$root/scripts/release/build-verify.sh" "$version" "$dir" ||
	die "the release is not what tag $version builds on this machine; not signing"

# 4. The signature, then the whole release checked as kelso verify does.
ssh-keygen -Y sign -n kelso-release -f "$key" "$dir/kelso-release.txt"
[[ -z ${KELSO_ALLOWED_SIGNERS:-} ]] || opts+=(--allowed-signers "$KELSO_ALLOWED_SIGNERS")
if ! "$tmp/kelso-verify" release ${opts[@]+"${opts[@]}"} "$dir"; then
	rm -f "$sig"
	die "the signed release does not verify (is the key in allowed_signers, valid at $at?); the signature was removed"
fi
echo "sign-ssh: $sig written; the release carries both signatures"
