#!/usr/bin/env bash
# sign-dry.sh DIR: sign a dry-run release and verify it as a user would (ADR-0029).
# make release-dry runs it on the release it kept. Nothing is published and no Sigstore service is contacted:
#
#   1. the local Sigstore stand-in (conformance/cmd/kelso-release-standin) takes the release workflow's place: a
#      Sigstore bundle over the manifest from release.yml's identity, with a transparency-log entry and an RFC 3161
#      timestamp, and the build provenance attestation from release-build.yml's identity; its keys exist only in that
#      process;
#   2. a throwaway Ed25519 key, made here and deleted on exit, takes the maintainer's: ssh-keygen -Y sign, namespace
#      kelso-release, as scripts/release/sign-ssh.sh does with a real key;
#   3. the release's own kelso-verify for this machine checks everything kelso verify does (both signatures, the
#      provenance, the SBOMs, every digest);
#   4. a copy of deploy/install.sh pinned to the dry run's trust (the release's kelso-verify digests, the stand-in's
#      trusted root, the throwaway key) verifies it with --verify-only: ssh-keygen's window test, the pinned
#      kelso-verify fetched from the release base, both signatures, every file for this platform.
#
# The dry run's trust goes next to the release, in DIR.dry-run/ (trusted_root.json, allowed_signers, install.sh); it
# is not part of the release. Any failure fails the script.
set -euo pipefail

die() { echo "sign-dry: $*" >&2; exit 1; }
[[ $# == 1 && -f $1/kelso-release.txt ]] || die "usage: sign-dry.sh RELEASE_DIR (a release with its kelso-release.txt)"
root=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
dir=$(cd "$1" && pwd)
trust=$dir.dry-run
[[ ! -e $trust ]] || die "$trust exists; remove it to sign $dir again"
for f in kelso-release.txt.sigstore.json kelso-release.txt.sig kelso-release.provenance.sigstore.json; do
	[[ ! -e $dir/$f ]] || die "$dir is signed already ($f)"
done
command -v ssh-keygen >/dev/null || die "ssh-keygen (OpenSSH) is needed"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/kelso-sign-dry.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir "$trust"

echo "sign-dry: building the Sigstore stand-in"
(cd "$root/conformance" && go build -trimpath -o "$tmp/standin" ./cmd/kelso-release-standin)

echo "sign-dry: the release workflow's signatures (stand-in Sigstore: bundle, transparency log, RFC 3161 timestamp, provenance)"
"$tmp/standin" sign "$dir" "$trust/trusted_root.json"

echo "sign-dry: the maintainer's SSH signature (a throwaway key, deleted on exit)"
ssh-keygen -q -t ed25519 -N '' -C 'kelso dry-run maintainer' -f "$tmp/maintainer"
after=$(date -u -d '-1 day' +%Y%m%d 2>/dev/null || date -u -v-1d +%Y%m%d)
before=$(date -u -d '+2 days' +%Y%m%d 2>/dev/null || date -u -v+2d +%Y%m%d)
printf 'dry-run@kelso.invalid namespaces="kelso-release",valid-after="%sZ",valid-before="%sZ" %s\n' "$after" "$before" \
	"$(cut -d' ' -f1,2 "$tmp/maintainer.pub")" >"$trust/allowed_signers"
ssh-keygen -Y sign -q -f "$tmp/maintainer" -n kelso-release "$dir/kelso-release.txt"
rm -f "$tmp/maintainer"

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $(uname -m) in x86_64 | amd64) arch=amd64 ;; aarch64 | arm64) arch=arm64 ;; *) arch=$(uname -m) ;; esac
verifier=$dir/${os}_$arch/kelso-verify
[[ -x $verifier ]] || die "the release has no kelso-verify for $os/$arch to check it with"

echo "sign-dry: kelso-verify release (the release's own verifier for $os/$arch)"
"$verifier" release --trusted-root "$trust/trusted_root.json" --allowed-signers "$trust/allowed_signers" "$dir"

echo "sign-dry: install.sh --verify-only, pinned to the dry run's trust"
"$tmp/standin" pin-installer --script "$root/deploy/install.sh" --out "$trust/install.sh" --release "$dir" --verify-from "$(basename "$dir")" \
	--trusted-root "$trust/trusted_root.json" --allowed-signers "$trust/allowed_signers"
KELSO_RELEASE_BASE="file://$(dirname "$dir")" sh "$trust/install.sh" --verify-only --release-url "file://$dir"

echo "sign-dry: $dir signed (stand-in Sigstore and a throwaway maintainer key) and verified; its trust is in $trust"
