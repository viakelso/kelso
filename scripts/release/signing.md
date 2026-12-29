# Release signatures and their keys

The signing half of
[17 Release](../../docs/design/17-engineering-standards.md#release) and
[ADR-0029](../../docs/adr/0029-release-signatures.md). The build is in [build.md](build.md); this signs its
manifest and checks it.

## What a release carries

| File | Made by | Over | Checked against |
|---|---|---|---|
| `kelso-release.txt` | the build | every artefact's SHA-256 | the two signatures below |
| `kelso-release.txt.sigstore.json` | the `sign` job of [`release.yml`](../../.github/workflows/release.yml) (cosign, keyless) | the manifest | the Sigstore trusted root; identity `https://github.com/viakelso/kelso/.github/workflows/release.yml@refs/tags/<version>`, issuer `https://token.actions.githubusercontent.com`, source commit and ref the manifest's |
| `kelso-release.txt.sig` | a maintainer, offline ([`sign-ssh.sh`](sign-ssh.sh)) | the manifest | `allowed_signers` (namespace `kelso-release`), the key's window at the bundle's RFC 3161 time |
| `kelso-release.provenance.sigstore.json` | the `attest` job of [`release-build.yml`](../../.github/workflows/release-build.yml) (GitHub's build provenance) | every artefact (the subjects of the build's statement) | identity `…/release-build.yml@refs/tags/<version>`; subjects, source commit and tag equal to the manifest's |

A release with one signature is not a release. The signature files sit next to the manifest; the build's checker reports
them as unlisted files, not as differences.

## Who checks what

- **`kelso verify DIR`** (and `kelso-verify release DIR`): the Sigstore bundle (certificate chain to a CA of the
  trusted root at each verified time, the workflow identity, the Rekor v1 entry's body, inclusion proof and signed
  checkpoint, an RFC 3161 timestamp from a timestamp authority of the trusted root, which is required), the SSH
  signature with the key's window checked at that timestamp, every file's digest, the OCI layouts, one SPDX and one
  CycloneDX SBOM per binary, archive and image, the build's provenance statement and the signed attestation (subjects
  exactly the manifest's artefacts), and no manifest line of a kind it can't check. `--signer-fingerprint` pins one
  maintainer key; `--trusted-root` and `--allowed-signers` replace the built-in anchors.
- **`deploy/install.sh`**: tests that `ssh-keygen` honours windows (a carried signature must verify inside its test
  window and fail outside it), fetches the `kelso-verify` build whose SHA-256 it pins (from `KELSO_VERIFY_FROM`'s
  release, or `--verifier-url`; only the digest decides) and runs `kelso-verify bundle`, which prints the verified
  time, then `ssh-keygen -Y verify -O verify-time=<that time>` against the keys it carries, then each file's digest.
  It never runs a verifier the release names, nor a `cosign` or `kelso` already on the system. `--verify-only` stops
  after verifying every file for the platform; `--min-version` refuses an older release (see Limits). A temporary
  directory programs can't run from (a noexec `/tmp`) is reported as such: set `TMPDIR` elsewhere.
- **`kelso-verify`** ([`cli/cmd/kelso-verify`](../../cli/cmd/kelso-verify)): standard library and the Merkle proof
  package only, and no version string, so it builds to the same bytes in every release until its source or the
  toolchain changes; the installer's pin changes only then.

The verifier is [`pkg/releaseverify`](../../pkg/releaseverify). It accepts the one shape the workflows make: a v0.3
bundle, an ECDSA P-256 Fulcio certificate, one Rekor v1 entry (`hashedrekord` or `dsse` 0.0.1) with an inclusion
proof and signed checkpoint. Its tests sign with the local stand-in ([`conformance/testkit/sigstore`](../../conformance/testkit/sigstore):
a test CA, log and timestamp authority) and with throwaway SSH keys, and check interoperability with the system's
`ssh-keygen`; nothing contacts a Sigstore service.

## Releasing (once releases are published)

1. A maintainer pushes a signed `v*` tag. `release.yml` builds it in `release-build.yml` (`build-tag.sh`, the
   builder id set to that workflow), which attests the provenance; the `sign` job signs the manifest with cosign
   (Fulcio, Rekor v1, an RFC 3161 timestamp from `timestamp.sigstore.dev`, each named explicitly), checks the bundle
   with `cosign verify-blob` and keeps the tree as the run's artifact `release-signed`. `rebuild.yml` rebuilds the tag
   on other hardware and compares every digest.
2. A maintainer, on their own machine (never the CI system), downloads `release-signed`, fetches `main` and the tag
   (`git fetch origin main tag <version>`), checks out **main**, not the tag (`git checkout --detach
   refs/remotes/origin/main`: the script, the tag signers and the verifier are then the reviewed ones, whatever the
   tagged commit holds), puts the pinned toolchain on `PATH` (`scripts/release/build-toolchain.sh`) and runs
   `scripts/release/sign-ssh.sh <dir> <key>`. Before it signs, it checks that the tag is annotated, names the
   manifest's commit and carries an SSH signature by a key of [`tag_signers`](tag_signers) (namespace `git`; the
   maintainer's own git config and GPG keyring are never consulted, and a PGP or X.509 signature is refused), and
   that the commit is on `refs/remotes/origin/main` (by its full ref name: a short `origin/main` would resolve a tag
   of that name first); it checks the release workflow's bundle with a `kelso-verify` built from main; and it
   rebuilds the tagged commit locally (`build-verify.sh`, as `make verify-release`) and refuses unless every digest
   equals what CI built. Then it signs the manifest and checks the whole release as `kelso verify` does, removing the
   signature again if anything fails. `KELSO_RELEASE_MAIN` (a full `refs/…` name), `KELSO_TAG_SIGNERS`,
   `KELSO_TRUSTED_ROOT` and `KELSO_ALLOWED_SIGNERS` replace those anchors for a rehearsal, each with a warning.
3. Publishing (the release site, the installer with its own signature) is not built yet.

## The maintainer keys (key ceremony)

At most three keys are valid at a time (ADR-0029 §4). Each is Ed25519, on a hardware token where possible:

```sh
# On a hardware token (FIDO2, OpenSSH 8.2+): the private key never leaves it; the file is only a handle.
ssh-keygen -t ed25519-sk -O resident -O application=ssh:kelso-release -O verify-required -C '<name> kelso release' -f ~/.ssh/kelso-release
# Without one: on an offline machine, with a strong passphrase, kept on encrypted removable media.
ssh-keygen -t ed25519 -a 100 -C '<name> kelso release' -f kelso-release
ssh-keygen -lf ~/.ssh/kelso-release.pub        # the fingerprint to publish
```

- **Never commit a private key**, nor put one on the CI system or in a repository secret: the SSH signature is the
  half that survives a compromised CI, because the maintainer signs only after rebuilding the signed tag of a
  `main` commit on their own machine and getting every digest CI got (step 2 above). Only `.pub` lines go into the
  repository.
- **Adding a key** is one signed commit that adds the same `allowed_signers` line to
  [`pkg/releaseverify/trust/allowed_signers`](../../pkg/releaseverify/trust/allowed_signers) and to the
  `# BEGIN allowed_signers` block of [`deploy/install.sh`](../../deploy/install.sh) (a test compares them):

  ```
  <name>@<domain> namespaces="kelso-release",valid-after="20270101Z",valid-before="20290101Z" ssh-ed25519 AAAA…
  ```

  Times are UTC and must end in `Z` (without it ssh-keygen reads the local time zone; the Go verifier refuses such a
  line). The fingerprint is published out of band: the release notes, the repository, the maintainer's own channels.
- **Tag signing keys** are listed in [`scripts/release/tag_signers`](tag_signers) (`allowed_signers` format,
  `namespaces="git"`), the only keys `sign-ssh.sh` accepts on a release tag; they change by a signed commit too. A
  maintainer's tag signing key may be their everyday SSH signing key; the release key above stays offline.
- **Retiring a key** sets its `valid-before` (a signed commit, announced in the release notes). Releases signed while
  it was valid keep verifying, because the window is checked at the Sigstore bundle's timestamp, not today.
- **A key thought compromised is removed**, not given an end date: its holder could sign with any time inside its
  window. Releases it signed then need a new signature by another key.

## The other pins

- **`kelso-verify`**: after the first published release, a signed commit sets `KELSO_VERIFY_FROM` and the
  `KELSO_VERIFY_SHA256_<os>_<arch>` lines in `install.sh` to that release's `file kelso-verify` digests. They change
  again only when `kelso-verify` must (its source or the toolchain), not with every release.
- **The Sigstore trusted root**: [`pkg/releaseverify/trust/trusted_root.json`](../../pkg/releaseverify/trust/trusted_root.json)
  is empty, so `kelso verify` and `kelso-verify` need `--trusted-root` until it is pinned. Before the first published
  release a signed commit puts Sigstore's public-good `trusted_root.json` there, taken through Sigstore's TUF
  repository (whose root of trust is checked by the TUF client), and again when Sigstore rotates a key.

Until all three are pinned (maintainer keys, `kelso-verify`, trusted root) the installer refuses to verify, so it
refuses every release it downloads. `make dist`'s unsigned development builds are installed from this machine with
`--release-url file://… --insecure-skip-verify`, the only kind of URL that option takes.

## The dry run

`make release-dry` builds the release twice, keeps it, and runs [`sign-dry.sh`](sign-dry.sh) on it: the Sigstore
stand-in signs as the two workflows would (`conformance/cmd/kelso-release-standin`), a throwaway key made with
`ssh-keygen` and deleted on exit signs as the maintainer, then the release's own `kelso-verify` checks it and a copy
of `install.sh` pinned to the dry run's trust runs `--verify-only` on it. The trust goes to `<release>.dry-run/`
(`trusted_root.json`, `allowed_signers`, `install.sh`), not into the release. `make release-gate` runs it, so a
milestone tag is built, signed and verified the way a release is. To install a dry-run release:

```sh
KELSO_RELEASE_BASE=file://$PWD/dist/releases sh dist/releases/<version>.dry-run/install.sh \
  --release-url file://$PWD/dist/releases/<version> --mode binary …
```

## Limits

- The workflows' signing steps have not run against the real services: no tag has been pushed to a public remote.
  The first release candidate on the public repository exercises them, and its bundles are kept as test fixtures.
- Rekor v2 (tile-based) entries are refused for now; the workflow names the Rekor v1 URL so cosign makes a v1 entry.
  Accepting v2 (its `hashedrekord` 0.0.2 body and checkpoint key) is a follow-up, with its RFC 3161 timestamp already
  required.
- The verifier doesn't check the certificate's embedded SCTs (Fulcio's certificate transparency log); the
  transparency-log inclusion and the RFC 3161 timestamp are what it relies on.
- GitHub's attestation lands in the public log only from a public repository.
- Anyone who can push a `v*` tag gets a valid Sigstore bundle for any commit: the workflow identity says only that the
  release workflow ran on a tag. The maintainer's checks of the tag (signed by a listed key, on `main`) are what bind a
  release to a reviewed commit; protect `v*` tags with a repository ruleset as well. The signed tag object must also
  name the release (`tag <version>` and the manifest's commit in its header): a signed tag of an old release, put
  under a new tag name, would otherwise have CI build old code as a newer version and defeat the installer's
  downgrade and `--min-version` checks. `sign-ssh.sh` and CI's `build-tag.sh` both refuse it. `build-tag.sh` also
  refuses a lightweight tag: the workflow's shallow `actions/checkout` writes the tag as a lightweight ref to the
  commit, so `build-tag.sh` first fetches `refs/tags/<version>` from `origin` itself and checks the tag object that
  was pushed. The checkout keeps no credentials, so that fetch is anonymous; from a private repository it fails and
  the build stops. `kelso verify` and the
  installer bind the manifest's version to the tag the release workflow ran on (the certificate's identity and
  source ref), but they never see the tag object: what binds that ref to the signed tag is the maintainer's
  signature, which `sign-ssh.sh` gives only after these checks. `tag_signers` lists no key yet,
  so `sign-ssh.sh` refuses every tag until the key ceremony adds one.
- **Rollback of a fresh install.** The signatures say a release is genuine, not that it is the newest: a mirror, or
  whoever can change the download, can serve an older release both signatures vouch for as `latest`. An upgrade
  refuses a release older than the installed one (`--allow-downgrade` overrides), but a fresh install has nothing to
  compare with. `install.sh --min-version vX.Y.Z` (or `--version` naming the release) refuses an older one; the
  installer also prints the bundle's signed time. `kelso verify` reports the version and signed time and leaves the
  judgement to its caller.
- `ssh-keygen -Y verify -O verify-time=` with windows in `allowed_signers` needs OpenSSH 8.7 or later, and UTC times
  (`Z`) a release that parses them (checked by the installer's window test, not by its version number). `ssh-keygen`
  9.6 agrees with the Go verifier on every window case its tests try.
