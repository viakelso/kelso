# ADR-0029: Sign releases twice: Sigstore keyless and an offline maintainer key

- Status: accepted
- Date: 2026-12-06
- Deciders: owner, maintainers
- Related: [17 Release](../design/17-engineering-standards.md#release), [16 Install](../design/16-operations.md#install)

## Context

Design 17 signs releases with Sigstore keyless signatures bound to the release workflow, with entries in the public
transparency log. That gives transparency: a signature nobody can see doesn't exist. But the one-line installer is a
shell script, and checking a Sigstore bundle needs a verifier program the installer must first download, which moves
the question of trust to that download.

`ssh-keygen -Y verify` checks an SSH signature over a file and is present on every system the installer supports.
Validity windows in `allowed_signers` (`valid-after`, `valid-before`) and `-O verify-time=` need a newer OpenSSH
than `-Y verify` itself: OpenSSH 8.7 or later for windows in `allowed_signers` and `-O verify-time=`, and a later
8.x release for UTC times written with a `Z` suffix (according to its release notes; some distributions backport
it). The installer doesn't rely on the number at all (§2): its window test must verify inside the test window and
fail outside it.

## Decision

1. **Every release carries two signatures** over the release manifest (`kelso-release.txt`, which lists the digest of
   every artefact, image, SBOM and provenance statement):
   - a **Sigstore keyless** bundle from the release workflow's identity, with its transparency-log entry and an
     RFC 3161 timestamp from a timestamp authority in the trusted root, as in 17;
   - an **SSH signature by an offline maintainer key** (namespace `kelso-release`), made on a machine that is not the
     CI system, after the workflow has built and signed the release.
2. **The installer** checks both signatures on every install, with no optional step, and trusts no program that the
   release under check supplies:
   1. it checks that `ssh-keygen` honours validity windows: it verifies a test signature it carries against a test
      `allowed_signers` line whose window excludes the given `-O verify-time=`, and refuses to continue if that
      verification passes (an `ssh-keygen` that ignores windows or doesn't know the option);
   2. it checks the SSH signature over the manifest with `ssh-keygen -Y verify` against the maintainer public keys it
      carries in an `allowed_signers` block;
   3. it checks the Sigstore bundle over the same manifest with **`kelso-verify`**, a small verifier whose
      per-platform digests are **pinned in the installer itself**, next to `allowed_signers`. The installer fetches
      the pinned build (from the release or a mirror; only the digest matters), checks the digest, and only then runs
      it. The manifest may name a newer verifier, but the installer runs only the one it pins. For an upgrade it may
      instead use the `kelso-verify` already installed, which was checked the same way when it was installed. A
      `kelso` or `cosign` that happens to be on the system is never used. `kelso-verify` checks the workflow
      identity, the transparency-log inclusion and the bundle's **verified signed timestamp**: an RFC 3161 timestamp
      from a timestamp authority in the trusted root (Rekor v2 entries carry no integration time); the Rekor
      integrated time counts only for Rekor v1 entries. A bundle without a verified timestamp is refused;
   4. it checks the SSH signature once more with `-O verify-time=` set to that verified timestamp, so the signing
      key's validity window (4.) is checked at the time CI signed the release;
   5. it checks each downloaded file against the manifest's digests.

   It refuses on any failure; only `--insecure-skip-verify` skips verification, and only for a release on the same
   machine (`--release-url file://…`), never for a download. A
   maintainer key can't vouch for the verifier: a manifest that names another verifier changes nothing, because
   that verifier is never run. Changing the pinned verifier is a signed commit to the installer, as for
   `allowed_signers`; it is needed only when `kelso-verify` itself must change, not with every release.
3. **`kelso verify`** checks both signatures (the SSH key's window at the bundle's verified timestamp, as the
   installer does), the provenance and the SBOMs. A release that has only one of the two signatures is not a
   release.
4. **Keys.** At most three maintainer keys are valid at a time, Ed25519, on hardware tokens where possible, each
   with a validity window (`valid-after`, `valid-before`) in `allowed_signers`. A window is checked against the
   verified signed timestamp of the Sigstore bundle (2.3), not against the installer's clock or a time the signer
   chose, so a signature made later with a retired key is refused. That timestamp is when CI signed, not when the
   maintainer signed with SSH; that is acceptable because a release needs both signatures, so a retired key alone
   can't produce an accepted release with a fresh timestamp. Adding or retiring a key is a signed commit to the
   installer and the docs, announced in the release notes. A key thought compromised is **removed** from
   `allowed_signers` in the next release, not given an end date: its owner could sign a manifest with any time
   inside its window, so a window doesn't contain it.
5. **Where the keys come from.** The key fingerprints are also published out of band (the project's repository, the
   release notes, and the maintainers' own channels), so a user can compare them before the first install.
   `--allowed-signers <file>` replaces the installer's block, and `--signer-fingerprint <SHA256:…>` pins one
   expected key; both are for users who obtained the keys separately.

## Consequences

- An attacker must both subvert the release workflow (or its Sigstore identity) and hold a maintainer key to ship a
  release the installer accepts.
- The maintainers have keys to guard and a manual step per release. The step is small: one signature over one file.
- The installer needs only `ssh-keygen` (with window support, which it tests) on the target system; it fetches the
  Sigstore verifier itself and trusts it through the digest it carries, never through the release under check.
- The release workflow must obtain an RFC 3161 timestamp from a timestamp authority in the trusted root for every
  bundle.
- The pinned `kelso-verify` digests are a second thing in the installer to keep up to date, changed rarely, by signed
  commit.
- The first install trusts the installer script and the keys it carries; the out-of-band fingerprints and
  `--allowed-signers` are the way to check that too.
- Tests use throwaway keys and the local Sigstore stand-in; nothing contacts a real Sigstore service.

## Alternatives considered

- **Sigstore only, with a verifier pinned by digest in the installer:** one signature system, but a stolen CI
  identity alone ships a release, and the pin must change with every verifier release.
- **Sigstore only when a verifier happens to be installed:** most targets would then check the SSH signature alone,
  and the two-signature rule would hold only on paper.
- **A verifier pinned by digest in the SSH-signed manifest:** the manifest under check would vouch for its own
  verifier, so one maintainer key alone could ship a release with an "always valid" verifier, and the installer
  would run that binary. Rejected after review.
- **An offline key only:** simple, but no transparency log, so a quietly signed malicious release stays invisible.
- **GPG:** an older toolchain that isn't present everywhere by default and has a larger parsing surface than SSH
  signatures.
