# Release files and installer tests

For installing kelso, start with the [repository README](../README.md#run-it) and the [deployment guide](README.md).
This page describes the release format, source builds and the tests of the installer. No release is published yet.

## Files

| File | What |
|---|---|
| `install.sh` | the one-line installer: `curl -fsSL https://<install-url>/install.sh \| sh -s -- --mode compose` |
| `compose/compose.yaml` | gateway, broker and Postgres; the kelso images come from `.env`, pinned by digest |
| `compose/initdb/10-kelso-roles.sh` | creates `kelso_owner` (owns the database, runs migrations), `kelso_app` (the gateway), `kelso_audit_ro` and `public_identity` (the gateway's identity pool: accounts, passkeys, web sessions) |
| `Dockerfile` | one image per binary on `distroless/static:nonroot`, pinned by digest |

Release builds run `make webadmin` before `go build`: `kelso-gateway` embeds the web admin, and a binary built
without it serves the API but answers 404 for the admin pages the installer sends the owner to. Image binaries are
static (`CGO_ENABLED=0`).

## Release manifest

The installer reads `kelso-release.txt` from the release URL and verifies its two signatures
([ADR-0029](../docs/adr/0029-release-signatures.md), [signing.md](../scripts/release/signing.md)):
`kelso-release.txt.sigstore.json` with the `kelso-verify` build whose SHA-256 the installer pins (fetched from
`KELSO_VERIFY_FROM`'s release, or `--verifier-url`), against the release workflow's identity, the transparency log
and an RFC 3161 timestamp, and `kelso-release.txt.sig` with `ssh-keygen -Y verify` against the maintainer keys it
carries (`--allowed-signers FILE` replaces them, `--signer-fingerprint SHA256:…` accepts only one), at the bundle's
verified time. First it checks that `ssh-keygen` honours validity windows. When anything doesn't verify it stops,
and no option lets it install a download unverified (`--insecure-skip-verify` is only for a release on this machine,
`--release-url file://…`); `--verify-only` verifies every file for the platform
and stops. A release older than the installed one is refused; for a fresh install, which has none,
`--min-version vX.Y.Z` refuses an older release a mirror might serve as the latest. It runs the pinned
`kelso-verify` from its temporary directory, so on a host whose `/tmp` is mounted noexec set `TMPDIR` to another
directory (it says so). Until the first published release pins the keys, the verifier and the Sigstore root, only a
dry-run release's pinned installer verifies (`make release-dry`). The manifest is line based, so a POSIX shell reads
it without extra tools:

```
kelso-release 1
version v1.2.3
file <name> <os|any> <arch|any> <sha256 hex> <path relative to the release URL>
image <name> <registry/repository@sha256:<digest>>
image <name> sha256:<id>                                 (only make local-release, for this machine's Docker)
```

`file` lines name `kelso-gateway`, `kelso-broker` and `kelso` per platform, and `compose.yaml` and
`10-kelso-roles.sh` (`any any`). Every downloaded file is checked against its SHA-256 before use; a path that is
absolute, a URL or climbs with `..` is refused. `image` lines name `kelso-gateway` and `kelso-broker`; a reference
that isn't pinned by digest is refused. An image's bare id, which is the SHA-256 of its content too, is taken only from a
release on this machine with `--insecure-skip-verify`, and only if this Docker has that image: a signed or downloaded
release can't name one. The latest release is at `<base>/latest`, a given one (`--version v1.2.3`)
at `<base>/v1.2.3`, and its manifest must name that version.

## Building a release from source

No kelso release is published yet. The installer's default release URL, `$KELSO_RELEASE_BASE/latest` with the base
`https://get.viakelso.com/releases`, is a placeholder for the release workflow and serves nothing. `make local-release`
(in the repository root) writes what an installation on this machine needs to `dist/release`, unsigned: the manifest,
static binaries for this machine with the web admin embedded, the compose files and `SHA256SUMS`. While Docker
runs it also builds the two images there and names them in the manifest by their ids, so compose mode needs no
registry. Install it with `--release-url file://$PWD/dist/release --insecure-skip-verify`. `make dist` builds the
binaries of every platform instead, for other machines; for compose mode there the images must be in a registry
you run: `KELSO_DIST_REGISTRY=localhost:5001 make dist` pushes them and pins them by digest (`scripts/dist.sh`
lists the variables). The installer also reads the release URL from `KELSO_RELEASE_URL`,
and a mirror can set `KELSO_RELEASE_BASE` (with `--version`, the release is `<base>/<version>`).

## Installer tests

`conformance/e2e` runs the installer against a test release: binary mode end to end as root (fake `id`, `runuser`,
`useradd` and `systemctl`; the real services from the units it writes), compose against a fake docker (files,
modes, piped and truncated scripts, re-runs, downgrades), refusals, and, with `KELSO_E2E_DOCKER=1`, compose for real
with Docker.

`make e2e-install` ([e2e-install/README.md](e2e-install/README.md)) installs `make dist`'s release for real: as root,
on fresh Ubuntu LTS and Debian stable containers with systemd as PID 1 and the distribution's Postgres, from a root
shell and under `systemd-run`, then the first run in a browser, every host command the hints name, a reboot, an
upgrade and a refused downgrade.
