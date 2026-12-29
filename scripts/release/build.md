# The reproducible release build

The build half of [17 Release](../../docs/design/17-engineering-standards.md#release). Nothing here publishes; the
signatures over the manifest below, `kelso verify` and the keys are in [signing.md](signing.md).

| Command | What it does |
|---|---|
| `make release-dry [VERSION=v…]` | builds HEAD's commit twice, from two exported copies in different directories, as a different user name and home, umask, time zone and locale, the second in an empty Go build cache so that every package compiles again (`KELSO_RELEASE_SHARED_GOCACHE=1` shares it: quicker, weaker), compares every manifest line, keeps the first build in `dist/releases/<version>`, then `scripts/release/sign-dry.sh <dir>` signs it with the stand-ins and verifies it as `kelso verify` and the installer do ([signing.md](signing.md#the-dry-run)) |
| `make verify-release VERSION=v… [RELEASE=dir]` | rebuilds the tag `VERSION` (which must be the commit the release's manifest names) in an empty Go build cache and compares every manifest line with the release in `RELEASE` (default `dist/releases/VERSION`); prints each digest equal, or each difference and fails. Without the tag it refuses a release version (`KELSO_RELEASE_VERIFY_UNTAGGED=1` rebuilds the manifest's commit, with a warning that it isn't checked to be the tag); a dev version is rebuilt from the manifest's commit with that warning |
| `scripts/release/build-toolchain.sh DIR` | installs Go, Node and pnpm from their official archives, refusing any whose SHA-256 differs from `build.env`; the workflows use it instead of setup actions |
| `scripts/release/build-tag.sh TAG OUT` | the release workflow's build of a clean checkout of `TAG` |
| `scripts/release/build.sh OUT` | the build itself, on a source tree it may change (`web/node_modules`, the embedded admin) |

The version is the `v*` tag on HEAD, or `VERSION`, or `v0.0.0-dev.<commit time>.g<commit>`. Only committed content
is built. The time of everything is the commit's time (`SOURCE_DATE_EPOCH`).

## What makes it reproducible

- **The toolchain is pinned** in [`build.env`](build.env): Go (also `go.work`'s `toolchain` line; run with
  `GOTOOLCHAIN=local` after selecting it), Node and pnpm (also `web/package.json`'s `packageManager`), and the images'
  base by digest. `build.sh` refuses any other version. The archives of Go, Node and pnpm are pinned by SHA-256 too;
  `build-toolchain.sh` installs only those bytes (the workflows' toolchain), and a local Go selected through
  `GOTOOLCHAIN` is checked against the Go checksum database.
- **Go binaries:** `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `-ldflags "-s -w -buildid="`, `GOAMD64=v1`,
  `GOARM64=v8.0`, `-mod=readonly`, and [`build-goenv.sh`](build-goenv.sh): `GOENV=off` (the builder's
  `go env -w` settings are not read: an empty variable doesn't pin anything for the go command, it falls back to that
  file), `GOFIPS140=off`, `GOEXPERIMENT` and the other per-architecture variables unset; a test builds with a go env
  file that sets `GOEXPERIMENT` and `GOFIPS140` and gets the same bytes. npm's and pnpm's user and global
  configuration are not read either. The version goes in with `-X` (`main.version`, and the CLI's
  `app.Version`). Every main package under `cli/cmd`, `gateway/cmd` and `broker/cmd` is built for linux and darwin on
  amd64 and arm64, and for windows/amd64 except `kelso-gateway`
  ([16 Artefacts](../../docs/design/16-operations.md#artefacts)).
- **The web admin** is installed from the frozen lockfile, built with the pinned Node and pnpm, and embedded in the
  gateway.
- **Packing** is [`buildtool`](buildtool) (its own Go module, outside `go.work`, with no dependencies but the
  standard library): archives and image layers are tar files sorted by name with owner 0, fixed modes and the epoch
  as every time, compressed with Go's gzip with an empty header; JSON is written with sorted keys; SBOM serial numbers
  and namespaces are derived from the subject's digest. No step reads the clock, the user, the umask or the host.
- **Images** are assembled by `buildtool` itself, not by a container runtime: one layer per platform with the binary
  at `/usr/local/bin/kelso` (mode 0555, user `65532:65532`, as `deploy/Dockerfile`), on the base image pinned by digest,
  in an OCI image index for linux/amd64 and linux/arm64. The image SBOMs list the base image's Debian packages, read
  from its dpkg records and os-release (`pkg:deb/debian/…`), besides the base itself and the binary's modules. The
  base is fetched once into a cache (`~/.cache/kelso-release`, or `KELSO_RELEASE_CACHE`) and every blob is checked
  against its digest on every read, so later builds need no registry. Each image ships as an OCI image layout tar (`docker load -i`, `podman load -i`,
  `skopeo copy oci-archive:`) whose index digest is the one the manifest names.

- **Licences**: [`scripts/notices.sh`](../notices.sh) collects the licence and notice files of the Go standard library,
  of every Go module linked into a binary and of every npm package in the web admin into `THIRD_PARTY_NOTICES.txt`,
  after the notices of the code copied into this repository
  ([THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md)). The build fails when a dependency has no licence file.
  Every archive carries it with `LICENSE` and `NOTICE`; every image has the three under `/usr/share/doc/kelso/`.

## The release tree

```
kelso-release.txt                       the manifest (below)
SHA256SUMS                              every other file, sha256sum's format
<os>_<arch>/<command>[.exe]             the binaries
compose/compose.yaml, compose/initdb/10-kelso-roles.sh
licenses/LICENSE, licenses/NOTICE, licenses/THIRD_PARTY_NOTICES.txt
archives/kelso_<version>_<os>_<arch>.tar.gz   the platform's binaries and the files of licenses/
images/<name>.oci.tar                   kelso-gateway and kelso-broker, OCI image layouts
sbom/<subject>.spdx.json, .cdx.json     SPDX 2.3 and CycloneDX 1.6, per binary, archive and image
provenance/kelso-release.intoto.json    an in-toto v1 statement with an SLSA v1 provenance predicate
```

## The manifest, `kelso-release.txt` (format 1)

Line based, one space between fields, no empty field, printable ASCII only, so a POSIX shell reads it with `awk`.
The header lines come first, once each; artefact lines follow, grouped by kind and sorted by path (images by name).
It changes only by addition: a reader keeps lines of a kind it doesn't know and must not fail on them, except
`kelso verify` (and `kelso-verify release`), which vouches for every line and so refuses a release with a line it
can't check (a new kind ships with a verifier that checks it). The file is in its canonical form (`check` reports one
that isn't), and every field of every line is significant: two releases are the same only when their manifests are
byte-equal, so `compare` reports a changed name, os, arch, format or subject, not only a changed digest. The installer
(`deploy/install.sh`) reads the `version`, `file` and `image` lines. The manifest is a contract
([36](../../docs/design/36-contracts.md)): a new kind of line is a new first word.

```
kelso-release 1
version <vX.Y.Z[-pre]>
source <source URI> <git commit, 40 hex>
epoch <SOURCE_DATE_EPOCH>
builder <builder id URI>
file <name> <os|any> <arch|any> <sha256> <path>
archive <name> <os> <arch> <sha256> <path>
image <name> <repository>@sha256:<index digest>
oci <name> <sha256> <path>
sbom <spdx|cyclonedx> <subject: a path, or image:<name>> <sha256> <path>
provenance <sha256> <path>
```

Paths are relative, without `.`, `..` or empty segments. The provenance statement's subjects are every file and
archive, every OCI layout, every SBOM and each image (named by its repository, with its index digest); its
`buildDefinition` records the version, the source and commit, the epoch, the platforms and the pinned toolchain, and
the base image; `runDetails.builder.id` is the `builder` line. It has no times or run ids, so a rebuild that repeats
the builder id (as `verify-release` and the rebuild workflow do, from the manifest) gives the same bytes. The images'
repository (`ghcr.io/viakelso` by default, `KELSO_RELEASE_IMAGE_REPO`) is only a name: nothing is pushed.

## Workflows

[`release.yml`](../../.github/workflows/release.yml) builds a pushed `v*` tag in the reusable workflow
[`release-build.yml`](../../.github/workflows/release-build.yml) with `build-tag.sh` and keeps the tree as the run's
artifact `release`; the signing (GitHub's provenance attestation there, the Sigstore bundle in `release.yml`'s `sign`
job, the maintainer's SSH signature offline) is in [signing.md](signing.md).
[`rebuild.yml`](../../.github/workflows/rebuild.yml) rebuilds each release run on an arm64 runner (the release
builds on amd64) and fails on any digest that differs. Actions are pinned by commit, Go, Node and pnpm come from
`build-toolchain.sh`, jobs start with no permissions, and no cache is used. Both are linted by `make actionlint` (in
`make check`), which runs the pinned shellcheck (`tools/shellcheck/fetch.sh`, by SHA-256) on their `run:` blocks;
`make release-tool` shellchecks the scripts here. Neither runs until a
tag is pushed to a public remote.

## Limits

- The dry run can't change the real user id without privileges; it changes the user name, home, path, umask, time
  zone and locale. The rebuild workflow changes the machine and its architecture, but runs on the same provider as
  the release job: a stop-gap for a rebuild on different infrastructure, recorded in
  [17 Release](../../docs/design/17-engineering-standards.md#release) with where that runs.
- The provenance statement the build writes is unsigned; the signed provenance (SLSA Build L3) is GitHub's
  attestation from the isolated `release-build.yml`, whose subjects `kelso verify` requires to be this statement's.
- pnpm runs dependencies' install scripts during `pnpm install` (web/ has no allowlist for them yet); that is the web
  owner's to restrict.
- The web admin's SBOM entries are the npm packages its production dependency tree lists (`pnpm list --prod`), by
  name and version; bundled build-time helpers aren't listed.
