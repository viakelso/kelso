# 17. Engineering standards

kelso holds other people's keys, so the engineering bar is the product. This document defines the repository, the
module boundaries, how code is tested, reviewed and released, and how the project stays stable for its users.

## Repository layout

One repository, a Go workspace (`go.work`) with a few modules. Module boundaries are security boundaries: the broker
module can't import gateway code by construction.

```
kelso/
├── go.work
├── api/                      module viakelso.com/kelso/api: public API types, OpenAPI, .proto, CDDL, generated code
│   ├── openapi/kelso.v1.yaml
│   ├── proto/kelso/broker/v1/tunnel.proto
│   ├── cddl/                 grants, receipts, approvals and the other signed or stored formats
│   └── manifests/<id>/v<major>.yaml   first-party connector manifests, embedded (go:embed) for gateway and broker
├── pkg/                      module viakelso.com/kelso/pkg: small, stable libraries shared by gateway and broker
│   ├── grant/                encode, sign (via signer iface), verify; test vectors
│   ├── evidence/             approval statements, WebAuthn assertion verification
│   ├── manifest/             connector manifest types, route matcher, fence matcher
│   ├── aead/                 envelope encryption + AAD framing
│   ├── keywrap/              KeyWrapper interface + the localfile backend
│   ├── tlog/                 checkpoints, proofs, signed notes (wraps transparency-dev libraries)
│   └── netguard/             SSRF guard, address classification, resolver pinning
├── broker/                   module viakelso.com/kelso/broker: kelso-broker; depends on api, pkg only
├── browser/                  module viakelso.com/kelso/browser: an own browser host, resting: kelso-browser-egress,
│                             kelso-browser-init, the image and the containers of a session
├── gateway/                  module viakelso.com/kelso/gateway: kelso-gateway
├── screen/                   module viakelso.com/kelso/screen: the screening library, built into the gateway
├── connectors/               module viakelso.com/kelso/connectors: one directory per service or vendor
│   ├── kit/                  the only package connectors may import (besides stdlib and api)
│   └── conformance/
├── cli/                      module viakelso.com/kelso/cli: kelso (CLI + MCP shim; depends on sdk/go)
├── sdk/go/                   module viakelso.com/kelso/sdk/go
├── web/                      pnpm workspace: packages/{sdk-ts, ui}, and apps/admin, embedded into the gateway binary
│                             at build ([22](22-user-interfaces.md))
├── conformance/              black-box behaviour suites + fake services (run against built binaries)
├── deploy/                   compose, install script (writes the systemd units)
└── docs/                     design, ADRs, user docs
```

Planned: `kelso-sandboxd`, the tier-2 sandboxes ([09](09-connectors.md)); `kelso-browserd`, the browser host
([38, annex](38-browser-host.md)), which rests; `kelso-witness` ([12](12-audit-log.md)); `kelso-screen`, screening as a service of its
own ([10](10-content-pipeline.md)); the plugin protocols and config bundles ([15](15-open-vs-cloud.md)); more `keywrap`
backends ([11](11-data-model-and-keys.md#keywrapper-interface)).

## Module boundaries

| Rule | Enforced by |
|---|---|
| `broker` imports only `api`, `pkg`, stdlib and an allow-listed set of dependencies | `go.mod` of the broker module + a CI check of `go list -deps` against `broker/ALLOWED_DEPS` |
| No package outside `broker` can obtain plaintext credentials (there is no such API) | the protocol ([06](06-broker-protocol-and-grants.md#messages)) + canary tests |
| The v1 broker doesn't import `pkg/evidence` (approval statements stay out of the broker TCB until broker-verified approvals, [ADR-0022](../adr/0022-broker-verified-approvals-later.md)); its one WebAuthn parser is `pkg/passkey`, assertions only, for owner confirmations ([ADR-0038](../adr/0038-owner-confirmed-connection-specs.md)) | `depguard` rule on `broker/...` and `scripts/brokerdeps.sh`, removed by the change that adds the feature |
| `connectors/*` import only `connectors/kit`, `api` and stdlib | `depguard` rule |
| Gateway `internal/store` is the only package that touches SQL; `WithWorkspace` is the only way to get `Queries` | `depguard` + a custom analyzer (`go vet` pass) |
| `pkg/keywrap` is the only package that holds key material | `depguard` rule: `crypto/cipher` and `crypto/aes` allowed only in `pkg/aead` and `pkg/keywrap` |
| `screen` never imports gateway or broker code | separate module |
| `browser` never imports gateway or broker code | separate module + `depguard` rule |

**Broker dependency budget** (initial allow-list): `fxamacker/cbor`, `veraison/go-cose`, `connectrpc.com/connect`,
`google.golang.org/protobuf`, `golang.org/x/crypto`, `golang.org/x/net/http2`, `go.etcd.io/bbolt`, and a
TPM/keychain library per platform. Adding a dependency to the broker needs an ADR note.

## Coding rules

- Go version pinned with the `toolchain` directive. Build with `-trimpath`, `CGO_ENABLED=0`. `GOFIPS140` builds
  offered as a variant for users who need FIPS 140-3.
- `context.Context` first in every function that does I/O. Deadlines on every outbound call.
- No `panic` on request paths. A recovered panic is a 500 with an audit entry and an alert.
- Errors are typed at boundaries (`kelso.Error{Code, …}`). Internal errors wrap with `%w`. **Error strings never
  contain secrets or content**: a test injects canaries everywhere.
- Crypto only through `pkg/aead`, `pkg/keywrap`, `pkg/grant`, `pkg/evidence`, `pkg/passkey`, `pkg/tlog`. No hand-rolled
  primitives. Constant-time comparison for secrets. Randomness from `crypto/rand` only.
- Parsers of untrusted input (URLs, paths, GraphQL, CBOR, JSON with size limits, MIME, HTML) are isolated
  functions with fuzz targets.
- `gofmt`, `go vet`, `staticcheck`, `golangci-lint` (with `gosec`, `errorlint`, `depguard`), `govulncheck` (blocking on
  reachable vulnerabilities).

## Testing

| Layer | What | Tools / notes |
|---|---|---|
| Unit | every package; table-driven | `go test`; `-race` always in CI |
| **Property** | invariants: delegation is intersection-only; policy outcome monotonicity (adding a deny never yields allow); broker check order (any failing check ⇒ no network call); RLS isolation (random repository calls never cross workspaces); marker escaping (no ASCII marker survives in source text); AEAD (ciphertext never opens under other AAD) | `pgregory.net/rapid` |
| **Fuzz** | URL/path normalisation and fence matching, raw-path refusals, GraphQL classifier, CBOR grant decoding, COSE verification, WebAuthn parsing, HTML→text, MIME decoding, marker escaping, CEL input conversion, leak-scan encodings | native `go test -fuzz`; corpora committed; continuous fuzzing via OSS-Fuzz after release |
| Crypto vectors | grants, receipts, approval statements, AAD framing, checkpoints | fixed vectors in `api/testvectors/`, shared with the TS SDK |
| Conformance: connectors | manifest lint, fakes, golden tests, read-safety property ([09](09-connectors.md#conformance-kit)) | per connector |
| Storage | the store against real Postgres, run as `kelso_app` | a throwaway local Postgres (`make pg-up`) |
| Conformance: plugins | each plugin protocol has a suite any implementation (open or closed) must pass | planned, with the protocols ([15](15-open-vs-cloud.md#plugin-mechanism)) |
| **Behaviour contract** | black-box HTTP suites, run against built binaries with fake services | `conformance/` |
| MCP | the official MCP conformance tests for the pinned revision | |
| End to end | built binaries: gateway + broker + CLI + fakes; agent flows incl. approvals and broker offline | in `make check`; the Docker compose test is opt-in |
| Adversarial | review findings become regression tests that describe the failure | |
| Content benchmark | screening regression suite ([10](10-content-pipeline.md#evaluation)) | planned |

Coverage is not a gate. The gates are the property and conformance suites. What to test, and what not to, is in
[CONTRIBUTING](../../CONTRIBUTING.md#what-to-test).

## Security review

- **Security-critical paths** (`broker/`, `pkg/`, `gateway/internal/{authn,tokens,webauthn,policy,approvals,
  tunnelhub,audit,store}`, `screen/normalize`, `connectors/kit`): the pull request's security review names the ones the
  change touches.
- **Threat-model updates in the same PR** for any change that touches a trust boundary, adds a protocol message,
  changes a default, or adds a dependency to the broker. The PR template asks, and the reviewer checks.
- **Design changes** that are hard to reverse get an ADR ([docs/adr](../adr/README.md)).
- **External audit** of the broker, grant/evidence formats, token service and workspace isolation before 1.0.
  Reports are published. A re-audit follows each major protocol change.
- **Vulnerability handling:** how to report, and the times we keep, are in [SECURITY.md](../../SECURITY.md). Embargoed
  fixes follow the process in [15](15-open-vs-cloud.md#promises).
- **Bug bounty:** a disclosure policy from the first release ([SECURITY.md](../../SECURITY.md)); no paid programme.
- **OpenSSF Scorecard** ≥ 8, the OpenSSF Best Practices badge (passing, then silver), and pinned GitHub Actions by
  digest.

## Release

```mermaid
flowchart LR
  T[Signed tag<br/>by a maintainer] --> R[Reusable release workflow<br/>isolated, ephemeral runner]
  R --> B[Reproducible build<br/>-trimpath, pinned toolchain,<br/>SOURCE_DATE_EPOCH]
  B --> A[Artefacts + images by digest]
  A --> P[SLSA provenance<br/>Build L3]
  A --> S[Sigstore keyless signatures<br/>Rekor v2 entries]
  A --> SB[SBOMs: SPDX + CycloneDX]
  P & S & SB --> REL[Release page + manifest]
  REL --> V[Independent rebuild job<br/>compares digests]
```

- **Reproducible builds:** Go's toolchain is reproducible by design since Go 1.21. kelso pins the toolchain, uses
  `-trimpath`, strips VCS stamping variance, sets `SOURCE_DATE_EPOCH` for archives and builds images
  deterministically: kelso's own packer (`scripts/release/buildtool`, standard library only) puts each static binary
  on the base image pinned by digest, in place of `ko` or `apko`, so the build adds no tool of its own to trust
  ([build.md](../../scripts/release/build.md)). A separate CI job on different infrastructure rebuilds every release and
  publishes the digest comparison. `make verify-release VERSION=…` lets anyone do the same. **Stop-gap (R2):** the
  rebuild workflow runs on a GitHub-hosted arm64 runner, other hardware but the same provider, control plane and
  pinned actions as the release job. Before the first published release, a follow-up moves it to different
  infrastructure: the maintainers who sign with SSH run `make verify-release` on their own machines and publish the
  comparison with the release, and a second CI provider rebuilds every tag.
- **Provenance:** SLSA v1.2 **Build L3** via GitHub's reusable-workflow attestations (the build runs in an isolated
  workflow the calling repository can't influence). The Source track is a later goal: branch protection, signed
  commits on release branches.
- **Signatures:** Sigstore keyless (`cosign`), identities bound to the release workflow, entries in Rekor with an
  RFC 3161 timestamp from a timestamp authority in the bundle, **and** an SSH signature over the release manifest by
  an offline maintainer key, which the installer checks with `ssh-keygen -Y verify`
  ([ADR-0029](../adr/0029-release-signatures.md); [signing.md](../../scripts/release/signing.md)). The verifier
  (`pkg/releaseverify`) accepts Rekor v1 entries for now and the workflow asks for one; Rekor v2 (tile-based, no
  integration time, so the timestamp is required either way) is a follow-up. Verification
  instructions and a `kelso verify` command that checks both ship with every release. The installer checks the
  Sigstore bundle with a small `kelso-verify` whose digests it pins itself, never with a verifier the release
  names.
- **SBOM and VEX:** SPDX and CycloneDX per artefact. VEX statements for known non-exploitable CVEs in dependencies.
- **Release transparency (planned):** whoever hosts kelso for others can publish every image digest they deploy in an
  append-only log, so that a silent swap would need a public lie. Digests of embargoed security fixes are logged at
  deploy time too, marked `embargoed`; the source and the independent rebuild follow within 14 days
  ([15](15-open-vs-cloud.md#promises)).

## Versioning

These promises start with the first release. Until then contracts may change without a compatibility period
([36](36-contracts.md#before-the-first-release)).

| Thing | Scheme | Stability promise |
|---|---|---|
| Binaries | SemVer, one release train | N-1 ↔ N compatibility between gateway, broker and screening (one minor in each direction) |
| REST API | `/v1` path version; additive changes only within v1 | breaking changes only in `/v2`, which then runs next to `/v1` for ≥ 12 months |
| Stability levels per endpoint and field | `stable`, `beta`, `alpha` in OpenAPI (`x-kelso-stability`) | stable: as above; beta: changes by addition too, and a [reviewed break](36-contracts.md#a-reviewed-break) needs ≥ 1 minor release notice unless security demands it sooner; alpha: not a contract yet, may change any release |
| Broker tunnel protocol | major in `Hello`/`Welcome`; additive within a major | gateway supports current and previous major |
| Grant, receipt, evidence, config bundle formats | `v` field; CDDL versioned | verifiers accept current and previous version |
| Plugin protocols | protobuf packages `kelso.plugin.<name>.v1` | same as tunnel |
| Connector ops | `id@major` ([09](09-connectors.md#catalog-conventions)) | old major runs ≥ 1 minor release after deprecation |
| Go packages in `pkg/`, `sdk/go`, `api` | Go module SemVer | v0 until 1.0; then Go compatibility rules |
| `internal/` | none | — |
| Config file | `version:` key | migrations with warnings for ≥ 2 minors |

Deprecations are announced in release notes. Before 1.0 the API will also answer them with `Deprecation` and
`Sunset` headers (RFC 9745, RFC 8594), which it doesn't send yet.

## Contribution

- **License:** Apache-2.0. **DCO** sign-off (`Signed-off-by`) on every commit; no CLA. With no plan to relicense,
  DCO is enough and friendlier.
- **Governance:** hard-to-reverse decisions get an ADR; the promises are in [15](15-open-vs-cloud.md#promises).
- **Code of conduct:** Contributor Covenant.
- **Pull requests:** small and focused, with tests. Conventional commit messages (`feat(broker): …`). AI tools are
  welcome: a pull request says which were used and to what extent, and its author understands the change and is
  responsible for it ([CONTRIBUTING](../../CONTRIBUTING.md#ai-assisted-contributions)).
- **Issues:** templates for bugs, features, connector requests; security reports never in public issues.
- **Connectors from the community** go through the conformance kit, a manifest review (fence and effects) and a
  maintainer's review.
- **Documentation** is part of the change: user docs, design docs and ADRs are updated in the same PR.
