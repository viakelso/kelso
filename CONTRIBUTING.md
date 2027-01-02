# Contributing to kelso

Thank you for helping. By taking part you agree to the [code of conduct](CODE_OF_CONDUCT.md).

- **A security problem:** never a public issue or pull request; follow [SECURITY.md](SECURITY.md).
- **A bug, an idea, a connector you need:** open an issue with the matching template.
- **A small fix:** open a pull request directly.
- **Anything larger** (a new connector, a change to an API, a protocol, a default or a trust boundary): open an issue
  first, so that the approach is agreed before you spend time on it. A decision that is hard to reverse gets an
  [ADR](docs/adr/README.md).

Contributions are licensed under the [Apache License 2.0](LICENSE), like the project. There is no contributor licence
agreement; you sign off each commit instead ([Sign your work](#sign-your-work-dco)).

The design in [`docs/design/`](docs/design/README.md) is the spec. The files other code builds on, and how they may
change, are listed in [36 Contracts](docs/design/36-contracts.md). Where code and design disagree, the design wins:
report the difference instead of silently picking one.

## Setup

You need GNU make 4.0 or newer (macOS ships 3.81; `make` says what to install), Go (any version from 1.21; the
`toolchain` lines download Go 1.27.5), Node 22 or newer with pnpm 9 (`sudo corepack enable`, or without root
`mkdir -p "$HOME/.local/bin" && corepack enable --install-directory "$HOME/.local/bin"`, a folder on your `PATH`), a
C compiler for `-race`, and Docker usable without sudo or rootless Podman for the test database. No other setup: tools
are built from pinned modules in `tools/` into `.bin/`.

```sh
make tools        # golangci-lint, govulncheck, sqlc, buf, protoc-gen-go(-connect), oapi-codegen, shellcheck, gitleaks
make generate     # regenerate everything generated
make check-changed  # while iterating: the checks for what your branch changes
make check        # the merge gate
```

## The gate: `make check`

`make check` must be green before anything merges. CI (`.github/workflows/check.yml`) runs the same steps in parallel
jobs ([below](#ci)), but the local run is the gate. It fails on any of:

- `gofmt -l` and `go mod tidy -diff` in every module;
- `scripts/no-tenant.sh`: the word "tenant" only where `scripts/no-tenant.allow` keeps it (the name is workspace,
  [29](docs/design/29-workspaces-and-teams.md#the-name-workspace-everywhere));
- `go vet ./...` in every module;
- `buf lint` and `buf format` for the proto;
- `golangci-lint` with `gosec`, `errorlint`, `staticcheck` and the `depguard` module boundaries (`.golangci.yml`);
- `make nobinaries`: no build output is tracked, and no file that `.gitignore` ignores;
- the broker dependency allow-list: `scripts/brokerdeps.sh` runs `go list -deps` on the broker's non-test packages
  and fails on a module not in `broker/ALLOWED_DEPS` or on `pkg/evidence`;
- `go test -race -count=1` over every module's packages, including the database tests;
- `make test-timing`: the tests that need a build without `-race`: the CPU time of screening, and the browser host's memory
  on a damaged file;
- `govulncheck ./...` in every module;
- `make notices`: every dependency built into a release has a licence file (`scripts/notices.sh`);
- `make check-secrets` and `make check-names`: no secret in the history or the tree, and no private name in the tree
  ([below](#private-names-and-secrets));
- generated code up to date: `make generate` must leave the working tree unchanged;
- `make web` (`pnpm check` in `web`): typecheck, ESLint, Vitest, build, and the CSP / Trusted Types build check.

Run single steps with `make fmt`, `make vet`, `make lint`, `make test`, `make test-timing`, `make vuln`, `make brokerdeps`, `make web`.

`make` builds with `-trimpath`, so that worktrees share the Go build cache. For the same when you run `go` yourself, set
`GOFLAGS=-trimpath`; commands with and without it share nothing. A failing `go vet` can then name a file of another
worktree: repeat it with `go vet -trimpath=false`, as `make vet` does by itself.
Run tests with `-count=1` then: Go can otherwise report another worktree's pass when a test reads a file outside its module.
`go vet` can also miss a mistake in a file that build tags exclude when another worktree has passed: in doubt, run it with
`-trimpath=false`.

`make check` first runs the steps that write the tree (`make generate` for the generated-code check, the admin build
the gateway embeds) alone, then five lanes in parallel against one test Postgres: `make check-names` and
`make check-secrets`, the Go analysis, `make test` with `make test-timing`,
`make web`, and the end-to-end stacks (`make e2e-real`, `make sdk-ts-dev`, `make mcp-conformance`). Each line of a
lane's output appears as it comes, prefixed with the lane's name (`[leaks]`, `[go]`, `[test]`,
`[web]`, `[stack]`). `make check
CHECK_JOBS=1` runs the lanes one after another. At the end, pass or fail, it prints how long each step took.

The generated-code check and the admin build are skipped when their inputs (a hash of the files' content, the
toolchain versions and, for the admin, the build in `gateway/internal/webadmin/static`) are the same as when they last
passed in this checkout (`scripts/stamp.sh`; the stamps are in `.bin/stamps`). `make check FORCE=1` runs them anyway;
CI always does (it starts from a clean checkout and sets `CI`), and so does `make release-gate`.

### CI

Every pull request that is ready for review and every push to `main` runs all of `make check`, split into jobs that fit
GitHub's free runners (4 CPUs). A draft runs only `leaks` and `lint`, and instead of `gate` it shows
`draft: full checks not run`. It can't be merged; mark it ready for review to run the rest. A new push, a change between
draft and ready, and closing or merging cancel the pull request's older run.
Another base branch starts no run: whoever changes it pushes or reruns the checks before the merge, and whoever merges
makes sure of it. Each job calls a make target you can run yourself:

| Job                    | Runs                                                                                  |
| ---------------------- | ------------------------------------------------------------------------------------- |
| `generate`             | `make check-part PART=prelude`                                                        |
| `lint`, `analysis`, `stack` | `make check-part PART=<job>`                                                     |
| `go (<shard>)`         | `make test-packages SHARD=<shard>`, and `make test-hooks` in `gateway-2`; `rest` ends with `make test-timing` |
| `web-static`           | `make web-static`                                                                     |
| `web-e2e (<n>)`        | `make web-e2e WEB_SHARD=<n>/2`; a failed run keeps its Playwright traces as artifacts |
| `leaks`                | `make check-secrets`, `make check-names`                                              |
| `gate`                 | nothing; it passes only when every job above succeeded, and is the one to require     |

`scripts/test-shards.txt` says which Go packages each `go` job tests. `make ci-guard`, part of `make check`, fails when a
package is in no shard or in two, or when a step or job is missing from the workflow; a new gateway package needs a line
there. The jobs read the caches `main` saved (`.github/actions/setup`), and only runs on `main` save them.

### Iterating: `make check-changed`

While you work, run `make check-changed` instead: it runs the checks for the files your branch changes against `main`
(`git diff --name-only main...HEAD`, plus uncommitted and untracked files; `BASE=<ref>` compares with another ref), so
a change takes seconds to minutes rather than a full gate. `make check-changed PLAN=1` prints what it would run.

| Changed                                | Runs                                                                                     |
| -------------------------------------- | ---------------------------------------------------------------------------------------- |
| Go files in a module                   | gofmt; `go vet`, `golangci-lint` and `go test -race` on their packages; `go vet` on every package that imports them; `sqlguard` on their packages (SQL stays in the gateway's store, tests included); `brokerdeps` for `broker`, `pkg` and `api` |
| `screen/`, `browser/`                  | also `make test-timing`                                                                  |
| a module's `go.mod` / `go.sum`         | `go mod tidy -diff`, the whole module as above, `govulncheck`                            |
| `web/`                                 | `make web`; also `make e2e-real` for `web/apps/admin`, `make sdk-ts-dev` for `web/packages/sdk-ts` |
| MCP code                               | `make mcp-conformance`                                                                   |
| a file Go tests read by path           | also the Go packages whose files name it (test vectors, schemas, `docs/design/16-operations.md`, ...) |
| any file                               | `make check-secrets`, `make check-names`                                                 |
| Markdown only                          | nothing more: the prelude's Markdown check (`scripts/linkcheck.mjs`: relative links and their `#anchors`, invisible characters) |
| Go files, a `go.mod`, `web/`, `scripts/notices.sh` | also `make notices`                                                          |
| shell scripts, workflows               | shellcheck, actionlint                                                                   |
| workflows, Go files                    | also `make ci-guard`                                                                     |
| proto, OpenAPI, SQL, manifests         | covered by the prelude's generated-code check, which runs when they change               |
| anything else (Makefile, `tools/`, …)  | `make check` in full                                                                     |

It always runs the prelude first (stamped, so usually a few seconds), then its lanes in parallel, and
prints each step's time. It is not the gate: run `make check` before you ask for a merge.

Outside the gate, `make e2e-install` installs a release for real, as root, on Ubuntu LTS and Debian stable containers
with systemd (Docker; [deploy/e2e-install/README.md](deploy/e2e-install/README.md)). CI runs it on changes to the
installer, the host commands and their hints, and nightly; run it yourself when you change those.

## Tests

### What to test

Before you add a test, name the regression it would catch. If you can't, leave it out.

Write tests for:

- every bug fix: the test fails without the fix (revert the fix once to see it fail);
- access decisions: policy, approvals, tokens and delegation, workspace isolation, broker checks. Test what is refused,
  not only what is allowed;
- screening and redaction, and that secrets stay out of logs, errors and responses;
- public APIs, protocols, stored and signed formats, and migrations;
- parsers, limits, boundary cases and races.

An invariant ("a deny rule never widens access") gets a property test. A parser of untrusted input gets a fuzz target.
A flow through several components belongs in `conformance/`.

Don't write tests that:

- only show that a fake was called or returned what it was given. That the broker sent nothing, or sent exactly the
  approved request, is a real result;
- compute the expected value with the code under test, or with a copy of its logic;
- restate a constant, a style or a sentence. A default that affects security or users is behaviour: test what it causes
  ("no matching rule: denied"). Text that agents or programs read is a contract: use a golden file;
- check what the compiler or a library already guarantees, unless security or a contract depends on it;
- repeat a case that is already covered. The gateway and the broker are the exception: each has its own tests for a
  rule both enforce, because one must hold when the other fails;
- exist only to raise coverage.

Use the real entry point and write expected values out. Add a case to the test that owns the behaviour; start a new file
for a new area.

When a test fails, fix the code. Change the test only when the contract changed on purpose, and say so in the pull
request. Never weaken, skip or delete a check to get a pass.

### How tests run here

- **No real services, no network** in tests except loopback. Use `conformance/fakes`: `env := fakes.Start(t)` gives
  in-process HTTPS fakes of GitHub, Slack, Gmail and an OAuth authorization server, the test CA (`env.CA.Pool`), a
  resolver map (`env.Resolve`, e.g. `api.github.com → 127.0.0.1:port`) and a dialer (`env.DialContext`) for the
  broker. Test manifests for the fakes are `fakes.Manifest(id)`. `conformance/managed` has a fake of the gateway itself,
  for products with managed workspaces, and `conformance/pool` one for broker pools, with the cases both must pass.
  It has a fake pool too, with the cases that a pool must pass.
- **No secrets.** The only credential values allowed in tests are canaries from `conformance/testkit/canary`. Each
  contains `KELSOCANARY`; assert that logs, audit entries, rows and responses don't contain it with
  `canary.AssertAbsent`.
- **Database tests use real Postgres**, never a fake store. `testkit.NewDB(t, migrations.FS)` gives the test a
  schema with the migrations applied and connects as `kelso_app` (row-level security applies; set `kelso.workspace` per
  transaction). The schema is in a database of its own, cloned from a template that the first test to need these
  migrations builds. Tests of the migrations themselves, and of what keeps two installs on one database apart, use
  `testkit.NewMigratedDB`, which runs every migration. Both read the admin DSN from `KELSO_TEST_PG`:

  ```sh
  make pg-up                                  # starts kelso-test-pg-<hash of this checkout> (docker or rootless podman); prints the DSN
  export KELSO_TEST_PG=$(scripts/pg.sh url)
  go test ./gateway/...
  make pg-down
  ```

  `make test` and `make check` start it themselves when `KELSO_TEST_PG` is unset and remove it when they finish
  (pass, fail or interrupt); one you started with `make pg-up` stays up until `make pg-down`. `make pg-clean` also
  removes test Postgres containers left by checkouts that no longer exist; `make pg-clean ALL=1` removes every one
  on the machine, including those other checkouts are testing against. Without `KELSO_TEST_PG` a
  database test **fails**, except under `go test -short`, where it is skipped with a message.
- **Browser sign-in** has two layers. The ordinary gateway checks run sign-in, lost-viewer recovery, save confirmation
  and agent reuse with the real worker core and fake browser endpoints. Before merging changes to the worker, browser
  image or live viewer, also run `make browser-sign-in`: its `kelso_container` case uses shipped Chromium and Neko against
  an isolated local page, without any real account or service. It needs Docker 28 or later and about 2 GB of memory. It starts and removes its test Postgres unless
  `KELSO_TEST_PG` names one already running. Record the command and result in the pull request; it is opt-in because it builds images and
  downloads their pinned dependencies. `browser/testkit` is a test-only dependency of the gateway so that this flow
  exercises the actual worker core and transport rather than another implementation of them. Image changes also run
  `make browser-worker` for the worker container and shutdown path, and `make browser-container` for isolation, JPEG,
  input revocation and Chromium saving policies. Export and review the
  [package/source/license inventory](browser/image/README.md#inventory) before image publication; metadata tests and
  cross-compilation alone do not prove native arm64 browser startup.
- **Time** comes from a `testkit.Clock` in tests, never `time.Now()` in code under test (take a `core.Clock`).
- **Golden files** live in `testdata/<name>.golden`; update with `KELSO_UPDATE_GOLDEN=1 go test ./...` and review
  the diff.
- Property tests use `pgregory.net/rapid`.

## Comments

Comment what the code can't show, and say what breaks otherwise. If there is nothing like that to say, don't comment.

```go
// Bad: increment the retry counter.
// Good: without this pause the API blocks the key after five rapid requests.
```

- Worth a comment: a reason, a constraint, an invariant, a required order, or a workaround with a link to the upstream
  issue. Inside a function, one to three lines are usually enough.
- Exported Go names get a doc comment when the signature doesn't say everything: errors, side effects, units, ordering,
  who may call it.
- Link an ADR or a design document for the long reasoning, and keep the constraint itself in the comment.
- Leave out what the code already says, the history of a change, commented-out code, and references that readers can't
  open (private plans, review labels, task numbers).
- Fix or remove a comment that your change makes wrong. Leave unrelated comments alone.

## Generated code and shared files

- Never edit generated files: `api/gen/**`, `gateway/internal/httpapi/gen/**`, `gateway/internal/store/*.go` (sqlc),
  `api/manifests/*/v*.json`, `web/packages/sdk-ts/src/gen/**`. Change the source and run `make generate`.
- Queries live in `gateway/internal/store/queries/<area>.sql`, one file per area. The shared sqlc output
  (`models.go`, `db.go`, `querier.go`) is never hand-merged: whoever merges runs `make generate` on the merged tree
  and commits the result.
- Migrations are new files with a number of their own. It can be below the newest one: the runner applies whatever a
  database hasn't recorded, so branches with different numbers merge in any order. An existing file is never edited,
  comments included: the runner checks its checksum.
  Every new table calls `kelso_workspace_table(...)` and starts its keys with `workspace_id`.
- Contracts ([36](docs/design/36-contracts.md)) may change until the first release, everywhere at once and without
  compatibility code; name each break and its reason in the pull request. After it they change only by addition. The
  check for breaks covers only the connectors' ops so far ([36](docs/design/36-contracts.md#the-contracts-check)).
- kelso ships English only. A locale is added by listing it in `manifest.Locales` and in `langs`
  (`web/apps/admin/src/lib/permissions.ts`), then giving each per-locale table its entry: the connectors'
  `messages/<locale>.json`, the gateway's word tables (`policy`, `admin`), the admin's `*-i18n.ts` and the mock
  gateway's `locales` (`web/apps/admin/mock/health.ts`). The permissions summary sentence
  (`policy.permissionsSummary`) is built in code and needs that locale's grammar there.

## Private names and secrets

Two checks keep out what must not become public. Both are part of `make check`, in a lane of their own, and CI also runs
them in a separate job (`leaks`), the only one that gets the project's list.

**`make check-names`** (`scripts/check-names.mjs`) looks for the words of a private list: names of people, customers or
unreleased projects. It reads every tracked file, and every untracked one git doesn't ignore: the path, the text, and what
escapes, base64, hex and compressed data decode to. The list stays outside the repository. It is UTF-8 with one entry per
line; a line starting with `#` is a comment, `=word` matches whole words only, and the words of an entry with spaces also
match when joined by a line break, `-`, `_` or nothing.

```sh
KELSO_BANNED_NAMES_FILE=~/.config/kelso-banned-names make check-names
```

Without a list it is skipped with a notice, so you don't need one to contribute, and a pull request from a fork passes
CI without it. `KELSO_REQUIRE_BANNED_NAMES=1` makes a missing list a failure, for runs that must have it. The output is
`file:line` and the entry's number, which is its line in the list, never the word itself; a path that contains one,
also inside a longer word or encoded, is printed as `file N`.

It does not read commits, their messages or their authors, and it misses, among others, a single word split over two lines,
8-bit encodings other than Latin-1 and Windows-1251, and text in pictures or WOFF2 fonts. The script's header has the full list.

**`make check-secrets`** (`scripts/check-secrets.sh`) runs the pinned [gitleaks](https://github.com/gitleaks/gitleaks) with
its default rules and `.gitleaks.toml` (needs git 2.35 or newer). It scans

- the diff of every commit in the history of `HEAD`, binary files included, and what merges changed;
- the working tree: tracked files, and untracked ones git doesn't ignore, with what is inside gzip, zip and tar archives,
  which are told by their file names (`.gz`, `.tgz`, `.zip`).

It does not scan commit messages, symbolic links, archives that are only in the history, or the paths gitleaks' default
configuration skips: `go.mod`, `go.sum`, `go.work`, lock files, images, fonts, PDF and Office files, `.bin` and `.exe`
files, `node_modules`, parts of `vendor/`, and `.gitleaks.toml` itself. Its output names files as they are. If it finds

- a real secret: revoke it first, then tell the maintainers as [SECURITY.md](SECURITY.md) says. Deleting it in a later
  commit doesn't help, since the history keeps it. Never add it to an allowlist;
- a test value: use a canary (`conformance/testkit/canary`). Where that isn't possible, add the exact value and its file
  to `.gitleaks.toml` with the reason why it is no secret.

## Module boundaries

Enforced by `.golangci.yml` and `scripts/brokerdeps.sh` ([17](docs/design/17-engineering-standards.md#module-boundaries)):

- `broker` imports only `api`, `pkg`, the standard library and `broker/ALLOWED_DEPS`; never `pkg/evidence`.
- `connectors/*` import only `connectors/kit`, `api` and the standard library (no `net/http`).
- Only `gateway/internal/store` (and the test kit) imports `pgx` or `database/sql`.
- AEAD constructors (`crypto/cipher`, `crypto/aes`) only in `pkg/aead` and `pkg/keywrap`; `pkg/hpke` uses the
  standard library's `crypto/hpke`.
- No `panic` outside tests and the fakes (`forbidigo`); outbound HTTP requests carry a context (`noctx`).
- No `math/rand`; randomness comes from `crypto/rand`.
- `screen` never imports gateway or broker code.

## Commits

- One meaningful, signed-off commit per pull request: a squash merge keeps the commit messages, so fold fixups into it
  before the merge.
- A [Conventional Commits](https://www.conventionalcommits.org/) subject (`feat(gateway): …`, `fix(broker): …`,
  `build: …`) and a body that says why. How to sign off is [below](#sign-your-work-dco).
- Error strings and logs never contain secrets or content.

## Sign your work (DCO)

Every commit needs a `Signed-off-by` line with your name and an e-mail address you can be reached at:

```
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` adds it from your git configuration; `git rebase --signoff main` adds it to the commits of a branch.
With it you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/): you wrote the change,
or have the right to submit it under the project's licence.

## AI-assisted contributions

AI tools are welcome; kelso itself is built with them.

- Say in the pull request which tools you used and to what extent. Commit trailers for tools are neither required nor
  banned.
- You are responsible for your pull request and must understand the change. One that looks like unreviewed generated
  code may be closed.
- Maintainers may re-implement an idea or a fix in their own pull request and credit you as co-author.
- Files that configure agents (`.claude/`, `.agents/`, `.mcp.json`) can run code on a contributor's machine. They are
  reviewed like code, and only a maintainer adds them.

## Pull requests

- Fill in the [template](.github/PULL_REQUEST_TEMPLATE.md): what and why, how you tested it, AI use, and a short security
  review.
- Review your own change for correctness, security and performance before you ask others to.
- Keep a pull request to one change, with its tests and its documentation. Users notice it? Add a line to
  [CHANGELOG.md](CHANGELOG.md).
- Run `make check` before you ask for a merge, and say in the description what you checked.
- If the change touches a security-critical path ([17](docs/design/17-engineering-standards.md#security-review)), say
  which in the security review.

## Dependencies and copied code

- Prefer the standard library. A new dependency needs a reason in the pull request; one for the broker also needs an
  entry in `broker/ALLOWED_DEPS` and an ADR note.
- Code built into a binary or the web admin must be under a permissive licence (Apache-2.0, MIT, BSD, ISC). Ask before
  adding anything else, also for tests and tools.
- Releases collect the licences of dependencies themselves (`scripts/notices.sh`, which fails when one has none). Code
  you copy or adapt from another project goes into [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) with its source
  and full licence text.
