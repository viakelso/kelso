# The official MCP conformance suite, pinned

`@modelcontextprotocol/conformance` at an exact version, with its `pnpm-lock.yaml`, so every run uses the same
suite and the same dependencies. `make mcp-conformance` installs it here (`pnpm install --frozen-lockfile`) and
runs it against kelso's MCP surface through `conformance/e2e` `TestMCPConformance`; the harness, the relay, the
stdio bridge and the expected failures are in `conformance/mcp`.

- **Install scripts.** None of the locked packages needs one; `.npmrc` sets `ignore-scripts` and the target passes
  `--ignore-scripts`, so a lockfile update can't bring one in unnoticed.
- **Version.** `0.2.0-alpha.12`: the first published line that carries the frozen requirement set of the revision
  kelso pins (`2026-07-28`) and of the previous one (`2025-11-25`),
  run with `conformance server --requirements <revision>`. The `latest` tag (0.1.x) predates the 2026-07-28 revision.
- **Offline.** After the install nothing leaves the machine: node loads `offline.mjs` before the suite (through
  `NODE_OPTIONS`, so child processes and workers load it too), which refuses every TCP connection, UDP send and DNS
  query that isn't loopback and prints `kelso-offline: refused …`; the runner fails a run that printed it.
- **Updating.** Change the version in `package.json`, run `pnpm install --ignore-scripts` here, review the lockfile
  diff, check the packages' registry signatures and provenance (`npm audit signatures` in a scratch install of the
  same lockfile), run `make mcp-conformance`, and review `conformance/mcp/expected-failures.json` against the new
  scenarios. The suite fails a run on a baselined scenario that now passes fully, so those entries can't go stale;
  it does not report a baselined scenario whose checks now end in warnings (SHOULD-level), so the baseline also
  absorbs warnings: re-check entries by removing them and running the target.
- **Scope.** A green run means conformant except the expected failures; the official suite doesn't exercise
  `tools/call` against kelso (see `conformance/mcp`).
