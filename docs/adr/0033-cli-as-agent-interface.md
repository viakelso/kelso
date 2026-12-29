# ADR-0033: The CLI is an agent interface: service commands with schema-typed key=value fields, a compact catalog, and errors that say what to run next

- Status: accepted
- Date: 2026-12-06
- Deciders: owner, maintainers
- Related: [24 Command grammar](../design/24-agent-interface.md#command-grammar),
  [22 The CLI](../design/22-user-interfaces.md#the-cli),
  [13 Errors](../design/13-public-api-and-integrations.md#errors), [ADR-0021](0021-api-first-user-interfaces.md),
  [ADR-0036](0036-mcp-shape.md)

## Context

Many users prefer to give agents a CLI rather than MCP: MCP servers are configured per client and project, and a
global server puts every tool definition into the agent's context. On kelso's own catalog one MCP tool per op costs
about 380 tokens, a compact signature line about 26 ([24](../design/24-agent-interface.md#large-tool-sets-and-context)).
An agent with a shell can also filter results in code, the pattern model providers and gateways now recommend for
large tool sets.

R1 has generated op commands with one flag per input property, and `kelso call <connection> <op> --input <json>`.
The owner finds `call` noisy (the service is named in both the connection and the op), JSON in shell words error-prone
for agents, and discovery poor. Practice in mature and agent-facing CLIs: non-interactive, JSON on stdout, distinct
exit codes, layered help with examples, errors that name the next command, HTTPie-style `key=value` items,
commands generated from schemas (the Google Workspace CLI builds its tree from discovery documents).

## Decision

1. **Grammar:** `kelso <service>[@<account>] <noun>… <verb> [key=value…] [flags]`, generated from the catalog.
   Items are typed by the op's input schema (`number=412` is an integer; a property that allows strings takes text);
   `key=value` is always literal, so a value starting with `@` is text; `key:=json` for raw JSON; files only through
   the explicit `key@=path`, `key@=-` (stdin) and `key:@=path` (JSON); `a.b=v` for nested object properties; arrays by
   repeated keys, never by splitting on commas. R1's `--key value` flags and `--input` stay; items and flags override
   `--input`, and an item and a flag for the same key is a usage error.
2. **Files never carry kelso's own secrets:** a file item or `--input @path` inside the kelso config or state
   directory, a profile directory or a key file is refused, and so is, for a caller without a terminal, a file outside
   the working directory's subtree (not when that is the home directory or above it), the temporary directory and
   the folder's `read_roots`. The check is made on the opened file, not on a path checked before opening. The
   gateway's outbound checks also refuse values with kelso's own token prefixes; generic formats (`whsec_`, PEM keys)
   are not refused, because ops that set CI or deploy secrets carry them.
3. **`kelso call <op> [items] [--account …]`** is the low-level form, op first, account optional. R1's
   `kelso call <connection> <op>` form is dropped before the first release, because connection labels may contain dots.
4. **Discovery:** `kelso status`, `kelso catalog` (one documented line per op: path, typed fields, class and policy
   outcome preview), `kelso search`, `kelso describe`, and `--help` on every level, all generated from the catalog.
5. **Output:** op results are JSON (data; `--envelope` for the whole response, which names the account); messages on
   stderr only when they carry information; errors keep R1's exit codes and add `choices` and `next` to the problem;
   `next` is an array of argv arrays built only from the caller's arguments and kelso's own references.
6. **A shipped skill** (`kelso skill install`) teaches the grammar and points at the run-time discovery commands; it
   lists no ops.

## Consequences

- An agent can use every service with one global skill and no tool definitions in context until it asks.
- Command lines become shorter and need no JSON escaping for scalar and list inputs.
- The catalog line format and the item syntax are public contracts, covered by snapshot tests and versioned with the
  CLI.
- Two ways to give a field (items and flags) must stay consistent; the parser refuses mixing on the same key.

## Alternatives considered

- **Keep `--input` JSON as the main path:** generic, but the escaping errors the owner observed remain. Kept as an
  option only.
- **Flags only (R1):** works, but collides with global flag names (R1 needs `--in-<name>`), and is longer.
- **Separator-typed items as in HTTPie** (`=` string, `:=` everything else, `=@` a file): kelso has the schema, so
  typing by schema avoids a class of errors; `:=` stays for raw JSON. HTTPie's `key=@file` was not taken, because
  agents' commonest writes start with a mention (`body=@octo …`), which would read a file of that name.
- **A separate "agent CLI" binary:** two tools to keep consistent; the same CLI serves both audiences.
