# ADR-0036: One kelso MCP server per profile, sized by a token budget: direct tools when small, search and call by class otherwise

- Status: accepted
- Date: 2026-12-06
- Deciders: owner, maintainers
- Related: [24 MCP](../design/24-agent-interface.md#mcp),
  [13 MCP surface](../design/13-public-api-and-integrations.md#mcp-surface),
  [09 Catalog conventions](../design/09-connectors.md#catalog-conventions), [ADR-0035](0035-account-selection.md)

## Context

R1's `/mcp` serves one tool per visible op and switches to discovery tools above 40. Measured on kelso's catalogs, a
tool with its schemas costs about 380 tokens, so a catalog of 259 ops would be about 98,000 tokens. The MCP client
best practices recommend progressive discovery once tool definitions take a significant share of the context (they
give 1–5% as an example); providers ship tool search with deferred loading; gateways and aggregators use per-service
endpoints, namespaces, virtual servers, search-then-execute meta tools, or code mode
([24](../design/24-agent-interface.md#what-others-do)). Adding or removing tools mid-conversation invalidates prompt
caches. MCP roots, which could tell a server the project directory, are deprecated as of 2026-07-28.

## Decision

1. **One server per profile**: `kelso mcp` resolves profile, folder, focus and account defaults as the CLI does
   ([ADR-0034](0034-profiles-and-folder-map.md)) and sends them as the view; `--folder` and `--profile` make the
   choice explicit where the host doesn't start servers in the project directory.
2. **Sized by tokens, not only by count:** direct tools while the serialised list fits a budget (default ~5,000
   tokens, at most 40 tools); otherwise R1's discovery tools (search, describe, one call tool per class) plus pinned
   ops. Direct tools are compact (no `outputSchema`) and the size is estimated conservatively at bytes/3, so the
   default holds **about a dozen direct ops**: a narrow focus, not a whole service. Discovery with pins is the
   usual mode at the default. The budget and pins are set per folder or profile.
3. **Accounts** appear as an `account` enum argument (`kelso_account` when the op has an `account` property) only
   when a service has several usable accounts, with the default and identities in its description; without a default
   it is required, and a call without it is an error with the choices.
4. **Generated server instructions**, at most ~400 tokens: profile, folder note, accounts and defaults, approvals,
   markers. `kelso_session_info` reports the same.
5. **Per-service servers** are the same server with a narrower focus (`--services`), not a separate design.
6. **Remote clients** narrow with stored views (`/mcp?view=`), narrowing only, in R4.
7. The tool list changes only when the catalog changes.

## Consequences

- One global MCP entry gives every project a small context, with the default profile. Per-folder behaviour (profile,
  note, focus, account defaults) needs a host that starts the server in the project directory, or a per-project entry
  with `--folder`; without either, the server says that no folder entry matched, and refuses to guess when several
  profiles could apply.
- At the default budget a focus of more than about a dozen ops uses discovery; people who want more direct tools
  raise the budget.
- The gateway needs a size estimate of tool lists and the view; the R1 count threshold becomes a cap.
- Agents in discovery mode spend a turn or two per new op; pins remove that for frequent ones.

## Alternatives considered

- **One server per service:** small lists, but one entry per service and project: the configuration burden this
  design avoids.
- **Always discovery:** smallest, but costs turns for a narrow focus and hides tool annotations hosts use for
  confirmation.
- **A larger default budget (~15,000 tokens):** direct tools for one or two services, at ~7% of a 200k context. The
  small default leaves the context to the task; the budget stays configurable.
- **Rely on host-side tool search:** not every host has it, and kelso can't tell; it complements this design.
- **Code mode in kelso:** needs a sandbox kelso would have to run and secure; agents with a shell already get it
  through the CLI.
