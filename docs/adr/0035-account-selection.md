# ADR-0035: Choose the account explicitly, then by local default, then the only one; otherwise refuse with the choices, and always name the account used

- Status: accepted
- Date: 2026-12-06
- Deciders: owner, maintainers
- Related: [24 Accounts inside a profile](../design/24-agent-interface.md#accounts-inside-a-profile),
  [13 REST resources](../design/13-public-api-and-integrations.md#rest-resources),
  [08 Approvals](../design/08-approvals.md), [ADR-0034](0034-profiles-and-folder-map.md)

## Context

A profile can see several accounts (connections) of one service: two GitHubs, two Jiras, several Slack workspaces.
Usually there is one, and then no account name should be needed. When there are several, the owner requires aliases,
defaults per folder, an error listing the choices when ambiguous, and never a silent wrong account.

Aggregators differ: one platform defaults to the most recently connected account unless the app opts into explicit
selection; a password manager CLI defaults to the account signed in most recently; gh toggles between two accounts
and asks when there are more ([24](../design/24-agent-interface.md#what-others-do)). Defaults by recency depend on
history the user can't see.

## Decision

1. **Order:** (1) explicit (`--account`, `service@ref`, the MCP `account` argument, `connection` in the API);
   (2) `KELSO_ACCOUNT_<SERVICE>`; (3) the folder entry's default; (4) the profile's default; (5) the only account of
   the service that this token can see for this op (visibility, token constraints and focus, **never** policy
   outcomes, so a policy change can't move a call to another account); (6) otherwise `account_ambiguous` with
   `choices`. No recency, no ordering, no "first".
2. **No fallback:** a choice from 1–4 that isn't usable fails (`account_unknown`, `outside_focus`).
3. **References** are local aliases (stored against connection ids), server labels or ids; a reference that matches
   two connections is ambiguous.
4. **The gateway applies the order.** Clients turn aliases into ids and send 2–4 in a narrowing-only **view**
   (`Kelso-View`: focus, defaults, pins, note); the gateway adds 5–6 and offers `POST /v1/ops/{op}` with an optional
   connection. A view can't add anything the token can't already use.
5. **Every result and every approval summary names the account** (reference, label and identity), and every result
   says how it was chosen (`chosen_by`: `explicit`, `env`, `folder`, `profile`, `only`).

## Consequences

- The one-account case needs no name in the CLI, MCP, SDKs or apps.
- Adding a second account makes calls that relied on rule 5 fail until a default is set; the error gives the command.
  This is the intended trade: a visible failure instead of a silent switch.
- One implementation of the rule, in the gateway, tested once.
- The view header is a new, small, public contract.
- A second account that policy denies still makes the call ambiguous; the agent names one and the denied one is
  refused visibly. That costs a turn and keeps the choice independent of rules nobody is watching.

## Alternatives considered

- **Most recent or first account as the default:** a silent wrong account, which is what this decision rules out.
- **Pin the account used the first time:** depends on hidden history; a later reader can't tell why.
- **Resolve entirely in clients:** each client would reimplement it, and apps would differ from the CLI.
- **A server-side "default account per service" per user:** useful for apps, but it can't vary by folder; kept as a
  possible later addition to stored views (R4).
