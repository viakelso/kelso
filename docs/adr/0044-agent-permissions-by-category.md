# ADR-0044: Agent permissions by action category; only changes of kelso itself never relax

- Status: accepted
- Date: 2026-12-08
- Deciders: owner, maintainers
- Related: [30 Agent permissions and approving in bulk](../design/30-agent-permissions.md),
  [07 Presets and floor](../design/07-policy-model.md#presets),
  [22 Agent permissions](../design/22-user-interfaces.md#agent-permissions),
  [27 Admin step-up lifetime](../design/27-platforms-and-tenancy.md#admin-step-up-lifetime),
  [28 §5](../design/28-cli-owner-confirmations.md#5-kelso-changes-from-a-cli-with-a-software-key),
  [ADR-0040](0040-cli-owner-confirmations.md), [ADR-0009](0009-policy-rules-with-cel.md)

## Context

What agents may do is set today by one preset per connection, whose columns (risk 2, risk 3, floor) people have to
learn, and by a floor in code that keeps every destructive op at "ask a person", whatever the person wants. People who
want their agent to just work, as it would with a plain MCP server, can't say so; people who want it careful touch
their key for every label. Meanwhile the protections that matter most, that an agent can't give itself more, are
mixed into the same lists as ordinary service ops. And on a machine where agents run, the person's CLI key in a file
is equally the agent's.

## Decision

1. **Four categories, three permissions.** What agents may do is set per action category: `read`, `write` (create
   and update inside a service), `outward` (messages and mail to people, publishing) and **Risky actions**
   (`high_risk`): delete, irreversible changes and granting access. Each is **allowed**, **with confirmation** or **forbidden**.
   The default is read and write allowed, outward and high-risk with confirmation.
2. **Advanced settings below the four**: per-service and per-action overrides, with a service's actions listed by
   short, translatable names from the connector manifests and grouped under the categories; and who confirms. There
   is no confirmation cadence: no per-category batches and no approval windows.
3. **Everything that acts in a service can be fully delegated**, high-risk actions included. Each option carries a
   short explanation. The floor's fixed minimum becomes the `high_risk` default.
4. **The presets become named shortcuts** that set the four (`read-only`, `approve-writes`, `trusted-writes` as the new
   default, `reviewer-assisted`, and a new `full-access`).
5. **What never relaxes is kelso itself**: credentials and access, keys, policies and these settings, new connections,
   trust changes and decisions on other members' requests. They need the person's own touch, today no agent's call
   makes them alone, and they are never in a group with service actions: **an agent must never be able to widen its
   own rights** ([the rule in its three
   parts](../design/30-agent-permissions.md#what-never-relaxes-changes-to-kelso)). An agent may prepare them as a
   change set the owner confirms with one touch over a diff, and the owner may open a short setup mode for one named
   agent with a touch; some changes (minting or widening any token or login, approval decisions, passkeys, members,
   the claim) are never in either, trust changes are never in setup mode, and the two-person rule holds in setup mode
   too: what needs a second person waits for them.
6. **On a CLI with a software-held key** every change of kelso itself needs a passkey touch through the browser
   hand-off of ADR-0040; an admin window there may only be opened by such a touch and covers none of them. The
   residual risk of an open admin window, that any process of the same OS user can make the changes it covers, is
   stated where the window is opened.
7. **Approving in bulk is a UI feature.** The inbox groups pending requests by account, service and action with
   counts and offers "approve all"; opening a group shows every request, and one passkey touch approves the selected
   group. The touch signs a digest of exactly the listed requests, never later ones. Other members' requests,
   internal ops and requests held by the protection against steering are approved one by one; so are risky requests
   unless the person sets them to be groupable (one touch per risky request is a setting, on by default).
8. **Protection against steering agents through other people's text** (the taint gate) is a setting: off (the
   default), ask or per service, described as partial protection: agents can read harmful text outside kelso and send
   data out through tools that don't go through it. Turning it off is a loosening.
9. Loosening any setting needs a fresh touch; tightening applies at once. kelso is pre-release, so nothing here
   carries a migration for existing installs: instances may be redeployed from scratch.

## Consequences

- People choose what agents may do in four rows, in words, and can go as far as a plain MCP server.
- The default lets agents write inside services without asking, which is looser than today's `approve-writes`
  default. Existing installs are not migrated; they are redeployed
  ([30 No migration](../design/30-agent-permissions.md#no-migration)).
- A person who allows high-risk actions accepts that kelso records but doesn't prevent them. Credentials, the
  broker's ceiling, screening, rate limits and audit still hold.
- Many approvals cost one touch per group, after a list that shows each one; a long list invites a quick touch, and
  `allow` is the honest setting for actions a person approves unread.
- A person who turns the protection against steering off accepts that an agent steered by a stranger's text acts
  within its permissions without kelso asking.
- Connectors must ship a short label and description for every op, in English at least.
- The CLI with a file-held key becomes less convenient for admin work: changes of kelso itself go through the browser.

## Alternatives considered

- **Keep presets and the floor in code.** Rejected: people can't delegate fully, and presets read as
  jargon.
- **A fixed list of service ops that never relax** (floor ops, new recipients, access changes
  at a source). Rejected: those act in services and are the person's to delegate; the line that matters is
  whether an agent can change kelso.
- **Trusting a CLI key in a keychain or file for admin changes.** Rejected: an agent on the same machine runs
  the same CLI.
- **A confirmation cadence per category** (each, batch, or a 5 to 15 minute approval window of taps). Rejected:
  settings and windows to learn, and taps without a touch; grouping in the inbox gives the same relief with one
  touch over a visible list.
- **Migrating existing policies** (reading presets as shortcuts, a dry run, `policy migrate`). Rejected: kelso is
  pre-release.
