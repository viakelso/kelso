# 30. Agent permissions and approving in bulk

> **State:** built, except the browser hand-off for changes of kelso from a CLI with a software key
> ([below](#kelso-changes-from-the-cli)) and the admin window it mentions
> ([27](27-platforms-and-tenancy.md#admin-step-up-lifetime)). The decision is
> [ADR-0044](../adr/0044-agent-permissions-by-category.md).

A client app built on kelso (for example one that shows a person's issues, messages and mail with agents working on
them) shows many small approvals: an agent labels ten issues, drafts replies, moves cards. With one confirmation for
each of them, and a preset per connection whose columns people have to learn, a person who watches an agent work for
ten minutes touches their key a dozen times and starts approving without reading, and a person who wants their agent
to just work, as it would with a plain MCP server, can't say so.

This note gives the person one plain control, **what agents may do**, per category of action, and one inbox feature,
**approving a group of requests with one touch** after seeing every request in it. Neither reaches kelso itself:
changing credentials, keys, these settings or trust always needs the person, so no setting lets an agent give itself
more.

## Words

| Term | Meaning |
|---|---|
| **Category** | One of four kinds of action every op falls in: `read`, `write`, `outward`, `high_risk` (shown as **Risky actions**), derived by the gateway from the op's definition and the call ([below](#categories)). |
| **Permission** | What a category's ops do: `allow` (shown as **Allowed**), `ask` (**With confirmation**, "Ask me" in the UI) or `deny` (**Forbidden**). |
| **Permission settings** | The four permissions, the overrides per service and per action, who confirms, and the protection against steering; kept in the workspace's policy ([Policy shape](#policy-shape)). |
| **Shortcut** | A named set of the four permissions: the former presets, plus `full-access` ([Shortcuts](#shortcuts)). |
| **Touch** | One confirmation by the workspace's method ([05 Confirmations](05-identity-and-tokens.md#confirmations)): a passkey assertion or a fresh upstream sign-in. |
| **Group** | Pending requests the inbox shows together because they share an account, a service and an action; one touch approves the requests listed in it ([Approving in bulk](#approving-in-bulk)). |
| **kelso changes** | Changes to kelso itself, which no setting delegates ([below](#what-never-relaxes-changes-to-kelso)). |

## Why

- A preset per connection with columns for reads, risk levels and a fixed floor has to be learned, and it can't say
  "let my agent just work".
- A touch per request makes a person who watches an agent for ten minutes touch their key a dozen times, and approve
  without reading.
- The taint gate ([07](07-policy-model.md#taint-gate)) was always on, also for people who read nothing written by
  strangers.

## Rules

1. **Four categories, three permissions each.** `read`, `write`, `outward` and `high_risk` are each `allow`, `ask`
   or `deny`. The **default** is the middle setting: `read: allow`, `write: allow`, `outward: ask`, `high_risk: ask`.
2. **Everything that acts in a service can be fully delegated.** A person may set every category to `allow`, as with
   a plain MCP server, high-risk actions included. Each choice comes with a one-line explanation of what it lets
   agents do ([22](22-user-interfaces.md#agent-permissions)).
3. **Advanced settings** sit below the four: overrides per service (connection) and per action, and who confirms
   ([Advanced settings](#advanced-settings)).
4. **The presets become shortcuts** that set the four permissions ([Shortcuts](#shortcuts)).
5. **Protection against steering agents through other people's text** is a setting: off (the default), ask or per
   service. It is partial protection, and the page says so ([below](#protection-against-steering)).
6. **Loosening needs a fresh touch**, bound to the new settings: any permission or override moved toward `allow`,
   the protection turned off. Tightening applies at once, without a touch. Loosening is a kelso change: an agent can
   propose it, never make it on its own.
7. **Approving in bulk is a UI feature, not a setting.** The inbox groups pending requests by account, service and
   action with counts and offers "approve all"; opening a group shows every request in it, and one touch approves
   exactly the listed requests, never later ones ([Approving in bulk](#approving-in-bulk)).
8. **What never relaxes is kelso itself.** Changes to credentials and access, keys, policies and these settings, new
   connections, trust, and decisions on other members' requests always need the person's own touch, are never an
   approval an agent can get, and are never in a group with service actions
   ([below](#what-never-relaxes-changes-to-kelso)). With a CLI key held in software they need a passkey touch through
   the browser hand-off ([below](#kelso-changes-from-the-cli)).
9. **Agents may set kelso up for the owner.** An agent may prepare any kelso change as a proposed change set,
   which the owner confirms with one touch over a clear diff; or the owner may open a time-limited setup mode for one
   named agent with a touch ([Agent-driven setup](#agent-driven-setup)). OAuth sign-ins still need the person in the
   browser.
10. **An admin window never covers approval decisions**, and no approval covers an admin change. They are separate
    records, opened by separate touches.

## Categories

The gateway derives an op's categories from its manifest ([09](09-connectors.md#operation-definition)) and the call,
never from the requester:

| Category | Shown as | What falls in it | Examples |
|---|---|---|---|
| `read` | Read | reads (`kind: read`) | list issues, search mail, read a file |
| `write` | Write | writes of risk 1 or 2 without effects, or whose only effect is `outward`: changes inside the service that reach no new person, and small visible ones the manifest rates low risk | label an issue, move a card, save a draft, create a branch, react, close an issue |
| `outward` | Outward | writes of risk 3 or 4 with the `outward` effect, and risk 3 writes without effects: what other people receive or see | send mail or a message, comment where others read, publish, edit a published comment |
| `high_risk` | **Risky actions** | writes with any of the effects `destructive`, `irreversible`, `security`, `money` or `cost`, and risk 4 ops: deleting, changes that can't be undone, and granting access | delete an issue or a repository, merge, pay, share a document, add a collaborator, set mail forwarding |

- The UI describes `high_risk` as "Delete, make changes that can't be undone, or give someone access". Payments
  count as changes that can't be undone.
- **An op in several categories gets the strictest of their permissions.** An outward op that is also irreversible
  (a message that can't be unsent and deletes a thread) is in `outward` and `high_risk`; with `outward: allow` and
  `high_risk: ask` it asks.
- **What isn't known exactly counts as every write category.** A write whose effects include one the gateway doesn't
  know, an unmatched raw write and a tier-2 tool call classified as a write are in `write`, `outward` and
  `high_risk` at once, so a new effect or a manifest mistake never lands in a looser category. A tier-2 tool that is
  not classified is refused ([07 Floor](07-policy-model.md#floor)): classifying it is a kelso change.
- Editing content others already see changes what they read, so such an op is `outward`; the manifest lint
  (`manifest.Lint`) requires `outward` on edit verbs of published content, and `security` on ops whose verb or route
  changes access (`collaborator`, `permission`, `share`, `member`, `key`, `token`, `forward`).
- **Explicit ops** ([09](09-connectors.md#operation-definition)) are in their category, but a category's `allow`
  doesn't reach them ([07](07-policy-model.md#presets)): an explicit op runs only under a per-action override or a
  rule that allows it, unless [marked actions follow](#how-far-allow-reaches). `ask` and `deny` reach them. Opening a [browser profile](38-browser-sessions.md) asks where only
  some of the categories are allowed, unless risky actions are denied, and doesn't with [`full-access`](#shortcuts).
- **A category's `allow` reaches what is known**: a connection's ops, and raw requests and tool calls that a route, a
  pattern or a pinned definition classified ([31](31-rules-and-reach.md#decide)). Anything else is decided by the setting
  for requests kelso doesn't recognise, so a category set to `allow` alone never opens the raw tier or an MCP server's
  tools that no one looked at.
- The categories are shown with every approval, on the settings page (each with the connected services' own actions
  in it) and by `kelso policy explain`.

## Permission settings

### The three permissions

| Permission | Means | UI label |
|---|---|---|
| `allow` | agents do it without asking; every call is still screened, rate-limited and in the audit log | Allowed |
| `ask` | the call waits for the person's confirmation ([08](08-approvals.md)) | Ask me |
| `deny` | the call is refused with the category named (`permission_denied`, detail `category: outward`) | Forbidden |

What still applies under every permission, `allow` included: the connection's ceiling at the broker
([06](06-broker-protocol-and-grants.md)), the token's scopes and connections, the content pipeline and data rules
([10](10-content-pipeline.md)), rate limits, the audit log, the protection against steering unless the person turned
it off ([below](#protection-against-steering)), and rules written in the policy editor.

### How far allow reaches

Four settings beside the four categories say how far their `allow` goes, for the workspace and for one connection. The
default of each is the strict one. The connection's ceiling, a token's limits and the protection against steering hold as
before.

**What is guaranteed.** None of the four allows what a category asks for or refuses, nor an action kelso recognises that its
own setting or a rule asks for or refuses. **What kelso can't tell apart:** an action sent as a raw request or in GraphQL
that no route and no pattern describes. So with `unknown: allow` every change kelso doesn't recognise asks on a connection
where a single action or a rule on actions is stricter, unless a rule allows `op.known: false`
([31](31-rules-and-reach.md#unknown-requests)); full access with nothing stricter never asks.
A rule that asks or refuses by path, GraphQL root or tool (`match.http`, `match.graphql`, `match.mcp`) holds for that door
alone: the same action through another door isn't held back by it, and it makes no unknown change ask. To hold an action
back at every door, give it its own setting or name it with `match.op.id`: it then holds wherever kelso recognises the
action, and unknown changes ask. An unknown read follows *Read*, also where a single read is refused.

| Setting | Values | Default |
|---|---|---|
| `marked` | `own_choice`: an [explicit op](09-connectors.md#operation-definition) needs its own setting or a rule. `follow`: it follows its categories like the others | `own_choice` |
| `unknown` | what happens to [requests kelso doesn't recognise](31-rules-and-reach.md#unknown-requests): `deny`, `reads`, `reads_ask`, or `allow`, where they follow the categories | `deny` |
| `sensitive` | sign-in codes, sign-in links, sign-in mail and keys that kelso recognises in what a service returns. `hold`: taken out. `mark`: they reach the agent, marked ([10](10-content-pipeline.md#sensitive-text)); whoever tricks this agent can use such a code. `mark` also opens a service's own tools that are [closed because kelso can't filter them as well](31-rules-and-reach.md#operations-through-a-tool) | `hold` |
| `tool_definitions` | `pinned`: a service's own tool is known only on the definition the owner pinned. `any`: its pattern makes it known on [whatever definition the server has now](31-rules-and-reach.md#custom-mcp-servers) | `pinned` |

A [shortcut](#shortcuts) writes all four out: `full-access` the loosest values, every other the defaults. For the workspace
a default is stored as absent, so it is the same version as one that doesn't name it; a connection keeps its own. Setup mode
can't set `unknown: allow`, `tool_definitions: any` or `sensitive: mark`, so it can't apply `full-access` either.

### Advanced settings

Below the four, folded by default:

- **Per service.** Advanced settings are per connected service. A connection may set any of the four differently
  from the workspace ("Mail: outward Forbidden"), and below that it lists **its actions by human names**, grouped
  under the four categories, each Allowed, Ask me or Forbidden: under GitHub, *Write*: "Move issues between
  statuses", "Label issues"; *Outward*: "Comment on issues"; *Risky actions*: "Delete issues". An action set here
  is a per-action override ("GitHub `github.issue.delete`: Allowed"); one left alone follows its category and shows
  it ("as High-risk: Ask me"). This is also how an explicit op is allowed. An override set to `ask` or `deny` also
  applies to a raw request matched to the op's route, so a forbidden action stays forbidden through a raw rule; an
  `allow` override never opens the raw tier.
- **An override holds for the op as it was when set.** A per-action override toward `allow` (or a looser one than
  its category) records the op's categories at that moment. If a later manifest (a kelso or connector upgrade) adds a
  category to the op, for example `write` gaining the `destructive` effect, the override stops applying, the op
  follows its stricter categories, and the page marks it "Changed since you set it" until the person sets it again
  (a loosening, with a touch). So an upgrade can't carry an old `allow` onto a more dangerous op.
- **Overrides follow the connection, not its label.** `services` holds connections by id
  ([07](07-policy-model.md#connections-by-id)), so renaming connections (an admin change, not a kelso change) can never
  move a looser entry onto another connection or a stricter one off it.
- **Action names come from the manifest.** Every op carries a short user-facing label and a one-line description
  ([09](09-connectors.md#operation-definition)), translatable: English is required, other locales
  ship as the connector's message catalog and fall back to English. Ops that differ only in ways people don't see
  (`google.message.send`, `google.draft.send`) may share a label and appear as one action, set together, and only
  when they have the same categories and the same `explicit` flag: lint requires it and the gateway checks it when it
  loads the manifest, so a shared label can never put a high-risk op into a row the person allowed as a write. A
  label is the connector's words, not a promise: the row also shows its category, which the gateway derives from the
  op's effects.
- **Who confirms.** For `write` and `outward` under `ask`: the person only (default), or the person or a reviewer
  agent ([08](08-approvals.md#who-may-decide)). `high_risk` under `ask` is always decided by a person: a person who
  wants no human decision sets it to `allow`.
- **One touch per risky action** (`high_risk_touch`): `each` (default) keeps every risky request out of groups, one
  touch each; `group` lets risky requests be approved in a group like any other
  ([Approving in bulk](#approving-in-bulk)). Moving it to `group` is a loosening.

Resolution is by specificity: for the action itself, a per-action override wins over a per-service one, which wins over
the workspace's four. The resolved permission is one generated rule in the decision; rules the policy editor holds
combine with it as today, the most restrictive outcome winning ([07](07-policy-model.md#outcomes-and-evaluation)). So a
person's `allow` doesn't undo an admin's hand-written `ask`, and the settings page says so on the categories it affects
("A policy rule asks before GitHub merges").

An action that covers another one ([07](07-policy-model.md#covered-ops)) also follows the other one's setting: with
*Outward* on Ask me, everything that sends asks. An override on the action itself holds against the other one's
*category*, but not against an override or a rule on the other one: with replies on Telegram allowed, replies run and
new messages ask; with new messages forbidden by an override, replies are refused too. Since an override set to `ask`
can so take the place of a category's `deny`, or of *Send as you* on `deny`, setting one counts as a loosening then.

### Protection against steering

**Protection against steering agents through other people's text** is the taint gate of
[07](07-policy-model.md#taint-gate) as a setting. When an agent has read, through kelso, text written by someone the
workspace doesn't trust (a mail, an issue comment, a shared document), kelso asks before that agent sends or
publishes anything, and refuses opaque writes after it.

| Value | Means |
|---|---|
| **Ask** | the taint gate as in [07](07-policy-model.md#taint-gate): after untrusted text, writes that reach a public sink ask, and after a detector hit every write asks, one request per call |
| **Off** (default) | the gate raises nothing: what the four categories say decides. Taint is still computed, shown on each request and kept in the audit log |
| **Per service** | each connection is set to Ask or Off on its own; the workspace's value is the default for new connections |

In the policy it is `permissions.steering` (`off` or `ask`) and, per connection,
`permissions.services.<connection>.steering`, which wins over the workspace's for that connection; a connection without
its own value follows the workspace's. The settings page shows **Per service** when any connection's value differs
from the workspace's. When it is off for a call's connection the gate raises nothing, its opaque-write refusal
included: what the permission settings, the floor and rules say decides, and the explanation says the gate was off.
A highly tainted session's asks still can't be approved in a group. When it is ask, a high-risk call the gate makes
ask is still decided by a person ([Permission settings](#permission-settings)). A person confirms every ask of the
protection, also where a setting or a rule asks as well and lets a reviewer agent confirm.

The page describes it honestly, next to the control: "Partial protection. kelso asks before an agent that read other
people's text through kelso sends or publishes something. It can't see what agents read elsewhere (a web page, a
file, another tool), and it can't stop an agent from sending data out through tools that don't go through kelso."

- Turning it off, for the workspace or a service, is a loosening: a touch bound to the new settings, a kelso change.
  Like a trust change, it is never made in setup mode, only by the person or in a change set the owner confirms
  ([Never in setup](#never-in-setup)).
- Marking sources and authors trusted ([10](10-content-pipeline.md#source-trust)) stays as it is: a narrower way to
  keep the protection on and stop it asking about one sender.
- Requests the protection holds are approved one by one, never in a group ([below](#approving-in-bulk)).

### Send as you

**Send as you** is a fifth row beside the categories, for messages and edits an agent sends from a person's own chat
account. It applies to an `outward` call on a connection whose connector tells people from bots (the manifest's
`account.kind`: Slack, Mattermost) and whose account isn't a bot (a person, or a kind the probe hasn't reported
yet). Reactions are risk-2 writes, not `outward`, so they don't count; edits of a message are `outward` and do. The
strictest of it and the call's categories decides, so `outward: allow` lets the bot post freely and still asks
before an agent posts as the human.

- In the policy it is `permissions.send_as_you` and, per connection, `permissions.services.<connection>.send_as_you`.
  Left out, it is what the four permissions' shortcut sets: **Allowed** for `full-access` (full access means full),
  **Forbidden** for `read-only`, **Ask me** otherwise; a connection that sets all four of its own follows its own
  four, else the workspace's. A value equal to that is left out of the stored version, so a version stored before
  the setting keeps its hash, and the page shows the shortcut while the value is the shortcut's.
- An ask it raises is the person's to confirm: a reviewer agent never confirms a message sent as a person.
- Loosening it, for the workspace or a connection, is a loosening like a category's: a touch.

### Shortcuts

The presets become named shortcuts. Choosing one sets the four permissions (and, for `reviewer-assisted`, who
confirms); afterwards the page shows which shortcut the settings match, or "Custom".

| Shortcut | `read` | `write` | `outward` | `high_risk` | Notes |
|---|---|---|---|---|---|
| `read-only` | allow | deny | deny | deny | |
| `approve-writes` | allow | ask | ask | ask | |
| `trusted-writes` (**default**) | allow | allow | ask | ask | the middle setting |
| `reviewer-assisted` | allow | ask, a reviewer may confirm | ask, a reviewer may confirm | ask | |
| `full-access` | allow | allow | allow | allow | like a plain MCP server: agents act with the connected accounts' full rights |

- **One default.** `trusted-writes` is the default everywhere: it is *Balanced* on the permission settings page
  ([22](22-user-interfaces.md)) and what a new workspace starts at (`policy.DefaultShortcut`). A connection
  created or adopted without a shortcut follows the workspace's four, now and after they change: on the page, where
  the forms start at *As the workspace*, as in the CLI and the API. The settings page and the connection forms name
  the same shortcut values and mean the same four permissions; tests pin both
  (`policy.TestDefaultShortcutIsBalanced`, the admin's `lib/presets.test.ts`).
- `full-access` also writes out [how far `allow` reaches](#how-far-allow-reaches): `marked: follow`, `unknown: allow`,
  `tool_definitions: any` and `sensitive: mark`. What it does stands in the settings, never in the name alone: settings that allow all four
  without these four, such as those made before them, show as *Full access* and stay as they are. The page then says what
  is still held back, with one button that adds it, which is a loosening like any other. It leaves the protection against
  steering as it is. The one exception is opening a
  [browser profile](38-browser-sessions.md#settings): it doesn't ask where all four and "Send as you" are allowed.
- Settings that match any other shortcut but for a looser reach are *Custom*: the name of a strict set-up would promise what
  isn't there. The page names the shortcut and what goes beyond it ("Reaches further than Balanced: requests kelso doesn't
  recognise.").
- The owner's entry of a [personal connection](14-team-mode.md) keeps the shortcut's word, for the four permissions alone.
  The four settings stand beside it in the entry; one that names only `full-access` lets through what it did before. An
  admin's own setting for that connection caps them as it caps the four.
- A shortcut may be applied to the workspace or to one service. Applying a looser one is a loosening (a touch whose
  dialog lists what changes, category by category).
- Before a loosening in the web admin, the dialog names the person's signed-in devices, agents and connected apps that the
  change reaches at once: those that may make such a call on a connection that gets looser. One that may only read isn't
  named for a looser write. The list goes by what the pages Devices and Apps know, so it says "within what each of them was
  given". The settings page shows it before that too, and adds that other members' agents are reached. If the list can't be
  read, both say so, and that it holds for all. It is also said when a personal connection follows the workspace again.
- A connection with values of its own, as any shortcut writes them, keeps them when the workspace's change, also when that
  is a tightening. The page says so under the workspace's settings, and the CLI after a change, with the connections' names.
- `full-access` shows its explanation before the touch: "Agents can do anything your connected accounts can,
  including deleting and sending, without asking. kelso still keeps your credentials away from them, screens
  content and logs every call, but it can't undo what an agent did." Below it, the page and the dialog say what still
  stops an agent, by what the active brokers allow new connections: a new connection can still only read (with the
  brokers' names where that holds for some of them), or, where every broker allows changes or has the owner confirm
  each new connection, only that a broker's own limits still hold. To someone who can't see the brokers, and while an
  active broker is offline and so doesn't report how it is managed, it is a condition: a new connection can still only
  read unless changes were allowed on its broker.

### What never relaxes: changes to kelso

These are **kelso changes**. They are not approvals of an agent's call: no op of any connection performs them, no
category, override or shortcut names them, and no setting, policy version, plugin, `ApprovalRouter` or client app
includes them. Today no agent holds these rights. Each needs the person's own touch, is never in a group with service
actions, and an agent's token can't make one (its scopes hold no `admin:*`). An agent may **prepare** them for that
touch, and the owner may let one named agent make them for a short time ([Agent-driven setup](#agent-driven-setup));
both start with the owner's touch. A web admin window covers none of them except new connections, credential
replacement and agent logins, which the window of [27](27-platforms-and-tenancy.md#admin-step-up-lifetime) (planned)
would cover; on a CLI with a software key no admin window covers any of them.

1. **Credentials and access**: connecting, replacing or rotating a credential; agent logins, PATs and app consents
   and their grant rules; members and roles; passkeys and approvers; the confirmation method.
2. **Keys**: the workspace's keys, broker enrolment, the gateway identity, app registration.
3. **Policies and these settings**: any policy version that widens, any loosening of permission settings, turning
   the protection against steering off.
4. **New connections**, and moving a connection to another broker or group.
5. **Trust changes**: marking a source or author trusted ([10](10-content-pipeline.md#source-trust)), classifying a
   tier-2 tool, owner transfer, the two-person rule.
6. **Approvals of other members**: a decision on a request whose chain is rooted at another member (in a team, an
   approver deciding a colleague's agent) is one touch per request (`not_own`), never in a group.

The list is code, not data, and a router may only add to it. The rule behind it: **an agent must never be able to
widen its own rights**. It has three parts:

1. An agent never raises its own rights without somebody else's yes.
2. An agent never passes on more than it was explicitly given to administer.
3. An agent that another agent made, or whose key that one set, counts as that agent itself. So do all agents of one
   maker, and the maker. Otherwise an agent could make a second one, keep its key and let it do what it may not do itself.

For people the first part holds only where the [two-person rule](14-team-mode.md#approvals-in-a-team) is on, and as far
as that rule reaches; otherwise every admin changes their own rights, also where there are several. And people approve
what their own agents ask. Everything else, every op an agent runs in a service, is the person's to delegate.

### kelso changes from the CLI

> Planned: the CLI doesn't treat a software-held key differently yet, and there is no admin window.

An agent on the same machine can run the kelso CLI itself, as the same OS user, with the same config directory. A CLI
key held in a file, or in a keychain or TPM that signs without asking for presence, is as available to that agent
as to the person, so **a software-held key gives no protection against an agent on the same machine**. Therefore:

- **With a software-held CLI key, every kelso change needs a passkey touch through the browser hand-off**
  ([28](28-cli-owner-confirmations.md#5-kelso-changes-from-a-cli-with-a-software-key),
  [ADR-0040](../adr/0040-cli-owner-confirmations.md)): the CLI prints the change and a check code, the hand-off page
  renders the change from the gateway's own bytes, and the person types the code and touches the passkey in the
  browser. A security key over CTAP2 in the terminal doesn't count here: the terminal and what it prints are within
  the agent's reach, the page is not.
- **An admin window on a CLI family with a software key may only be opened by such a touch** (the consent page of
  `kelso login --admin` or a hand-off), never by a touch in the terminal. It covers no kelso change, and is capped at
  1 hour ([27](27-platforms-and-tenancy.md#admin-step-up-lifetime)).
- **The residual risk, stated plainly:** while an admin window is open on the CLI, any process of the same OS user,
  an agent included, can make the admin changes the window covers, through the person's CLI family, until it ends.
  Those are admin changes that are not kelso changes (renames, labels and tags, watch settings, narrowing), so an
  agent can't widen its rights with them, but it can, for example, rename a connection or pause a watch. The window
  is in the audit log with every change made under it, the web UI shows it with **End** ("Admin window open on
  CLI *laptop*, 42 minutes left"), and `kelso admin window end` ends it. People who run agents on the machine should
  run them as another OS user or in a container, or not open admin windows there; the CLI says so when it opens one
  with a software key.
- A key that requires presence for every signature (a security key or a platform authenticator with user
  verification per use) is not software-held; such a CLI family is treated as a web session for these rules.
- Approval decisions from the CLI are one touch per request, as today: groups are approved in the browser, where the
  page shows every request.

### Agent-driven setup

Setting kelso up (policies, permission settings, connections, brokers) is work people want their agent to do. An
agent may **prepare** any kelso change, and the owner **confirms** it. Two ways, both opened by the
owner's touch:

**A proposed change set** (the usual way). An agent with the scope `admin:propose` (an agent login may hold it;
proposing grants nothing) sends a list of admin requests as one proposal:

- `POST /v1/admin/change-sets {title, items: [{method, route, body}], base}`, or `kelso admin propose` from the
  agent's CLI, which records the admin commands it would run instead of running them
  (`kelso --propose policy push …`, `… permissions set …`, `… connections create …`, `… brokers join-token …`).
  `base` is the active policy version's ETag and the other versions the items build on.
- Items come from an **allowlist** of admin routes (policy versions, permission settings, connections and their
  settings, broker groups and join tokens, watches, source trust and tier-2 classification); any other route, and any
  item on the [never in setup](#never-in-setup) list, is refused (`change_set_not_allowed`). No item mints a
  credential the response would carry back: a PAT, an agent login or an app secret created by a set would be handed
  to the agent that proposed it. A broker join token is the one exception, since a broker that uses it still waits
  for the person's SAS approval ([22 Screens](22-user-interfaces.md#screens)).
- The gateway validates every item as if it ran (schemas, lint, coverage) and stores the set with a **diff**: the
  policy as a line diff (for an activation too: the version it activates against the active one, with a count of the
  lines in its summary and any permission setting it changes in the settings page's words), the permission settings
  category by category and action by action ("GitHub, Delete issues: Ask me → Allowed"), each connection to create
  with its connector, scope and ceiling, each broker join token with its group, and a one-line summary on top
  ("Widens: agents may delete GitHub issues without asking"). Each item's diff is worked out against the active
  policy, so a set holds at most one item that replaces the policy or its permission settings as a whole, a version
  or an activation optionally followed by the permission settings: another would be applied over the first one's
  result and undo its change unseen, and is refused (`change_set_not_allowed`; give both changes in one item). The
  permission settings after a version or an activation are refused as well when that version holds other settings,
  and so is any such item after a connection's creation or adoption, which writes the policy itself (put it
  before the connection's change): either could never apply. Before writing such an item the gateway checks again
  that what it changes over the set's earlier items is what was shown (the version's lines again, the settings it
  was shown against, an activation only over the base and with its lines again); otherwise the item fails and the
  set stops there.
- **A connection and its rules in one set.** The gateway gives a connection that the set creates its id when the set is
  proposed. A policy version earlier in the set may name the connection, and holds that id from then on; the
  connection gets the same id when the set is applied, so it never runs without the rules the owner confirmed. The
  names in a policy item are replaced by ids at the proposal too: what the owner confirms leads to the same
  connections whatever is renamed meanwhile. Any other item names a connection or a broker group by its id only; one with
  a name is refused when it is proposed. The owner reads the names of now, and what they confirm for their own personal
  connection holds for that connection, not for its name. Undoing a rename and undoing a policy item are independent of each other.
- The owner reviews it on `/change-sets/{id}`, which renders the diff from the gateway's own data, never from text
  the agent wrote (the agent's `title` and notes are shown as the agent's words), and confirms **the whole set with
  one touch** bound to the set's digest (the passkey dialog lists each change's summary and each line a policy or
  activation item adds or removes). A policy or activation item's lines are a shortest line diff (computed in
  linear memory, whatever the documents' size; past a search bound of about the square root of their lines, never
  under 4096 steps, it settles for a near-shortest one, as GNU diff does, so time stays near O(N^1.5) and the same
  documents always give the same lines) of the two documents' canonical JSON, normalised the same way on both
  sides (object keys sorted, numbers as written) and pretty-printed with one field per line (a trailing comma left
  out), never of the author's source: comments and layout don't show as changes, a policy written as one long line
  of JSON shows the fields it changes, and invisible format characters (bidi controls such as U+202E, zero-width
  ones) are shown as `\u` escapes so no line can pass for another. Working out one item's diff at propose may take
  the diff timeout (`--change-set-diff-timeout`, default 5 s); past it the proposal is refused as `transient`, to
  send again, so a proposer can't hold the gateway on a diff. What the touch signs is exactly what the page and
  the dialog show; from the CLI, through the browser hand-off
  ([above](#kelso-changes-from-the-cli)). The owner can also deny it, or untick items, which makes a new set to
  confirm. In a team, the confirmer must hold the admin rights every item needs (the owner's for owner-only items),
  and a second admin's approval is still needed where the two-person rule asks for one
  ([27](27-platforms-and-tenancy.md#admin-step-up-lifetime)), as for the same changes made by hand. The one touch
  counts for the confirmer's own personal connections that the set lists as loosened; those of others keep their
  settings ([14](14-team-mode.md#kept-settings)).
- On confirmation the gateway applies the set in order, policy and settings in one transaction, and stops at the
  first item that fails, reporting which. Once the set is claimed it is applied to its end even if the confirmer's
  connection drops, within the apply timeout (`--change-set-apply-timeout`). A set still confirmed past that timeout
  is reported interrupted (its running item failed as maybe made, the rest skipped); the report and the apply lock
  the set's row in turn, so an apply that ends after the report writes nothing over it and adds no second
  `change_set.applied` entry. The items applied before a stop stay applied, and the set's page offers to
  undo them as setup mode's **Undo all** does. Undoing the set that wrote the workspace's first policy brings the
  default settings back, as a version of their own; nothing is shown as undone that still holds. An undo writes only
  over the policy the set itself left: a choice somebody makes beside the
  set, while it is applied or later, stays, and the undo stops with `change_set_stale`. `kelso admin change-sets confirm` prints the set, then exits 1 with `change_set_failed`, naming the item it stopped at, its
  request and the gateway's reason (its problem code as the error's `detail`). A set whose `base` no longer matches
  (someone changed the policy) is refused (`change_set_stale`) and must be proposed again. A set expires after 24
  hours.
- **What still needs the person themself** is listed in the set as follow-up steps, never as items the touch covers:
  OAuth sign-ins (in the person's browser, [06](06-broker-protocol-and-grants.md)), secrets (sealed in the person's
  browser), commands on a broker host, and changes on the [never in setup](#never-in-setup) list below. After
  applying, the page shows them as buttons ("Sign in to GitHub for *github-org*").
- Audit: `change_set.proposed` (agent, items, diff digest), `change_set.confirmed` (the touch), and every applied
  change names the set.

**Setup mode** (optional). The owner may open, with a passkey touch in the browser, a time-limited **setup mode**
that lets **one named agent** (a token family and its descendants) apply admin changes directly, through the same
admin API, without proposing:

- Lifetimes 15 minutes (preselected), 30 minutes or 1 hour; never longer, never extended by the agent; ended by
  **End** (a banner on every page of the web UI, as the admin window's), sign-out everywhere, the agent's family
  ending, or any change of the confirmation settings.
- The risk is stated in one line on the confirmation page: "For the next 15 minutes, *setup-agent* can change kelso
  as you, including what agents may do. Every change is logged, and you can undo them all afterwards."
- Every change made in setup mode is an audit entry naming the mode, the touch that opened it and the agent. When the
  mode ends, its changes are shown as one change set with **Undo all** (a policy rollback, the created connections
  disabled, join tokens revoked), and each change can be undone on its own. The rollback goes to the version from before
  the mode's first change, so it would also undo what was changed in the policy outside the mode meanwhile, by others or
  by the person directly. The gateway logs every activation while a mode is open, and those of the mode that finish after
  its end; with one from outside the mode among them, Undo all stops first and says who changed what and when, and goes on
  only when the person asks for that too (`undo_others`), or they leave it. An entry that doesn't follow on the one before
  it shows a change nobody logged: Undo all is then refused, as it can't name it, and says which version to activate by hand
  and how to undo the rest one by one. A mode that was open while the gateway was updated to one that keeps this log may
  be refused so, or its gap may go unnoticed. A mode that activated no policy version moves none when it is undone. Each change's diff in that set is
  worked out within the diff timeout, as at propose; past it the change is still made and logged with its one-line
  summary in place of the diff (the log's record, never signed or rechecked).
- Opened only by a passkey touch in the browser, so an agent on the same machine can't open it through the CLI.
- From the CLI, the mode's agent runs the admin commands it would run without the mode, minus the passkey step:
  `GET /v1/admin/setup-mode` tells it the mode covers it (`covers_you`), so it asks for no hand-off and sends the
  change, loosening ones included, since the touch that opened the mode is their step-up, for the opener's own
  personal connections too ([14](14-team-mode.md#kept-settings)). The reads those commands
  check a change with run as the person too, each named in the gateway's log with the mode and the agent, and aren't
  logged in the mode's set since they change nothing: the policy's versions (`GET /v1/admin/policies`, `…/active`,
  `…/{version}`), its check with fixtures, coverage and draft rule (`POST /v1/admin/policies/check`, `…/coverage`,
  `…/draft-rule`), the permission settings and their preview, the workspace settings and the broker groups. **The
  replay of recent decisions against a draft (`POST /v1/policy/test`) is not among them**: it answers from every
  principal's audited decisions in the workspace, so with a deny-all or crafted draft it would read the workspace
  log, or answer one bit about it per call, and today no agent reads the workspace log ([12](12-audit-log.md#api)), setup
  mode included. `kelso policy apply` in the mode checks the draft and runs its fixtures (the check needs no
  recorded decision), skips the replay with a note saying so and why, then stores and activates the version as
  `policy push` and `policy activate` do; the person runs `kelso policy test` to see which decisions would change.
  The gateway decides what the mode covers; a change it refuses is answered with what still needs the person (the
  [never in setup](#never-in-setup) list): they make it themselves, or the agent proposes it in a change set.

#### Never in setup

Neither a change set nor setup mode covers:

- minting or widening **any** token family, PAT, agent login, device enrolment or app consent, the agent's own and
  any other (the owner grants those on the Devices screen, never in a set the agent wrote): a token minted for
  "another agent" would reach the agent that asked for it, and could outlive the mode;
- passkeys, approvers and the confirmation method; owner transfer, members and roles; app registration;
- in setup mode only, trust changes, `unknown: allow`, `tool_definitions: any`, `sensitive: mark` and turning the protection against steering
  off: they stay in change sets, where the owner sees each one;
- **any approval decision**, the agent's own requests and other members' alike: setup mode doesn't include this right, and
  the approval inbox refuses a setup-mode token;
- confirming or denying a change set, and opening, extending or ending setup mode for another agent.

These need the owner's own touch on their own page. Everything else on the
[kelso-change list](#what-never-relaxes-changes-to-kelso) (items 1 to 5), policies and permission settings included,
may be proposed and confirmed with one touch, or applied in setup mode: the owner's touch over the diff, or over the
mode, is the person deciding. **The two-person rule holds in setup mode too**: a change that needs a second owner or admin
is held for them, and the rest goes on. The mode's log shows it as not applied, with the approval. Once approved it is made
outside the mode, so Undo all doesn't cover it, and a set with such a change is never shown as undone.

## Approving in bulk

How many requests ask is the permission settings' business; how many a person confirms with one touch is the
inbox's. There is no cadence setting and no approval window: every approval is a touch over statements the person
saw.

- **Groups.** The inbox ([22](22-user-interfaces.md#approvals-in-bulk)) groups the pending requests the person may
  decide by **account** (the connection), **service** (or, for a tier-2 tool, the MCP server and tool) and
  **action** (the op's label), each with its count: "Work mail · Send mail · 6", "GitHub *org* · Label issues · 14".
  The groups are computed by the gateway on each list (`GET /v1/approvals`, each item's `group`), a hint for the UI,
  never an authorization.
- **Opening a group shows every request in it**, each with who asked, its summary, targets and recipients, risk
  labels and the content a tap away, with a tick per request (all ticked when opened). Unticking leaves a request
  pending; **Deny** denies the ticked ones without a touch, as a deny is today.
- **One touch approves the listed requests.** **Approve 14** builds one `approval-batch` statement listing exactly
  the ticked requests' statements (`POST /v1/approvals/statements` with their ids), and the passkey signs its digest
  (`POST /v1/approvals/decisions`). The touch covers those requests and nothing else: a request that arrives while
  the page is open joins the group's count with "1 new, not included" and needs the next touch. Each statement is
  consumed separately, as in a batch today ([08](08-approvals.md#approval-fatigue)).
- **"Approve all"** at the top of the inbox opens the same review for every groupable pending request, grouped as
  above, and approves them with one touch over one statement that lists them all. Like a group, it covers only the
  requests on the page.
- **At most 20 requests per touch.** A larger group or "approve all" is approved in parts; the page says "Approving
  the first 20 of 140". A statement lives 10 minutes ([08](08-approvals.md#record)), so the page builds it when the
  person presses the button, not when it opens.
- **Never in a group** (`single_reason`), each its own touch on its own page:
  - approvals of other members' requests (`not_own`), a kelso change above;
  - internal ops: content releases and detokenisations, decided by a person alone (`internal`), as 08 says;
  - requests held by the protection against steering, and any call of a session tainted at decision time (`taint`);
  - risky requests while `high_risk_touch` is `each` (`high_risk`).

  The gateway checks these when it builds the statement, whatever a client selected, and refuses a statement that
  lists one (`not_groupable`, naming the request). kelso changes are never approvals, so they are never in a group:
  they have their own pages (the hand-off, a change set, the settings dialog).
- **Who may approve a group** is who may approve each request in it; a request whose rule needs a reviewer or a
  quorum counts the touch as this person's decision on it, as for a single approval.
- **From the CLI** each request is its own touch (`kelso approvals approve <id>`); groups are a web feature. A
  client app shows the groups and links to kelso's inbox; an app decides only where the workspace
  lets it sign approvals ([35](35-client-approvals.md)).

Groups replaced the former batching by rule (`approvers.batch`); the policy key is gone.

## Data model

| Table or field | Holds |
|---|---|
| policy document, `permissions` section | the workspace's four permissions, per-service and per-action overrides, who confirms, and the protection against steering ([Policy shape](#policy-shape)); versioned with the policy, so a loosening is a widening version |
| `approvals.categories`, `approvals.single_reason` | the call's categories and, for an approval that can't be in a group, why: `not_own`, `internal`, `taint`, `high_risk` |
| `decisions.via` | `single` or `group`, with the digest of the `approval-batch` statement the touch signed |
| `change_sets`, `setup_modes` | proposed change sets with their items, diff and digest; open and ended setup modes ([Agent-driven setup](#agent-driven-setup)) |

All are workspace-scoped under RLS. Permission settings are the workspace's, in its policy
([29](29-workspaces-and-teams.md#what-is-workspace-scoped-and-what-is-per-person)).

## Policy shape

The policy document ([07](07-policy-model.md#rules)) has a `permissions` section:

```yaml
permissions:
  read: allow            # allow | ask | deny
  write: allow
  outward: ask
  high_risk: ask
  steering: off          # off | ask: protection against steering agents through other people's text
  marked: own_choice     # own_choice | follow: actions a connector marks (explicit ops)
  unknown: deny          # deny | reads | reads_ask | allow: requests kelso doesn't recognise
  tool_definitions: pinned  # pinned | any: the definitions a service's own tools run on
  sensitive: hold        # hold | mark: sign-in codes, links and keys that kelso recognises
  high_risk_touch: each  # each | group: whether risky requests may be approved in a group
  confirm_by:            # who may decide under ask; default person
    write: [person, reviewer]
  services:              # per connection (written by name, stored by id), any of the above
    mail-work:
      outward: deny
    github-org:
      shortcut: approve-writes   # sets the four for this service; written out on save
      steering: off
      ops:               # the op's categories when set are recorded with an allow or ask
        github.issue.delete: { permission: allow, categories: [high_risk] }
        github.repo.transfer: deny
```

- A connection entry may name a shortcut (`connections.<connection>.shortcut`), shorthand for
  `permissions.services.<connection>.shortcut` in a document written by hand; both are written out on save, so the stored
  version holds the four values.
- A service entry needs an entry of the same connection under `connections`.

- The section compiles to one generated rule per call, with the deciding entry as its id (`permissions.outward`,
  `permissions.services.con_….ops.github.issue.delete`), so `kelso policy explain` and the audit name it.
- The section replaces each connection's `preset` key, and a policy document without it is invalid: every new
  workspace starts with it written out at `trusted-writes` ([No migration](#no-migration)).
- The floor's minimum becomes the `high_risk` permission ([07](07-policy-model.md#floor)); its other rows stay in
  code. The floor's one relaxation, `top` tokens calling a floor op as `allow` per connection and op, carries over as
  a per-action override that applies only to `top` callers, so it keeps working under `high_risk: ask`.
- `approvers.batch` goes away from rules: groups replace it ([Approving in bulk](#approving-in-bulk)).
- Moving any value toward `allow`, `steering` to `off`, `marked` to `follow`, `tool_definitions` to `any` or
  `sensitive` to `mark` is a widening: the new version needs a fresh touch and is a kelso change.

### No migration

kelso was pre-release when the permissions replaced the presets, so there is **no migration**: a document with
`preset` keys is invalid, and an install from before is set up again. The policy editor's own dry run
([07](07-policy-model.md#policy-lifecycle)) is unchanged.

## API

| Route | Does |
|---|---|
| `GET /v1/admin/permissions` | the workspace's permission settings, resolved per connection, with the shortcut they match and the rules that combine with them |
| `PUT /v1/admin/permissions` | replaces them as a new policy version (the first one too, before there is any connection: `If-Match: "none"`); a loosening, at first of the defaults, answers `step_up_required` with a confirmation bound to the version's digest; a tightening activates at once |
| `POST /v1/admin/permissions/preview` | the summary sentence and, per category, the connected services' actions in it, for a draft |
| `POST /v1/admin/change-sets`, `GET /v1/admin/change-sets[/{id}]` | an agent with `admin:propose` proposes a change set; the gateway validates it and stores its diff; the owner lists and reads them |
| `POST /v1/admin/change-sets/{id}/confirm`, `…/deny` | confirms the whole set with one touch bound to its digest (`step_up_required` first), or denies it |
| `POST /v1/admin/setup-mode`, `POST /v1/admin/setup-mode/end` | opens setup mode for one named agent family with a touch in the browser, or ends it; `GET` shows the open one |
| `GET /v1/approvals` | each item gains `categories`, `group` (account, service and action, for the inbox) and, for one that can't be grouped, `single_reason` |
| `POST /v1/approvals/statements`, `POST /v1/approvals/decisions` | unchanged routes: several ids build one `approval-batch` of exactly those requests, at most 20, refused with `not_groupable` if any has a `single_reason`; the decision takes one assertion over it |

- `PUT` takes the whole section (a `shortcut` sets the categories an entry leaves out and is written out) and
  requires `If-Match`, the ETag of `GET` (the active policy version's). A loosening answers `step_up_required`,
  naming what loosens, and stores nothing; it saves when sent again with a passkey step-up bound to that request
  (method, route, body and `If-Match`), so the touch covers exactly the settings and the version they replace. An
  `allow` or `ask` override sent without `categories` records the op's categories at that moment. The audit entry
  `permissions.changed` holds the old and new settings, whether the change loosened and whether a step-up was given.
  The preview lists each connection's actions by label under its strictest category, with what decides it
  (`category`, `override`, or `rules` when the settings don't, as for an explicit op under `allow`), the policy's
  rules that can match it and its coverage; `?locale=` (or `Accept-Language`) picks the language (kelso ships
  English; others give English). A connection created with an owner confirmation
  ([26](26-owner-confirmed-connections.md)) can't name `full-access`: the confirmation covers the connection record,
  not its permissions.
- Problem codes: `permission_denied` (detail: the category or override), `change_set_stale`,
  `change_set_not_allowed` (an item on the [never in setup](#never-in-setup) list), `not_groupable`,
  `kelso_change_needs_browser` (a kelso change from a CLI family with a software key, with the hand-off to use).
- Events: `permissions.changed`, `change_set.proposed`, `change_set.confirmed`, `setup_mode.opened`,
  `setup_mode.ended` (thin).
- Audit: `permissions.changed` (old and new, with the touch for a loosening); a group decision is one entry per
  request, each naming the statement digest and the count it was approved with.
- `kelso policy explain` and dry runs report the categories, the deciding permission entry and whether the protection
  against steering applied.
- **App tokens** never change permission settings, and decide only for an app the workspace lets sign approvals
  ([35](35-client-approvals.md)): a client app shows them and links to kelso's settings page.

## User interfaces

[22 Agent permissions](22-user-interfaces.md#agent-permissions) sketches the settings page: four category rows with
three-way segmented controls, a one-line explanation each, a live summary sentence, the shortcuts, the protection
against steering with its honest description, and an Advanced disclosure for overrides and who confirms; with the
phone layout. [22 Approvals in bulk](22-user-interfaces.md#approvals-in-bulk) sketches the grouped inbox. The CLI
gains `kelso permissions show|set` (`set --shortcut <name>`; loosening runs the browser hand-off) and, with the
planned admin window, `kelso admin window end`; `kelso approvals approve <id>` always touches for one request.

## Security analysis

| Attacker | Can | Can't |
|---|---|---|
| An agent, any permission settings | do in services what the settings allow, and request what they ask for | change the settings, its own scopes, credentials, connections or trust (kelso changes) without the owner's touch; decide its own approvals |
| An agent on the person's machine, using the person's CLI with a software key | what the person's CLI family can do without a touch; inside an open CLI admin window, the admin changes it covers (not kelso changes) | make a kelso change: each needs a passkey touch in the browser on a page it doesn't control; open an admin window; approve a request without a touch |
| A prompt-injected agent under `full-access` | whatever the connected accounts can do, as with a plain MCP server, until the person tightens a setting; with the protection against steering on, it still asks before public sinks after untrusted reads through kelso | read credentials; act beyond the broker's ceiling; erase its trail in the audit log |
| An agent steered by text it read outside kelso | what its permissions allow, without the protection asking, since kelso never saw the text; send data out through tools that don't go through kelso | anything beyond its permissions; the page says the protection is partial |
| An agent with `admin:propose` | propose any change set, including one that loosens what agents may do; word its title to persuade | apply anything without the owner's touch; make the review page show its own rendering of the change (the diff is the gateway's); include a route off the allowlist, or mint or widen any token, login or consent, its own or another |
| The named agent in setup mode, or whoever controls it | change kelso as the owner until the mode ends, within [never in setup](#never-in-setup); every change logged and undoable | open, extend or pass on the mode; mint or widen any token, login or consent; turn the protection against steering off or mark a source trusted; decide any approval or confirm a change set; change passkeys, approvers or members; read a credential |
| An agent that floods requests to hide one in a group | have them listed in a large group | have any of them approved without the person's touch over a list that shows it; get a later request approved by an earlier touch; get a tainted or another member's request into a group |
| A stolen web session | deny requests, see the inbox | approve anything: every approval, single or group, is a touch |
| A client app | show the settings and the groups | loosen a setting; approve anything unless the workspace lets it sign approvals ([35](35-client-approvals.md)) |

**What `allow` costs.** A category or action set to `allow` runs without a person looking. kelso's protections that
hold regardless (credentials never reach the agent, the broker's ceiling, screening, audit, rate limits) limit what
an agent can take and record what it did; they don't stop a high-risk action the person allowed. That is the person's
choice, and the page states it next to the control. What no setting can do is let an agent get more than the person
gave: that is the list of kelso changes.

**What a group costs.** One touch over 20 requests is one look at a list, and a long list invites a quick touch.
The page shows every request and counts what isn't included; it can't make the person read. A person who approves
every group of an action unread is better served by `allow` for that action, and the inbox's "approved without
opening" rates ([08](08-approvals.md#approval-fatigue)) say so.
