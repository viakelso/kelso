# 31. Rules and reach: one rule model for every API, response shaping, sign-in flows, versions and surfaces

> **State:** classification by ops, manifest and owner patterns and protocol defaults, the setting for requests kelso
> doesn't recognise, pinned vendor MCP tools and the Atlassian surfaces are built. Shaping per consumer group, imported
> API definitions, staged sign-in flows and instance probes are planned; [State](#state) lists the parts. Decisions:
> [ADR-0055](../adr/0055-classify-decide-shape.md) to [ADR-0059](../adr/0059-instance-capabilities-and-api-surfaces.md).

This extends [30 Agent permissions](30-agent-permissions.md) (categories) and
[10 Content pipeline](10-content-pipeline.md) (data rules) to every tier of [09 Connectors](09-connectors.md).

kelso reaches services in five ways: first-party ops, data-defined and imported ops, raw HTTP and GraphQL, sandboxed
MCP servers and vendor MCP servers. Today each has its own rules: the categories reach manifest ops only, raw
requests need hand-written rules, MCP tools need a classification no category reaches, and masking is configured per
connector field map. This note puts all five under **one model with three stages** and the same few settings.

**Settings, not special cases.** The open-source kelso trusts its operator: where a choice can be a setting, it is a
setting with a default, not a hard limit or an exception. Warnings in the UI protect careless users. What doesn't
bend is what keeps kelso secure: the broker never trusts the gateway, ceilings hold, and trust changes and approvals
take the owner's passkey.

## The simple path

What a person sees on the permission settings page ([22](22-user-interfaces.md#agent-permissions)): three general
settings, each one quick choice, the same for every service, whatever kind it is.

1. **What agents may do**, per category, as today ([30](30-agent-permissions.md#permission-settings)): *Read*,
   *Write*, *Outward*, *Risky actions*, each *Forbidden*, *Ask me* or *Allowed*.
2. **Requests kelso doesn't recognise**: *Forbidden* (default) · *Allow reads* · *Allow reads, ask for changes* ·
   *Follow the permissions above*.
   "kelso recognises the actions of the services it knows and the ones you described. For anything else, choose
   what agents may do."
3. **Protection against steering** (as today, [30](30-agent-permissions.md#protection-against-steering)).

The four categories are the simple path. Presets aren't the main model, and this design adds none.

**Hiding data** is a separate feature, off until someone turns it on ([Shape](#shape)). Everything else sits under
**Advanced**, per service, and is optional:

| Level | Who uses it | What it adds |
|---|---|---|
| 0. General settings | everyone | above |
| 1. Per service and per action | people with one sensitive service | the same settings per connection, and each action (Allowed, Ask me, Forbidden) |
| 2. Describe an API | people with their own APIs or MCP servers | import a definition; accept the proposed classification; name actions |
| 3. Rules | admins with complex policies | the policy editor: rules with matchers and CEL over the same descriptor ([07](07-policy-model.md#rules)), data rules over the same paths |

A rule written at level 3 combines with the levels above it as today: the most restrictive outcome wins
([07](07-policy-model.md#outcomes-and-evaluation)).

## The model: classify, decide, shape

Every call, of any tier, goes through three stages, each a table of entries with **the same matchers**, read by one
engine:

| Stage | Question | Data | Runs in |
|---|---|---|---|
| **Classify** | What is this request? | ops of the manifest or the API definition, **patterns**, protocol **defaults** | gateway; the broker re-classifies against its own copy ([below](#the-broker-classifies-too)) |
| **Decide** | May this agent do it now? | permission settings (categories, actions, unknown requests), rules, floor, taint gate | gateway policy engine |
| **Shape** | What may this caller see of the answer? | data rules, consumer groups, detectors | gateway content pipeline; the broker scans for its own secrets ([below](#where-shaping-runs)) |

**The shared vocabulary.** Matchers already in [07](07-policy-model.md#matchers), extended by a few fields:

| Matcher | Meaning | Stages |
|---|---|---|
| `connection` (written by name, stored by [id](07-policy-model.md#connections-by-id); connector, env, scope) | which account | all |
| `op` (id glob, kind, category, `known`) | the classified action | decide, shape |
| `http.method`, `http.path` (glob, `**`) | REST and raw HTTP | classify, decide |
| `graphql.type`, `graphql.roots` | GraphQL operation type and root fields | classify, decide |
| `mcp.server`, `mcp.tool` | MCP tools | classify, decide |
| `grpc.method` (`package.Service/Method` glob) | gRPC (later) | classify, decide |
| `principal` (agent, kind, app, roles, `group`) | who asks | decide (shape says who sees a value with `visible`, [below](#consumer-groups-and-visibility)) |
| `instance` (edition, version), `surface` | the service instance and API surface ([Versions](#service-versions-and-capabilities), [Surfaces](#several-api-surfaces-and-credentials)) | decide (never classify: the service reports it) |
| `path` (output field glob), `detector`, `from`, `scope` | what is in the answer | shape |

The principle that ties it together:

> **What a signed manifest or the owner classified is an action, and the categories reach it. What nobody
> classified is an unknown request, and only the unknown-requests setting reaches it.**

This replaces three special cases of 30 ([Categories](30-agent-permissions.md#categories)): an unmatched raw request,
a tier-2 tool and an op from an import no longer need per-action overrides.

## Classify

### Ops, patterns, defaults

A request is classified by the **first** of:

1. **An op** whose route matches (manifest op, data-defined op, imported op, MCP tool, GraphQL document pin), with
   its kind, risk, effects and label ([09](09-connectors.md#operation-definition)).
2. **A pattern**: a coarse action written by the owner or shipped in a manifest, matching many requests by method and
   path, GraphQL root, MCP tool name or gRPC method. It has an id, a label and a class, and is shown as an action next
   to the ops.
3. **A protocol default**: the request's category is derived from its protocol, and it is marked **unknown**.

```yaml
# in a manifest or an API definition (custom APIs, MCP servers)
patterns:
  - id: billing.search            # shown as "Search billing data"
    match: { http: { methods: [POST], path: "/v1/search/**" } }
    as: read
  - id: billing.refund
    match: { http: { methods: [POST], path: "/v1/invoices/*/refund" } }
    as: { kind: write, risk: 4, effects: [money, irreversible] }
  - id: crm.delete-anything
    match: { graphql: { type: mutation, roots: ["delete*", "remove*"] } }
    as: { kind: write, effects: [destructive] }
  - id: notes.read-tools
    match: { mcp: { tool: ["list_*", "get_*", "search_*"] } }
    as: read
```

`as` is a short class (`read`, `write`, `outward`, `high_risk`) or the op fields it stands for (`kind`, `risk`,
`effects`, `flow`). Patterns are tried in order; the first match wins, so a request has one class and one label.

**Protocol defaults** (built in, shown on the page; patterns override them):

| Protocol | Read | Unknown write (every write category) | Refused |
|---|---|---|---|
| HTTP | `GET`, `HEAD` (as the broker's router today) | `POST`, `PUT`, `PATCH`, `DELETE`, any other | `CONNECT`, `TRACE`, `OPTIONS`, `_method` overrides ([09](09-connectors.md#tier-3-raw-http-and-graphql)) |
| GraphQL | `query` | `mutation` | `subscription`, batches, several operations without `operationName`, unpinned persisted-query hashes (as [09](09-connectors.md#tier-3-raw-http-and-graphql), which also resolves roots through fragments and re-serialises the document) |
| MCP | none | every tool | a tool whose definition hash changed (blocked until reviewed, [09](09-connectors.md#tier-2-sandboxed-mcp-servers)) |
| gRPC (later) | `idempotency_level = NO_SIDE_EFFECTS` | anything else | streaming calls other than server streaming |

An unknown write counts as `write`, `outward` and `high_risk` at once, as an unmatched raw write does today
([30](30-agent-permissions.md#categories)), so a missing pattern never lands in a looser category.

**RPC-style services write with `GET`** (Telegram's Bot API serves `sendMessage` over `GET`; Slack's Web API accepts
`GET` for most methods). Their manifests set `classify: { get_reads: false }`: only ops and patterns name reads. An
owner's API definition may set it too.

**Who may classify.** A pattern or op the owner adds moves requests from the unknown-requests setting to the
categories, so it is a kelso change with the owner's touch
([30](30-agent-permissions.md#what-never-relaxes-changes-to-kelso) item 5). A class **looser** than the protocol
default (a `POST` or any MCP tool marked `read`) is also a **trust change**: it needs the owner's passkey and the
broker's acceptance ([below](#the-broker-classifies-too)), and setup mode can't make it. Making an action stricter
applies at once. First-party manifests carry their own patterns, signed with the release.

### The broker classifies too

The broker enforces `access: read` ceilings and route classes without trusting the gateway
([ADR-0018](../adr/0018-connectors-code-plus-manifest.md)). So it must know every op and pattern that makes a
request a read:

- First-party manifests carry them, as today.
- An **API definition** (custom API, MCP server; [below](#custom-apis-end-to-end)) is a broker-local object pinned by
  hash. Installing or loosening it is accepted like a configured-host connection
  ([ADR-0038](../adr/0038-owner-confirmed-connection-specs.md)): from the local operator, or over the tunnel with an
  owner confirmation the broker verifies against the passkeys it pinned, within the creation cap and any lock
  ([ADR-0043](../adr/0043-remote-widening-up-to-the-cap.md)). A stricter change is accepted at once.
- At step 8 of the verification order ([06](06-broker-protocol-and-grants.md#verification-order-at-the-broker)) the
  broker classifies the request with the same table and refuses a grant whose class is looser (`route_mismatch`).
  A compromised gateway can't turn a `POST` into a read the owner never confirmed, so an `access: read` or
  `raw: read` ceiling holds. Within a wider ceiling it can still send any write the ceiling allows
  ([04](04-threat-model.md#compromised-gateway)).
- **The broker doesn't parse GraphQL** (its TCB stays small): a raw GraphQL request is a `POST` to it, an unknown
  write unless the body is a pinned document. Under a read ceiling, raw GraphQL runs only as pinned documents.

## Decide

### Unknown requests

The setting of the [simple path](#the-simple-path), in the policy's `permissions` section
([30 Policy shape](30-agent-permissions.md#policy-shape)):

```yaml
permissions:
  unknown: deny                     # deny | reads | reads_ask | allow
  services:
    billing-api:
      unknown: reads                # per service
```

- `deny`: unknown requests are refused (`permission_denied`, detail `unknown`). `reads`: unknown reads follow the
  `read` category, unknown writes are refused. `reads_ask`: as `reads`, and unknown writes ask.
  `allow`: unknown reads and writes follow the categories.
- An unknown write is in every write category, so it also takes the strictest of them: with *Write* forbidden it is
  refused whatever this setting says.
- **An unknown write runs without a person only under `allow`**, which the owner sets with a touch; below it the floor's
  row for unmatched raw writes ([07](07-policy-model.md#floor)) holds. To let a single one run unattended, describe it
  with a pattern; then it is known, and its category decides. Under `allow` a tool whose definition isn't pinned still
  asks, whether a pattern describes it or not: whether it may run is what
  [`tool_definitions`](30-agent-permissions.md#how-far-allow-reaches) says.
- **Under `allow` an unknown write still asks where an action is set stricter**: a single action of the connection is set to
  ask or deny, or a rule that reaches the call names actions (`match.op` without `known`, or a condition on `op`) and asks
  or refuses. Sent as a raw request or in GraphQL, such an action may not be recognised, and kelso can't tell which unknown
  write it is, so a person looks at each. The question says so. Rules on reads alone or on another tier don't count.
  **Nor does a rule that names a path, a GraphQL root or a tool** (`match.http`, `match.graphql`, `match.mcp`) and no op: it
  holds for that door alone. A refused path doesn't stop a mutation with the same effect, nor make it ask. To hold an
  action back at every door, give it its own setting or a rule with `match.op.id`.
  A rule that allows `op.known: false` is an explicit choice and lifts this question, never a refusal or another ask of the
  same call. On a personal connection the owner's rule lifts it only for what the owner set, the workspace's for what the
  workspace set. Such a rule that somebody else adds to the workspace doesn't reach a personal connection on which unknown
  writes ask, until its owner [follows the workspace again](14-team-mode.md). Earlier ones go on as they were. An unknown read follows *Read*, also where a single read is refused.
- **Exceptions use what exists.** To treat some unknown requests differently, describe them with a pattern (then
  they are actions, with their category and per-action overrides); to refuse some, write a rule matching
  `op.known: false` ([level 3](#the-simple-path)). There is no second list of unknown-request rules.
- Moving any of it toward allow is a loosening: a touch bound to the new settings
  ([30](30-agent-permissions.md#permission-settings)).

Connecting one's own API (an import or an MCP server) offers *Allow reads* for that service at once, confirmed with
the connection.

### What changes in the decision

- The descriptor ([07](07-policy-model.md#request-descriptor)) gains `op.known` (false for a default),
  `op.classified_by` (`op`, `pattern`, `default`; a pattern's id is the `op.id`), `instance`, `surface` and
  `principal.group`.
- The categories reach every known action: an op, a pattern, a classified MCP tool. A raw request matched to an op
  still takes the stricter of the op's and the raw rule's decision. A raw read whose path is a read op's but for a `/` at its
  end stays unknown, or a pattern's, and is decided as that op too; the stricter decision stands.
- Per-action overrides name ops and patterns alike (`permissions.services.<connection>.ops.<id>`) and record the class, as
  for an op ([30](30-agent-permissions.md#advanced-settings)): if the pattern is made stricter, the override stops
  applying.
- Evaluation order is unchanged ([07](07-policy-model.md#outcomes-and-evaluation)).

## Shape

Hiding data is **off by default** everywhere: no workspace type, environment or connector turns it on. A person who
wants it chooses what is hidden, where and from whom.

### Data rules for every tier

Shaping is the data rules of [10](10-content-pipeline.md#data-rules), applied to the projected output of **every**
tier: typed ops, imported ops, raw HTTP and GraphQL responses, MCP tool results (`structuredContent` as JSON, text
content as one free-text field), and the watch events built from them ([ADR-0030](../adr/0030-event-ingestion.md)).
It needs no connector code. Three additions:

1. **Field patterns.** `match.path` takes globs over output paths: `*` one segment, `**` any depth, `[*]` every
   element, `{a,b}` alternatives (`**.{email,phone}`, `items[*].customer.tax_id`). `match.except` lists paths a rule
   leaves alone, so `{path: "**", except: [id, status, amount]}` with `drop` keeps only those three
   ([AIP-157](https://google.aip.dev/157), [AIP-161](https://google.aip.dev/161)).
2. **Styles.** `mask` takes `style: full` (default, `[kelso:masked email]`) or `partial` (`j***@example.com`,
   `****1234`; `keep: {first, last}`, an email keeps its domain). `pseudonymize` takes `style: format`: a value of the
   same shape and alphabet, Luhn kept, the same for the same input in the domain (FF1 of NIST SP 800-38G). `hash`
   stays a keyed HMAC under the workspace key, so values join across calls. The precedence of 10 is unchanged.
3. **Rule sets.** `masking.profiles` (stored since R1) become named lists of data rules. kelso ships one,
   **`personal-data`** (the detectors `email`, `phone`, `card`, `iban`, `secret`, `url_token` and the field-map PII
   paths, masked `partial`, secrets `full`), which a person may turn on like any rule set.

### Consumer groups and visibility

One mechanism says who sees what. The person groups the **consumers** (agents, apps and devices) by how much they
trust them; each data rule says per group whether that group sees the value **always**, **never** or **on request**.

```yaml
consumers:
  groups:
    trusted:   [agt_7f3c..., app_9k2m...]
    untrusted: [agt_ci_bot, dev_4h8q...]
masking:
  rules:
    - name: billing-contacts
      match: { connection: billing-api, path: "**.customer.{email,phone}" }
      action: mask
      style: partial
      visible: { people: always, trusted: on_request }     # unlisted groups: never
    - name: crm-cards
      match: { connection: crm-graphql, detector: card }
      action: pseudonymize
      style: format
      visible: { people: on_request }
  use:
    - { profile: personal-data, match: { connection: support-mail }, visible: { people: always } }
```

- `people` (members in the admin and the CLI) and `others` (every agent, app or device in no other group) are built
  in; a consumer is in one group. `principal.group` matches it in rules.
- Groups and `visible` are policy: moving a consumer to a group that sees more, or widening `visible`, is a loosening
  with a touch ([30](30-agent-permissions.md#permission-settings)); the other way applies at once.
- `visible` is per rule, so rules differ per source and connection through their `match`. An unlisted group gets
  `never`: the rule applies to it.
- **On request.** The caller sees the rule's output with a reveal id (`[kelso:masked email · r_3f2a]`). Asking to see it
  (from the CLI or by an MCP tool) creates an approval in the inbox, decided by an approver with a
  touch like any other approval ([30](30-agent-permissions.md#approving-in-bulk)). Once approved, that caller receives
  the value once. The gateway keeps the original only for the reveal's lifetime (the rule's `ttl`), in the pseudonym
  vault.
- `visible` replaces `match.principal` in data rules and the question of who may reveal a pseudonym. Writing a
  pseudonym back to its service stays 10's `detokenize`.

### Masking guard (opt-in)

`masking: { require: [<connection or env>] }`: a read on a listed connection is refused `masking_required`
unless a data rule matches it (its `visible` then says who sees what, so a rule visible to every group is the
recorded decision to show everything). It is a setting the person turns on, never implied by `env: prod`.

Not adopted: renaming, adding or replacing fields. Agents need stable shapes, and text kelso adds that looks like
service data would be a forgery. Every removal stays visible as a marker and in the `screening` block
([10](10-content-pipeline.md#markers)).

### Where shaping runs

| Place | Shapes | Why |
|---|---|---|
| **Gateway** (everything above) | data rules, groups, detectors, markers, pseudonyms, reveals, taint | it holds the policy, the session, the taint state, the vault and the screening service, and already relays the plaintext; shaping per caller needs the caller |
| **Broker**: leak scan (as today) | every secret value of the connection, replaced with `‹redacted›` | only the broker knows the secret values ([06](06-broker-protocol-and-grants.md#outbound)) |
| **Broker**: hard redaction (with the hybrid placement, R5) | `drop` and `mask full` by path, and the deterministic `card`, `iban` and `secret` detectors, per connection in the **ceiling** (`redact:`) | data that must never reach a gateway someone else runs ([03](03-deployment-and-topology.md#placements)); keyless, narrowing at once, removed only by the local operator |
| **Screening service** | nothing | it returns findings only ([ADR-0014](../adr/0014-content-pipeline-and-taint.md)) |

**Taint** is computed on what is returned, after shaping: a dropped field doesn't taint, a masked span carries no
text, and a revealed value taints as its source does. Confidentiality labels are never lowered by masking. The log
is never more revealing than the response.

## Custom APIs end to end

One path for every structured format, ending in the same **API definition**: a data-defined manifest
([09](09-connectors.md#data-defined-ops-and-imports)) owned by the workspace, pinned by hash, installed at the broker.

```mermaid
flowchart LR
  S[OpenAPI 3.x / GraphQL SDL or introspection /<br/>observed GraphQL / gRPC descriptors] --> I[Import:<br/>candidates with proposed classes]
  I --> R[Review: accept by class in bulk,<br/>label]
  R --> D[API definition<br/>ops + patterns + field map,<br/>hash-pinned]
  D -->|owner confirmation| B[Broker: routes, classes, fence]
  D --> C[Catalog: actions in categories]
```

| Source | Ops from | Proposed class | Notes |
|---|---|---|---|
| **OpenAPI 3.0/3.1** | each operation (`operationId`, else method and path) | method defaults; `x-kelso-class` if present | schemas become input and output schemas; `format: email` and `x-pii` propose the field map; servers become the fence (owner confirms the host) |
| **GraphQL schema** (SDL or introspection) | each root field of `Query` and `Mutation` | query read, mutation unknown write; names proposed (`create*`, `update*` write, `delete*` high-risk) | the gateway builds one pinned document per op ([09](09-connectors.md#manifest)) |
| **GraphQL without schema** | none at first; the raw tier classifies root fields | by type | the owner may pin the documents agents used (trusted documents) and name them |
| **gRPC** (R6, on request) | each method of a `FileDescriptorSet` or server reflection | `NO_SIDE_EFFECTS` read, else unknown write | the gateway transcodes JSON to protobuf; the broker checks `/package.Service/Method` as a route |

- **Review is one table**: candidates grouped by proposed class, with "Accept all reads", "Accept as proposed" and
  per-row edits. The whole review is confirmed with the definition in one touch; each looser class is listed in that
  confirmation as a trust change, and each pattern shows how many imported operations it covers.
- **What isn't imported stays unknown**, decided by the unknown-requests setting.
- **Re-import** blocks changed ops (`definition_changed`) and shows a diff. New candidates are unknown until accepted.
- **Data-defined writes** take whatever class the owner gives them. Previews from current state, idempotency keys and
  several steps still need code (a WASM connector later, [09](09-connectors.md#third-party-connectors)).
- **GraphQL guards** on every GraphQL connection, settings with GraphQL Armor's defaults: depth 12 counted through
  fragments, cost 5,000, aliases 15, directives 50, tokens 1,000; field suggestions removed from errors. A connection
  may switch to **trusted documents only**: only pinned documents run.

## Custom MCP servers

Tier 2 (sandboxed) and 2r (vendor remote) use the same definition and the same three stages as any API:

- **Import** lists the tools into an API definition (`mcp.<server>.<tool>`) with schemas and definition hashes.
- **Classify.** Whoever adds a server sets each tool's class like any op, in bulk or per tool, or by patterns
  (`list_*` as read). The server's annotations (`readOnlyHint`, `destructiveHint`) only prefill the review; the MCP
  specification calls them untrusted hints. A tool marked read is a trust change, as for any looser class.
- **Unknown tools** (never classified, or new after `tools/list_changed`) are unknown writes, decided by the
  unknown-requests setting like any other unknown request. There is no other limit by tier; the page may warn where
  kelso can't see what a vendor's server does.
- **A changed definition hash** blocks the tool until reviewed, so an approved class always describes the tool that
  runs.
- **Without a review.** `tool_definitions: any` ([30](30-agent-permissions.md#how-far-allow-reaches)) lifts the last two
  points: the class of a tool a pattern describes counts on whatever definition the server lists right before the call,
  and pins decide nothing. The grant names that definition's hash and the broker refuses another one, so the log says
  which definition ran. It doesn't say that anybody looked at it.
- **Right before the order** the tool is classified again by the settings of that moment. If it would need an approval by
  then, or is pinned on another definition, it isn't called.
- Tool results are shaped as any output; tool descriptions go through screening as today.

**Vendor MCP servers as built.** Until API definitions exist at the broker the import is the live `tools/list` and
the review is a **pin**: the owner pins a tool's definition hash in the permission settings
(`permissions.services.<connection>.tools`), in one step when the credential is set (admin and CLI) and in the same bulk
review later. A tool is known only on its pinned definition, and its class comes from the manifest's tool patterns,
then the owner's (`match.mcp.tool`, write classes only until then); an unpinned tool, or a pinned one no pattern
classifies, is an unknown write. A pin added or changed is a loosening. The broker is the MCP client: it lists the
tools, refuses a call whose tool no longer hashes to the grant's `tdh` (`definition_changed`), checks the class
against its own manifest and the `mcp` ceiling tier, and leak-scans the answer. kelso shows a tool (to agents, in
approvals and in the review) only as its hash covers it: name, title, description, input and output schemas and
annotations, with anything else the server sends (icons, `_meta`) dropped, and a definition that repeats a member is
refused. The binaries of an answer (every `blob`; the `data` of image and audio content, or of any block that
declares a `mimeType`) are read as a raw response's binary body is: the files rules, then the content filter on what
decodes to text; the rest is withheld under a `never_pass` lock, else passed and listed unscreened. A `data` value
that can't be base64 at all is ordinary text, which the detectors read.

**Several servers.** A service can have one MCP server for each product, so `mcp` is one server or a list of them. Each of
several has an `id`, a short name:

- **A tool is written `<id>/<tool>`** (`mail/search`) wherever kelso names it: in the list, calls, pins and `match.mcp.tool` of
  patterns. A tool name can't hold a `/`. The tools of a connector's only server have no such prefix if it has no `id`.
- **Nothing carries over between servers.** A pin or a pattern is for the server it names, and `*` never stands for one:
  otherwise the pattern for reads of one server would make a tool of another a read. Grants, approvals and the log name the
  server `<connector>/<id>`; the broker finds the address and the credential's slot for it in its own manifest and refuses
  a name that isn't there.
- **A policy rule that names only `mcp.tool` holds for that tool on every server**, of this connector and of any other the rule
  covers. Whoever means one server names `mcp.server` too: `mcp.server: ["github/files"]`, `mcp.tool: ["get_me"]`.
- **The list is one read for each server**, each decided and logged by itself, four at a time. Together they have the time and
  the size that one server's list has (30 seconds; the response limit), so a slow server doesn't hold up the others' start.
  The time is the servers' to answer in; screening a list that arrived isn't cut off by it.
  Every list that arrives counts towards the size, also one that is then left out, and once the size is used up no further
  server is asked: the lists fetched are at most that size and what the up to four requests running then bring. What a
  failed request brought isn't known and doesn't count; only the time limits it. A server that can't be listed, or not
  within these limits (`reason`: `timeout`, `too_large`), is named with its error, the others are shown, and `complete` is
  false; the admin page and the CLI say so before they offer to pin. A call lists only its own tool's server.
- **A connector has at most 16 servers**, which the manifest check enforces.
- **One server at most has a sign-in of its own**, unless all share one (`client: own`, below); the others take the
  connection's credential. The servers agree on `actor`,
  because the connection is chosen before the tool is known.

**What the manifest says about a server (`mcp`).** `id`, `url` (inside the fence of its slot), `slot`, the auth `variants` it
accepts, a `header` when the credential goes there in another form, and, for a server with a sign-in of its own:

- `client`: by default the sign-in registers a client at the server's authorization server. `app` uses the client in the
  connection's `app` slot instead, the owner's own OAuth app, for a server that registers none (Slack's). The secret is
  read from that slot for every exchange and refresh and never copied, so changing it needs no new sign-in.
  `own` is for a service that wants another OAuth app for its MCP servers than for its API. The servers name no
  slot, the fence has the slot `mcp`, and the second app goes in the slot `mcp_app`, set like the first
  ([06](06-broker-protocol-and-grants.md#oauth-apps-and-callback-routing)). The sign-in is one of the connector's own OAuth
  variants with that app; no metadata of the server is read. When it is entered it is probed like the connection's own and
  must be the same account, so the fence of `mcp` holds the identity probe too. A renewal isn't probed again, as in every
  slot. The MCP servers get this sign-in and nothing else does, and they never get the connection's own: without it a call is
  refused before anything is sent (`credential_missing`), also one for an operation that a tool carries out, and the refusal says
  which sign-in is missing and how to add it. If it goes during a session, the next request fails; failing to end the session
  doesn't change a finished action. All servers of the connector share it. Google's servers are such
  ([09](09-connectors.md#google-reading-by-its-mcp-servers)).
- `one_client` (only with `client: own`): the config field by which whoever sets a connection up states that its one app is of the
  special kind too. Then the servers get the connection's own sign-in, and `mcp_app` and `mcp` aren't used or asked for. Only
  the statement does that: an empty slot never does, and the field has no default. It puts the servers in the fence of the slot
  `default`, each at its exact URL. So a sign-in from before isn't carried over (`connection set --config` is refused until it is deleted):
  nobody agreed to that one going there.
- `scopes`: what the sign-in asks for when the owner names none. Without it, it asks for every scope the server lists.
- `identity`: pointers into the token answer that name who signed in, in the order of `account.id`. The broker refuses
  another account than the connection's (`account_mismatch`), and an answer that names nobody or a connection without
  an account (`account_probe_failed`), before it stores a token. A pasted token is refused for such a slot, because
  nothing in it says whose it is.
- `tools: filtered`: only operations call the server's tools while the connection holds sensitive text back
  ([below](#operations-through-a-tool)).
- `account: org`: the credential belongs to the organisation, so no identity probe runs with it.
- `actor: person`: every tool call speaks as a person, whatever the connection's account is, so
  [Send as you](30-agent-permissions.md#send-as-you) applies to its outward tools.

A read tool is best classified by its exact name: a glob such as `read_*` would turn a future tool that writes into a
read. The review and pins above are what the broker checks on every call; it keeps no list of tools between calls.
Numbers in a tool's arguments go out as written, and an integer beyond 2^53 is refused (`invalid_input`, send it as a
string), because the arguments hash is RFC 8785.

### Operations through a tool

A service may offer something only through its MCP server, or ask agents to come that way. An operation of kelso's own can
then be carried out by a tool. Agents see the operation as any other, with kelso's name, input, answer and preview; it is
not a tool of the server they call, and no owner pins it.

In the manifest the operation's route names the tool in place of a method and a path:

```yaml
routes:
  - tool:
      name: files/search                       # <server id>/<tool>
      returns: { "files[*].id": string }       # the fields of the answer the operation reads
      hints: { readOnlyHint: true }            # the server's marks that have to stay as they are
```

- **The class is the operation's**, never the server's marks. The grant names the operation (`op` in the mcp action), and the
  broker finds the operation in its own manifest: the tool has to be one of its routes, and the grant's class no weaker than
  the operation's. The connection's `ops` and `access` bound the call; its `mcp` tier doesn't, since that is for the server's
  tools as such. The receipt names the operation, and the call draws from its rate group,
  or from the `rate_group` and `rate_cost` that the route names. Whether the credential may be used is
  asked with the operation's scopes for each request of the session, its first included.
- **What the operation needs is checked before each call**, against the definition the server lists at that moment: the tool
  is there once, it declares every argument kelso is about to send with that type, nested ones too, it requires no other, its
  output schema has
  each field of `returns`, and its marks are those of `hints`. A read stops too when the tool is marked as one that changes
  something. A new description, a new optional argument or a new field stops nothing: a pin would, and an owner could do
  nothing about it.
- **A tool that no longer fits isn't called.** The call ends as `definition_changed` and says what is missing, in the
  manifest's words, never the server's. It works again once the connector is updated.
- **A failed tool may have done a part of its work.** Nothing in the answer says so. A write that may happen once at most
  (`at_most_once`) then ends as `unknown_outcome`, unless the operation knows that nothing was done. A call the server refused
  before it ran the tool is `invalid_input`.
- **A question from the service** ends the call as `source_forbidden`; nothing was changed.
- **An approval binds the tool's arguments** as it binds a JSON body.

One operation can have routes of both kinds. It takes the API unless a rule of the provider keeps the caller off it
([09](09-connectors.md#a-providers-rule)); its code asks `kit.ByTool`. It can be a
[declared read](09-connectors.md#declared-reads) of another operation if its tool has to be marked `readOnlyHint: true`, and
then takes its own way like any call. It can't yet carry a file or be a watch's poll.

**When the content filter knows less about a server's tools.** An operation gives the filter named fields to look at; the
server's own tools return what the server likes. A connector says `tools: filtered` for a server where that makes a
difference, a mail server for example. Then only kelso's operations call its tools while the connection holds
[sensitive text](10-content-pipeline.md#sensitive-text) back:

- **It is one switch, the one for sensitive text.** Whoever may let that text through opens the tools with it, and the place
  where they do says so. So the filter is never shown as on while something passes it by. The price: nobody can open the
  tools and keep the filter for the operations.
- **Only this one bar goes.** The connection's `mcp` tier, the pins and the approvals hold for open tools as for any server's.
- **Held back again, they close at once,** also for a call that waits for an approval or was just decided. The caller is told
  why (`policy_denied`), and the list of tools marks the server as `closed`.
- The gateway decides this, as it does the filter; the broker doesn't know the setting. A provider's rule that closes a way is
  something else: it has an error of its own (`provider_rule`), and no setting lifts it.

### MCP servers with and without sessions

The broker speaks the MCP versions 2025-03-26 to 2025-11-25, which open a session, and 2026-07-28, which has none. It finds
out which once for each connection's server endpoint and remembers the answer:

- **Learn the newest common version.** Probe a new endpoint with `server/discover`, using 2026-07-28 metadata.
  A server that lists that version is used without a session. A legacy-only refusal falls back to `initialize`,
  offering 2025-11-25 and, for a server that rejects an unfamiliar offer, 2025-06-18. A remembered older legacy
  revision remains a final compatibility offer. Any answered probe without a clear modern response falls back to
  `initialize`, except 401, 403 or 429; a missing answer also stops without a second request. An `initialize` selects
  legacy semantics even at a server that speaks both families;
  discovery first therefore avoids hiding its stateless protocol and questions.
- **The remembered version is a hint.** A cached stateless server needs neither initialize nor discovery again.
  A legacy server still initializes each action's session, offering the newest legacy revision; its hint expires
  after 24 hours, so an upgrade to stateless service is discovered automatically. An unreadable or unknown hint
  is a miss, and a failed cache write never fails the action. Changing the endpoint invalidates that binding;
  deleting the connection removes it. Concurrent negotiations need no broker-wide lock.
- **Repair a refused version before dispatch.** If the pre-call handshake or tool listing refuses the remembered
  version or era, forget it and learn again once in the same action. Both attempts share the action's response budget,
  including refused answers; an exhausted allowance stops before another request. Tool definitions are checked after recovery.
  Nothing has been carried out at this point. Once `tools/call` has been sent, its refusal or unreadable result
  never causes a new negotiation or another tool dispatch.
- **Without a session** every request names its version, the client and what it can do in `_meta`, and repeats version,
  method and tool in headers, as well as the arguments the tool's definition marks with `x-mcp-header`. A tool whose marks
  break the specification's rules isn't listed, and the broker's log names it. The marks are part of the definition hash.
- **Everything else is the same code:** the fence and address checks, the credential, the limits, the listing before each call
  with the check of the pin, and the leak scan.
- **A lost or unreadable answer** to a call that may write is `unknown_outcome`, and the call isn't sent again. The new
  version has no way to pick up a broken stream.

**A question from the server.** A stateless `input_required` confirmation or a live `elicitation/create` request becomes a separate service approval
([08](08-approvals.md#the-services-own-question), [ADR-0068](../adr/0068-service-confirmations.md)). Only a person can
answer; the agent receives an approval id and wait link. The service's ordered words are plain text. Data-entry forms,
and URL interactions remain explicitly unsupported. A question during a file transfer,
keeper callback or pre-decision lookup is also refused: those phases cannot yet hold a bound operation journal.

The broker keeps opaque state and original request material sealed locally. The gateway seals the displayed question,
nonce-bound response and bounded ordered call journal with the workspace key. The server's question does not grant
kelso policy permission: an allowed call needs only this service decision; an asking policy needs its own approval first.
Each response has a fresh signed grant, current authorization and actual-sign-in consent checks, and an atomic dispatch
claim at both sides. A duplicate or expired answer sends nothing again. Uncertain delivery stays unknown, for reads too.
A restarted executor may retrieve a broker-retained result; it never resends an uncertain response or original call.

With MCP 2025-06-18 or 2025-11-25, the broker advertises form elicitation only when the complete answer path is
negotiated. It retains the original tool response stream while a person decides, then posts exactly one response to
the server request on the original session. The final result or next question comes from that same stream. A lost
stream or broker restart ends unknown rather than opening another tool call. HTTP response, question, session-count
and deadline bounds apply across the pause; unsupported server requests are refused. A short best-effort health
notice ends the exact waiting question without a service request. The gateway's existing ordered broker runs fence
these notices and close questions left pending by an earlier run; a missed notice still ends at its deadline or answer.
No notice, reconnect or timeout authorizes a resend.

Declared MCP endpoints use the MCP route, including redirects to those endpoints. Ordinary HTTP API routes remain
available under their existing rules. A server that asks no question needs no additional call or durable journal write.

## Staged sign-in flows

Some services take no API token: a login and password give a session token that expires and is refreshed, sometimes
after a one-time code. The broker runs such flows from a **declarative step list** in the manifest or API definition;
there is no scripting.

```yaml
auth:
  variants:
    - id: password_session
      kind: flow
      slots: [username, password, totp_seed]        # what the owner enters (totp_seed optional)
      steps:
        - id: login
          request: { method: POST, path: /api/login, json: { user: "{slot.username}", pass: "{slot.password}" } }
          expect:
            ok:         { status: 200, extract: { session: { json: /token }, expires_in: { json: /expires_in } } }
            needs_totp: { status: 401, json: { /error: totp_required } }
            bad_credentials: { status: [401, 403] }
            locked:     { status: 423 }
        - id: totp
          after: needs_totp
          request: { method: POST, path: /api/login/totp, json: { code: "{totp}" } }
          expect: { ok: { status: 200, extract: { session: { json: /token } } }, bad_credentials: { status: 401 } }
      inject: { header: { name: Authorization, scheme: Bearer }, from: session }
      refresh: { step: login, before_expiry_s: 300 }   # or a refresh step with its own request
```

- **Step kinds** from a fixed set: an HTTP request templated over slots and earlier extractions; extraction by JSON
  pointer, header or one named cookie; `{totp}`; a wait. Each step's URL must sit in the connection's fence.
- **Secrets never leave the broker.** Passwords, TOTP seeds and session tokens are broker slots; the session is a
  derived credential with its expiry, leak-scanned, never sent to the gateway or in a receipt. TOTP codes
  (RFC 6238) are computed in the broker and never reused within a time step.
- **Passwords and seeds are ordinary credentials.** The owner adds them in the normal connection setup when the
  service offers nothing better. The form says plainly that a stored seed next to the password makes two factors one.
- **Failure handling**, per expectation class (tried in the order written; the first match decides):

  | Class | Broker does | Owner sees |
  |---|---|---|
  | `ok` | stores the session, retries the call once | nothing |
  | transient (5xx, timeout) | retries with backoff, honours `Retry-After` | nothing, or *sign-in delayed* |
  | `bad_credentials` | stops until a slot changes | *sign-in failed: check the password* |
  | `locked`, rate limited | waits the time the service gave, else the connection's retry wait (a setting) | *account locked by the service* |
  | anything undeclared: CAPTCHA, a new device check, a passkey, an e-mail code | stops | **re-auth required** |

  One flow per credential at a time, and failures are counted in the broker's store, so a restart doesn't make kelso
  hammer the account.
- **What can't be automated becomes an owner re-auth task.** kelso never solves CAPTCHAs or automates passkeys. The
  task (*Sign in to Example again*) offers what the service allows: an OAuth flow
  ([06](06-broker-protocol-and-grants.md#putting-a-credential-in)), a fresh session or token sealed to the broker,
  or the flow again. Calls meanwhile fail with `reauth_required`.

## Service versions and capabilities

Self-hosted services differ by edition and version (Jira Cloud and Data Center, GitLab CE and EE, Mattermost
releases). kelso keeps **one connector per product, with editions as variants**. The manifest declares how to
recognise them; ops declare what they need.

```yaml
instance:
  probe: { method: GET, path: /rest/api/2/serverInfo }     # jira; sent by the broker with the credential
  edition: { json: /deploymentType, map: { Cloud: cloud }, default: datacenter }
  version: { json: /version }
  supported: ">=9.4"                                         # older: a warning
ops:
  - id: atlassian.jira.issue.archive
    requires: { edition: [datacenter] }
  - id: atlassian.jira.issue.get
    routes:
      - { method: GET, path: "/rest/api/3/issue/{key}", requires: { edition: [cloud] } }
      - { method: GET, path: "/rest/api/2/issue/{key}", requires: { edition: [datacenter] } }
```

- **Probe at the broker**, with the identity probe ([06](06-broker-protocol-and-grants.md#identity-probe)): on connect,
  on a schedule (a setting, daily by default), and after a `404` or `410` on a route that should exist. Results are the
  connection's **capabilities** (`edition`, `version`, optional `features`), sent to the gateway and shown on the
  connection page.
  - GitLab: `GET /api/v4/metadata` (`version`, `enterprise`; `/version` before 15.2).
  - Jira: `serverInfo` `deploymentType` is documented as always `Cloud` on Cloud; Data Center doesn't document the
    field (reports say `Server`), so anything else is read as `datacenter`.
  - Mattermost: the `X-Version-Id` header on every response; its first fields give the release.
- **Capabilities only choose, never permit.** They pick routes and hide ops; they never classify or decide a request,
  and every route of an op has the same class. A false probe answer can make kelso pick a wrong route (refused or a
  `404`), never a looser one.
- **Ops declare needs** (`requires`: editions, semver range, features). The catalog hides an op whose needs the
  instance doesn't meet; a call names it `unavailable_on_instance`. The broker checks route `requires` against its own
  capabilities (`route_mismatch`).
- **Small differences** stay inside one op (routes with `requires`, connector code reading `ctx.Instance()`); large
  ones are a separate op.
- **Manifest versions** stay kelso's ([06](06-broker-protocol-and-grants.md#manifest-versions)): adding or removing
  `requires` is allowed in a minor.
- A changed edition re-runs the account pin check; a changed version only recomputes what is visible.

## Several API surfaces and credentials

A connection is one account at one service. A service may expose several APIs (a v1 API with a user token and a v2
API with an app key; an admin API with its own key), and one sign-in may serve several products. A manifest declares
**surfaces**; each names its base, fence and credential **slot**, and ops name their surface. Surfaces may share a
slot.

```yaml
surfaces:
  - { id: v1, base: "https://{config.host}/api/v1", slot: default }
  - { id: v2, base: "https://{config.host}/api/v2", slot: v2_key,
      auth: { variants: [ { id: key, kind: header, header: { name: X-Api-Key } } ] },
      account: same }                  # same (default): the slot's probe must name the pinned account
ops:
  - { id: svc.report.get, surface: v2, kind: read, routes: [ { method: GET, path: "/reports/{id}" } ] }
```

- Slots exist in the broker since R1 (`default`, `app`, `stream`); a surface adds a fence per slot
  ([06](06-broker-protocol-and-grants.md#outbound)). The broker injects the slot of the route's surface after the
  fence check, and the leak scan covers every slot.
- **One account per connection**: each slot with a probe must resolve to the pinned account. A surface that acts as
  something else (an org-wide admin key) declares `account: org`, and the page says so.
- Which surfaces a connection reaches is part of its **ceiling** (`surfaces: [jira, confluence]`; absent means all
  the manifest declares), so the broker enforces it: closing one applies at once, opening one is a widening like any
  other ([06](06-broker-protocol-and-grants.md#ceiling), [ADR-0043](../adr/0043-remote-widening-up-to-the-cap.md)).
  A surface without its credential hides its ops (`credential_missing`). Staged sign-in flows are per slot.
- The descriptor's `surface` lets a rule close a surface for some agents or actions.

### One Atlassian sign-in, several products

An Atlassian Cloud site (`acme.atlassian.net`) serves Jira, Jira Service Management and Confluence behind one sign-in:
an API token belongs to the Atlassian account and works for every product of the site, and one OAuth 2.0 (3LO) app
asks for the scopes of several products in one consent. Atlassian also runs one remote MCP server for its products.

- The **`atlassian` connector** is that sign-in: its manifest declares the site as `config.host` and the surfaces
  `jira`, `confluence` and `mcp` (Atlassian's remote MCP server, tier 2r). Jira and Confluence keep their own ops
  (`atlassian.jira.*`, `atlassian.confluence.*`: an op id's first segment is its service everywhere, so the surface
  is the second), editions and probes, each on its surface.
- `jira` and `confluence` share the `default` slot: the owner signs in once per site and ticks the products to use.
  An OAuth grant asks only the scopes of the ticked surfaces; ticking one later re-runs the consent for the added
  scopes. The base follows the credential: the site host for an API token without scopes,
  `api.atlassian.com/ex/{jira,confluence}/{cloudId}` for OAuth 2.0 (3LO) and scoped API tokens (which the site host
  refuses).
- The `mcp` surface (`mcp.atlassian.com/v2/mcp`, Cloud only; Atlassian's documentation of 2026-12 shows only
  `/v2`, and its v1 page is gone) accepts OAuth 2.1 through Atlassian's own consent, a personal
  API token (Basic `email:token`) or a service account API key (Bearer); tokens and keys only if the organisation's
  admin turned that on. So it **shares the `default` slot when the connection signs in with an API token**, and has
  its own slot, filled by Atlassian's MCP consent, when the connection uses OAuth (Atlassian doesn't document that a
  3LO app's token works there). Either way the account pin is the same Atlassian account. Atlassian's tool sets differ
  by credential; the import lists what the server offers.
- Before that connector, the `jira` connector carried the server, and the general rule for a vendor MCP server
  applies (`manifest.MCPSignInSlot`): a server that takes the connection's own credential may also have a sign-in of
  its own, a slot `mcp` in the manifest's fence (the server and its authorization server's token and registration
  endpoints), separate from the API credential. The owner fills it by signing in to the server
  (`kelso connections oauth <c> --slot mcp`, or the connection page), the broker uses it while it is filled and the
  API credential otherwise, and no identity probe runs with its token (the API doesn't take it). Since nothing
  checks whose account the sign-in is, a call made with it gets a receipt without `acct`, while one made with the
  connection's credential names the pinned account: the audit tells the two apart. Grants, the ceiling and the fence
  (the `mcp` slot's own) apply either way. Jira 1.9.0 declares it for Atlassian's server. The sign-in asks for every
  scope the server lists (its protected resource metadata), as the MCP authorization spec says a client does when
  nothing names fewer; a server lists scopes its consent may not grant (Atlassian's lists every product's and grants
  those the site has), so the result warns `scopes_missing` only for scopes the caller named (`oauth.begin` with
  `scopes`), never for the server's own list. An Atlassian organisation whose admin lists no allowed domains for
  Atlassian's MCP server blocks the sign-in's callback ("Your admin has blocked this domain") until the admin adds
  `https://<origin>/**` (the gateway's public origin) in admin.atlassian.com under the Atlassian MCP server's
  domains.
- Permissions stay per connection and action: one Atlassian connection appears as one service, with its actions
  grouped by product, and a rule or ceiling can close a product by `surface`.
- **Data Center** runs each product as its own server with its own host and tokens, so each is its own connection of
  the `atlassian` connector with the one surface that server serves (no `mcp`).
- **As built**: the manifest's `surfaces` list each surface's id, title and bases (entries of the default slot's
  fence); the lint checks that every op's routes, every pattern and every watch stay under its surface's bases and
  that identity types read `<connector>.<surface>.<noun>`. All three surfaces share the `default` slot (API token;
  the connector had no OAuth for REST). The ceiling has no `surfaces` field yet: a ceiling or rule closes a product
  with an op glob (`ops: ["atlassian.jira.*"]`), which the broker also applies to a raw request it classifies by an
  op's route; raw requests no op route matches and the MCP tier stay open until that field exists. A Jira Data
  Center connection is the same connector with the server variant; the Confluence ops refuse it.

## Worked examples

**Agents act freely.** All four categories *Allowed*; unknown requests *Allow reads, ask for changes*; steering off.
Raw reads on GitHub run; raw writes nobody described ask. A pattern `POST /repos/**/labels` as `write` (one touch)
makes those requests an action, and from then on they run without asking.

**Agents only read.** *Read* allowed, the other three forbidden; unknown *Allow reads*. Everything any service, MCP
server or raw tier calls a read runs; nothing else does. The broker's ceilings can be `access: read` too.

**A team with untrusted agents.** *Read* allowed, the three write categories *Ask me*; unknown *Forbidden*; steering *Ask*.
The team groups its agents into `trusted` and `untrusted` and turns on `personal-data` with
`visible: { people: always, trusted: on_request }`: untrusted agents read `j***@example.com`, trusted ones may ask
to see the address, and members see it in the admin.

**A custom billing API.** The owner imports `billing.openapi.yaml` (40 operations); the form offers *Allow reads* for
the new service. They click *Accept all reads* (22 `GET`s), accept `POST /v1/search` as read (a trust change, in the
same confirmation), name `POST /v1/invoices/{id}/refund` *Refund invoices* (money, irreversible: Risky actions), and
leave the rest unknown. A rule drops `**.internal_notes` for every group. Reads run, refunds follow *Risky actions*,
other writes are refused as unknown. The broker holds the definition and refuses a `POST` to anything but the search
as a read.

**A GraphQL API without a schema.** Raw GraphQL with unknown *Allow reads* (and a ceiling that allows raw writes,
since the broker sees every raw GraphQL request as a `POST`): queries run, mutations are refused. A pattern names the
`addNote` root *Add notes* as `write`. Later the owner pins the four documents agents used and switches to trusted
documents only, after which a read ceiling works too.

**Jira and Confluence on one site.** The owner connects `acme.atlassian.net` once with OAuth, ticks Jira and
Confluence, and both products' actions appear under one service. A plugin endpoint the connector doesn't know
(`/rest/tempo-timesheets/4/worklogs`) is unknown until the owner adds a pattern for `GET /rest/tempo-timesheets/**`
as read, labelled *Read timesheets*.

## What others do, and what kelso takes

| System | What it does | Taken | Not taken |
|---|---|---|---|
| Cloudflare Rules language, WAF custom rules | ordered rules of field/operator expressions per phase | ordered classification; one field vocabulary across phases | a string expression language (kelso keeps structured matchers plus CEL, [ADR-0009](../adr/0009-policy-rules-with-cel.md)) |
| Cloudflare API Shield | schema validation from OpenAPI; a fallthrough field (`cf.api_gateway.fallthrough_detected`) for requests outside the saved endpoints, acted on only by a rule the customer adds | OpenAPI import; the unknown-requests setting, built in and refusing by default | — |
| Cloudflare Transform Rules, Sensitive Data Detection | header and URL rewrites; response-phase detection that logs | shaping as its own stage; response detectors | rewriting content |
| Cloudflare Access | include, require, exclude; deny by default | AND/OR/NOT in matchers; deny by default | bypass |
| Envoy RBAC, ext_authz | allow/deny with CEL; shadow rules; fail closed by default | CEL; dry runs and explain as shadow rules; fail closed | — |
| Cedar, AWS IAM | forbid overrides permit, default deny; explicit deny wins | most restrictive wins | as the core ([07](07-policy-model.md#why-not-rego-or-cedar-at-the-core)) |
| Google AIP-157/161 | field masks and views | output path syntax, `except` | — |
| GraphQL Armor, Apollo safelisting | depth, cost, alias, directive and token limits; trusted documents | the guards as settings with Armor's defaults (depth counted through fragments); trusted-documents mode | — |
| Kong, Apigee, Tyk | response transformers (remove, rename, add), allow-lists; log masking; GraphQL field permissions | remove (drop) and allow-lists (`except`) | rename and add |
| Presidio, Google SDP | analyzer and anonymizer; character masks, keyed hashes, FFX format-preserving encryption | partial masks, keyed hash, format-preserving pseudonyms | unkeyed salted hashes |
| agentgateway, Docker MCP Gateway, Lasso MCP gateway | CEL on MCP tool names; secret blocking; masking | tool matchers; shaping of tool results | trusting annotations |

**Checked in 2026-12.** From vendor documentation: Cloudflare's fallthrough field, GraphQL Armor's
defaults, Kong's plugin operations; Jira Cloud's `deploymentType` (always `Cloud`); the credentials Atlassian's remote
MCP server accepts (OAuth 2.1, personal API tokens and service account keys when the admin allows them) and the
`api.atlassian.com` gateway for scoped tokens. From source: Mattermost's `X-Version-Id` layout
(`server/channels/web/handlers.go`). **Not verified:** the value Jira Data Center returns (its REST reference leaves
`ServerInfoBean` undocumented; community reports say `Server`, which the probe reads as `datacenter` anyway), the MCP
server's current path (Atlassian's pages name both `/v1/mcp` and `/v2/mcp`), and whether a 3LO app's token works on
it. Each probe gets a conformance fake and a check on a real instance before it ships.

## Security analysis

| Attacker | Could try | Stopped by |
|---|---|---|
| An agent | a write sent as `POST` to an unknown path | unknown writes are in every write category and always need a person; the broker's own classification |
| An agent | a write sent as `GET` to an RPC-style API (`sendMessage?text=…`) | `get_reads: false` on such services |
| An agent | a mutation passed off as a query | one operation per document, roots resolved through fragments, the re-serialised document ([09](09-connectors.md#tier-3-raw-http-and-graphql)); the broker sees raw GraphQL as a write unless pinned |
| An agent | asking to reveal masked values | each reveal is an approval the owner decides; the value goes to that caller once |
| A lying MCP server | `readOnlyHint` on a deleting tool; a tool changed after review | annotations only prefill; a read class needs the owner's passkey and the broker; a changed definition hash blocks the tool |
| A compromised gateway | classify a write as a read | the broker classifies with its own copy; a looser definition needs the owner's passkey the broker pinned. Under a wider ceiling it can still write ([04](04-threat-model.md#compromised-gateway)) |
| A compromised gateway | read data agents may not see | nothing: it relays the plaintext; broker hard redaction (R5) covers deterministic fields for the hybrid placement |
| A service answer | a CAPTCHA or lockout to make kelso hammer the account | single flight, persisted failure counts, first-match expectations, re-auth task |
| A service answer | a false version or edition | capabilities only choose routes and hide ops |

## State

| Part | State |
|---|---|
| Classify and decide: patterns and protocol defaults in gateway and broker, the unknown-requests setting, categories that reach patterns and classified tools, `get_reads: false` for RPC-style services | built |
| Vendor MCP servers with pinned tools | built |
| The `atlassian` connector with the `jira`, `confluence` and `mcp` surfaces on one credential | built |
| Shaping: path globs and `except`, partial masks, rule sets, consumer groups, `visible` and reveal requests, the opt-in masking guard | planned |
| Instance probes, `requires`, surfaces with credential slots of their own | planned |
| API definitions at the broker, OpenAPI, GraphQL and MCP import with bulk review, `hash` and format-preserving pseudonyms | planned |
| Sign-in flows at the broker (`kind: flow`), TOTP, re-auth tasks | planned |
| Hard redaction at the broker, with the hybrid placement; gRPC | later |

## Decisions

| Question | Decision |
|---|---|
| What happens by default to a request kelso doesn't recognise? | **Refused**; connecting one's own API offers *Allow reads* for it at once |
| May an unknown request change something without a person? | **Never.** Describing it with a pattern makes it known; then its category decides |
| Is hiding personal data on by default? | **No.** It is a separate, opt-in feature, configured per rule (what, where, for whom) |
| Does a named pattern or MCP tool follow its category? | **Yes** |
| Is declaring a `POST` or an MCP tool a read a trust change? | **Yes**: the owner's passkey and the broker's acceptance, never in setup mode |
| Limits on sandboxed or vendor MCP tools? | **None by tier.** Whoever adds a tool sets its trust like any other op; server hints only prefill |
| May kelso store passwords and TOTP seeds? | **Yes**, where the service offers nothing else, added knowingly in the connection setup with a plain warning |
| Who sees filtered or masked values, and who may reveal them? | **Consumer groups**: each rule says per group *always*, *never* or *on request*; a request is an approval the owner decides |
| One connector per product or per edition? | **Per product, with editions as variants.** Products that share one sign-in are surfaces of one connection ([above](#one-atlassian-sign-in-several-products)) |
| Rules on the order of calls in a session? | Not kelso's responsibility; not designed |
| Raw GraphQL under a read-only ceiling? | Any document of queries only that names no sensitive field, which the broker checks without a schema ([09](09-connectors.md#tier-3-raw-http-and-graphql)) |
