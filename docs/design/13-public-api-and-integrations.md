# 13. Public API, SDK, events and third-party apps

> **State:** the REST API, MCP, the CLI, the Go SDK, events by pull, long-poll and SSE, and admin-registered apps
> ([ADR-0031](../adr/0031-registered-app-clients.md)) are built. Planned: outbound webhooks, Client ID Metadata
> Documents, pushed authorization requests, the `reviewer` level for apps, introspection and the TypeScript SDK as a
> published package ([roadmap](../roadmap.md)).

Everything the web UI, the CLI and the SDKs do goes through **one public API**. There are no
private endpoints for first-party clients ([ADR-0019](../adr/0019-public-api-rest-openapi-webhooks.md)).

## Surfaces

| Surface | Protocol | Who |
|---|---|---|
| REST API `/v1` | HTTPS + JSON; OpenAPI 3.1 is the source of truth | SDKs, apps, the web UI |
| MCP endpoint `/mcp` | MCP streamable HTTP (revision pinned per release) | MCP clients |
| `kelso mcp` | MCP stdio, proxying to `/mcp` with DPoP | local agents |
| `kelso` CLI | REST | people, scripts, agents |
| Events | long-poll and Server-Sent Events on a subscription ([23](23-events-and-watches.md)); webhooks planned | apps |
| OAuth endpoints | [05](05-identity-and-tokens.md#authorization-server) | all clients |
| Broker tunnel | ConnectRPC ([06](06-broker-protocol-and-grants.md)) | brokers only |

## Workspaces

Every request acts in one **workspace** (formerly tenant; [29](29-workspaces-and-teams.md),
[ADR-0041](../adr/0041-workspaces-and-global-accounts.md)). A token names it (`kelso.wsp`); a web-session request
names it with the `Kelso-Workspace` header (an id or slug), which must agree with the token when both are present.
Paths don't change. The account, workspace, identity-provider, domain and join-request routes and the problem codes
`workspace_required`, `workspace_mismatch`, `workspace_unknown`, `sso_required`, `link_confirmation_required` and
`membership_inconsistent` are listed in [29 API changes](29-workspaces-and-teams.md#api-changes).

**Ids and names:** workspace ids are `wsp_…`, the token claim is `kelso.wsp` and response fields are `workspace`.
Kelso was pre-release when the rename landed, so the old forms (`ten_…`, `kelso.ten`, `tenant`) are not accepted
([29](29-workspaces-and-teams.md#the-name-workspace-everywhere)).

## REST resources

| Resource | Routes (abbreviated) | Notes |
|---|---|---|
| Catalog | `GET /v1/catalog` | every op the caller can call on at least one visible connection: id, version, hash, schemas, summary template, effects, per-connection outcome preview (`allow`/`ask`/`deny`) |
| Connections | `GET /v1/connections`, `GET /v1/connections/{c}` | by id or name; a request that changes a connection or a broker group takes the id only and refuses a name with `invalid_input`; visible connections only; status (`ok`, `failing`, `offline`), broker group, scope |
| Operation call | `POST /v1/connections/{c}/ops/{op}[@v]` | body = op input; `dry_run`, `idempotency_key` in headers/fields; `GET` never used, so inputs stay out of URLs and logs |
| Outcome by key | `GET /v1/idempotency-key` (header `Idempotency-Key`) | what became of the caller's request with this key, without running it ([below](#looking-up-a-key)); the scopes of the request looked up |
| Raw HTTP | `POST /v1/connections/{c}/http` (the request as JSON: method, path, query, headers, body) | scope `http:raw` |
| GraphQL | `POST /v1/connections/{c}/graphql` | scope `graphql:raw` |
| Vendor MCP tools (2r) | `GET /v1/connections/{c}/mcp/tools`, `POST /v1/connections/{c}/mcp` (`{tool, arguments}`) | the service's own MCP server through the broker; listing with definition hashes, pin state and class; a call needs `ops:read` for a known read tool, else `ops:write` ([31](31-rules-and-reach.md#custom-mcp-servers)) |
| Approvals | `GET /v1/approvals`, `GET /v1/approvals/{id}`, `POST /v1/approvals/{id}/decision`, `GET /v1/approvals/{id}/wait`, `POST /v1/approvals/{id}/cancel` | decisions need a passkey assertion or reviewer-level DPoP proof |
| Content | `POST /v1/content/releases` (`{withheld_id}`) → approval; `GET /v1/sessions/{ws}` | |
| Agents | `POST /v1/agents` (`{name, jkt}`), `GET`, `DELETE` | registers an agent principal and its DPoP key under the calling user, device or app ([05](05-identity-and-tokens.md#act-chains)) |
| Access bundles | `GET, POST /v1/me/access-bundles`; `GET, PUT, DELETE …/{bundle}` | a person's saved selections of connections to make agents' logins from, as a copy or so that they follow it; adding to one that logins follow takes a step-up ([05](05-identity-and-tokens.md#access-bundles)) |
| Sessions | `POST /v1/sessions`, `POST /v1/sessions/{ws}/close` | work sessions; creating one needs a `user` or `device` principal, or an app with `sessions:create`, which nothing grants yet ([05](05-identity-and-tokens.md#work-sessions)) |
| Events | `GET /v1/subscriptions/{s}/events` (long-poll), `…/stream` (SSE), `POST …/ack`; `…/webhook-endpoints` planned | |
| Audit | [12](12-audit-log.md#api) | |
| Admin | `/v1/admin/{policies, permissions, connections, brokers, broker-groups, users, invites, identity-providers, apps, change-sets, setup-mode, settings, workspace-settings, recovery-key}` | user sessions with `admin:*`; widening needs step-up |
| Discovery | `/.well-known/kelso` | version, build digest, API versions, audit origin, MCP revision, public keys, gateway identity key, TLS binding and identity chain ([06](06-broker-protocol-and-grants.md#gateway-identity-and-tls)) |

Numbers in request bodies are read as written, never through a float64: an op's input, raw JSON bodies, GraphQL
`variables` and a vendor tool's `arguments` reach the service with the digits the caller sent. The descriptor and
arguments hashes are RFC 8785, which hashes a number as a float64, so an integer outside ±(2^53 − 1) that a float64
can't hold exactly is refused (`invalid_input`, "send it as a string") rather than rounded; send such ids as strings.
The CLI keeps `--input`, `--variables`, `--var`, `--arguments` and `--arg` exact the same way.

Conventions: JSON with snake_case fields; RFC 3339 times; opaque ids; `ETag`/`If-Match` on admin resources (a
concurrent policy write gets `409`); `Idempotency-Key` on every POST that creates; list
pagination `{items, next, complete}` everywhere.

**Idempotency-Key on op calls.** Keys are scoped to the calling principal (its chain root, app, client and leaf: two
apps of one user, or an app and its user, never share a key) and kept for the gateway setting `--idempotency-retention`
(`KELSO_IDEMPOTENCY_RETENTION`, default 7 days, at least 10 minutes) from when their outcome is final, so a client that
was away for days still finds what became of its write, and a key never expires while its call runs or its approval is
open. A retry with the same key and the same request (principal, connection, op and canonical input) runs nothing and
gets the request's outcome back, marked `Idempotent-Replayed: true`: the same problem (an `unknown_outcome` stays
unknown, so an `at_most_once` write is never sent twice by a retry), for an executed call its call id, status and
decision, or for a held call [where it is now](#a-repeat-of-a-held-call). The output itself is not kept (kelso keeps no
service content beyond a call except the event queue, [23](23-events-and-watches.md#the-queue)), so a client that needs
it reads it again. The same key with another request is `conflict`; a retry while the first is in flight is `conflict`,
however long it runs (an upload may take many minutes), and `unknown_outcome` when the gateway stopped before it
finished (a key 10 minutes old that the gateway isn't running). Any failure before anything was sent (a refusal such as
`policy_denied`, `consent_required` or `rate_limited`, an `internal` or `transient` error, a client that went away)
frees the key, so a retry runs the call again and re-decides it against the current state. Once a request may have been
sent (an op of several requests may have written before a later one was refused), the outcome is unknown, or an approval
names the call, the key is kept with that outcome, whatever its code. Only the problem's code, call and approval ids,
rule and broker refusal are kept, and a replay carries a generic detail. The outcome is recorded, or the key freed, in
the transaction of the call's entry; a key of which it isn't known whether it was freed stays taken. The work session is
not part of the request: the same principal retrying from another session replays. Expired keys are removed by the
[background work](16-operations.md#background-work).

#### A repeat of a held call

A `202 approval_required` is not the call's outcome, only where to wait for it. So a repeat gets it again, with the
same approval and wait URL, only while the approval is open; once the approval is settled, the call has an outcome and
the repeat gets that:

| Approval | A repeat answers |
|---|---|
| pending, approved, executing | 202 `approval_required`, the same approval |
| executed | 200 with the call id, status and the decision it ran under (`allow`, the descriptor hash, the rules), and `data` while the gateway still holds the result for the approval wait (10 minutes) |
| failed | the problem the call ended with |
| unknown | 502 `unknown_outcome`, with the call and approval ids |
| denied, cancelled | 409 `approval_closed`; the detail says which |
| expired | 410 `approval_expired` |

The decision is the same with and without `data`, but for one case: when the policy changed while the call was held,
the answer with `data` names the rules of the check at execution, and the later one those the call was held under,
which are what the approval keeps.

This is what the approval wait and the key lookup report, so a client that only repeats its request learns the same.
It follows the common practice for this header: Stripe's API and the IETF draft (`draft-ietf-httpapi-idempotency-key-header`)
answer a repeat of a completed request with its result, success or error. Repeating the stored 202 would tell the
client that a person still has to decide, when the write may already have been made. Nothing runs in any of these cases,
and the key stays bound to the request: to ask again after a denial, or to send again after looking at the service,
use a new key.

**Idempotency-Key on creations.** `POST /v1/watches` and `POST /v1/subscriptions` honour the key the same way: the same
principal, key and body create one watch or subscription, and a retry returns it as it is now, marked
`Idempotent-Replayed: true`. Its id is recorded in the transaction that creates it, so a failure after the commit never
leads to a second one, and a refusal, which created nothing, frees the key. Once it was deleted a retry is `not_found`,
not a new one. The other creating routes take the header and don't act on it yet.

#### Looking up a key

`GET /v1/idempotency-key` with the header `Idempotency-Key` says what became of the request, for a client that lost
the answer and perhaps the request too. It takes the key alone and never runs, repeats or reserves anything. The key
stays out of the URL and the logs. Another principal's key is `not_found`, exactly like one never used. It takes the
scopes of the request it looks up: `ops:read` or `ops:write` for a call, `events:watch` for a created watch,
`events:read` for a created subscription.

| Answer | Meaning |
|---|---|
| `not_found` (404) | never used, freed because the request failed before anything was sent, or past the retention: sending the request with the key runs it |
| `in_progress` | the request, or the approved call, is running, however long it takes |
| `held` + `approval`, `call` | waiting for the approval, or approved and not started |
| `done` + `status`, `call` | `ok` or `tool_error`: it ran; `failed` + `code`: it ended with that problem, and a request may have been sent; `denied`, `expired`, `cancelled`: its approval ended so and nothing was sent |
| `done` + `watch` or `subscription` | the creation's id |
| `unknown_outcome` | it may or may not have taken effect: check at the service before sending it under another key |

A call that didn't succeed also has `reached_service` ([Errors](#errors)), as its own answer said it, so a client that
lost that answer isn't left to guess: with `failed` what the problem said, `no` with `denied`, `expired` and
`cancelled`, and `unknown` with `unknown_outcome`. For a failed approval that is `unknown` once kelso no longer keeps
the call's error, as for the approval wait. The lookup leaves out what is about the refusal and not the outcome (the
rule, the broker's code); a repeat with the key gives them.

A held call is followed to where its approval is now, so the answer moves from `held` to `done` without a retry.

### Call response

```json
{
  "call": "call_4d…",
  "status": "ok",
  "data": { "...": "projected, masked op output" },
  "screening": { "...": "see 10-content-pipeline.md" },
  "decision": { "outcome": "allow", "rules": ["reads"] }
}
```

`202` with `{"status": "approval_required", "approval": {...}}` when held ([08](08-approvals.md#agent-experience)).
`approval.page_url` is kelso's page where a person decides, to pass on to them. Opening it needs their sign-in and decides
nothing. A managed workspace has none: its people decide in the product.

### Errors

RFC 9457 problem details, with a stable `code`:

```json
{
  "type": "https://kelso.example.org/errors/policy_denied",
  "title": "Denied by policy",
  "status": 403,
  "code": "policy_denied",
  "detail": "rule bots-never-write",
  "decided_by": { "layer": "workspace", "rule": "bots-never-write", "changed_by": "workspace_admin" },
  "call": "call_4d…",
  "reached_service": "no",
  "retry_after": null
}
```

`decided_by` says whose limit refused a request, and who can change it:

| `layer` | What refused | `changed_by` |
|---|---|---|
| `kelso` | a rule in code, such as "a personal connection serves only its owner" | `nobody` |
| `service` | the service: the connected account lacks the permission there | `service` |
| `broker` | the connection's ceiling, found by the gateway (`hard.access_read`) or by the broker (`ceiling_denied`) | `broker_operator` |
| `operator` | the gateway's configuration: raw requests switched off; the [ceiling of an app that manages the workspace](37-managed-workspaces.md#policy-within-the-ceiling) (`ceiling_denied`) | `operator` |
| `authorization` | the token's own operations, connections or addresses | `grantor`: whoever gave the token its access |
| `workspace` | the workspace's policy, its file settings included | `workspace_admin` |
| `connection` | what the owner of a personal connection set for it | `connection_owner`; `caller` is true when the caller is that person, not an agent of theirs. The owner isn't named |
| `protection` | the floor or the protection against steering | `workspace_admin` |

If several limits refuse, one is named; another may remain. The member adds nothing that `detail` and `refusal` don't name
already, and those stay as they are. So a rule that is kept to the log isn't in it, and `not_found` never has it: a
connection or an operation the caller can't see must not be told from one that doesn't exist. A replay under an
`Idempotency-Key` names the layer without the rule and without `caller`. A problem without it isn't the refusal of one of
these limits, or doesn't say; a missing scope or role is named in `detail`. The MCP text and the CLI's hint are made from
it. Values may be added.

`unanswered: true` says that the service asked a question in the middle of the call and no response to it was sent. With
`unknown_outcome` the service had begun the call, which may have had an effect; with another code it was waiting for the
response and hadn't carried the request out. `detail` says why.

`reached_service` says whether a request of the refused call may have reached the service:

- `no`: certainly not. The call was refused before kelso sent anything, for its token, its body or its choice of
  account as well as by a rule, or every request it signed was refused by the gateway's router before sending or by
  the broker with a proved refusal that sends nothing ([06](06-broker-protocol-and-grants.md)). kelso's own declared
  reads, made to check or preview a call, don't count.
- `unknown`: one may have. Every other failure of a call is `unknown`, the service's own refusals included, and
  `unknown_outcome` always is.

A problem that doesn't say means `unknown`, and so does any other value. That is one of no call, one from an older
gateway, or a call with an `Idempotency-Key` that was refused before kelso looked at the key: an earlier request with
the key may have been sent, which [the key's lookup](#rest-resources) says. A call refused with `invalid_dpop` doesn't
say it either: if a proxy or the client's network layer sent the request twice, the second copy is refused for its used
proof while the first one runs. The member is about this request, not an earlier one or another copy of it: kelso can't
recognise a second copy with a bearer token, so where copies can happen, send an `Idempotency-Key`. And `no` is no
advice to retry: a denied call stays denied. A replay under an `Idempotency-Key` repeats what the first answer said; a
key that is in use by another request, or whose request is still running, answers `unknown`. When it is `unknown`, the
MCP text and the CLI's hint say to check a write at the service before sending it again, whatever the code: a service's
`invalid_input` can be about the second request of a write whose first one is done. So does a wait for an approved call
that failed, once kelso no longer keeps its error.

| Code | HTTP | Meaning |
|---|---|---|
| `invalid_input` | 400 | schema violations (paths and messages, never values) |
| `unauthenticated` | 401 | the token isn't accepted, which `error="invalid_token"` in `WWW-Authenticate` says, or the request lacks another proof of who asks, such as a web session; for an app, [renew once](#when-an-apps-access-ends) |
| `invalid_dpop` | 401 | the DPoP proof isn't accepted. Renewing doesn't help: repeat the request with a new proof, and with the nonce from the `DPoP-Nonce` header when the detail is `use_dpop_nonce` |
| `insufficient_scope`, `level_required` | 403 | with step-up hint |
| `policy_denied`, `floor_denied`, `taint_denied` | 403 | the deciding rule's id, never more |
| `use_not_permitted` | 403 | the connection's credential may not be used for this, or not by this caller; `reason` says why, and the detail who can change it ([40](40-oauth-app-use.md#where-it-is-decided)) |
| `provider_rule` | 403 | the service's provider doesn't let AI agents in this way; nothing was sent. The detail names the provider and where it says so ([09](09-connectors.md#a-providers-rule)) |
| `source_forbidden` | 403 | the service refused (permission at the service) |
| `not_found` | 404 | unknown **or invisible** connection/op: indistinguishable on purpose |
| `definition_changed`, `unclassified` | 409 | tier-2 tool needs review |
| `conflict` | 409 | ETag mismatch, service conflict |
| `cursor_invalid` | 410 | restart the listing |
| `masking_required` | 412 | prod connection without a masking profile |
| `too_many_pending` | 429 | approvals cap |
| `rate_limited` | 429 | `retry_after`, but not for a write whose earlier request the service had answered: check there first; `RateLimit` headers |
| `broker_unavailable`, `broker_store_unavailable` | 503 | `retry_after`, group last seen |
| `broker_refused` | 502 | broker refusal code in `detail` ([06](06-broker-protocol-and-grants.md#verification-order-at-the-broker)) |
| `unknown_outcome` | 502 | an `at_most_once` write timed out, or the service answered it with a 5xx or without confirming it, or a write of any kind was answered and kelso then failed to finish the call, a further request of it included; check at the service before retrying |
| `upstream_error`, `transient` | 502/503 | service errors after mapping; `transient` with `retry_after` also when the gateway's database was too busy: check whether a change was made before repeating it |

MCP renders errors as `isError: true` with a one-line actionable text and the problem JSON. CLI exit codes: 2
invalid input, 3 not found, 4 denied, 5 approval pending, 6 unknown outcome, 7 retry later, 1 other. When the answer
of a request that isn't a plain read never came (`timeout`, `unavailable`), the CLI and `kelso mcp` say to check
whether a write took effect before retrying; only a connection that was never made proves nothing was sent. The agent
interface adds the codes `profile_ambiguous`, `profile_not_allowed`, `folder_ambiguous`, `account_ambiguous`,
`account_unknown`, `actor_mismatch` (403: the account's kind, person or bot, or its sign-in's scopes can't run the op;
`choices` lists the accounts that can), `person_token_shared` (403, exit 4: a shared connection holds a person's token and the
workspace's `shared_person_accounts` setting is off; [14](14-team-mode.md#person-token-shared)), `outside_focus`,
`file_refused`, `reauth_required`, `session_required` and `session_ended` (the gateway's 409 for an ended session in
the caller's lineage, and the CLI's code) on the same exit codes, and `choices` and `next` in the problem
([24](24-agent-interface.md#exit-codes)).

## MCP surface

- One tool per visible op (`github_issue_get`), with `connection` as an input enum when several are visible. Above
  40 tools, the discovery mode described in [09](09-connectors.md#catalog-conventions) applies. The shape decided
  for R2b per profile and folder (a token budget, an `account` argument only when needed, which replaces the
  `connection` argument from R2b, a narrowing-only `Kelso-View`, and `POST /v1/ops/{op}` with the account rule at
  the gateway) is in [24](24-agent-interface.md#mcp).
- Built-in tools: `kelso_approval_wait`, `kelso_content_release`, `kelso_ops_search`, `kelso_op_describe`,
  `kelso_session_info`; `kelso_http` and `kelso_graphql` with the raw scopes; `kelso_mcp_tools` and `kelso_mcp_call`
  (a connected service's own MCP tools, tier 2r) when the session sees a service whose connector names an MCP server.
- `outputSchema` = op output schema. Results come as `structuredContent` (data + screening) plus a short text
  rendering. On catalog change, `notifications/tools/list_changed`, to a client that holds a `subscriptions/listen`
  stream. That stream ends when its access token expires or its access ends, and after 10 minutes at most, with the
  request's result as its regular end. A client that doesn't open a new one shows its old tool list until it asks again;
  each call is checked on its own. The 2026-07-28 revision moved capabilities to
  per-request `_meta`, and kelso reads them from there. Clients of 2025-11-25 and 2025-06-18 are answered
  statelessly through the initialize handshake, each with the revision it asked for.
- Server instructions explain markers and the screening note once.

## SDKs

| SDK | Status | Contents |
|---|---|---|
| Go (`viakelso.com/kelso/sdk/go`) | v1 with the API | generated types from OpenAPI + hand-written auth: device flow, token exchange, DPoP key handling (keychain/TPM where available), approval waiting, SSE client, webhook signature verification |
| TypeScript (`@kelso/sdk`) | v1 with the API | same; WebCrypto non-extractable DPoP keys in browsers |
| Python | later | generated + auth helpers |

SDKs are Apache-2.0 like everything else. Their public surface follows the API's stability levels
([17](17-engineering-standards.md#versioning)).

## Events

Events are **thin**: ids, types, summaries already masked for the subscriber. They carry no service content. A
subscriber fetches details through the API with its own token, so it never learns more than that token allows.

```json
{
  "id": "evt_…",
  "type": "approval.requested",
  "time": "2026-12-05T10:41:07Z",
  "workspace": "wsp_…",
  "subject": "apr_…",
  "data": { "connection": "con_…", "op": "github.pull.merge@1", "summary": "Merge PR acme/api#412 into main",
            "requester": { "root": "usr_…", "leaf": "agt_…" }, "expires_at": "…" }
}
```

| Type | When |
|---|---|
| `approval.requested`, `.decided`, `.expired`, `.executed`, `.failed`, `.cancelled` | approval lifecycle (`.cancelled`: the requester or a decider cancelled it, or kelso withdrew it because the chain was revoked or the policy no longer asks; `data.by` names who, `data.app` the app when an app did). They reach the requester root's own subscriptions, those of the app that made the request (never another app's of the same user) and those of agents in the requester's chain |
| `call.completed` | per call (opt-in; high volume) |
| `content.withheld` | a field was withheld in a response to a session the subscriber owns |
| `connection.state.changed` | a connection's [state](#connection-state-for-apps) changed; `data`: `connection`, `label`, `state`, `previous`. It reaches the subscriptions of users who may see the connection: their own, and an app's only when that user's consent for the app ticks the connection (never an agent's). A reader gets it only when it may list the connection (`catalog:read`, `ops:read` or `audit:read`, and [sees it](14-team-mode.md#who-sees) within its token's connection limits); another reader's copy is dropped |
| `connection.granted` | a connection the user added joined the app's grant, by a [grant rule](27-platforms-and-tenancy.md#connection-grant-rules-for-apps) or because the user added it to the app; it may have no account yet (read its [state](#connection-state-for-apps)). Not sent for connections ticked at a new consent: the app gets that consent's answer; `data`: `connection`, `label`, `connector`. It reaches that app's own subscriptions for that user only, read under the same rule as `connection.state.changed` |
| `broker.connected`, `.disconnected`, `.pending_approval` | broker lifecycle |
| `policy.published` | new active version |
| `token.revoked`, `session.closed` | |
| `audit.checkpoint` | new signed checkpoint |
| service events (`issue.updated`, `message.created`, `mail.received`, …) | a change a watch saw at a service ([23](23-events-and-watches.md#normalisation)); unlike the types above they carry the item, screened for the subscriber |

kelso's own events and service events are delivered through **subscriptions**: durable per-subscriber
queues with cursors and acks ([23](23-events-and-watches.md#subscriptions-and-delivery)).

- **Pull and long-poll** `GET /v1/subscriptions/{id}/events?after=…&wait=30`, acked with `POST …/ack`.
- **SSE** `GET /v1/subscriptions/{id}/stream`: resumable with `Last-Event-ID`; acks stay explicit unless the consumer
  opts in with `?ack=on_resume`. One stream per subscription.
- A subscription belongs to the chain that created it (user and app, PAT or agent); cursors are opaque and bound to
  their subscription.
- Unacked events wait up to 3 days (at most 7); overflow is reported as a `subscription.gap` event. That type
  reaches every subscription that lost something, asked for or not: every client must expect it, and must ignore a
  system type it doesn't know.
- **Webhooks** (R2b) read from the same queue; a `2xx` is the ack. They follow the **Standard Webhooks**
  specification (`webhook-id`, `webhook-timestamp`, `webhook-signature` with HMAC-SHA256; ±5 min tolerance).
  Delivery is at-least-once from a transactional outbox, with exponential backoff for 3 days, then the endpoint is
  disabled with an event. Webhook URLs go through the SSRF guard; private addresses only with an admin setting.
- Subscriptions are filtered by what the subscriber's principal may see.
- **Who made a change** (gap API; [23](23-events-and-watches.md#subject-arguments-and-who-made-a-change)): a
  service event's `actor.self` says the service names the connection's own account as the actor, given only when
  the actor's id survived the subscriber's screening. `actor.via` says that kelso wrote this item, within two
  minutes of the change, for another of the subscriber's own chains (an app, an agent, a device or a PAT). It does
  not say that this change is that write: a hand edit in the same two minutes looks the same. Without `via`, kelso
  knows of no such write. `subject.args` carries the op input fields that address the item, as the watch kind
  declares them.

## Third-party app integration

**Before R4** ([ADR-0031](../adr/0031-registered-app-clients.md)): an admin registers the app (redirect URIs, its
public keys, grants, scope and level ceilings); the app authenticates with `private_key_jwt` only and gets
DPoP-bound tokens through the authorization code flow with PKCE; the consent page lists scopes and connections and
the user can untick connections, or let connections they add later join
([27](27-platforms-and-tenancy.md#connection-grant-rules-for-apps)); tokens carry the user as subject and the app in
`act`. The app reads approvals and board changes from a subscription and sends the user to kelso's approval page to
decide. Personal access tokens stay a development path: no app identity, no `act`, no watches. R4 adds the rest of
the flow below on the same client table.

A third-party app (for example, a productivity app that shows agents' pending requests next to the user's own work) is
an OAuth client:

```mermaid
sequenceDiagram
  autonumber
  participant U as User (browser)
  participant App as Third-party app
  participant G as kelso gateway
  App->>G: PAR /oauth2/par (client_id = metadata URL, PKCE, scopes, resource=/v1)
  App->>U: redirect to /oauth2/authorize?request_uri=…
  U->>G: sign in (passkey), consent: scopes, connections, level
  G->>App: redirect with code
  App->>G: /oauth2/token (code, verifier, private_key_jwt, DPoP)
  G-->>App: DPoP-bound access token (act-as user via app), refresh token
  App->>G: POST /v1/webhook-endpoints (approval.*, connection.state.changed)
  App->>G: GET /v1/approvals, POST ops on the user's behalf
  G-->>App: webhook approval.requested (thin)
  App->>U: shows the approval in its own UI
  U->>G: decides through the gateway's approval page (popup / redirect), passkey on kelso's RP
  G-->>App: webhook approval.decided
```

- **Registration:** admin-registered or via a Client ID Metadata Document (client id = HTTPS URL of its metadata).
  Apps authenticate with `private_key_jwt`; public apps (mobile, SPA) use PKCE and DPoP.
- **Act-as:** an app's tokens carry `act` with the app as actor and the user as subject. Policy can single out apps
  (`principal.app`), and the audit log shows "app X acting for user Y".
- **Consent** shows scopes in plain words, the connections the app may see (users can narrow to a subset) and the
  maximum level (`standard`, or `reviewer` if the app is meant to confirm actions).
- **Approvals inside the app:** the decision needs a passkey assertion for kelso's relying party, so the app opens
  the gateway's approval page in a popup, a new tab or a redirect (`/approve/{id}?return_to=…`). The page offers the
  way back only once the approval is decided, and only for a `return_to` that `GET /v1/approvals/{id}/return?to=`
  accepts: an https URL without userinfo or fragment on the origin of a redirect URI registered for the active app
  the requester acts with (the nearest app in its token lineage). It never uses `window.opener`, so it works with
  the opener severed and on another device. An app with `reviewer` level may decide
  approvals that rules allow reviewers to decide, without a passkey, within the reviewer limits. WebAuthn "related
  origins" (Level 3) can later let a hosted app's own origin run the ceremony for kelso's RP, but only if the operator
  lists that origin.
- **Client approvals** ([35](35-client-approvals.md)): an app whose admin turned on `signed_approval_decisions`
  decides in its own UI instead. It builds kelso's statement (`POST /v1/approvals/{id}/client-statement`), steps the
  person up itself, and sends a decision signed with its registered key over the statement's hash
  (`POST /v1/approvals/{id}/client-decision`); a reject needs no statement. kelso records it as the person's decision through the app; policy can
  keep chosen actions on kelso's page (`kelso_page_only`) or ask for a stronger step-up (`client_step_up`).
- **App-specific agents:** an app may mint agent tokens for its users through token exchange (with `act` = app →
  agent), within what the user consented to. Useful for apps that run their own agents.

### When an app's access ends

A person connects an app once, and the app stays connected while it is used: its access ends after 30 days without
[use](05-identity-and-tokens.md#whose-use-it-is), or at an end the person chose. **A renewal isn't use.** Its work session ends
sooner, but a renewal starts the next one by itself
([05](05-identity-and-tokens.md#an-apps-session-goes-on)). An app has two answers to handle, and they are part of the
contract:

| Answer | Means | What the app does |
|---|---|---|
| a request: 401 `unauthenticated`, for example with detail `session ended` | the access token is no longer accepted: expired, its session ended, or the access is gone. The answer doesn't say whether it can be renewed | renew once with the refresh token, then repeat the request with the new access token. If the token endpoint refuses, its answer decides. If the repeated request gets 401 again, stop and report it; don't renew in a loop |
| a request: 401 `authorization_inactive` or `authorization_expired`, with `can_pass: false` | the access is over: nobody used it for 30 days or the time this kelso sets, or it reached its chosen end or the greatest age | delete its tokens and ask the person to connect the app again. A renewal doesn't help |
| the token endpoint, for a renewal: 400 `invalid_grant` | this refresh token is over for good: revoked, its access is over (`code: authorization_inactive` or `authorization_expired`), its session was closed (`code: session_ended`), or it was exchanged and not renewed for 30 days | delete this refresh token and its access token. If the app has none left that it can renew, ask the person to connect it again. Trying again never helps |
| the token endpoint: 400 `unauthorized_client` with `code: user_disabled` and `can_pass: true` | an admin disabled the person | keep the refresh token and try again later |
| the token endpoint, for an exchange: 400 `invalid_grant` | the access token presented is no longer accepted | renew once, then exchange the new access token. If the renewal is refused, its answer decides. If the second exchange is refused too, stop and report it; don't renew in a loop |
| the token endpoint: 400 `use_dpop_nonce` | the proof needs the server's nonce | repeat the request with a new proof that has the nonce from the `DPoP-Nonce` header |
| the token endpoint, for an agent: 400 `taint_source_unknown` | `kelso_taint_from` names something this app wasn't given or didn't read within 7 days | keep the tokens. For older content, start the agent without `kelso_session` and with `kelso_session_taint` instead. Don't leave the taint out |
| the token endpoint: any other 400, or a 401: `invalid_client`, `invalid_dpop_proof`, `invalid_request`, `invalid_scope`, `invalid_target`, `unauthorized_client` without a `code` | a fault in the request or in the app's registration: its assertion, its proof, a scope it doesn't have. It says nothing about the person's access | keep the tokens, report the fault and correct it. Don't ask the person to connect again |
| the token endpoint: 429 | nothing was decided | keep the refresh token and try again after the time in `Retry-After` |
| the token endpoint, for a renewal: a 5xx, a timeout or no answer | unknown: the gateway may have renewed, and then the refresh token is used up | don't just repeat it later; see [below](#a-renewal-without-an-answer) |
| the token endpoint, for an exchange: a 5xx, a timeout or no answer | unknown, but the token presented isn't used up by it | exchange it again |

- `GET /v1/me` and the token answer say in `authorization_expires_at` when the access ends if nothing more happens. Each
  use moves it, at most about once a day; asking for it is no use.
- `GET /v1/me` also has `access`, as the lists of devices and connected apps show it. When its `soon` is true, tell the person
  and lead them to `access_page`: there they keep the access, or let it stay until they end it. An app can't do that itself.
  An end with `unless_used: false` can't be moved: the person connects the app again.
- An app learns whose access it has from `GET /v1/me` (`principal`, `workspace`, `handle`, `display_name`), and nothing of what the person is there: `roles` is
  always empty for it, and how they confirm is left out.
- Whoever runs kelso can set another time than 30 days, or that an access never ends without use, a maximum, and a greatest
  age ([05](05-identity-and-tokens.md#the-clock)). So don't count the days yourself: read `authorization_expires_at`.
- *Proposed, not built ([ADR-0066](../adr/0066-every-access-has-a-life-of-its-own.md)):* the person can keep an access until
  they end it, and gets a notice before the end. Approvals will survive a change of session if the policy still allows
  them.
- Renew from one place. A refresh token is good for one renewal, and using an old one ends the access.
- An app that exchanged its token for another resource has a refresh token for each. The first one, from the connection,
  lives as long as the access, however long nobody renewed it, so keep it. An exchanged one ends by itself after 30 days
  without a renewal; exchange again then. An app whose tokens have no key binding must renew each within 24 hours.
- An app that lost the first one goes on with what the exchanged token has. For more, ask the person to connect the
  app again. Don't exchange the exchanged token to get the first one back: the result never has more rights, and after a
  few times the exchange is refused.
- To end the access yourself, revoke the first refresh token: all that was exchanged from it ends too. Without it, revoke
  every refresh token you have.
- After a renewal the token answer may name another `kelso_session`. Don't store it as something that stays.
- With the old session go its pseudonyms (`[PERSON_3]`) and its withheld items: read again what is needed. Its approvals stay,
  and one that is given runs in the session of then. In a workspace that your product manages they go too: ask again for what
  still has to be done.
- **An agent the app started** ends at its session's limits. Its token endpoint answers `invalid_grant` with
  `code: session_ended`. Start another agent; the person has nothing to do.

#### A renewal without an answer

After a renewal without an answer nobody can say whether the refresh token is used up. Sending a used one counts as reuse:
it ends every token exchanged from it and every agent started with it.

So before you send a renewal, note in your token store that it started, and when. Do it under the lock that keeps two
processes from renewing at once; a restart or another process then knows it too. What to do with the note:

| Answer | Means | What the app does |
|---|---|---|
| 200 | renewed | store the new tokens, then clear the note. If they can't be stored, go on as with no answer |
| 400 `invalid_grant` | this refresh token is over for good | delete the token and the note |
| any other 4xx, such as `use_dpop_nonce`, `user_disabled` or 429 | this try didn't use the token | clear the note, unless an earlier try had no answer, and do what the table above says |
| a 5xx, a timeout or no answer | unknown | keep the note, and see the next table |

| What the app still has | What the app does |
|---|---|
| another refresh token from this connection that wasn't refused with `invalid_grant` | don't send the noted token again, and go on with the other one. If you need the rights that only the noted one has, you may repeat it, but only until 20 seconds after the first try. After that, ask the person once to connect the app again, and then revoke the old tokens. An exchanged token you get back without the person: renew the first one and exchange it again |
| no other one, and no agent it started that is still needed | send the noted token again, with growing pauses, until the answer is 200 or `invalid_grant`. No answer, 429 or a 5xx only means that the outage goes on |

A repeat gets the lost answer only within 30 seconds, and only from the same gateway instance without a restart. Otherwise it
is reuse, also after one second. That is why an app with another token that works does best not to repeat.

### Connection state for apps

An app that mirrors items from services (a board, for example) must tell "nothing there" from "cannot read". Each
connection the app may see carries a `state` on `GET /v1/connections` and `GET /v1/connections/{id}`:

| `state` | Meaning | What the app can say |
|---|---|---|
| `ok` | the credential works | |
| `unchecked` | a credential is set but nothing has used or checked it yet | |
| `no_access` | the service refused the credential (401), it belongs to another account, or the account lost access | "No access in the source" |
| `sign_in_expired` | the sign-in was not renewed; the user signs in again in kelso | "Sign-in expired" |
| `disconnected` | no credential: never added, or removed | "Account disconnected" |
| `unavailable` | kelso can't reach the service for this connection now: disabled, pending, or its broker is offline or unassigned | "Temporarily unavailable" |
| `removed` | the connection was removed | "Connection removed" |

- A removed connection leaves the default list; `GET /v1/connections?include_removed=true` (or `status=removed`)
  lists it with state `removed`, and `GET /v1/connections/{id}` still answers for it. The app's consent still
  bounds what it sees.
- A `403` on one item stays that call's error (`source_forbidden`) and does not change the connection's state: the
  credential works, that item is out of its reach.
- Subscribe to `connection.state.changed` to learn of a change without polling. The gateway compares states once a
  minute and right after an admin action, and announces each change once; the state a connection first gets is not
  announced, so read the list at start. The event is a hint sent after the change is stored: on a gap, read the list
  again.

**Accounts added later** ([27](27-platforms-and-tenancy.md#connection-grant-rules-for-apps)). An app doesn't need a new
consent for them:

- To offer "add an account", send the user to
  `https://<gateway>/connections/new?app=<client_id>&connector=<id>&return_to=<url>`. They create the connection,
  confirm once that the app may use it, and come back with `connection=con_…&result=connected`, with
  `result=pending` if the app may use the connection but no account is connected yet, or with `result=cancelled` and
  no connection. Check the result with `GET /v1/connections`: the parameters are a hint. After `pending`, wait for
  `connection.state.changed`.
- With a **grant rule** for a service, chosen by the user at consent or on the Apps page, connections of it that they
  add join by themselves.
- Either way the tokens the app holds see the connection at once, and its subscriptions with the type
  `connection.granted` get that event. The user may also remove a connection at any time: calls on it are then
  refused, and the app's watches on it for the user pause.
- `GET /v1/me/apps` (the user's own clients only) lists each consent with its `rules`; `PUT` and
  `DELETE /v1/me/apps/{app}/connections/{connection}` and `/rules/{connector}` change it.
