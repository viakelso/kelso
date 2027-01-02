# 09. Connectors

> **State:** typed ops, watches, raw HTTP and GraphQL, and vendors' own MCP servers are built for the connectors in
> [Initial connectors](#initial-connectors). Planned: data-defined ops, OpenAPI import, sandboxed MCP servers and a
> generic `http` connector ([roadmap](../roadmap.md)). [31](31-rules-and-reach.md) describes how requests are
> classified in every tier.

A **connector** teaches kelso one kind of service. It has two parts
([ADR-0018](../adr/0018-connectors-code-plus-manifest.md)):

1. A **manifest**: declarative, versioned, signed with the release. It holds auth variants, fences, partitions, HTTP
   routes of every operation with their classification, webhook verification schemes, push streams, free-text field
   maps and rate groups. **Both the gateway and the broker load it.** Manifests live in
   `api/manifests/<id>/v<major>.yaml`, embedded by the `api/manifests` package, because the broker may import only
   `api`, `pkg` and the standard library; the connector's Go code stays in `connectors/<id>`. The broker uses it to
   enforce routes, fences and the ceiling without trusting connector code.
2. **Code** (Go, gateway side only): input validation, request building, response projection, target
   canonicalisation, previews, pagination. It runs in the gateway and never sees a credential.

## Three tiers

| Tier | For | Defined by | Credential handling |
|---|---|---|---|
| **1. Typed operations** | services people use daily; own APIs described by OpenAPI/GraphQL | first-party Go code, or data-defined ops (reviewed) | broker injects per manifest |
| **2. Sandboxed MCP servers** | the long tail where a decent MCP server exists | the server's tools, imported, classified by an admin, pinned by hash | dummy credential in the sandbox; broker egress proxy swaps it on the wire, only toward the fence |
| **2r. Remote vendor MCP servers** | vendor-hosted MCP endpoints (OAuth, or a token the vendor accepts as Bearer or Basic) | the manifest names the server and its tool patterns; the owner pins tool definitions ([31](31-rules-and-reach.md#custom-mcp-servers)) | broker is the MCP client and holds the credential |
| **3. Raw HTTP / GraphQL** | endpoints nothing else covers | method + path rules, GraphQL root-field rules | broker injects; manifest router classifies |

All tiers become one catalog per principal and go through the same descriptor, policy, approvals, pipeline and
audit. When a tier-1 op covers what a tier-2 tool does, the tool is hidden on that connection by default.

## Manifest

```yaml
# api/manifests/github/v1.yaml (excerpt)
id: github
version: 1.4.0                      # semver; any op change bumps it
contract: 1                         # manifest schema version
auth:
  variants:
    - id: oauth_app
      kind: oauth2
      oauth: { authorize_url: https://github.com/login/oauth/authorize,
               token_url: https://github.com/login/oauth/access_token,
               client_auth: post, pkce: S256, scopes: [repo] }   # repo also reads notifications
      header: { name: Authorization, scheme: Bearer }
    - id: pat
      kind: bearer
      header: { name: Authorization, scheme: Bearer }
account:                            # identity probe for the broker's account pin
  probe: { method: GET, path: /user }
  id: "/id"
  steady: always                    # when the id is the account's own ("Steady account ids")
  # stable_id, acts_as: where the id can change, or the service's answers name the account by another one (06)
  label: "/login"
# config:                           # only for fences with {config.*}; e.g. Jira's site host
#   - { name: host, pattern: "…", description: "…", well_known: ["*.atlassian.net"] }   # 26 Well-known hosts
fence:                              # templates; {config.*} filled from the connection config
  default: ["https://api.github.com/"]
  oauth: ["https://github.com/login/oauth/access_token"]   # exact entry
partitions: { field: owner }        # optional
raw: { base: "https://api.github.com", prefixes: ["/repos/", "/orgs/", "/user", "/search/"] }
graphql: { path: /graphql, sensitive_roots: [] }
webhooks: { scheme: github-hmac-sha256 }
rate_groups: { core: { rps: 10 }, search: { rps: 0.5 } }
ops:
  - id: github.issue.get
    version: 1
    kind: read
    risk: 1
    effects: []
    flow: [untrusted_content, private_data]
    routes: [ { method: GET, path: "/repos/{owner}/{repo}/issues/{number}" } ]
    content:                        # field map for the content pipeline (output paths)
      free_text: [body, "comments[*].body"]
      authors: { body: user.login, "comments[*].body": "comments[*].user.login" }
      conf: { from_field: repository.visibility, map: { public: public, private: private, internal: org } }
  - id: github.issue.comment.create
    version: 1
    kind: write
    risk: 3
    effects: [outward]
    flow: [public_sink]             # public repos; refined per call by conf of the target
    wire: single
    idempotency: at_most_once
    routes: [ { method: POST, path: "/repos/{owner}/{repo}/issues/{number}/comments" } ]
    bind: [owner, repo, number]     # target fields signed into approval statements
  - id: github.repo.delete
    version: 1
    kind: write
    risk: 4
    effects: [destructive, irreversible]
    routes: [ { method: DELETE, path: "/repos/{owner}/{repo}" } ]
```

A route can also be a tool of one of the service's MCP servers
([31](31-rules-and-reach.md#operations-through-a-tool)); op code calls it with `kit.CallTool`.

The manifest is the single source for the broker's route checks
([06](06-broker-protocol-and-grants.md#verification-order-at-the-broker)) and the gateway's classification of raw
requests. The manifest lint (`manifest.Lint`) checks consistency: ids prefixed with the connector id; reads have
risk 1 and no effects; writes have a preview and risk ≥ 2; `delete` verbs carry `destructive`; risk 4 carries
`irreversible`; every op route sits inside a fence template; a read op's routes are GET/HEAD, or listed
`read_posts`; an OAuth or token connector has an `account` probe
([06](06-broker-protocol-and-grants.md#identity-probe)); and, against the previous release, a minor version only
adds or narrows ([06](06-broker-protocol-and-grants.md#manifest-versions)).

**Op actors.** An op only one kind of account can run lists it: `actors: [person]` (Slack's `search.messages` needs
a user token) or `[bot]`; absent means both. The kind comes from the identity probe
([06](06-broker-protocol-and-grants.md#identity-probe)); an account of unknown kind counts as a person. The catalog
hides the op on an account of the other kind, account choice doesn't count that account
([24](24-agent-interface.md#choosing-the-account-for-a-call)), and a call that names it is refused with
`actor_mismatch` (403) before it reaches the broker. Adding or changing `actors` is allowed within a major.

**Op scopes.** A sign-in can hold fewer scopes than the connector's ops need: a read-only variant, a sign-in started
with fewer scopes, or a consent where the person unticked some. An op names what it needs in `scopes`: each entry is one
alternative, a scope name or several separated by spaces that are all needed (`scopes: [reactions:write]`). The gateway
keeps the scopes the broker reports with a sign-in, a check or a renewal and treats an op outside them as one for the
other kind of account: not listed, not counted in the account choice, refused with `actor_mismatch` when a call names
the account. The refusal names the missing scope. The scopes are the ones the service's answer names. Without a `scope`
field in it, or with `null` there, they are the requested ones at a sign-in and the previous ones at a renewal; an empty
field grants none, which is not the same as unknown and holds back every op that names a scope. A `scope` of another
type is a malformed answer. A service can write anything there, so the broker stores and shows only names that the
connector's manifest has, and `others` in the place of the rest. Google's long names for `email` and `profile` count as
these. The rest isn't stored: when a later version of the connector has an op for a scope that was granted beyond the
request, it is offered after a new sign-in, or a renewal that names the scope. An MCP server's own sign-in has no such list:
there a name stays if it was asked for, or has the form of one and isn't part of a secret that was sent or received. A
renewed token is kept whatever its scopes say. The broker renews on its own, and its next state report (`CredentialSlotState`, within a
heartbeat) carries the renewed token's scopes. Answers and reports carry the credential's `revision`, which rises with
every credential the broker stores. The broker also gives itself a random id at every start and names it when it opens a
tunnel (`Hello.run`); the gateway numbers these runs in the order in which they first connected (`broker_runs`) and
replaces the scopes only with those of a later run, or of a higher revision in the same one. A run keeps its number: when
a copy of a broker was started by mistake, both are served, and the scopes of the one started last count, however often
the other reconnects. The gateway remembers the newest 100 runs of a broker, and an older one while it is connected and
for an hour after, by the database's clock; one that comes back later than that counts as a new run. So neither an answer nor a report that comes late brings an older
credential's back, whichever of the broker's tunnels it comes through, while a broker restored from a backup, which
counts on from the backup's revisions, is believed as soon as it connects: it had to start again. What can't be ordered
says nothing of the scopes: a message without a revision. The last known scopes then stay, or none are known. A broker
that names no run is refused ([06](06-broker-protocol-and-grants.md#change-proposals)). A credential missing from a
report leaves them too; without it the broker refuses the call anyway.
Unknown scopes hold nothing back: a pasted token's. This keeps agents from being offered ops that would fail; it is no
permission. The ceiling and the service's own refusal stay as they are, and raw requests aren't matched against scopes.
Lint: some sign-in of the connector holds the op's scopes (`op_scopes_unheld`), and where the sign-ins differ in their
scopes every write declares its own (`op_scopes_missing`). Adding or changing `scopes` is allowed within a major.

**Fixed request headers.** Some services refuse every request that doesn't name an API version in a header
(Notion's `Notion-Version`). A manifest lists such headers under `headers.fixed` (name → value), and the broker sets
them on every request it sends for the connector (the account probe, op calls, polls and token requests), replacing any value the
gateway sent under that name. The version is then pinned by the signed manifest, not chosen per call by the gateway,
so a request can't select an API version whose shapes the routes and field maps don't describe. Lint refuses
credential, cookie, host, proxy, content, hop-by-hop, forwarding, user-agent and path-rewriting names, a name fixed
twice in different cases, and values that aren't short printable ASCII; the broker re-checks names and values.

**GraphQL document pins.** On a single-URL GraphQL API (Linear) every op is a POST to one path, so the route alone
doesn't tell a query from a mutation, and the request hash binds whatever body the gateway chose: a read grant,
which a read-only ceiling lets through, could carry a mutation. Each POST route of such an API therefore lists
`documents`, the `sha256:` hash of each fixed document its op (and a watch kind reusing the op) sends, over the text
with white-space runs collapsed to one space (`pkg/manifest.DocumentHash`). At step 8 the broker refuses, before
anything is sent, a request on a pinned route unless its body is one JSON object with `query` (a pinned document),
`operationName` and `variables` only, each once, as `application/json` (no parameter but `charset=utf-8`), unencoded
and without a URL query. A raw-tier request that matches a pinned route is refused outright. Lint checks the hashes
and that a poll body on a pinned route carries a pinned query. Input reaches the service only as variables, so a
write document writes its input object inline with one scalar variable per field: the pin then fixes which fields a
write can set, not only which mutation it runs. A POST probe may carry a fixed JSON `body` (Linear's viewer query),
since such APIs serve no GET.

**Path credentials.** A service that takes its token in the URL path (the Telegram Bot API:
`/bot<token>/<method>`) uses the auth kind `path` with `path: { prefix: bot }`. The broker injects the credential
after the route and fence checks, as the first path segment `/<prefix><token>` in front of the route's path, so a
route and a fence never contain it. Lint requires every fence entry outside the `oauth` slot to be a host root
(`https://host/`). The broker refuses a token with any character outside `[A-Za-z0-9:_-]` (one plain segment,
nothing to escape) and refuses every redirect for the kind. The injected URL never leaves the request: a transport
error is reduced to its class (timeout, connection failed, redirect refused), so no log, error, audit entry,
receipt, metric label or panic message carries it. The secret is reported for the response's leak scan like a
header credential.

**OAuth variants that ask for a user's token.** Most oauth2 variants receive one token at the top level of the
token answer and ask for scopes in `scope`. A service that issues a token on the user's behalf next to the app's
(Slack's user scopes) declares `scope_param: user_scope` and `token_at: /authed_user` (lint `oauth_scope_param`,
`oauth_token_at`; the two go together). The broker then sends the scopes under `user_scope`, keeps only the token at
`/authed_user` and never decodes, stores or logs the app token in the same answer. A connector may offer several
oauth2 variants, its kinds of sign-in; `oauth start --variant` (and `variant` in `beginConnectionOAuth`) names one.

Without a named one, **signing in again keeps the kind the connection has**: the first one can ask for more, so taking it
would undo the choice of a read-only sign-in unseen. The broker stores the kind with the credential, a renewal keeps it,
and the state report carries it (`CredentialSlotState.variant`). A sign-in that asked for exactly the scopes of another
kind has that kind. For a sign-in stored without one, the kind is the variant whose scopes are exactly the granted ones,
or the connector's only one. If that names none, the broker refuses (`request_mismatch`) and the person chooses. Named
scopes that the present kind doesn't have, and a first sign-in, take the first variant whose scopes hold every requested
scope.

Complete refuses a token that holds more than its kind asks for. A user token may hold only its variant's scopes: a
service whose grants accumulate (Slack) would otherwise hand a "read only" variant a token that can write. Any other token
may not hold a scope that only another variant for the same token asks for. A scope that no variant lists is let through.

**Token endpoints that differ from RFC 6749.** `token_body: json` sends a token request's parameters as one JSON object
of strings instead of a form, for the code exchange and for renewals (Notion). `scope_param: none` is for a service
without scopes: the authorization request then has no scope parameter, and `scopes` must be empty (lint
`oauth_scopes`); without it an empty list is refused, so a forgotten one can't pass. The manifest's fixed headers go to
the variant's token endpoint too, but not to the authorization server an MCP server names.

**A sign-in at one host.** A connector whose fence takes its host from the connection's config can offer OAuth at one
well-known host: the variant's URLs name that host (`https://gitlab.com/oauth/token`), and the `oauth` fence entry
takes the config (`https://{config.host}/oauth/token`). Only a connection to that host then has the token URL in its
fence. For any other, `oauth.begin` is refused with `fence_violation` before the person is sent anywhere, and the setup
page leaves the variant out. The token can't leave the host later either: the tunnel can't change a connection's host,
and the broker's local operator can't while a sign-in is stored in a slot whose host would change. A change made while
a sign-in is under way ends it: the broker keeps the record the sign-in began with, tries the new token only there, and
stores it only if the connection still has the same config and fence (`request_mismatch` otherwise). The same holds for
every credential, a pasted or sealed token included, from the moment the broker holds it until it is stored, and a call
that waits for a renewal is refused (`fence_violation`) if its host is gone from the fence by then.
Lint: the token URL is an exact entry of the `oauth` fence, filled with a well-known host.

`refresh_redirect_uri: true` is for a service whose renewals must name the authorization request's `redirect_uri` again
(GitLab documents it): the broker keeps that URI with the tokens, since the gateway's own can change after the sign-in.

**Pasted tokens and several token variants.** A pasted token (`credential set`, or sealed from the admin) records no
variant. The broker injects it as the first variant other than oauth2 that can carry it (`manifest.PastedVariant`),
and a `basic` variant carries only `user-id:password` (RFC 7617). So Jira's two token variants are told apart by the
token: a Cloud `email:token` goes with basic auth, a Data Center personal access token (no colon) as a bearer token.
Lint `auth_variant_unreachable` refuses a token variant no token can reach (a second bearer, or anything after a
first variant that isn't basic), and the conformance kit refuses a test that names another variant than the
broker's pick.

**Route bases.** A slot's routes are relative to its first prefix entry in the fence. A route may name another one
(`base`), written exactly as in the fence, so one credential reaches two API roots (Google's mail and calendar). Once a
slot has a route that names a base, every route of the slot matches only under its own. A base may also stand beside an
exact entry, without the trailing `/`; it then needs a POST route that pins its documents
([GitLab](#gitlab-pipelines-jobs-and-the-work-item-hierarchy-170)). Lint: `route_base`, `watch_request_route`.

**Bodies on DELETE.** A `GET`, `HEAD` or `DELETE` request carries no body; the kit and the broker (step 8,
`route_mismatch`) both refuse one. A write op's `DELETE` route may declare `delete_body: true` and then takes a JSON
body, which the request hash binds as any other (GitHub names the people to unassign there). Changing `delete_body` in a
released route is a compat error.

**Names on the wire.** An approval binds the target that the request carries. When the service calls a field something
else than the op's input does, the input field has the kit tag `wire=<name>` (`space` is `spaceId` in Confluence's
body), and the op's `bind` lists the wire name.

**Op locks.** Two ops on one item may be unsafe together while one of them waits for approval: an edit of a draft after
someone approved sending it. `locks: [{name, field, hold}]` says so. A held call of an op with `hold: true` records
`<name>:<value of field>` with its approval. A call of an op that waits on the same key is refused with `conflict`
while an approved or executing approval of the connection holds it, before the decision and again before it runs.
`google.draft.send` holds a draft's lock; updating or deleting the draft waits on it. Lint: `op_lock_*`; `field` is one
of the op's `bind`.

## Watch specs

A manifest also declares **watch kinds**: how the broker finds out that something changed
([23](23-events-and-watches.md#poll-specs), [ADR-0030](../adr/0030-event-ingestion.md)). The broker runs them; it
runs no connector code, so a watch kind is data only:

- `op`: the read op whose route, projection and field map the kind reuses; the broker's route check and the ceiling
  treat each poll as a call of that op;
- `request`: the method, path and query or body template, filled from the canonical arguments and the cursor; in a
  GraphQL body a placeholder may only be a whole JSON string value or sit under a key other than `query`, so
  arguments travel as variables, never inside the document (lint `watch_request_body`);
- `variants` (optional): for a kind whose arguments come in several shapes (a project, the account's involvement,
  or both), a request per shape instead of a template with optional clauses. Each variant's `when` names every
  argument of its shape with the exact value it must have or `"*"` (any value), and its request has the kind's
  method, slot, base and cursor placeholders. A source uses the first variant whose `when` names exactly its
  arguments, else the kind's `request` when the arguments are exactly its placeholders, else it is refused. Every
  `"*"` argument must be filled by the variant's request, so no shape polls past an argument its watch was decided
  on, and a kind with a cursor start request has no variants (lint `watch_variant_*`);
- `cursor`: one of `since`, `token`, `offset`, `etag`, `stream`, with where the next value comes from and an overlap
  (`stream`: the kind is read from its stream alone and never polled);
  a `since` listing is ascending by the cursor's field unless the cursor declares `order: descending` (newest
  first, read until past the committed value less `overlap_s`, a gap when `pages.max` stops it first;
  [23](23-events-and-watches.md#poll-specs));
- `item`: JSON pointers to the item id and version, and `version_order`, how two versions of one item compare
  (`time`, `number`, `equality` or `fixed`: [23 Item versions](23-events-and-watches.md#item-versions)); a since
  cursor may set `floor: true` when the service lists an item below the value sent (a thread's parent on every
  replies page), so such items are neither events nor cursor candidates;
- `each` (optional, since cursors only): a fan-out over containers, listed by `each.request` and read
  `each.max` per poll in turns ([23](23-events-and-watches.md#fan-out-over-containers));
- `pages`, `cadence` (`min_s`, `default_s`, `max_s`), `events` (the event types the normaliser may emit, each with
  its latency class; a kind may tighten a class's cap, never loosen it), `id_variants` (optional: the fixed words that
  tell apart two events of one item version in the event id, each with where the event shows it, an event type or
  `changes`; [23 Item versions](23-events-and-watches.md#item-versions)), `deletions` (whether the kind reports them),
  `requests_per_poll` and its `rate_group`;
- `stream` (optional): a WebSocket, socket-mode or long-poll endpoint with the `stream` credential slot, a
  `reconcile_s` poll used only while the stream works, and JSON pointers to a message's target, by which the broker
  filters messages before batching;
- per rate group: its rate, the assumption behind it (the documented limit for the app type a self-hoster
  registers), the poll share, and `sources_at_cap`, which the conformance kit checks against the caps
  ([23](23-events-and-watches.md#latency-classes-and-caps));
- `rate_share` says which connections share the service's limits, for polls and background work: `{ by: account }`, or
  `{ by: app, within: <a pointer of account.id> }` for a service that counts an app's requests in each place;
- `background: true` on a read whose calls take at most half of their rate group and of the connection's own rate, and
  never the part reserved for calls. Beside them, polls may run later, up to their cap
  ([39](39-long-reads.md#budget)). Lint refuses it on a write and on a route without a rate group;
- `long_read: true` on a background read that gives everything written in a place since a time, page by page: one
  approval holds [for all its pages](39-long-reads.md#one-approval-for-a-whole-read). Lint refuses it on a write, on an
  op with effects or a file, on one that isn't `background` and in a connector without `account`; the op needs pages and a
  preview. Each of its routes has `raw_reads`: the reads whose content a request there returns, all of them covered by the
  op. A raw request on the route counts as all of those reads and what they cover, not as the long read, for the policy and
  for the operations that a token or a ceiling allows, also where the route of another op fits the path. Lint
  refuses a route without it, and a covered read that no route returns;
- `raw_reads` also on a route of another read, in two cases. An op that asks for something on its way, as `slack.link.resolve`
  asks who the connection is, names the reads that have the same route and not itself: a raw request there gives what those
  give, so the rules on the op don't hold for it. Where a raw request can return more than the op does, it names the op and the
  other reads of the connector. Google Drive answers a file's details and, with `alt=media`, its content on one path, so a raw
  request there counts as both, and whoever may have only the details can't fetch the content. So do a request for a revision
  of a file, which has its content too, and one for its comments, which quote it. The refusal names the operations,
  so that the caller can call the one it may;
- `find` on the GET route of the op that ends a kept item (`keep.end`), the one op that a broker serves [without anybody's
  consent](40-oauth-app-use.md#where-it-is-decided). The request's body names one item, by its id or by its time and a
  digest of its text. It is for the broker, which doesn't send it on: the broker looks for the item in the service's answer
  and gives the gateway only the fields named in `show` of it, and those in `keep` of what is around it, such as an error
  code or the next page's cursor. Lint refuses such an op that reads without `find`, a `find` anywhere else, and one that
  would show the text. A response must be one whole JSON document with a valid list of items; fields needed for
  completeness, including cursors up to 2,048 bytes, are kept faithfully. Otherwise the response is an error without
  its original body, and cleanup remains retryable. Optional item fields do not prevent cleanup when the item can
  already be identified or excluded by its id or time. Text is required only for a possible copy compared by digest;
- per op (and optionally per route, for a service whose limits are per method) its `rate_group`: the group its
  calls draw from, the budget polls of that group share ([23](23-events-and-watches.md#cadence-budgets-and-backoff)).
  A manifest with one rate group binds every op to it by default; lint refuses a name `rate_groups` doesn't declare.
  The raw tier names the group of raw requests that match no op route (`raw.rate_group`, per prefix
  `raw.prefix_rate_groups`) and of raw GraphQL (`graphql.rate_group`), and a group may declare the `burst` the
  service allows (default: ten seconds of its rate), which every watch kind's `requests_per_poll` must fit within
  its poll share of. A service that publishes no rate (an IMAP server) marks its group `ceiling_rate`: the group
  then runs at each connection's ceiling rate and burst ([06](06-broker-protocol-and-grants.md#ceiling)), in the
  broker's budgets and the gateway's watch admission, and its declared rate is only the assumption lint checks
  ([32](32-mail.md#events-new-mail));
- per op or route, for a service that weighs its requests (Gmail's quota units), its `rate_cost`: how much one request
  takes from the group, by default 1. The group's `rps` and `burst` count in the same measure. A raw request takes the most
  it can cost: that of the dearest op on its route, the route's `raw_rate_cost` where one can ask for more than the op does,
  or `raw.rate_cost` where no op route matches. Lint refuses a cost the group's burst never holds, and one above 1 on a
  watch's op, because polls are admitted by their number of requests.

`browsers: true` marks a service that runs browsers for the gateway ([38](38-browser-sessions.md#the-adapter)). Such a
connector has exactly six ops, `<connector>.profile.get` and `<connector>.session.` with `start`, `list`, `get`, `end` and
`address`, and no raw, GraphQL or MCP tier and no events. Only the gateway itself calls them. Changing the mark needs a new
major.

The connector's Go code (gateway side) adds `Normalize`, which turns a batch's pages into events, and `Canonicalize`
for the arguments. `Canonicalize` can't call the service (the gateway holds no credential): it sorts and normalises,
and a watch kind's arguments are ids, which its argument schema documents. The manifest lint (`manifest.Lint`)
checks that every watch kind's request matches a route of its op, sits inside the fence, and that the op is a read.
The conformance kit runs every watch kind against the connector's fake with a scripted change sequence.

## Operation definition

```go
// connectors/github/issue_comment_create.go (sketch)
var IssueCommentCreate = kit.Op[CommentCreateIn, CommentOut]{
	ID:      "github.issue.comment.create",
	Version: 1,
	Title:   "Comment on an issue or pull request",
	Summary: `Comment on {owner}/{repo}#{number}: "{body|trim:60}"`, // only summary-safe fields
	Targets: kit.Targets{"repo": canonicalRepo},                     // canonicalisation for policy
	Preview: previewComment,                                         // before/after for the approval card
	Run: func(ctx kit.Ctx, in CommentCreateIn) (CommentOut, error) {
		req := ctx.Request("POST", "/repos/{owner}/{repo}/issues/{number}/comments",
			kit.Path(in.Owner, in.Repo, in.Number), kit.JSON(map[string]any{"body": in.Body}))
		var raw ghComment
		if err := ctx.Do(req, &raw); err != nil { // Do: grant + broker; never sees the token
			return CommentOut{}, err
		}
		return project(raw), nil
	},
}

type CommentCreateIn struct {
	Owner  string `json:"owner" kelso:"summary,target"`
	Repo   string `json:"repo" kelso:"summary,target"`
	Number int    `json:"number" kelso:"summary,target"`
	Body   string `json:"body" kelso:"summary_trim=60,free_text" jsonschema:"maxLength=65536"`
}
```

- **Schemas** are generated from Go types (JSON Schema 2020-12) with descriptions on every field. They become MCP
  tool schemas, CLI flags and OpenAPI. A committed catalog snapshot of all first-party op schemas is checked in CI.
  An unannounced breaking change fails the build.
- **Outputs are projections**, never the raw service JSON: small, stable views with `fields` presets (`minimal`,
  `standard`, `full`). `raw: true` returns the full object, still masked and screened.
- **Field tags:** `summary` (may appear in summaries and logs), `sensitive` (never in summaries or logs; redacted
  before hashing), `target`, `free_text`. A field can't be both `summary` and `sensitive`.
- **Summary templates** fill `{field}` (or `{field|trim:n}`) from summary-safe fields, `–` for an empty value. They may
  also name a target that `RuleFields` computes and `Targets` canonicalises, for a place inside a pasted link. A part in
  brackets holds at least one placeholder and is left out when all of its placeholders are empty, so an op with many
  optional filters names only those given: `Search pages[ in space {space}][, label {label}]`.
- **`ctx.Do` is the only way out.** Op code has no HTTP client. `kit` builds the request, the runtime checks it
  against the op's manifest routes (so a read op can't send a write), attaches a grant and sends it to the broker.
  The other way out is a [declared read](#declared-reads), checked against the read op's routes instead.
- **Labels for people** ([30](30-agent-permissions.md#advanced-settings)). Besides `Title`, every op carries a short
  user-facing label naming the action as a person would ("Comment on issues", "Move issues", "Delete repositories")
  and a one-line description of what it does in the service. The permission settings list a service's actions by
  these labels, grouped under the four categories. They live in the connector's message catalogs next to its
  manifest (`api/manifests/<id>/messages/<locale>.json`, keyed by op id), outside the manifest the broker enforces, so
  a wording change never changes a manifest digest. English is required for every op; other locales (kelso ships
  English only; `manifest.Locales` lists the locales the first-party catalogs ship) may leave an op out and fall
  back to English. `manifest.LintMessages` (run by the catalog tests and by the gateway when it loads the catalogs,
  which refuses to start on a finding) requires labels of at most 40 and descriptions of at most 120 characters, one
  line of graphic characters, and the same label only on ops with the same categories and the same `explicit` flag
  (they are then shown, and set, as one action).
- **Create and update are separate ops**, never one upsert: risk and summaries differ.
- **`covers`**: an op that also reaches another op's effect (a list that shows what a get shows) names it. The policy
  decides the op as itself and as everything it covers, the strictest winning: a rule that denies or asks for the
  covered op holds for this one too ([07](07-policy-model.md#covered-ops)). It is declared when every call of the op
  does what the covered write does, or shows the covered read's content (its title or text) because that is what it is
  for. The title of an item is content, so an inbox that shows the titles of issues covers their read; the names of
  places and people (repositories, projects, teams, spaces, channels, users) are not. A list that shows only such
  names, or ids or states of what the read shows in full, and a read that does so only with some inputs declare
  nothing. A write that does so only with some inputs says `covers_when`.
  A write that changes an item and answers with it, or shows it to the approver, doesn't cover its read; one that passes
  the item's text on, as forwarding a message does, does. `google.calendar.event.update` does so only when it sets the
  attendees, since somebody new among them gets the event.
  Each op of each connector has a line in the table of `gateway/internal/policy/cover_table_test.go`, with its covers or
  the reason why it has none. The test finds a new op without a line, and an op that returns every field of a read
  without covering it. It can't tell two ops that show the same under other field names, or that send to the same place,
  nor whether a reason is right: the author compares those, and the review checks it.
- **`covers_when`**: what a write reaches only with a part of its input, as in
  `{ op: github.issue.close, input: fields.state, not: [open] }`. `input` is the path of an input field; `not` lists the
  texts with which it doesn't reach the op, and without `not` the field's presence is enough. The connector check
  refuses a path the op's input doesn't have and a text it never takes. Below a free map (Jira's `fields`) the names are
  the service's, and the connector's tests prove them.
- **`answers_with`**: a write whose answer shows the item it changed names the read that shows it, and in `keep` the
  fields that stay when the policy doesn't allow that read, as in
  `{ op: github.issue.get, keep: [id, number, state, url] }`. The write isn't decided as the read
  ([07](07-policy-model.md#covered-ops)). `keep` holds what says what was done: ids, state, times, the link. It holds no
  text, no names and no people, so no link that contains the title (Linear, Notion, Confluence), and nothing that was there
  before the change: no other labels or flags, no former status. A path may lead into a list and then holds for each of its
  objects (`messages.message_id`). The manifest check
  refuses a field of the content map there, the connector check one the output doesn't have. A field added later is left
  out until it is listed. Tests find a write that returns every field of a read's item and doesn't declare this, and one whose content map names
  a field that isn't the caller's own input. What the content map doesn't name (a mail's flags, a former status) the
  author has to see.
- **`raw_answers_with`**: some services answer a request with more than the op on its route returns, as GitLab does with
  the merge request when one is approved. The op, a read or a write, then names the read that shows this. A raw request
  on the route gets only the status when the policy doesn't allow that read; the op itself isn't affected. No check finds
  such an answer: the author compares the service's documentation with the op's output.
- **Computed rule fields** (`ruleFields`): e.g. all recipients of a mail, so `targets.recipient` rules hold.
- **`explicit`**: an op that reaches past the targets a preset author thinks in (GitHub's issue search across
  every repository the account can read) is marked `explicit: true`. No preset allows it: a preset's allow rules skip
  it, while its deny and ask rules still match ([07](07-policy-model.md#presets)). Only a rule the admin writes allows
  it, and any admin rule that matches it does: its exact id, a glob such as `github.*` or `*`, or a kind-only rule
  (`op: {kind: [read]}`). The catalog reports it (`ConnectorOp.explicit`), and dropping it in a later version is a
  compat error. Pair it with `typed_only` when the raw tier could reach the route with wider arguments.

### Declared reads

`ctx.Do` sends only the calling op's own routes, and nothing at all before the policy decision (Describe, the
canonicalisers) or while a write is held (the preview). Op code that must read the service at those times (an alias
to a stable id, the current state shown to the approver, a check before a write) sends a **declared read**:

```yaml
# api/manifests/github/v1.yaml: the merge lists the read op it reads through
- id: github.pull.merge
  reads: [github.pull.get]          # at most 8; each a read op of this manifest (kind read, risk 1, no effects,
                                    # read routes only, or a tool marked readOnlyHint); only ops that are not reads declare reads; lint:
                                    # op_reads_unknown, op_reads_not_read, op_reads_unique, op_reads_on_read
  routes:                           # the write only: the GET is github.pull.get's route
    - { method: PUT, path: "/repos/{owner}/{name}/pulls/{number}/merge" }
```

```go
// one request of the read op's routes: lookups, the plan and checks in Run (state op code decides on)
var p ghPull
err := kit.Read(ctx, "github.pull.get", ctx.Request("GET", "/repos/{owner}/{name}/pulls/{number}", kit.Path(o, n, num)), &p)
// the read op itself on an input, its projected output: anything a preview shows from service content
var pull github.Pull
err = kit.ReadOp(ctx, "github.pull.get", github.PullIn{IssueRef: ref}, &pull)
```

- **What the gateway checks.** The read op is one the calling op declares and is read-only now, whatever the
  manifest's lint said (`manifest.DeclaredRead`; a read op declares none); the request is one of the read op's
  routes with a read method (prepared against the read op, not the caller); the principal has `ops:read` and its
  token constraints allow the read op, unless the read is a write's read bound to its target (below).
- **Policy decides it.** Each declared read, except a write's read bound to its target (below), is decided as the
  requester's own call of the read op would be (`pipeline.AuthorizeRead`): the catalog's visibility, the read op's
  Describe (its canonical targets, the session's taint), the outbound checks and the policy engine (rules, modes,
  the floor, the taint gate, the masking guard). Anything but allow refuses the read: a deny, and an ask too, since
  a declared read can't be held. So a declared read never shows the approver, or tells the requester through a
  refusal, what the requester couldn't read itself. `kit.ReadOp` is decided on its input; `kit.Read` on the input
  made of the request's path parameters, named as the route's placeholders and typed by the read op's input schema,
  and only if the request is exactly the one the read op's own code builds for that input (same route, path, query,
  headers and body; refused as `unbound` otherwise). So a read that needs a query, a body or variables is read with
  `kit.ReadOp`.
- **A write's reads are part of the write.** The reads a write makes in its preview, its plan and Run (the issue,
  the page, the post or the chat it checks before writing) are authorized as part of the write, as a download's
  metadata reads are by the download's decision. The gateway makes a pre-decision of the read op for the requester
  on the read's input (visibility and connection constraints, its Describe, the outbound checks, policy with the
  session's taint; the token's op constraints are not applied): a deny refuses the read and the write with it
  (`policy_denied`, the refusal audited with the rule), and allow or ask permits it when the read is bound to the
  write's target, that is when every target field the read shares with the write takes only values of the write's
  canonical targets. Such a read needs no `ops:read` and no op constraint of its own: a token limited to the write
  runs it. It is audited as a declared read of the call with `read.authorized_by` `write_pre_decision`, and the
  broker checks it against the ceiling as any read of the read op. A write's read that isn't bound (another issue,
  another page) is decided as the requester's own read of the read op, as above. Reads in Describe (canonicalisers,
  before the write's decision) are too: no write target exists yet to bind them to. A login's
  [limit](05-identity-and-tokens.md#limits-on-one-connection) that leaves reading out on the connection doesn't refuse a bound
  read, nor a lookup in Describe for a write that the limit allows. A preview's `kit.ReadOp` output
  is still screened as the read op's output for the requester.
- **Limits.** At most 8 declared reads per Describe, per Preview, per Plan and per Run (a held and approved call
  passes through Describe twice, Preview, Plan and Run, so at most 40), and a token bucket per workspace, connection
  and chain root (5/s, burst 20 by default): one person's agents, child sessions and tokens share a bucket, and
  can't spend the reads another user's approved run needs. Rate refusals are audited once a second per bucket.
  Op code that reads optional details (names for a preview) asks `kit.ReadsLeft(ctx)` (`kit.CanRead`) how many
  declared-read requests the run has left and stops there, instead of copying the limit; the conformance Ctx reports
  and enforces a case's `Reads` the same way.
- **By a tool.** A read op with a [tool route](31-rules-and-reach.md#operations-through-a-tool) reads through it where its own
  call would, for instance under a [provider's rule](#a-providers-rule), with the same checks, limits and entry. Only
  `kit.ReadOp` can do that: `kit.Read` sends a request to the API. An error of a tool fails the call only if the read op ends with it
  and doesn't go on with another form. Of a list `kit.ReadOp` gives the first page, without a cursor. The tool has to be one that `hints` binds to
  `readOnlyHint: true`, which the broker checks before each call. A call counts towards the server's daily limit.
- **How it is sent.** Each declared read is its own execution with its own grant: `op` is the read op, class `read`
  with no effects, under the caller's connection, chain and call id, with `rules: ["kelso.read.<purpose>"]`
  (`lookup`, `preview`, `plan` or `check`) and an all-zero policy hash: policy decided the read before the grant was
  signed, but that is the gateway's check of the read, not the call's decision, so the grant names no policy version
  for it. The broker checks it as a read of that op: the ceiling's ops and access, the route check (and a GraphQL
  document pin), so a compromised connector gets nothing beyond the read routes it declared, and a read-only or
  personal connection behaves as it does for a call of the read op. A declared read is never part of the call's
  execution plan and never counts against an approval: the plan holds the write, so the `rh` an approver signs for a
  `wire: single` op is the write's ([06](06-broker-protocol-and-grants.md#approval-statement)).
- **Where the answer goes.** Only back to op code: the canonicaliser, the preview builder, the plan and the check
  in Run. A preview reads service content only with `kit.ReadOp`, whose output is screened as the read op's output
  (its field map, the connection's data rules and content scopes) before op code sees it, so a preview never shows
  what a read of that op would withhold; a raw `kit.Read` in a preview is refused (the conformance kit records it
  as a violation). Reads for the plan and in Run are not screened or observed for taint as the read op: op code
  decides on them, and whatever Run returns of them is screened, and observed for taint, as the calling op's
  output. Bind values come from the input, never from a plan's reads.
- **Targets resolved by a lookup are bound to the execution.** The gateway describes an approved call again before
  it runs and refuses it with `conflict` if any canonical target now resolves differently (an alias re-pointed
  between the decision or the approval and the execution). Op code must act on the resolved target: Run resolves
  the alias again the same way, or sends the stable id the canonicaliser returned, never the alias as given.
- **Failing closed.** A refused or failed declared read in a canonicaliser refuses the call with
  `target_unresolved`, whose detail names the lookup's read op and the layer that refused it: "a target could not
  be resolved: the lookup github.repo.get@1 was refused by …" the token's scopes (ops:read), the token's
  constraints, policy, the broker (its refusal code: a ceiling, a missing credential, as a call's own
  `broker_refused` carries it; or the gateway's code when no broker answered), or the service (its HTTP status).
  It never names a rule, a ceiling's content or anything of the service's answer: the caller learns only which of
  its own layers to look at. A lookup refused by the read rate limit (the gateway's or the broker's) is
  `rate_limited` with its retry delay instead, so a client backs off. In a preview or a plan a failed read is a
  fixed `upstream_error` ("the preview could not read the current state"), except when the service answered that
  what the read names doesn't exist or isn't visible: the call is then `not_found`, as a read of it would be (an
  issue opened in an unknown project or team), or `invalid_input` naming the field when a field named it. Nothing is
  held or sent; in Run the op gets a fixed error
  (`policy_denied` for a policy refusal) and returns its own. The full reason is in the audit log.
- **What a lookup costs.** Each lookup is a read of its own: it spends a token of the declared-read rate limit
  (per workspace, connection and chain root; default 5/s, burst 20), one request of the broker's ceiling rate for the
  connection and one of the service's API quota, once at the decision and again when an approved call is described
  before it runs. A write that looks up a target therefore needs everything a call of the read op needs (scope,
  token constraints, ceiling, policy) and halves the sustained write rate the ceiling allows.
- **Audit.** Every declared read is an audit entry under the call: `call.read` (kind `call`) for one handed to a
  broker, with its grant, broker receipt and outcome, so reconciliation matches its receipt, including a broker's
  refusal (`refusal.broker`); `call.read_refused` (kind `refusal`) for one the gateway refused before signing it,
  with the reason (`policy` with the policy's code and rule, `route`, `scope`, `rate`, `raw_preview`, ...)
  ([12](12-audit-log.md#what-is-logged)).
- **GitHub writes (github 1.2.0).** Every GitHub write that takes a repository declares `reads: [github.repo.get]`
  and resolves the repository's numeric id with it as the target `repo_id`
  ([07](07-policy-model.md#request-descriptor)). So a GitHub write is refused `target_unresolved`, not held for
  approval, while the lookup can't run: the token lacks `ops:read` or its constraints exclude `github.repo.get`
  ([05](05-identity-and-tokens.md#act-chains)); the broker ceiling's op list leaves it out, the broker holds no
  credential, is offline, or the service answers non-2xx (an old name answers a redirect, which is not followed); or
  policy denies or asks `github.repo.get` for the caller (an unscoped `repo_id` deny does). Until then nothing of
  the write reaches the service; once held, only the lookup has. Residual window: the write still addresses the
  repository by `owner/name` (`/repos/{owner}/{name}/…`), so if the name is moved to another repository between the
  lookup and the request (milliseconds for an allowed call; between the second Describe and the request for an
  approved one, which is refused `conflict` if the id changed by then) the write lands on a repository the policy
  didn't decide on. Moving a name takes admin rights on both repositories, which can write to them directly, and
  kelso offers no rename op; addressing writes as `/repositories/{id}/…` would close it (follow-up).
  `github.repo.delete` of a repository that no longer exists under the name is now `target_unresolved` for a new
  call; a retry of the same call still gets `already_gone`.
- **Rollout.** Moving an op's own GET route to a declared read (github.pull.merge in github 1.x; the writes of jira
  and linear 1.4.0, notion, telegram and mattermost 1.3.0) changes what the broker accepts under the op's grant:
  upgrade gateways, then brokers ([06](06-broker-protocol-and-grants.md#manifest-versions)). An old gateway sends
  the GET under the write's grant, which a new broker refuses (`route_mismatch`). A new gateway with an old broker
  works for read ops the old broker routes; a read op new in the manifest (`linear.comment.get`,
  `notion.discussion.get`, `telegram.chat.membership.get`) is refused by it with `route_mismatch`, which fails the
  call with `broker_upgrade_needed` naming the read op, and the write isn't sent.

## A provider's rule

A service may let AI agents in only by its own MCP server and keep its API for other programs. That is the provider's rule, not
kelso's: kelso doesn't mix it with policies, ceilings or approvals, names the provider wherever it refuses because of it, and has no
setting to ignore it. The connector's manifest says it, so a change of the provider's is a new manifest version and no code:

```yaml
provider_rules:
  - use: agent                          # whose calls (05 The use of a caller)
    way: tool                           # the only way left to them: a tool of the service's MCP server
    from: "2027-02-01T00:00:00Z"        # from when on
    provider: Example                   # whose rule it is
    url: https://example.com/terms      # where the provider says so
```

There are two ways to a service: its **API** (an operation's request, a raw request, a mail verb) and a **tool** of its MCP
server (called as such, or [by an operation](31-rules-and-reach.md#operations-through-a-tool)). From the date on:

- **An operation that has both ways takes its tool** for an agent, and the API for everyone else. Its code asks
  `kit.ByTool` which it is. The name, the input and the answer stay the same.
- **A call with no way left is refused** as `provider_rule`, and kelso never steps back to the API. That is decided before the
  policy, so nobody is asked to approve what can't run, and a dry run says it too. Nothing was sent.
- **It is decided again for each request.** A call that was approved before the date and runs after it is refused.
- **A call whose tool needs a sign-in that the connection lacks** is refused before anybody is asked (`broker_refused`, with
  `credential_missing`), and says what an admin does.
- **The broker decides by itself**, by its own manifest and clock ([06](06-broker-protocol-and-grants.md#the-use-and-a-providers-rule)).
  It takes the gateway's word for the use.
- **The log says both:** `use` in the entry of each call, and `way` once something was sent ([12](12-audit-log.md#entry-shape)).
- **A watch polls the API**, so an agent's can't be created or resumed any more: the refusal names the rule, its provider and what the
  person can do. One from before stays, gets nothing more, and its source says `provider_rule`. For whose use a watch is, is in
  [23 Source records](23-events-and-watches.md#source-records).
- **The only way round is what is true of the caller:** its person or an admin states that no AI agent or model is behind it.

**Before the date** an agent's call takes the tool already if the connection holds the sign-in for the service's MCP servers, so that people can
move over in their own time; without it, and for what has no tool, it takes the API. What counts is which sign-ins the
connection's broker last reported, never how a request ended: a tool call that fails isn't repeated by the API.

**The rule is named before it stands in the way:**

- **On the connection** (`abilities.agents`; its page and `kelso connections show`): whose rule it is and since when, which way
  agents' calls take now, what agents lose (operations, watches, raw requests), and the sign-in that is missing with the next step. It lists
  what kelso has only by the API, whether or not the service offers a tool for it.
- **In the health report** as `agent_sign_in_missing`: a warning until the date. From then on it is info, since the calls that fail say so
  themselves and a connection that no agent uses needs nothing.
- **To an agent:** an operation with no way left is no tool and can't be found among them. The server instructions say that there are
  such operations, and `kelso_session_info`, `kelso_ops_search` and `kelso_op_describe` name them with the rule. `GET /v1/catalog` says it in
  `provider_rule` of the operation's connection.

What this protects is the person's account at the service, whose terms they accepted. It is a limit from outside: only the provider can change
it. kelso guarantees that no call of a use that isn't stated to be without an agent goes to the API from that day on. It can't
check such a statement, and says so on the connection.

**What kelso keeps and hands out later** follows the rule too, by the way it came. kelso looks at who gets it, and at the day it
is handed out:

| Kept | What a caller whom the rule keeps off gets |
|---|---|
| Events that wait in a queue (always read by the API) | nothing: they stay queued until their normal end, and the page that reaches the end of the queue says why in `held_back` ([23](23-events-and-watches.md#who-sees-what)) |
| The answer of an approved call, for the approval's wait | of a read `provider_rule`, which says that the call ran; of a write how it ended, without what the service answered |
| A withheld value ([08](08-approvals.md#withheld-content-release-and-detokenisation)) | `provider_rule`, when it is asked for and again when the approved release runs; the value stays until its normal end |

kelso fetches a file at the service anew for each link, so that is a call like any other. Of content from before kelso kept the way,
and wherever the way isn't known, it takes the API. So it does for an answer as soon as one of the call's requests, or one of the reads
it declares, went by the API. A caller whose use isn't known counts as an agent. Each refusal names the rule,
whose it is and what the person can do.

Not covered is the log: an entry holds no body, but it names targets, labels and hosts, and whoever may read the log sees them,
however they came.

Where the consent for the connection's account was withdrawn as well ([40](40-oauth-app-use.md)), that comes first and is
the reason that is given: nothing that the rule asks for would help.

What an app does with data it has received, kelso can't follow.

Lint (`provider_rule`): `use` is `agent` and `way` is `tool`, the connector has an MCP server, there is one rule for a use, `from` is a
time as in RFC 3339, `provider` a short plain name and `url` an https address of at most 100 characters.

Nor does it cover what an approver sees of a held call or a withheld value: a person looks at it to decide, not an agent.

Google has such a rule ([below](#google-its-mcp-servers)).

**Not built yet:** the service's MCP servers for an account that is connected through an app
([37](37-managed-workspaces.md)), where agents therefore have nothing from the date on.

## A daily limit

A service may allow only a number of calls a day on its MCP server, and count some tools more than once. The server's entry in the
manifest then says so:

```yaml
mcp:
  - id: mail
    url: https://mcp.example.com/mail
    daily:
      calls: 5000
      time_zone: America/Los_Angeles     # whose midnight ends the day
      weights: { search_threads: 10 }    # tools that count more than once
      url: https://example.com/limits    # where the service says so
```

- **kelso counts what it sends** to such a server: every call of a tool, by an operation or as such, with its weight, by
  connection, day and [consumer](40-oauth-app-use.md#the-consumer). The day is that on which the gateway hands the call to the
  broker, so a call around midnight can count for the day before its request. The broker says how often it sent the tool's own
  request (`calls_sent`): a failed call counts, one whose answer was lost or too long too, and one repeated after a renewed
  sign-in counts twice. What was refused before that request doesn't count, and neither do the session's other requests or the
  list of tools. Counts are kept for 35 days.
- **It is an estimate and is called that.** The service may count differently, and other software may use the same app there. A
  count is written after the call, which doesn't wait for it; one that can't be written in time is lost and logged. What still
  waits when the gateway stops is written for two more seconds, and the rest is lost without a word. So a day without a count
  isn't shown as zero, but as one for which kelso has counted no calls.
- **The connection's health shows it** ([22](22-user-interfaces.md)): this connection's calls and for whom they were, and the
  sum over all of the workspace's connections to the service, since they often use one app. Of the other connections only the
  sum is shown; with few connections it tells how much the others used. From 80 percent of the sum on, the health has the
  warning `daily_limit_near`.
- **kelso refuses nothing because of its own count.** The service decides, and its refusal is shown as any other.

Lint: `mcp_daily`. **Not built yet:** whoever runs a gateway with several workspaces on one app can't see their sum.

## Catalog conventions

| Topic | Rule |
|---|---|
| Ids | `<connector>.<noun>[.<sub-noun>].<verb>`; stable forever; verbs `get list search count create update delete` plus honest domain verbs (`merge`, `transition`, `post`, `react`). Connector ids must not be one of the CLI's built-in command names (`call`, `catalog`, `search`, `describe`, `status`, `login`, `config`, `profile`, `account`, `accounts`, `folder`, `skill`, `mcp`, …; [24](24-agent-interface.md#generated-service-commands)), which lint checks |
| Versions | additive changes keep the major; breaking → `@2` next to `@1` for ≥ 1 minor release; `@1` deprecated with `replaced_by` |
| MCP tool names | `github_issue_get`; annotations from the definition: `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint: true` |
| Large catalogs | above 40 visible tools, the MCP surface switches to discovery tools (`kelso_ops_search`, `kelso_op_describe`) and one call tool per class (`kelso_op_read`, `kelso_op_write`, `kelso_op_critical`) so the agent's context isn't flooded and the MCP client can still confirm by class; from R2b: a token budget instead of the count, pinned ops, and a compact one-line catalog for the CLI ([24](24-agent-interface.md#mcp), [ADR-0036](../adr/0036-mcp-shape.md)) |
| Pagination | input `{limit, cursor}`; output `{items, next, complete}`; `next` is an opaque cursor sealed (AES-GCM) with op, connection, args hash and the service's cursor; replay on another connection or with other args fails with `cursor_invalid`, and so does one of a page that came by the service's API in a call that goes by its MCP server, or the other way round (an operation with both, as when a provider's rule begins between two pages): the refusal says to begin the read again. `complete` is false whenever there is a `next`; a page that is not complete without one says why in `incomplete`, the list of every reason that applies, each once and in this order: `withheld` (the op left items out; `omitted` counts them where a count may be shown), `service_timeout` (the service answered only part of the results: GitHub search's `incomplete_results`), `service_cap` (the service lets no more be read: GitHub search past its 1,000 results). A reason met later is listed beside an earlier one, never dropped: only `["withheld"]` alone means every item the op didn't count in `omitted` is listed, and a page that withheld items and then met a service limit says `["withheld", "service_cap"]` (`kit.Incomplete` in `kit.PageState`, which every page embeds; see [Cut lists](#cut-lists), incomplete pages) |
| Sealed values | a value of the service that the caller has to give back, but isn't shown, goes out sealed (AES-GCM with a fresh nonce, `kv1.…`, `kit.SealValue`), bound to the connection and the item it is of: `github.file.get`'s and `github.file.put`'s `sha` (the repository and the path) and `gitlab.file.get`'s `blob_id` (the project and the path). Every read gives another one, so it doesn't tell whether a file changed: compare `commit`. `github.file.put` opens the `sha` it is given and sends GitHub the blob sha as its condition; a plain sha, one of another repository or path, or one whose key was retired is `conflict`, before anything is sent, and the caller reads the file again. Commit ids are not sealed |
| Cut lists | kelso never cuts a list or a text without saying so ([Cut lists](#cut-lists)). A list with a cursor to the rest says it with `complete: false` and `next` (Pagination); every other cut a bound makes (a connection setting such as `max_items`, `max_recipients`, `max_attendees`, `max_body_chars`, or a fixed bound listed with its reason) is named in `truncated` on the object that holds the field: `{"to": 240}`, the field's name and how many the service has, `null` when it doesn't say. A thread read pages from the newest message back |
| Request cap | one op run sends at most 50 requests of its own (`kit.MaxRequests`; declared reads count apart). The request past it is never sent: a read is refused with `invalid_input` (detail `request_cap`, ask for a smaller `limit`), a write with `unknown_outcome`. An op that sends one request per item (a list, then a read of each) sizes its largest page from the cap so that page always fits (Gmail's message and draft lists: 49); the conformance Ctx enforces the cap, so a suite fails on an op that can exceed it |
| Idempotency | writes declare `key` (service supports idempotency keys; the gateway derives one from the call id), `natural` (safe to retry), or `at_most_once` (never retried; timeouts → `unknown_outcome`, and so is every failure after the service answered a request of the op's own over HTTP without refusing it: `transient`, such as a 5xx, or a 2xx that is empty, `{}` or `null` (a 204 aside) or isn't what the op expects; the gateway does this for every op, so op code returns the service's class. An op that knows better has the last word: `kit.NotDone` marks its error when it saw that nothing was made (`slack.draft.create`), or when it failed before the request that makes the change (the bytes of `slack.file.upload` and `linear.file.upload`), and its own `unknown_outcome` stays as it is. A refusal, such as a 4xx or a mail server's temporary one, keeps its code) |
| Errors | connectors map service errors to classes (`auth_invalid`, `source_forbidden`, `not_found`, `rate_limited`, `conflict`, `transient`, `invalid_input`); the service's own text is capped and scrubbed and stays in the log; the caller sees the class and the connector's reason, fixed text or a service code the connector knows (Slack's `missing_scope (needed: reactions:read)`), never the service's free text; `auth_invalid` shows the class alone |
| Short cache | off by default; per connection opt-in; read ops with `cache_ttl ≤ 60 s`; key includes workspace, connection, op@version, args hash and the caller's effective policy hash; memory only |

## Initial connectors

The typed catalog the connectors started from, with its operation counts:

| Connector | Ops | Of which writes | Notes |
|---|---|---|---|
| github | 28 | 13 | REST + GraphQL classification |
| gitlab | 30 | 15 | numeric project ids as canonical targets |
| atlassian: jira surface | 25 | 13 | cloud and server variants; key/id canonicalisation |
| atlassian: confluence surface | 13 | 4 | Cloud only (REST v2, v1 for CQL search and attachment bytes); space as target |
| slack | 20 | 7 | user → DM channel canonicalisation; Socket Mode stream at broker |
| google (Gmail, Calendar) | 32 | 18 | recipients as computed rule fields; auth-mail item classification; calendar attendees as PII fields; mail history and calendar sync tokens as watch cursors |
| linear | 31 | 18 | GraphQL; refresh-token rotation |
| notion | 23 | 11 | page/database targets; webhook verification-token flow (for later webhook ingress); `Notion-Version` as a fixed header |
| telegram (Bot API) | 19 | 9 | update consumer semantics; long-poll `getUpdates` as its watch |
| mattermost | 23 | 10 | WebSocket stream at broker as its watch |
| **Total** | **259** | **127** | |

Plus the generic connectors: `http` (own APIs from OpenAPI), `mcp` (tier 2 servers) and `mcp-remote` (vendor MCP).

### Cut lists

A client must be able to tell a whole answer from a cut one: a thread cut at `max_items` without a sign looks like a
thread whose latest message is older than it is. So every read whose answer is bounded (by kelso or by the service
inside one answer) says so, in one of two ways, whichever connector and whichever bound (`kit.Truncated`,
`kit.Page`):

- **A list with a cursor to the rest** (a page) says it with `complete: false` and `next`, as every list op does
  (Catalog conventions, Pagination); nothing is lost, the next call reads on. Such a list needs no other sign.
- **Any other cut** (a list inside an item, a text, a list no cursor can reach) is named in `truncated` on the
  object that holds the field: an object whose keys are the JSON names of the cut fields of that object, each with
  how many the service has (items of a list, characters of a text), or `null` when the answer kelso read doesn't
  say. `{"to": 240, "body": 523811}` on a message: 100 of 240 recipients are listed, and the body is the start of a
  523,811-character text. A whole field is not named, and an object with nothing cut has no `truncated` at all, so a
  client checks one name on any object. The count costs nothing where kelso holds the whole list and cuts it
  itself; where the service only says that there is more (GraphQL's `hasNextPage`), the value is `null`. It is `null` too where
  the service cuts at the length the field has and gives no sign: such a field may be whole.
  `kit.CheckOp` refuses an output field named `truncated` of any other type or description, and a `kit.Truncated`
  under any other name or outside an object, so no op can use the name for something else; a call whose
  `truncated` names a field its object doesn't have fails as a connector bug. A view that hides a field (`fields`)
  hides its cut too: `truncated` names only fields the answer shows.

This covers the settings (`max_items`: references, a history record's messages, a reaction's users;
`max_recipients`: the addresses of a header; `max_attendees`; `max_body_chars`: a body, hidden text, an event's
description, and a mail summary's subject, display names and signal header values), the fixed bounds listed beside
each connector's settings below (100 links, 100 attachments, 10 recurrence lines, 50 Jira mentions, Linear's 50
labels and 200 uploads, the Bot API's 100 updates: a peek that read all 100 names `items` with `null`, since more
may wait behind them), and lists a service cuts inside the one answer kelso reads:

| Read | Service's cut | `truncated` |
|---|---|---|
| `atlassian.confluence.page.get` (full) | the labels `include-labels` carries, with `meta.hasMore` | `{"labels": null}` when `hasMore` |
| a Notion page's properties (`notion.page.get`, `.page.search`, `.database.query`, the page watch) | a relation's references past 25, with `has_more` | `{"relations": null}` on the property |
| the same | a people property's users past 25; Notion gives no sign of more | `{"people": null}` on a property holding 25: it may have more |
| the same | a title or rich text's page and person mentions past 25; no sign of more either | `{"text": null}` on a property whose text holds 25 such mentions |
| an event's title, description and location (every Google Calendar read, the event watch) | the text past what Calendar saves (1024, 8192 and 1024); no sign of it | `{"description": null}` on an event whose text is that long: it may be whole |

These stay `truncated` rather than pages: the object read is one item, and the rest sits behind a different
endpoint per field (Confluence's page labels, Notion's page-property item) that no op reads yet; an op that does
will page it with a cursor like any list. A text has the same shape: `body_truncated` is gone, and `truncated.body`
says it with the text's length. A cut is never an error: `notion.discussion.get`, which looks for one discussion
in a page's comments, pages with a cursor through them (7 requests a call, the gateway's declared-read budget)
rather than answer `not_found` for a discussion past what one call read, and a reply whose check doesn't reach the
discussion is refused as `conflict`.

**Threads page from the newest message back.** `google.thread.get` and `mail.thread.get` take `limit` and `cursor`
and answer a page (`items`, `next`, `complete`; Google also `total`, the thread's count, which Gmail's one answer
gives): the first page holds the thread's newest messages, at most `max_items` (the default `limit`), in reading
order (oldest first within the page), and `next` reads back to older ones. A client most needs the newest messages
(the one to answer, the latest state of a conversation), so a cut keeps them, as chat histories page back from the
newest (Slack's `conversations.history`, Mattermost's posts `before`, Telegram's `getHistory`). Gmail answers the
whole thread whichever page is asked for (one request), and the cursor names the page's oldest message by Gmail's
received time and id, so a reply that arrives between two calls doesn't shift the next page. IMAP pages by UID,
as `mail.message.list` does. Thread reads whose service already pages them (`slack.thread.get`, oldest first as
`conversations.replies` answers) or answers them whole (`mattermost.thread.get`) are unchanged.

What the rule found across the connectors: list ops page with cursors (Jira and Confluence comments, GitHub,
GitLab and Linear lists, Notion blocks, Slack and Mattermost histories), so they needed nothing; GitHub's checks
already said `complete` and GitLab's children `service_cap`. Slack's `slack.dm.message.list` and Mattermost's
`mattermost.account.post.list` named the conversations a service limit cut in a field called `truncated`, a list of
ids: it is `partial` now, so `truncated` means one thing on every object, and the page then says `service_cap`
(the incomplete-pages rule below).

Incomplete pages (09 Pagination): every page says why it is not complete the same way, `kit.PageState` (`complete`,
`omitted`, `incomplete`), which `kit.Page` embeds and so must any page an op shapes itself (`kit.CheckOp` refuses
an output whose `complete`, `omitted` or `incomplete` is its own). Nothing a page leaves out goes unsaid: an item
the service answered that the op can't address (no usable id or ts), that is not of the kind asked for, or that a
defence-in-depth check finds outside the project, team, conversation or thread the request names is withheld and
counted (`PageState.Withhold`); where the count would itself tell what the policy hides (a Slack search's matches
outside the asked conversation, `filtered`) it is withheld without one (`WithholdUncounted`). More results behind a
cursor kelso can't carry (empty, or past `kit.MaxServiceCursorLen`) say `service_cap` (`PageState.Rest`), as do
the conversations or channels a service cut (`partial`) and a search past the service's last page. A page's state
must agree with itself: `kit.Op.Invoke` refuses, as a connector bug (`internal`), a complete page with a reason or
an omitted count, a page that is not complete with neither a next nor a reason, omitted items without `withheld`,
and a reason that is not one of the three.

Mail thread identity (google 1.11.0, mail 1.5.0): message summaries carry `message_id`, `in_reply_to` and
`references`, the msg-ids the sender's headers name. They are the sender's claim, not an identity: any sender can
name a real conversation's ids or copy another message's id. Both connectors screen them as free text authored by
`from.address`, and a consumer that groups messages by them treats the grouping as that claim, never as proof of who
is in a conversation ([32 Ops](32-mail.md#ops)). Replies (google 1.12.0, mail 1.6.0) take `references`, the answered
message's references, and write `References` as those ids then `in_reply_to` (RFC 5322 3.6.4); each is checked as a
msg-id and there are at most `max_items`.

### Connection settings

kelso hard-codes no policy limit. How much one op returns or sends (a page, a body, the recipients of a message) is
a **setting** of the connection: a manifest config field no fence template uses, a count from 1 up
(`pattern: "^[1-9][0-9]*$"`, `kit.CountPattern`) with a plain default and no upper bound, read in op code with
`kit.CountSetting`. A connection without a value has the default; the gateway refuses anything but a count when the
connection is created or changed; a connector that meets one anyway (a record written past the gateway) refuses the
op with `conflict` naming the setting. A count too large for the machine reads as the largest it holds. A call's
answer stays within the response size whatever the counts say. Settings use the same names across connectors where
they mean the same: `max_items`, `max_body_chars`, `max_recipients`.

- **Changing a setting** is a config change no fence template uses, so it is a widening whichever way the number
  moves ([26](26-owner-confirmed-connections.md#editing-config), `manifest.RecordNarrowing`): the local operator
  makes it (`kelso-broker connection set --config`). The record the broker reports carries it to the gateway's
  stored config, which op code and watch normalisers read. A create carries settings like any config; for a connector
  whose fence takes no config (Google) that needs no confirmation, as the create itself doesn't. The admin's
  new-connection form asks every config field, settings with their defaults in the empty field, and asks for an
  owner confirmation only for config a fence template uses.
- **A minor version may add a setting** that has a default or is optional: a connection without a value keeps
  working as before (`compat_config` reports any other config change).
- **What stays fixed** is a protocol limit, a bound that keeps the broker or the reader safe from what a sender or
  a server controls, or a bound derived from another one, each listed with its reason beside the connector's
  settings: mail's in [32](32-mail.md#fixed-bounds-and-why-they-are-not-settings), Google's and the other
  connectors' below. A vendor limit names its source.

#### Google: settings and fixed bounds

Google 1.27.0 records the three MCP servers' documented confirmation lifetimes and choice coverage. These are display
and expiry facts, never permissions to answer. Unknown choices remain lasting for eligibility. See
[service approvals](08-approvals.md#the-services-own-question) and
[setup](../setup/google.md#questions-from-googles-mcp-servers).

Manifest 1.10.0 turned the Google connector's fixed caps into settings (`connectors/google/settings.go`). The
defaults are the old read caps; the bounds `max_body_chars` took over from writes (a mail body, event texts) and from
the event description read were lower, and rise to its 200000:

| Setting | Default | What it bounds |
|---|---|---|
| `max_items` | 100 | the messages one list, search, draft list or thread page or history record returns, and the message ids a message summary's `references` lists (1.11.0; the root and the nearest, as the mail connector's, [32](32-mail.md#ops)). A list page also stays within the request cap of one op run (below); a page asks for 20 unless it says, a thread page for `max_items`. A history record's messages and references past it are named in `truncated` (1.13.0) |
| `max_body_chars` | 200000 | the longest body `google.message.get` returns (a read asks for 20000 unless it says; `google.draft.get` reads 20000), the longest text `google.drive.file.text.get` returns (on the same terms) and a file's name, an event's description a read returns, and a summary's subject, display names and signal header values (1.13.0: a display name was cut at a fixed 200 before; more is named in `truncated`); the longest text a write sends: a mail body (a fixed 100000 before), an event's title, description and location (fixed 1024, 8192 and 1024 before). Google documents no length for event texts. It saves 8192 characters of a description and 1024 of a title and of a location, and cuts a longer text without saying so (measured in December 2026 with a test account, by the API and by Google's MCP server; counted in UTF-16 units, so most emoji are two). So the typed operations refuse to write a longer one (`invalid_input`), and a read names a text of that length, or one unit less, in `truncated` with `null`: it may be a part. A raw request to Calendar isn't checked for this |
| `max_recipients` | 100 | the recipients of one message, `to`, `cc` and `bcc` together (send, draft create, update and send), and the addresses a read lists per header (more are named in `truncated`) |
| `max_attendees` | 200 | the attendees an event write names (create, update, delete) and an event read lists (more are named in `truncated`) |
| `one_app` (1.26.0) | none | nothing: it states that the connection's one OAuth app is marked for AI agents ([below](#google-its-mcp-servers)) |

What 1.10.0 dropped without a setting: the 10 labels of one `google.message.labels.update` and of a list filter
(Google refuses a label update it won't take, as `invalid_input`; the request size bounds the rest), and the
250-event page (Google's own largest page applies). The request rate stays per rate group: Gmail, Calendar and Drive
publish per-user quotas (the manifest's `rate_groups` say which; Gmail's weighs each method, so its requests have a
`rate_cost`), and the connection's ceiling rate applies on top
as for every connector.

What stays in code, and why:

| Bound | Where | Why it is fixed |
|---|---|---|
| a message or draft list page is at most 49 | `connectors/google/messages.go`, `drafts.go` | each listed item costs one metadata read, and one op run sends at most `kit.MaxRequests` (50) requests, a safety bound against op code that loops; a larger page is served with a cursor |
| history pages of 500, event pages of 2500, calendar pages of 250, 10000 labels | `history.go`, `calendar.go`, `labels.go` | Google's own largest `maxResults` (users.history.list, events.list, calendarList.list) and Gmail's user-label limit |
| local part 64, domain 253, label 63 octets | `connectors/google/compose.go` | RFC 5321 4.5.3.1 and RFC 1035: a longer address is not one |
| subject 500 characters, `Message-ID` 900 octets (a written one, each id a reply names in `in_reply_to` and `references`, and each id a summary reads into `message_id`, `in_reply_to` and `references`), encoded words of 45 bytes | `compose.go` | RFC 5322's 998-octet line and RFC 2047's 75-character encoded word |
| part depth 32, 200 parts of a raw message, 100 attachments listed per message, 100 links of 2048 characters, 512 open HTML elements, 10 recurrence lines of an event | `mime.go`, `rawmime.go`, `download.go`, `compose.go`, `calendar.go` | how much of one item's structure a projection carries: a hostile message or invitation can't flood the agent or the broker, and nothing is lost to the owner, who reads the item itself in Gmail or Calendar. More attachments, links or recurrence lines are counted in `truncated`. A raw message with more parts is refused rather than read in part. A display name one writes is at most 200 characters (`compose.go`); one read back follows `max_body_chars` |
| ids: message, thread and draft ids 256, event ids 1024, calendar ids 320, label ids 100, history ids 20 digits | input schemas, `validID` and friends | the shape of Google's ids; a value outside it is not one, and it goes into a request path |
| a search query of 2000 characters, a recipient or attendee entry of 400, a time of 40, a time zone of 64, a part id of 160 | input schemas | the shape of one input value: a query is one URL parameter, kept well inside the request line HTTP front ends take; an entry is a display name and an address with their quoting; times and zones are RFC 3339 and IANA names; a part id is a dotted path of numbers |
| watch pages of 8 MiB | `watch_mail.go` | a parser guard for direct callers; `pkg/watchwire` caps pages lower |
| a draft sent by `google.draft.send` is at most the request size less 1 KiB | `drafts.go` | derived from the manifest's `max_request_bytes`, with room for the JSON around the message |
| attachments of 25 MiB, uploads of 35 MB | manifest `files` | Gmail's own attachment and media upload limits |

A watch's events are projected as the read op projects them, with the connection's settings: the intake hands the
normaliser the connection's config as op code gets it. A stored value that isn't a count projects a watch's items
with the defaults instead of refusing the batch, which would skip it with a gap and lose its changes. A history
record's messages are never cut in a watch: each is an event.

#### Google: files in Drive

Three operations read Drive (1.22.0). `google.drive.file.search` finds files by words in the content or the name, by type, folder and time of the
last change; `google.drive.file.get` gives one file's details; `google.drive.file.text.get` reads a document's text. By the API the text is
the file's own when that is text in UTF-8, or Google's export: plain text of a document or presentation, and the first sheet of a
spreadsheet as CSV, which `truncated` names with `null` because the export says nothing of other sheets. Google makes no export of more than
10 MB. Any other type is refused (`invalid_input`). A search for words in the content comes in Google's order, any other with the newest change
first. A name and a text are free text of whoever may edit the file.

#### Google: its MCP servers

The three operations that read Drive (1.22.0), and `google.message.list`, `search` and `get`, `google.thread.get` and
`google.label.list` (1.24.0), `google.calendar.list`, `google.calendar.event.list` and `get` (1.25.0), `google.message.labels.update`, `trash` and `untrash`,
`google.draft.list`, `get` and `raw.get` (1.29.0), `google.message.send` and `google.draft.create`, `update` and `send` (1.30.0), and `google.calendar.event.create`, `update`, `respond` and
`delete` (1.31.0) have a second way: the tools of Google's MCP servers for Drive, Gmail and Calendar
([31](31-rules-and-reach.md#operations-through-a-tool)). Agents take it from 1 February 2027 on, and before that wherever the connection has the
sign-in for it ([a provider's rule](#a-providers-rule), 1.28.0): Google's terms let an outside AI agent use these services by its MCP servers only.
Everything else has the API alone, so agents lose it that day: mail with files attached, deleting a draft, attachments of a
mail, the mailbox history, both watches and raw requests.
Google lets only an OAuth app that is marked for AI agents in there, so the servers have an app (slot `mcp_app`) and a sign-in (slot
`mcp`) of their own, one for all. Without that sign-in a call there is refused (`credential_missing`) and says how to add it; the
connection's own sign-in never goes to these servers. **One app is enough if it is marked for AI agents:** Google's API takes its
sign-in too (tried with a test account in December 2026). Whoever sets the connection up states it with `one_app: yes`, and that one
sign-in then serves the API and the servers. kelso can't find it out by itself, so it never assumes it. Input and output are the same both ways. Google's tools give less than its API in
places, and the answer says so.

Every tool route declares the fields its projection reads, including optional fields and list elements. A field removed from the
schema, or a changed type, stops that tool call with `definition_changed` before the tool runs.

Drive:

- **The text is the one Google makes of a file for AI agents** (`text_from: converted`), also of a PDF and other types whose text the
  API doesn't give. It can differ from the file a little, and of a spreadsheet it is a description. A text of 300,000 characters came
  whole; Google says that a very large one may not be, without a sign, so a longer one is named in `truncated` with `null`. A picture
  without text gives `text_from: none`.
- **A page of a search can be short or empty** and still have a next one: only a page without `next` is the last.

Mail:

- **Search finds conversations, not messages.** Google shows the five newest messages of each, whether they match or not. The page
  has `by_conversation: true`, lists the newest message of each conversation first and then others while there is room, and
  names in `conversations` each one that has more, with the number. So the message that matched may not be on the page:
  `google.thread.get` lists them all. `google.message.list` is such a search for the labels; only messages that carry them are
  listed. Drafts and spam can't be found this way: asked for by label they are `invalid_input`, and with `include_spam_trash` the
  page isn't `complete`.
- **`headers_missing: true`** says that a message was read without its headers: `reply_to`, `headers`, `message_id`, `in_reply_to` and
  `references` are then unknown, not empty. The content filter goes by it too
  ([10](10-content-pipeline.md#sensitive-text)).
- **One message is read in its raw form first while the filter holds sensitive text back,** since only that has the headers. Google
  refuses it for a message with an attachment or a very long text; kelso then reads it without the headers, as a second call.
  It knows that refusal by the two values of the tool's `messageFormat` in it, `RAW` and `FULL_CONTENT`. It does the same with a
  raw form that it can't parse. Any other error, a limit or a failure, ends the read. With the filter off there is one call.
- **A conversation is read without its drafts.** When Google counts more messages than it gives, `google.thread.get` says so:
  `total` is Google's count, and no page is `complete` (`service_cap`).
- **An attachment has no `size`**, and a text of about 1 MB no body: `truncated` names it.
- **Labels and the trash** change after the same read that screens the message by the API, and kelso's own approval holds whatever
  Google asks. Google asks before it moves a mail to the trash; its question comes as an approval. Its tools for the trash answer
  nothing, so `labels` is then empty and `truncated` names it with `null`.
- **A draft is read in its raw form first**, which says everything. Google refuses it for a draft with an attachment or other content
  besides its text, and no other field shows that there is one (tried in December 2026). kelso then reads the text alone and says
  `details_missing: true`: `attachments` and `in_reply_to` are unknown, not empty. `google.draft.raw.get`, the draft as it is sent, is
  refused (`conflict`). A limit or a failure ends the read, as with a message.
- **A list of drafts takes one call** and has addresses without names. A draft has no `version` where Google doesn't give it.
- **Sending and writing drafts need kelso's own approval as by the API**, whatever Google asks or doesn't: it can send a mail without a
  question (tried in December 2026). Google's tools take addresses without names and no headers of a reply, so the
  preview shows a mail without them, and `thread_id` alone makes a reply. Google files a sent reply in its conversation but writes no
  `In-Reply-To` into it, so another mail program may show it as a new conversation; a reply draft has it. A sent mail's `labels` are
  unknown (`truncated`).
- **Google changes the web addresses in a text.** Each one goes out as an address of google.com that leads to it, also one written
  without `https://`. kelso can't turn that off; the preview says so. When an agent reads a draft, `body` has its own addresses again
  (Google would change them once more at each write). A program that reads it by the API sees Google's, which it would send.
- **A reply draft answers the newest message of its conversation,** which kelso reads and screens first, because Google copies that
  message's text into the draft. The preview says that it doesn't show the copied text. Before a draft is sent, the approver sees it.
- **A draft is changed only if Google's tool can make it what the approver saw.** The tool keeps what it is given empty, drops attachments and
  formatting, and leaves the draft in its conversation, with the quoted message below it (`quoted`). So `google.draft.update` is refused (`conflict`) when it would empty the text or
  a list of recipients that isn't empty, move the draft to another conversation, or replace more than plain text. The HTML form that Google's tool adds to every plain text is no formatting (`formatted` is
  absent): kelso knows it by its exact shape, and any other HTML counts as a person's.
- **`google.draft.send` sends the draft's text as a new mail, and the draft stays** (`draft_kept: true`). Google's tool could send the
  draft itself, but as it is at that moment, so a change after the approval would go out unseen. The draft is read again before, and
  the send is refused as by the API if its version or its recipients changed, and also if it has more than its text or a longer one than
  the approver saw. Formatting is lost. No tool of Google's deletes a draft, so a person does that in Gmail.
- **The server's own tools** are closed while the filter holds sensitive text back (`tools: filtered`).

Calendars:

- **There is no `etag`**, no `access` of a listed calendar and no deleted event.
- **An absent field is unknown.** In particular, omitted `self` or `optional` does not mean another account or required attendance.
- **A list has the occurrences of a series, never the series** (`occurrences: true`), and at most
  250 events a page.
- **A list always covers a stated time.** Google's tool covers seven days when it is told no end, and doesn't say so; so kelso
  always names both ends and states them in `range`. Without a `time_max` the list ends a year from now, or from a later `time_min`, and isn't `complete`
  (`service_cap`), since an endless series has no last occurrence. A start too late for a representable default end is refused before a call; name `time_max` for a bounded range.
- **Changes of events make the same checks as by the API, on the event read just before,** and every call says who gets mail, since the
  tools mail people unasked. They take no version of the event, so a change that somebody else makes in the same moment isn't
  noticed; the previews say so. Somebody who is added in that moment gets the mail of the change too.
- **An event with more people than `max_attendees` isn't changed, answered or deleted.**

**Limits:** each server allows 5,000 calls a day, and a search of mail takes ten of them ([a daily limit](#a-daily-limit)). Google
doesn't state its limit for each minute; kelso sends at most 30 a minute to each (rate groups `drive_tools`, `gmail_tools`
and `calendar_tools`).

#### GitHub, GitLab, Jira, Linear, Mattermost, Notion and Slack: settings and fixed bounds

Each of these connectors has one setting, `max_items`, the most items one op names or lists where kelso had a cap
of its own (`connectors/<connector>/settings.go`). Its default is the old cap, so no input that passed before is
refused until the owner sets it (an input past it gets the setting's own `invalid_input` reason instead of the
schema's). A write checks it in its preview and again in its run, so an input past it is refused (`invalid_input`
naming the field and the setting) before anyone approves the call and before any request; `kit.CheckCount` does
this for every connector and `conformance.ItemsSetting` tests it.

| Connector (manifest) | Default | What `max_items` bounds |
|---|---|---|
| GitHub (1.8.0) | 20 | the labels of `github.issue.list`'s filter, of `github.issue.create` and of one `github.issue.label.add` |
| GitLab (1.7.0) | 20 | the labels of `gitlab.issue.list`'s and `gitlab.mr.list`'s filter, the labels one labels update adds and those it removes, the assignees one assignees update sets, the labels and the assignees `gitlab.issue.create` sets (1.12.0), the statuses of `gitlab.pipeline.job.list`'s filter (1.7.0) |
| Jira (1.10.0) | 20 | the labels one `atlassian.jira.issue.labels.update` adds and those it removes, and those `atlassian.jira.issue.create` sets (atlassian 1.4.0) |
| Linear (1.8.0) | 20 | the labels one `linear.issue.labels.update` adds and those it removes, and those `linear.issue.create` sets (1.14.0) |
| Mattermost (1.11.0) | 100 | the ids one `mattermost.user.list` names (read in one request) |
| Notion (1.8.0) | 50 | the blocks one `notion.block.append` sends, up to Notion's own 100 (below) |
| Slack (1.21.0) | 50 | the users `slack.reaction.list` lists per reaction; `count` still says how many reacted, and a reaction listing fewer users names them in `truncated` (1.24.0) |

GitHub's search (`github.search.issues`) dropped its own bounds of 50 items a page and 10 pages a query, without a
setting: it reads up to GitHub's own (below). Each page is one call of one request, drawn from the manifest's
`search` rate group (GitHub's 30 searches a minute) at the broker, and GitHub's rate limits answer `rate_limited`
with its wait; reading all 1,000 results takes 10 calls at 100 a page (up to 1,000 at one a page).

What stays in code, and why:

| Bound | Where | Why it is fixed |
|---|---|---|
| GitHub: 10 assignees one write names | `connectors/github/issue.go`, `write.go` input schemas | GitHub's limit: "Adds up to 10 assignees to an issue" ([Add assignees to an issue](https://docs.github.com/en/rest/issues/assignees#add-assignees-to-an-issue)) |
| GitHub: search pages of 100, 1,000 results a query; list pages of 100 | `connectors/github/search.go`, `github.go` | GitHub's own: "up to 1,000 results for each search", `per_page` "max 100" ([Search](https://docs.github.com/en/rest/search/search#about-search), [pagination](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api)) |
| GitHub: GraphQL pages of 100 | `connectors/github/links.go` (`maxGraphQLPage`) | GitHub's own: "Values of `first` and `last` must be within 1-100" ([Rate limits and node limits](https://docs.github.com/en/graphql/overview/rate-limits-and-node-limits-for-the-graphql-api)) |
| GitHub: 100 sub-issues a listing (one page) | `connectors/github/issue.go` (`maxSubIssues`) | GitHub's own: "You can add up to 100 sub-issues per parent issue" ([Adding sub-issues](https://docs.github.com/en/issues/tracking-your-work-with-issues/using-issues/adding-sub-issues)), and the sub-issue list's `per_page` "max 100" ([Sub-issues](https://docs.github.com/en/rest/issues/sub-issues#list-sub-issues)), so one page holds every sub-issue |
| GitHub: a file download walks at most 6 directories (8 reads) | `connectors/github/download.go` | derived from the gateway's declared reads per run (`opruntime.MaxReadsPerRun`, 8), a safety bound on op code that loops: one read for the branch's commit, one tree read per level |
| GitHub: 64 token scopes of 64 bytes `github.user.get` echoes | `connectors/github/user.go` (`maxScopes`, `maxScopeLen`) | a parser guard on a response header (`X-OAuth-Scopes`), kelso's own: GitHub's scopes are short names, a few dozen in all ([Scopes for OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps)); a cut names `token_scopes` in `truncated` |
| GitLab: 200 assignees | GitLab | GitLab's own `MAX_NUMBER_OF_ASSIGNEES_OR_REVIEWERS` ([issuable.rb](https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/models/concerns/issuable.rb)); GitLab refuses past it, so a larger `max_items` changes nothing there |
| GitLab: a file lookup reads at most 5 tree pages of 100 | `connectors/gitlab/download.go` | derived from the gateway's 8 declared reads per run, with the file step |
| Field updates: Linear names states, users and labels from one page of 100 each | `connectors/linear/update.go` (`nameIDs`) | Linear's largest page; an id on none is refused when the list is whole and shown marked `(name not read)` when it isn't |
| GitLab: list pages of 100 | `connectors/gitlab/gitlab.go` | GitLab's largest `per_page`, "max: 100" ([REST API](https://docs.gitlab.com/api/rest/)); the pipeline and job lists (1.7.0) page the same way, and the closing issue list (1.8.0) |
| GitLab: child item pages of 100 | `connectors/gitlab/hierarchy.go` (`maxChildPage`) | GitLab's GraphQL "Maximum page size: 100 records (nodes) per page" ([GraphQL limits](https://docs.gitlab.com/api/graphql/#limits)); GitLab answers no more whatever `first` asks |
| Jira: 50 mentions a description yields, ids of 128 | `connectors/atlassian/jira/model.go` | how much of one item's text a projection carries, as mail's and Google's links: the description's author controls it, and the owner reads the issue in Jira. More mentions are counted in `truncated` |
| Jira: a JQL filter of 2000 bytes, 32 deep | `connectors/atlassian/jira/jql.go` | the shape of one input value and a parser guard, as Google's search query |
| Linear: sub-issue and attachment pages of 250 | `connectors/linear/read.go` (`maxChildPage`), `links.go` | Linear's largest page: a connection's `first` is "Between 1 and 250" (the GraphQL schema, [schema.graphql](https://github.com/linear/linear/blob/master/packages/sdk/src/schema.graphql)); a child is read without description and labels, so a page of 250 stays inside Linear's 10 000 complexity points a query ([Rate limiting](https://linear.app/developers/rate-limiting)) |
| Linear: 200 uploads listed per issue, looked for in the first 50 attachments and 100 comments | `connectors/linear/download.go` | uploads are links in the issue's text, which its author controls: a projection bound, as mail's 100 links; one query reads the issue's texts, kept inside Linear's complexity points. More uploads are counted in `truncated`; attachments or comments past the first page name `uploads` with `null` |
| Linear: 50 labels an issue read lists | `connectors/linear/documents.go` (`issueFields`) | one query reads a page of issues with their labels, kept inside Linear's complexity points a query; Linear's `hasNextPage` names `labels` in `truncated` (`null`: it says there are more, not how many) |
| Mattermost: 1,000 posts a channel's since listing answers | Mattermost | the server's own limit of `GET /channels/{id}/posts?since` (`LIMIT 1000` in [post_store.go](https://github.com/mattermost/mattermost/blob/master/server/channels/store/sqlstore/post_store.go), `GetPostsSince`); a channel that reaches it is named in `partial` |
| Mattermost: list pages of 200 | `connectors/mattermost/read.go` | the server's largest `per_page` (`PerPageMaximum` in [params.go](https://github.com/mattermost/mattermost/blob/master/server/channels/web/params.go)) |
| Mattermost: messages of 16383 runes, uploads of 100 MiB | `connectors/mattermost/write.go`, `upload.go` | the server's post message limit (`PostMessageMaxRunesV2` in [post.go](https://github.com/mattermost/mattermost/blob/master/server/public/model/post.go)) and its default `MaxFileSize` (`FileSettings` in [config.go](https://github.com/mattermost/mattermost/blob/master/server/public/model/config.go); a server may set another, and refuses past it) |
| Notion: 100 blocks an append, 2000 characters a text | `connectors/notion/write.go` input schema | Notion's limits: at most 100 block children a request, 2000 characters of rich text content ([Request limits](https://developers.notion.com/reference/request-limits)) |
| Notion: an append's body at most 200000 bytes | `connectors/notion/write.go` | derived from the manifest's `max_request_bytes` (262144), with room for the rest of the request; 100 blocks of the longest text pass it and are refused before the approval, so split them |
| Notion: a discussion is looked for in at most 7 requests of comments a call | `connectors/notion/read.go` | derived from the gateway's 8 declared reads per run, with the page check; a page with more comments gives `next` to read on, and a reply's check that doesn't reach the discussion is refused as `conflict` |
| Notion: a nested block is found at most 48 levels below its page | `connectors/notion/read.go` (`maxDepth`) | derived from one run's request cap (`kit.MaxRequests`, 50): one request a level, with the page check and the children list (16 before; Notion documents no nesting limit) |
| Notion: a files property's index below 100 | `connectors/notion/download.go` | the shape of one input value, kelso's own: Notion's 100 elements an array ([Request limits](https://developers.notion.com/reference/request-limits)) cap what one request sets, "not how much a property can hold", so a file past index 99 isn't downloadable by index |
| Notion: pages of 100, uploads of 20 MB | `connectors/notion/read.go`, `upload.go` | Notion's largest `page_size` and its single-part upload limit ([Request limits](https://developers.notion.com/reference/request-limits), [file uploads](https://developers.notion.com/docs/uploading-small-files)) |
| Slack: uploads of 1 GB | `connectors/slack/upload.go` | Slack's own file limit, "files up to 1GB in size" ([Add files to Slack](https://slack.com/help/articles/201330736)); the gateway's stage cap and the broker ceiling are lower |
| Telegram: 100 updates a read (a peek that leaves matching updates out names `items` in `truncated`, with `null` when it read all 100), texts of 4096 and captions of 1024 UTF-16 units, files of 20 MB down and 50 MB up, photos of 10 MB | `connectors/telegram` | the Bot API's limits ([Bot API](https://core.telegram.org/bots/api#getupdates), [sendMessage](https://core.telegram.org/bots/api#sendmessage), [sending files](https://core.telegram.org/bots/api#sending-files)) |
| approval preview texts (titles of 160, names of 64 or 80, refs of 100), 5 field errors per message, an event title of 80 | `pull.go`, `approve.go`, `write.go`, `model.go`, `errors.go`, `watch.go` | how much of text someone else chose reaches an approver or a board in one line: a reader-safety bound, the item itself holds the whole |
| GitHub watch pages of 1000 items | `connectors/github/watch.go` | a parser guard: GitHub returns at most 100 |

Page sizes kelso picks below a vendor's largest page (Slack's lists of 200 messages or conversations, where Slack
recommends "100 - 200 results at a time" ([pagination](https://docs.slack.dev/apis/web-api/pagination)); 32
conversations of `slack.dm.message.list` and of `mattermost.account.post.list`, each one request) are not settings
yet: a caller asks for fewer with `limit`, and a page past them is served with a cursor. Jira's search pages of 100
(`atlassian.jira.issue.search` and `atlassian.jira.issue.children.list`) are of the same kind: Jira may answer
fewer, and its own largest page depends on the fields asked for.

### Sub-issues: parent and child issues

A board shows parent and child cards with the children's progress, so every tracker connector whose service has an
issue hierarchy reads it (Linear 1.9.0, GitHub 1.9.0, Jira 1.11.0, GitLab 1.7.0). The reads are ordinary read ops:
their field maps screen the children's titles as any issue list's, and their scope points at the item's own team,
repository or project. They take no list input, so `max_items` doesn't apply; their pages are the vendors' (fixed
bounds above).

| Connector | Parent on issue reads | Children | Progress |
|---|---|---|---|
| Linear | `parent` (id, identifier, team) on `linear.issue.get`, `linear.issue.list`, the writes' answers and `linear.issue.changed` events | `linear.issue.children.list`: the direct sub-issues (Linear's `children`), pages of up to 250, without description and labels; a sub-issue of another team is withheld (`omitted`) | `progress` on the children page, counted by the connector when the page holds every sub-issue (first page, no `next`, nothing withheld): `total`, `completed` (a state of type completed or canceled), `percent_completed` |
| GitHub | `parent` (repo, number, from `parent_issue_url`) on `github.issue.get` and `github.issue.list` items | `github.issue.sub_issue.list` (GET `…/issues/{number}/sub_issues`); `github.issue.parent.get` (GET `…/issues/{number}/parent`, `not_found` for an issue without one). A sub-issue or parent may be in another repository of the same owner, which the policy did not decide on (the targets name the asked repository): such a sub-issue is withheld (`omitted`), such a parent is `not_found` with fixed text, and the child's `parent` names it for `github.issue.get` there | `sub_issues` on issue reads: GitHub's own `sub_issues_summary` (`total`, `completed`, `percent_completed`) |
| Jira | `parent` (id, key) on `atlassian.jira.issue.get` and `atlassian.jira.issue.search` items (the `atlassian.jira.issue.changed` poll asks for it too), beside the `subtasks` they already carried | `atlassian.jira.issue.children.list`: the named project's issues with `parent = <id>` (a JQL the op builds from the two ids; the search's routes and pages). Children in other projects are not listed (an issue Jira answers outside the project or the parent anyway is withheld, `omitted`); the parent may be another project's (a Cloud epic), and an id with no children in the project lists nothing. On Cloud this covers an epic's children too; Data Center's Epic Link is not a parent here | `progress` on the children page when it holds them all (first page, no `next`, nothing withheld): `completed` counts status category done |
| GitLab | `gitlab.issue.parent.get` (GraphQL, the work item hierarchy widget's `parent`): the parent by ids only (id, iid, work item type, and its project or group), never its text, since it may be another project's issue or a group's epic; `not_found` without one or one the account can't read. GitLab's REST issue reads carry no parent (issue links are relations, not a hierarchy) | `gitlab.issue.children.list` (GraphQL, the widget's `children`): the direct child work items (id, iid, project, title, state, type), pages of up to 100; a child of another project is withheld (`omitted`), and more children behind a cursor kelso can't carry is `service_cap` | `progress` on the children page when it holds them all (first page, no `next`, nothing withheld): `completed` counts closed items |

The parent is named by ids only, never by its text: it may be another team's, repository's or project's, which the
caller reads with that item's own read op and its own rules. GitLab's hierarchy is only in GraphQL (the work item
widget `WorkItemWidgetHierarchy`); its two reads reach GitLab's GraphQL URL through a route base beside the fence's
exact entry, with their queries pinned ([GitLab: pipelines, jobs and the work item
hierarchy](#gitlab-pipelines-jobs-and-the-work-item-hierarchy-170)).

Writes (adding or removing a sub-issue, moving an issue under another parent) are later work. Each needs more than a
pinned route: GitHub's add and remove take the child's numeric id and the child may be in another repository (a
declared read of the child and a target for its repository); Linear's `issueUpdate(parentId)` names a parent that may
be another team's (a declared read of the parent and its team as a target); Jira sets `parent` through an issue edit
that would need its own field-pinned write; GitLab's hierarchy widget update names a parent that may be another
project's or a group's.

### GitHub: collaborator permissions (1.10.0)

`github.repo.collaborator.permission` (`GET /repos/{owner}/{name}/collaborators/{username}/permission`) reads one
person's role on a repository: `admin`, `maintain`, `write`, `triage`, `read` or `none`, and `push` when the role may
push. The connector names it as its trust lookup (`kit.Connector.Trust`). The content filter runs it when a policy
trusts collaborators and an author's association alone can't settle it: as the caller's own read on a call, as the
gateway's read for the watch source at intake ([10 Source trust](10-content-pipeline.md#source-trust)). It isn't a
declared read of the ops that name authors, since read ops declare none. A broker ceiling whose op list leaves it
out leaves those authors untrusted, and the screening note says so; a connection whose ceiling lists ops needs it
added on the broker host.

### GitLab: pipelines, jobs and the work item hierarchy (1.7.0)

A board shows a merge request's CI state and an issue's parent and child cards, so GitLab 1.7.0 reads both: the
pipeline and job lists below, and the hierarchy reads of [Sub-issues](#sub-issues-parent-and-child-issues), named as
the other trackers' (`gitlab.issue.children.list` as Linear's and Jira's, `gitlab.issue.parent.get` as GitHub's). All
four are ordinary read ops: their field maps screen names, stages, refs, titles and type names as free text (none has
an author in the output), and their scope points at the project each item names (the parent read's, the named
issue's).

| Op | Request | Output |
|---|---|---|
| `gitlab.mr.pipeline.list` | GET `/projects/{project}/merge_requests/{iid}/pipelines` ([List merge request pipelines](https://docs.gitlab.com/api/merge_requests/#list-merge-request-pipelines)), `page` and `per_page` | id, iid, project (a fork's merge request may run pipelines in the fork), status, sha, ref, source, times, url |
| `gitlab.pipeline.job.list` | GET `/projects/{project}/pipelines/{pipeline}/jobs` ([List pipeline jobs](https://docs.gitlab.com/api/jobs/#list-pipeline-jobs)), `scope[]` (a status filter, at most `max_items`), `include_retried`, `page` and `per_page` | id, pipeline and project, name, stage, status, `allow_failure`, `duration` (seconds), failure reason, times, url; GitLab's user and commit author are not passed on |
| `gitlab.issue.children.list` | POST `/api/graphql`, query `KelsoWorkItemChildren`: `projects(ids:)` then `workItems(iid:)`, the hierarchy widget's `children` ([WorkItemWidgetHierarchy](https://docs.gitlab.com/api/graphql/reference/#workitemwidgethierarchy)) | as [Sub-issues](#sub-issues-parent-and-child-issues) says |
| `gitlab.issue.parent.get` | POST `/api/graphql`, query `KelsoWorkItemParent`: the hierarchy widget's `parent` | as Sub-issues says; the output is the named issue's, scoped to its project, and its identity is the parent's work item id |

A merge request's head pipeline stays on `gitlab.mr.get` (`head_pipeline`). The hierarchy names the issue by its
project's numeric id and iid, as every other op: GraphQL's `project(fullPath:)` takes a path, which changes on rename,
so the queries find the project by its global id (`gid://gitlab/Project/<id>`) and check the answer's.

**Reaching GraphQL from typed ops.** GitLab serves GraphQL beside its REST root, and the fence names it as an exact
entry (`https://{config.host}/api/graphql`, 1.4.0), which no route base could name: a base had to be a prefix entry.
A route base may now also stand beside an exact entry: a URL without the trailing `/` with an exact entry one
segment under it (`base: "https://{config.host}/api"`, `path: /graphql`). Lint (`route_base`) requires base and path
to spell the exact entry and the route to be a POST that pins its documents, the broker's router refuses a manifest
whose route doesn't (`manifest.NewRouter`: a broker doesn't lint what it loads), the broker matches such a route
only at that URL (`Bound.MatchOp`), and step 10 still checks the record's fence, so nothing else under `/api/`
becomes reachable and the fence gains no entry. Each route is `read_post` and pins its one document, as Linear's:
the broker refuses any other document there before sending anything, so the read grant can't carry a mutation. A
connection made before 1.4.0 lacks the GraphQL entry: the hierarchy reads are refused on it (outside the fence)
until an owner refreshes it ([Connector updates](#connector-updates)). Rollout: brokers first (an older broker can't
match a base beside an exact entry), then gateways.

Later work: a job's log. GitLab's trace endpoint ([Get a log file](https://docs.gitlab.com/api/jobs/#get-a-log-file))
answers the whole log, with no range or tail, up to the instance's job log limit (100 MB by default); a tail would
read all of it through the broker's response cap, so it belongs with the files tier ([25](25-files.md)) and its size
settings rather than a typed read. Hierarchy writes (adding a child, moving an issue under a parent) are later work
for the reason the other trackers' are: the other item may be in another project or group.

### Confluence Cloud

The `confluence` surface of the `atlassian` connector works on REST v2, and on v1 where v2 has no equivalent (CQL
search, attachment upload and download). It refuses a Data Center connection (`invalid_input`) before any request.

- **Targets are numeric ids**, `space` (the id, not the key) and `page`. Every op on a page checks that the page is in
  the named space before it returns or writes anything (`not_found` otherwise), so a rule on `targets.space` holds for
  page ids. A search without a space has no space target; each hit names its space for the content scope.
- **Search builds CQL from fields** (`text`, `title`, `label`, `space`, `involvement`, `since`), quoted and escaped, and
  takes none from the caller. Confluence reads a CQL date in the account's own time zone, so `since` first reads that
  zone, and is refused when the profile hides it.
- **Page bodies are Confluence's storage format** both ways; kelso doesn't convert Markdown. Comments are footer
  comments, and new pages are published.
- **An update names the version it read.** If the page moved on, it is refused with `conflict` before any write, so an
  agent never overwrites a change it didn't see. Archived, draft and trashed pages aren't written to.

### Long reads

`github.repo.activity.list` (GitHub 1.21.0; `owner`, `name`, one of `since` and `resume`, `limit`, `cursor`) gives
everything written or changed in a repository since a time. [39](39-long-reads.md) has its output, its order, what it
covers and what it can't show. It reads the repository's issues, issue comments and review comments by their last change,
and the reviews of each pull request it gives. Its items are of several types, so its identity names where each item's own
type stands (`type_at`).

### Pasted links

`github.link.resolve` (GitHub 1.22.0) and `slack.link.resolve` (Slack 1.34.0) take a `link` and give the place it names and
what it points to there ([39](39-long-reads.md#finding-a-place-and-the-command-line)). Only the place is read. The item
comes from the link's text alone: that it exists, and that the account may read it, is for the operation that reads it.

| Operation | The place | What the link points to |
|---|---|---|
| `github.link.resolve` | `id`, `full_name`, `owner`, `name`, `visibility` | `kind`: `repo`, `issue`, `pull`, `comment`, `review`, `review_comment` or `other`; `number`, `item_id`. GitHub opens the address of an issue for a pull request too, so `issue` and `pull` are what the link says |
| `slack.link.resolve` | `channel`, `name`, `creator`, `channel_kind`, `user`, `is_member` | `kind`: `channel`, `message`, `reply` or `other`; `ts`, `thread_ts` |

`other` is something else in the place, such as a file in a repository. What often comes with a pasted link is left off:
white space around it, `<…>` and a name after `|` in those, a full stop or a bracket of the sentence it stood in, and a
marked text (`:~:`). A full stop right after a repository's name stays, because a name can end in one. `&amp;` in the
query is read as `&`. A link without a repository (`/orgs/…`, `/settings/…`) is refused before anything is sent, and so
is one whose path a browser changes before it opens it (`..`, an empty part). The summary names the place, never the
link, whose query can hold a token. A link from before a repository was renamed or moved is `not_found`, although a
browser still opens it: GitHub's redirect isn't followed, and the rules were asked about the old name.

A Slack link of an organisation (`acme.enterprise.slack.com`, or `E…` in the browser's address) works only where the
connection itself is known by that. Otherwise kelso can't tell whether it is of the connection's workspace, and the
refusal says so and how to read the conversation by its id. It says the same where Slack gives no address of the
connection's own. Links to files, canvases and profiles aren't taken. The parts of a link must fit together: a link that
names two conversations, or a thread that begins after its reply, is refused, and so is one whose message isn't one.

### Links between items

A client that shows items from several services needs to tell when two of them are about the same work: a merge
request and the issue it closes, a Jira issue and the pull request linked to it, a Slack message and the merge
request it points at. GitLab's `source_branch` was the only such field; these releases add the link fields each
service keeps. Each is source text, screened like the item's other text: the field maps list it as free text, with
the item's author only where that author wrote it (text an integration or the linked page supplies has none, so is
never trusted), and its scope is the item's own project, repository, team or channel.

| Connector (manifest) | Where a client reads it | Fields | Request |
|---|---|---|---|
| GitLab (1.8.0) | `gitlab.mr.closing_issue.list` (`project`, `iid`, `limit`, `cursor`) | `items[]`: `id`, `iid`, `project_id`; for an issue of the merge request's project also `title` (free text by `author`), `state`, `author`, `url`; an issue of an external tracker (Jira, YouTrack, …) is withheld (`complete: false`, `incomplete: ["withheld"]`, `omitted`) | GET `/projects/{project}/merge_requests/{iid}/closes_issues` ([List issues that close on merge](https://docs.gitlab.com/api/merge_requests/#list-issues-that-close-on-merge)): the closing references of the description and the issues linked to close; pages of up to 100 |
| GitHub (1.11.0) | `github.pull.closing_issue.list` (`owner`, `name`, `number`, `limit`, `cursor`) | `items[]`: `id`, `repo`, `number`; for an issue of the pull request's repository also `title` (free text by `author`), `state`, `author`, `author_association`, `url` | POST `/graphql`, the pinned query `KelsoPullClosingIssues`: the pull request's `closingIssuesReferences` (closing keywords in its body and issues linked by hand; REST has no such field); pages of up to 100. An answer whose errors all lie under `closingIssuesReferences.nodes` (a reference the token may not see, null in the data) is read with those nodes withheld; any other error fails the read, `INSUFFICIENT_SCOPES` as `source_forbidden` |
| Jira (1.12.0) | `atlassian.jira.issue.remote_link.list` (`project`, `issue`) | `items[]`: `id`, `url`, `title`, `summary`, `relationship`, `global_id`, `application_type`, `application_name`, `resolved`; all free text without an author (Jira doesn't say who added a link), so never trusted | GET `/issue/{issue}` (the project check), then GET `/issue/{issue}/remotelink` ([Get remote issue links](https://developer.atlassian.com/cloud/jira/platform/rest/v2/api-group-issue-remote-links/)); Jira answers every link at once |
| Linear (1.10.0) | `linear.issue.attachment.list` (`issue`, `limit`, `cursor`) | `items[]`: `id`, `url`, `title`, `subtitle`, `source_type` (free text without an author: an integration writes them from the linked item, whoever created the attachment, so never trusted), `creator`, `created_at`, `updated_at` | POST `/graphql`, the pinned query `IssueAttachments`: the issue's `attachments`; pages of up to 250 |
| Slack (1.22.0) | `links` on every message: `slack.message.list`, `slack.search.messages`, `slack.reaction.list`, `slack.dm.message.list`, `slack.thread.get` and the watch kinds' items | `links[]`: the distinct URLs of the message's rich text `link` elements, at any depth, and of its attachments' `from_url` and `original_url` (the URLs the poster shared), blocks first (free text by the message's `user`); `attachment_links[]`: the attachments' `title_link` not already in `links`, the unfurled page's or the posting app's own link, free text without an author | none: the message answers already carry `blocks` and `attachments`; nothing else of them is projected. Slack bounds the list: "up to 50 blocks in each message" ([Block Kit](https://docs.slack.dev/block-kit/)) and at most 100 attachments (chat.postMessage's `too_many_attachments`) |
| Google and mail (thread identity, google 1.11.0) | `message_id`, `in_reply_to`, `references` on message summaries: `google.message.list`, `search`, `get`, `google.thread.get` (a `google.mail.message.received` event names its message, which `google.message.get` reads) | the msg-ids of the Message-ID, In-Reply-To and References headers, the sender's claim ([Initial connectors](#initial-connectors)) | the message reads' own headers |

The trackers' closing issues follow the parent reads ([Sub-issues](#sub-issues-parent-and-child-issues)): the policy
decided on the asked project or repository only, so an issue of another one is named by its ids alone (GitLab's `id`,
`iid` and `project_id`; GitHub's `repo` and `number`), never by its title or URL, and the caller reads it with that
project's or repository's own op. A GitHub reference that names no repository or number is withheld (`omitted`), as is
a GitLab entry of an external issue tracker, which names only that tracker's key (`{"id": "PROJECT-123", "title": …}`).
Jira's remote links and Linear's attachments belong to the issue, so they carry the linked item's text: that text is
the adding integration's or person's, never the linked service's, and says nothing verified about the other item.
A consumer that matches items by these fields treats a match as the author's claim, as with mail thread identity.

Example answers (abridged):

```json
{"project": 42, "iid": 1, "complete": true, "items": [
  {"id": 5001, "iid": 1, "project_id": 42, "title": "Crash on start when config is empty", "state": "opened",
   "author": "kelso-gl", "url": "https://gitlab.com/kelso-test/widgets/-/issues/1"},
  {"id": 5101, "iid": 1, "project_id": 45}]}
```

```json
{"project_id": "10000", "issue_id": "10101", "items": [
  {"id": 20001, "url": "https://gitlab.com/kelso-test/widgets/-/merge_requests/1", "title": "!1 Add retry to the uploader",
   "relationship": "mentioned in", "application_type": "com.gitlab.integration", "application_name": "GitLab", "resolved": false}]}
```

```json
{"ts": "1768469400.000100", "user": "U0KELSOUSR", "text": "Deploy is at 15:00 today.",
 "links": ["https://gitlab.com/kelso-test/widgets/-/merge_requests/1", "https://github.com/kelso-test/widgets/pull/7/files"],
 "attachment_links": ["https://github.com/kelso-test/widgets/pull/7"]}
```

**GitHub GraphQL from a typed op.** `github.pull.closing_issue.list` is the first GitHub read over GraphQL: a
`read_post` route on `POST /graphql` that pins its one document, as Linear's are, so the broker sends that query and
nothing else there. A new `read_post` route that pins documents is not a compatibility finding
(`manifest.CompatFindings`): a raw request that matches a pinned route is refused at the gateway and the broker
(`Class.Pinned`), and the GraphQL path is classified by its document, never as raw HTTP (`ErrGraphQLPath`), so the
route turns no raw POST into a read.

### Field updates

A client that keeps a board of tasks from several services edits a task's fields there and needs the change back on
the source. One op per tracker sets an item's fields, with one shape everywhere (`connectors/kit/fields.go`):

```json
{"project": 42, "iid": 1, "fields": {"title": "Retry on 503", "due_date": "2026-12-24", "assignee_ids": null},
 "if_updated_at": "2026-12-16T09:30:00Z"}
```

- **`fields`** names each field by the service's own name: a GitHub or GitLab API parameter, a Linear
  `IssueUpdateInput` field, a Jira field id, a Notion property's name or id. A member left out is left alone; `null`
  clears the field (Notion's multi-select, people and relation become empty lists, GitLab's milestone is sent as 0,
  its labels as "", a Jira array field as `[]`, Linear's description as "", since Linear ignores a null one); a
  field that can't be empty (a title, Notion's too, a Jira field the issue requires, a checkbox) refuses `null`.
  Each value is decoded into the type the service takes, and anything else is refused `invalid_input` naming
  `input.fields.<name>`, before anything is sent. Jira's values are checked against each field's schema type from
  the edit screen (text, a `YYYY-MM-DD` date, a date-time, a number, an object for a user, option, priority,
  version, …, an array of those), so `"labels": "x"` or `"duedate": "31-12-2026"` is refused before the hold, not
  by Jira after the approval.
- **Approval statement: what is sent.** The preview reads the item through its declared reads: its text is a head
  line naming the item and the update time it read, and its before and after list one line per field, the value now
  and the new value, which every surface shows side by side (`kit.FieldsPreview`). An id is shown as sent, with the
  name a declared read gives it: a GitHub milestone's title (`github.milestone.get`), GitLab assignees' usernames
  and the milestone's title (`gitlab.project.member.list`, `gitlab.milestone.get`), a Linear state's, user's and
  label's name (one page of `linear.state.list`, `linear.user.list`, `linear.label.list`), Notion people and related
  pages (`notion.user.get`, `notion.page.get`), Jira users (`atlassian.jira.user.lookup`) and allowed values
  (priorities, options, versions: the field list). An id the read shows doesn't exist (a state of another team, a
  user who isn't a project member, a value outside a Jira field's allowed values) is refused. An id the service
  answers not found for (a GitHub or GitLab milestone, a Jira user, a Notion person or page) is refused
  `invalid_input` naming the field and the id (`kit.UnknownRef`): the gateway passes the op's refusal on when the
  read's failure is that 404 answer, instead of failing the preview with `upstream_error`. A new GitHub assignee is
  checked with `github.assignee.get` (204, or 404 for a login that names no user or has no access), and a page in a
  Notion relation must be a page of the database the relation links to (`notion.database.get` gives it), both while
  the preview's declared reads last. Notion and Jira read people, users and pages one by one while the preview's
  declared reads last (`kit.ReadsLeft`); an id whose name wasn't read is shown marked `(name not read)` on its own
  line, with a note. A Jira user is named by the identifier the deployment takes (`accountId` on Cloud, `name` or
  `key` on Data Center; any other is refused) and looked up by that same identifier (`atlassian.jira.user.lookup`
  with `by`), and names already known from the issue are matched by identifier kind, so a key that reads like a user
  name isn't taken for that user.
- **Jira values name one thing.** Jira's edit API acts on an object's identifier (`accountId`, `id`, …) and ignores a
  `displayName` next to it, so an object that showed one name while naming another account would be an approval
  spoof. A Jira object value names its value by exactly one of `id`, `accountId`, `key`, `name` or `value` and
  nothing else (an object with two identifiers, or an identifier and other members, is refused; objects without an
  identifier, such as `timetracking`, pass). Numbers are decoded and shown as written (`json.Number`), never through
  a float64.
- **Fields that change who can read the item or whom it is attributed to are not field updates.** The ops' risk is
  fixed in the manifest (the kit has no per-call risk to raise for some fields), so such fields are refused instead:
  GitLab's `confidential`, Jira's `security` (and any field of type `securitylevel` or `issuerestriction`),
  `issuerestriction`, `reporter` and `creator`, and Jira Service Management's request participants and organizations
  (custom types `com.atlassian.servicedesk:sd-request-participants` and `sd-customer-organizations`, which open the
  request to their members in the customer portal). GitHub's issue edit has no visibility field, Linear's update can't
  move an issue to another team (the pinned mutation), and Notion's attribution properties are computed and refused.
- **Pinned preview.** `if_updated_at`, the item's last-update time as the caller read it (the item reads' default
  view carries it: GitHub's and GitLab's `updated_at`, Linear's `updated_at`, Jira's `updated`, Notion's
  `last_edited_time`), is required: the approval statement carries it in its summary, and Run refuses the write with
  `conflict` when the declared read just before the write shows another time, so what was approved is what the write
  applies to. None of the five services takes a precondition on the write (no ETag or `If-Unmodified-Since` on these
  routes; GitLab's edit-issue API documents no `lock_version`), so the window left is the request's own
  (milliseconds). A preview whose read already differs says the update will be refused unless every field already
  has its value; the `conflict` says the time the item was last updated at. Notion keeps `last_edited_time` to the
  minute, so a change within the minute of the caller's read isn't seen there.
- **Natural idempotency, retries first.** Run reads the item again and sends only the fields whose value differs
  (sets such as labels compare without order); when none differs nothing is sent, `changed` is empty and the update
  succeeds, before `if_updated_at` is checked: a retry of an update that went through (the item's time moved on with
  it) returns success, not `conflict`. Such a call needs no approval when each read it made is the caller's own
  outright allow (ops:read, the token's op constraints, an allow of the read op): the hold finds nothing to send
  (`Plan.NothingToSend`) and runs the call without one (`RunRequest.NoWrite`, audited `no_write`), whose reads are
  decided the same way, and any write that run tries is refused with `conflict` (the item changed after the check),
  so nothing is written unapproved. When a read was permitted only as part of the write (its read op asks, or the
  token leaves it out), the call is held like any write, so its answer reveals nothing the caller can't read. That
  holds when the plan or preview fails after such a read too (`conflict` on a stale `if_updated_at`, an unknown
  milestone or assignee): the error is not returned, since it tells what the read saw (a field's value, the item's
  update time); the call is held with a preview that names it (`opruntime.UnplannedError`), bound to the target the
  input names as a planned request would be (`approvals.InputRequests`: the statement's bind is the same for a
  write, a would-be no-op and an unplanned call), and approved it runs and fails the same way unless the item
  changed. A refused read and an error from the input alone (its shape, a value no read checks) return at once. Only
  a Notion property whose value the read cuts (a long text or relation) is always sent. Linear's estimate is not
  settable for that reason (the issue reads don't carry it). Every field update is `wire: multi`,
  `idempotency: natural`.
- **Nothing dropped silently.** GitHub drops labels, assignees and a milestone without push access, answering 200:
  the update refuses them unless `github.repo.get` reports push, maintain or admin for the connection, and a field
  GitHub still left as it was (an assignee it can't assign) is reported in `not_applied`, not in `changed`. Notion
  leaves a page of another database out of a relation without an error: the page Notion answers the write with is
  compared again, and a property it doesn't hold as sent is reported in `not_applied` too.
- **Run checks what the preview checked.** The ids a preview looks up and refuses (GitHub's milestone and new
  assignees, GitLab's milestone and assignees, Jira's users, Linear's state, assignee and labels, Notion's people and
  related pages) are looked up again in Run, after the comparison and before the write: one that fails refuses the
  approved call with the preview's error and nothing is sent, so an approved run never writes the other fields
  around a reference the approver was told would be refused. Ids the preview's read limit left unchecked are left so
  in Run too, and reported in `not_applied` where the service drops them.
- **Risk 3, outward**, like a comment: titles, bodies and descriptions are free text everyone who can see the item
  reads, and a mention in them notifies people; label, assignee and state changes ride along. Under the default
  preset a field update is therefore held for approval.
- **Output** `{<item>, "changed": [names]}`, with `not_applied` for GitHub and Notion as above: the item after the
  write where the write's answer carries it (GitHub, GitLab, Linear, Notion), its ids and key for Jira, whose edit
  answers 204.

| Connector (manifest) | Op | Fields | Declared reads | Write |
|---|---|---|---|---|
| GitHub (1.13.0) | `github.issue.update` | `title`, `body`, `state`, `state_reason` (with `duplicate_issue_id`), `milestone` (number), `labels`, `assignees` (both replace the set) | `github.repo.get` (push access), `github.issue.get`, `github.milestone.get`, `github.assignee.get` | PATCH `/repos/{owner}/{name}/issues/{number}` |
| GitLab (1.10.0) | `gitlab.issue.update` | `title`, `description`, `due_date`, `labels`, `assignee_ids`, `state_event`, `milestone_id` (a milestone of the project) | `gitlab.issue.get`, `gitlab.project.member.list`, `gitlab.milestone.get` | PUT `/projects/{project}/issues/{iid}` |
| Linear (1.12.0) | `linear.issue.update` | `title`, `description`, `dueDate`, `stateId`, `assigneeId`, `priority`, `labelIds` | `linear.issue.get`, `linear.state.list`, `linear.label.list`, `linear.user.list` | the pinned `IssueUpdate` mutation, every field inline, so it can't move an issue to another team or parent |
| Jira (atlassian 1.2.0) | `atlassian.jira.issue.update` | any field the issue's edit screen offers with the `set` operation, by field id, with Jira's own edit value (`summary`, `description`, `duedate`, `labels`, `priority`, `assignee`, custom fields), but not the guarded ones above | `atlassian.jira.issue.field.list` (GET `/issue/{issue}?expand=editmeta`: the edit screen, allowed values and every field's value, then the project check), `atlassian.jira.user.lookup` | PUT `/issue/{issue}` with `fields` |
| Notion (1.10.0) | `notion.page.update` | title, rich text, number, checkbox, select, status, multi-select, date, people, relation, url, email, phone, by property name or id, as plain values | `notion.page.get`, `notion.database.get` (options, sent by id: none is created; a relation's database), `notion.user.get` | PATCH `/pages/{page}` with `properties` keyed by property id |

Jira's edit screen is the authority on what may change: a field it doesn't list, one without `set` (a comment, which
is added, not set) and the clearing of a required field are refused before the write, so an agent learns the rule
from `atlassian.jira.issue.field.list` instead of from Jira's 400. Values are compared the way Jira answers them: an
object in the input matches when its one identifier is equal in the current value (`{"name": "High"}` matches Jira's
`{"id": "2", "name": "High", …}`), arrays as sets, numbers by value. Notion's computed properties (formula, rollup,
created and edited times and people, unique id) and files can't be set; text properties are sent as plain text, so
their formatting, links and mentions are replaced. Left out for now: GitHub's issue type, GitLab's weight,
discussion lock and group milestones, Linear's estimate, project, cycle, parent and team, Jira's cascading selects
(an option with a child names two values).

### Issue creation

Each tracker has one op that opens an issue and answers what a client needs to link to it: the service's id, its
human reference and its URL.

| Connector (manifest) | Op | Required | Optional | Declared reads | Write | Answers |
|---|---|---|---|---|---|---|
| GitHub | `github.issue.create` | `owner`, `name`, `title` | `body`, `labels`, `assignees` (logins) | `github.repo.get` | POST `/repos/{owner}/{name}/issues` | the issue (`number`, `url`) |
| GitLab (1.12.0) | `gitlab.issue.create` | `project`, `title` | `description`, `labels` (names), `assignee_ids` | `gitlab.project.get`, `gitlab.project.member.list` | POST `/projects/{project}/issues` | the issue (`id`, `iid`, `url`) |
| Jira (atlassian 1.4.0) | `atlassian.jira.issue.create` | `project`, `issue_type` (ids), `summary` | `description` (wiki markup), `labels`, `assignee` | `atlassian.jira.project.get`, `atlassian.jira.user.lookup` | POST `/issue` | `issue_id`, `key`, `project_id`, `url` (Jira answers no more) |
| Linear (1.14.0) | `linear.issue.create` | `team` (key), `title` | `description`, `labels` (ids), `assignee` (id) | `linear.team.get`, `linear.label.list`, `linear.user.list` | the pinned `IssueCreate` mutation | the issue (`id`, `identifier`, `url`) |

The rest describes the GitLab, Jira and Linear ops.

- **Risk 3, outward, `public_sink`**, like a comment: everyone who can see the project or team reads the text, and
  it notifies people. Under the default preset a creation is held for approval. The raw forms carry the same class:
  the REST routes classify by the op, and API 3's create, GitLab's `createIssue` and Linear's `issueCreate` by
  patterns, so the raw tier is no cheaper way in.
- **Policy targets.** Rules match GitLab's `project`; Jira's `project`, `issue_type` and `assignee`; Linear's `team`
  and `assignee`. The approval's grant is the exact request (`wire: single`).
- **The preview names what the ids mean**: the project or team, the issue type, the labels and the assignees, read
  through the declared reads, with the whole title and text as the change. Run reads them again before the write.
- **Refused as `invalid_input`, nothing sent:** a GitLab assignee who isn't a member of the project (GitLab drops one
  without an error) and a description line that GitLab would run as a quick action; a Jira issue type the project
  doesn't have, a sub-task type (it needs a parent, which the op doesn't take) and an unknown user; a Linear label or
  user on none of the team's lists, when the list was read whole.
- **At most once.** The ops send no idempotency key: GitLab and Jira take none on these writes, and Linear's
  `IssueCreateInput` takes the issue's `id` (a UUID v4 the client picks), which the pinned mutation leaves to Linear.
  A failure after which the issue may exist (a timeout, a 5xx, a 2xx that doesn't carry the issue) is
  `unknown_outcome`, never an error that invites a retry, by the gateway's rule for every `at_most_once` write
  ([Catalog conventions](#catalog-conventions)); a client that retries sends the same `Idempotency-Key`
  ([13](13-public-api-and-integrations.md#looking-up-a-key)).
- **What the service decides.** GitLab creates a label the project doesn't have, and GitLab Free
  assigns only the first of several `assignee_ids` (one id works there too: the API's `assignee_id` is deprecated for
  it). Jira applies the project's default assignee when none is named, and answers 400 when the project requires
  a field the op doesn't take. Linear puts the issue in the team's initial state; the pinned mutation can't set a
  state, parent or project. Other fields are set after the creation with the field update above.
- **Finding the ids.** `atlassian.jira.project.get` lists the project's `issue_types` (`id`, `name`, `subtask`);
  `linear.team.get` reads one team by its key.

### Direct messages to a user

A post names a conversation, not a user, and an approval pays for one request. "Open the conversation, then post" can't
be one approved write, so a chat connector whose service needs a conversation first has three ops
(`slack.dm.*`, `mattermost.dm.*`):

- a **read** that finds the direct conversation without creating it (`slack.dm.get`, `mattermost.dm.get`). No
  conversation is an answer with an empty channel, not a failure. It must not be able to open one: `conversations.open`
  belongs to the open op alone, because the broker can't check a flag in a body, so a forged read grant could use it;
- a **write** that opens it (`slack.dm.open`, `mattermost.dm.open`, risk 2). Nothing reaches the user;
- the **post** (`slack.dm.message.post`, `mattermost.dm.post.create`, risk 3, outward, `at_most_once`). It reads the
  conversation with a declared read and posts there; with none it is `not_found` and says to open one. The approver's
  `rh` names the conversation and the preview names the user and the conversation. It `covers` the channel post op, so a
  policy that denies that one closes this one too.

The user is the op's target. A post with a user id in place of a channel isn't used: Slack may deliver it somewhere
else. Telegram needs none of this, since a private chat's id is the user's id.

### Items kelso keeps alive

Some services end an item by themselves at a time. Slack's Web API has no drafts, so `slack.draft.create` schedules a
message far ahead (`draft_days`, 119 by default; Slack takes at most 120 days), and Slack would post it at that time.
**A draft must never post by itself**, so the gateway renews it first. The mechanism is general (`keep` and `unkeep` in
the manifest, `pkg/manifest/keep.go`, `gateway/internal/keeper`):

```yaml
- id: slack.draft.create
  keep: { renew: slack.draft.renew, id: id, input: [channel, id, thread_ts, posts_at, digest], at: renews_at,
          released: released, end: slack.draft.discard, acts: posts_at }
```

1. **Recorded when made.** When the call succeeds, the pipeline records the item in the transaction of its audit entry:
   the connection, the renew op and its input (ids, times, a digest of the text, never the text), the time to renew it,
   and the creator's chain. That record is the proof that the item is kelso's; nobody else's scheduled messages are
   touched.
2. **An outbox, before asking the service.** The gateway may stop between the service's answer and that record. So the
   op first commits a **tentative** item (`kit.Tentative`) that names the exact message it is about to make. Success
   replaces it; a refusal that proves nothing was made retracts it. After a lost answer the keeper looks for exactly
   that message and keeps it. When it isn't found twice, five minutes apart, the item is dropped. The post time is a
   fingerprint (`draft_days` ahead less a jitter under 15 minutes, drawn from the conversation, the text and the
   moment), so a person's own message with the same text is never taken for it.
3. **Renewed through the grant path.** Each minute the keeper runs the renew op on the items that are due, through the
   pipeline: described, executed under single-use grants, audited (`call.completed` with `renewal.creator_chain` and
   `renewal.upkeep`, rule `kelso.keeper`). Policy doesn't decide a renewal again, nor the read that finds this one item
   (`read.authorized_by` is `upkeep`; at Slack, the account's own scheduled messages in that conversation): the item was
   made under it, and an ask, or a rule saved since, would let the draft post. Nobody gets what that read answers. Any
   other read, and making an item, ask as ever. The renew op is `typed_only`, never listed, and resolved for nothing but
   a renewal, so its input is always the gateway's own record.
4. **Who renews:** the creator while their token's lineage holds and reaches the op, else the keeper principal, chained
   under the creator's root, so a personal connection stays its owner's. No token is ever issued to the keeper. An
   expired token never stops a renewal, and neither does losing the connection: a creator who was ended or taken off the
   connection's member list, or from whom it was taken, sees the connection no more, but their drafts stay kept. A
   personal connection still has to be theirs, and a disabled or removed one renews nothing.
5. **The new copy first, the old one after.** The renewal records the copy's fingerprint, makes the copy, then deletes
   the old one. Whatever fails in between, the next renewal finds the copy by its fingerprint and goes on, so no text is
   lost and none is posted twice. If the old one was gone already (sent or deleted in Slack), the copy is deleted too
   and the item ends.
6. **Failures** are retried after a minute, then ever later up to an hour apart, for as long as the item is kept.
   Somebody who can act is told at the first failure and then at most daily (`keep_failing`, ids and an error code only).
   `draft_renew_days` (7 by default) is how long before the post time renewing starts, and so how long an outage may
   last before Slack posts the message.
7. **What ends it:** people, with an op that declares `unkeep` (delete, send) or at the service itself, or the end of
   the connection (below). There is no time limit, and no change of the policy, of a role or of who may use the
   connection ends it. Only the service's own answer counts: a `not_found` from the gateway is a failed renewal. A draft
   the person moved in Slack to post sooner is **released**: kelso leaves it as it is, stops keeping it and tells the
   owner once (`keep_released`). A draft whose connection may no longer be used for it (`use_not_permitted`,
   [40](40-oauth-app-use.md#where-it-is-decided)) is deleted at the service when its renewal is due, and whoever can act
   is told (`keep_ended`). The notice says that nothing was posted only if the service confirmed the deletion: a draft
   or a recorded copy whose deletion was not confirmed has an uncertain past: it may have been posted, deleted earlier,
   or, for a pending copy, never created. The notice says so. If the deletion fails, it names the time
   the draft posts, and each later try asks for the renewal first, so that consent given again keeps the draft. When
   kelso itself has to stop renewing, it deletes the item at the service first (below).
8. **Several gateways:** a due item is claimed for five minutes by compare-and-set, and a renewal is cut off half way
   through, so two don't overlap.

**When kelso stops keeping them.** An item nobody renews acts by itself, so stopping isn't enough. A `keep` therefore
names an op that ends the item (`end`) and the field that says when the service acts (`acts`); a manifest without them
is refused.

- **Removing a connection, and a member's leaving** ([14](14-team-mode.md#members-leaving)): the gateway stops the
  connection first and marks it as ending, in one transaction: from then on no call or renewal makes a new item there, and
  what a renewal under way still records is ended too, whatever stops or restarts in between. Then it runs the end op on
  each item, and only then is the broker told to disable the connection, because the broker holds the credential. A stop
  that somebody made before the removal, or makes after it, doesn't wait for this. The end op runs
  like a renewal: under single-use grants, audited, without asking the policy, never listed, and with only the gateway's
  own record as its input. It is the one op, with the reads it declares, that runs on a connection the gateway has
  stopped. Slack's declares none: it looks for the draft itself, with `find`.
- **A request doesn't wait long:** it takes 10 seconds and 50 items at most, also when a broker is connected but doesn't
  answer; then it says that the broker hasn't confirmed yet. The gateway's
  [background work](16-operations.md#background-work) goes on with the rest about a minute later, and again when the broker
  connects, and the broker keeps the connection until it is through. Failures that may pass are retried for ten minutes
  while the broker is connected, and three times at least. A broker that is away is waited for, until two days before the
  item acts. Of several gateways, the one the broker is connected to does this; whether it is away is judged by when any of
  them heard from it.
- **The broker is told until it confirms.** What a broker is owed is read from the connection (`stops` and
  `stops_confirmed`), not from the items: an unconfirmed stop makes the background work due a minute after it was made,
  and then ever later until the broker has confirmed it, or said that it has no such connection. A broker's state report
  has the same effect. Each round goes on where the last one ran out of time, and takes only brokers that are connected, so neither an absent broker nor a
  slow one keeps the others waiting.
- **What can't be ended is named,** with the time it acts, so that a person can end it at the service: in the answer
  to the request, in the gateway's log, and in the audit entry `connection.drafts_ended`. Those who can end it hear of it
  by a notification (`keep_left`) within about a minute, whoever asked for the removal: that an answer was made doesn't show
  that anybody got it. The record of the item stays until the entry is
  written, in the transaction that gives it up, and the notification is sent; one that can't be sent is tried again for
  about a day. Reasons are that the service refuses the credential, that the broker has none, was revoked or has disabled
  the connection already, that the retries ran out, or that a person set a draft to post sooner. The time it acts isn't
  named then, because the record has the old one. Removing succeeds all the same.
- **Disabling can be undone, so it deletes nothing.** The answer, and the connection's page before it, say how many
  drafts wait and when the first one posts. While the connection is disabled, renewals fail, and the notices of 6 go
  out. A broker that has disabled a connection no longer deletes anything either: to be rid of the drafts, remove the
  connection instead of disabling it first.
- **Who hears of an item:** its user, while they are an active member; else the owner of the personal connection, while
  they are; else the workspace's owners and admins. So a notice about the item of a member who has left reaches somebody
  who can act.

`keeper.Keeper.End` is the one function for this: it ends the items of a set of connections within limits and says what
is left.

**Not covered.** Revoking a broker, `kelso-broker connection disable` and `connection delete` on its host, and switching
the gateway off for good take the credential or the renewals away without anything being ended. Remove the connections
first. Otherwise the notices of failed renewals name each draft, as long as a gateway runs, and a person can delete it
in Slack.

**Nothing else that kelso's own ops create acts later by itself.** Drafts at Gmail and in a mailbox (IMAP) stay until
someone sends them. No op makes a scheduled send, a delayed merge or a subscription at a service: watches poll or hold a
stream, which ends with the broker. Approved calls wait at the gateway. What an agent asks for as such takes effect at
the service as it was approved, whatever becomes of kelso: a message scheduled with Slack's own MCP tool, a reminder, a
raw request that schedules something, or the approval of a pull request with auto-merge on.

What a draft is: Slack can't tag a scheduled message, so the draft ops treat one as a draft when it posts at least
`draft_days` days (less an hour of clock skew and the jitter) after it was made, and refuse any other.
`slack.draft.send` deletes the draft first and posts after: a failed post loses the draft and says so, but it can't be
posted twice. Raw requests to `chat.scheduleMessage` and `chat.deleteScheduledMessage` are refused, because a message
scheduled there would be outside this mechanism. A renewal gives the draft a new id, so an approved send that waited
across one fails with `not_found`.

## Data-defined ops and imports

- **Data-defined ops** cover simple endpoints without Go code: a manifest entry with an HTTP template (`method`, path
  with `{field}`, query/body mapping), a `select` projection, a pagination style from a fixed set (`cursor-field`,
  `offset`, `link-header`, `page-token`), `summary` and `sensitive` fields. One generic runner interprets them.
  Writes as data are allowed only with risk ≤ 3 and no floor effect. Anything needing current-state previews,
  idempotency keys or several steps stays code.
- **Own APIs** (planned): an OpenAPI import turns operations into **candidates**: name, description and schemas
  taken over; kind, risk and effects proposed from the method and name. Everything stays unclassified and denied
  until an admin accepts it. Accepted candidates become data-defined ops. GraphQL schemas and gRPC descriptors
  follow the same path later.
- **Pinned by hash**: each imported definition is stored with the SHA-256 of its JCS form. A changed re-import blocks
  the op (`definition_changed`) until reviewed.
- **Production masking guard**: reads on a connection marked `env: prod` are refused with
  `masking_required` until a masking profile applies (an explicit `mask: none` is allowed as a recorded decision).

## Tier 2: sandboxed MCP servers

```mermaid
flowchart LR
  AG[Agent] -->|tool call| GW[Gateway:<br/>policy, approvals,<br/>pipeline, audit]
  GW -->|grant: mcp action| BR[Broker]
  BR -->|unix socket| SD[kelso-sandboxd<br/>own OS user]
  SD -->|stdio / local socket| SB[Sandbox: MCP server<br/>env: DUMMY token]
  SB -->|HTTPS_PROXY via<br/>per-sandbox socket| EP[Broker egress proxy:<br/>fence, method class,<br/>swap dummy→secret, leak scan]
  EP --> SVC[(Service API)]
```

- **Process split:** sandboxes and the MCP client run in `kelso-sandboxd`, a separate process under its own OS user
  that holds only dummy credentials. The broker keeps the egress proxy, the fence, the swap and the leak scan
  ([06](06-broker-protocol-and-grants.md#tier-2-mcp-servers-next-to-the-broker)).
- **Runtime** behind `SandboxRuntime`: gVisor (`runsc`) by default where available, rootless Podman as the
  fallback, Firecracker for hosted pools. **One sandbox per (workspace, server)**, never shared across workspaces.
  Read-only root FS, no capabilities, `no-new-privileges`, pids/memory/CPU limits, internal network with only the
  egress socket, images pinned by digest.
- **TLS:** per-sandbox in-memory CA with an X.509 name constraint limited to the fence hosts. The CA cert is
  mounted, the key never touches disk, and a new CA is made per start.
- **Dummy credential**: `kelso-dummy-<random>` in the env vars the server reads. The egress proxy finds it (header,
  Basic, query as the auth spec says), checks the fence, and swaps in the real secret. A dummy seen toward any
  other host is refused and raises an alert. Responses are leak-scanned and the real secret is replaced by the dummy
  before bytes re-enter the sandbox.
- **Import and classification**: `kelso mcp add <name> --image ref@sha256:… --connection jira-work --dummy-env
  JIRA_API_TOKEN` lists tools and stores each as a candidate op `mcp.<name>.<tool>` with schemas, annotations and
  definition hash. kelso proposes `kind`, `risk`, `effects` from annotations and names. **Annotations are untrusted
  hints.** Unclassified tools are denied. So are tools proposed as writes until an admin classifies them.
- **Pinning**: on start and on `notifications/tools/list_changed`, kelso re-lists. A changed definition hash blocks the
  tool until reviewed. A new image digest is a re-import. A call approved under an old definition never runs on a
  new one.
- **Description screening**: tool names, descriptions and schemas go through the screening service as untrusted
  text. Hits are shown in the review screen. Descriptions are never rendered as Markdown.
- **What works**: stdio servers that take an API token from env and call HTTPS APIs. **What doesn't**: servers that
  refresh OAuth themselves (use tier 1 or 2r), need browser cookies, use non-HTTP protocols, pin certificates or ignore
  proxy settings (no network, fail closed).
- **Wire checks per call**: a tool classified `read` can't `POST` at the wire; GraphQL paths are unreachable from
  sandboxes (the proxy does not parse documents); `_method` overrides and compressed request bodies are refused.

## Tier 3: raw HTTP and GraphQL

- **Which connectors have it**: a connector has a raw tier when its manifest declares `raw:` (prefixes under a base)
  and a GraphQL endpoint when it declares `graphql:`. A raw request on a connection whose connector has no raw tier
  answers `400 invalid_input` ("the connector has no raw tier"), and a GraphQL request without `graphql:` "the
  connector has no GraphQL endpoint".
- `POST /v1/connections/{conn}/http` with scope `http:raw`, and `ops:write` for a request
  that isn't recognised as a read: the request is the JSON body
  `{method, path, query, headers, body, body_base64, content_type}`, not the route's own method and path: one route
  carries every method, and the request is stored for an approval as it was sent. A JSON `body` is sent as
  `application/json`; a string with its `content_type`; `body_base64` (standard base64) carries a body that isn't
  UTF-8 text byte for byte, with its `content_type` (default `application/octet-stream`), since a JSON string can't
  carry arbitrary bytes, and the grant's request hash is over those bytes (`kelso http --body @file` sends a file
  that isn't text this way; the approver sees its content type, length and SHA-256). `{conn}` (and MCP's
  `connection`) is an id or a label, or either after the connector and an `@` (`github@work`), as the CLI takes it.
  Only the connector's request header allow-list passes; any other header is refused, not dropped. The gateway
  refuses absolute URLs, `..`, encoded slashes, encoded unreserved characters (`%70ulls`), paths outside the
  manifest's prefixes, a body on GET or HEAD and a `_method` parameter. The response's `data` is
  `{status, content_type, body}`: the JSON value of a JSON response, and the text of any other body that is text
  (UTF-8 without control characters but tab and line breaks), whatever its media type (`application/vnd.github.raw`
  is a file's text). Bytes the files tier's sniff decodes as text (a byte order mark, text after leading NULs or a
  binary magic) are that text, decoded and screened, as a downloaded file with those bytes would be. Any other body
  is binary: it sets `bytes` and goes out as `body_base64` only when the connection's files rules let it through
  ([25](25-files.md)): its sniffed type is allowed, it is within `files.max_bytes`, `files.binary` is `allow`
  (nobody can be asked once the body is fetched), and its printable runs hold no secret, one-time code or auth link
  (25 Binary files); otherwise `withheld` names the problem code. The output goes through the content pipeline with
  a field map built for the request ([10 Field maps](10-content-pipeline.md#field-maps)): every string goes through
  the detectors whatever its length, and `body_base64` is an encoded field. Bytes that aren't text are withheld
  where a `never_pass` lock applies (Drive's binary content under the Google connection's mailbox lock):
  `body_base64` is left out and `withheld` is `withheld_by_filter`, as for a body the files rules keep; elsewhere no
  screening reads them, so the screening lists `body_base64` as unscreened and the read taints the session high, as
  an unscreened binary file does.
- **Classify and decide** ([31](31-rules-and-reach.md)): an op route, then the manifest's patterns, then the owner's
  patterns for the service, then the protocol default. A request an op route classifies is that op's category, so
  raw can't bypass `github.repo.delete: deny`; ops marked `typed_only` refuse raw matches outright. A request
  nothing classifies is unknown, and the unknown-requests setting decides it (deny by default); an unknown write
  never runs without a person (the floor). An owner pattern never makes a request weaker than the protocol default.
  Patterns match exactly, and a HEAD matches patterns naming GET; a request the default classifies takes the class
  of a write op route or write pattern that names it with a spelling services route alike (a trailing `/`, or letter
  case for a pattern): another spelling never runs a write as a read, and an unknown write spelt that way carries
  the op's class and effects, as the route's own spelling does. A read that misses a read op's route only by a `/` at its end
  counts as both: as what the path itself is (unknown, or a pattern's), and as that op. kelso can't tell whether the service
  answers it like the path without the `/` or has something else there. So the policy decides it as each and the strictest
  decision stands, a ceiling must have the op too, the audit's `class` names the op in `near`, and a refusal says to write the
  path without the `/`. When several ops share a route (`github.issue.close`
  and `github.issue.reopen` both `PATCH` an issue) and the request carries nothing that picks one, the class is
  their union and every one of them is a candidate: the policy decides the request as each and the strictest
  decision stands, so a rule or per-action override on any of them reaches it; when it asks, every candidate that
  asks is joined in as asking rules are (approver sets intersect, nobody left denies; the largest quorum, the
  shortest expiry). The audit's `class` lists the `candidates`. A raw request's summary (approvals list,
  notifications, audit) is its method and the route's or pattern's path template
  (`PATCH /repos/{owner}/{name}/issues/{number}`), or the path of an unknown request with only the segments that
  look like a secret redacted: the detectors read the whole path (some need the words around a value), and each
  segment is also made safe on its own. A held raw request shows the approver the request line and body as sent, and
  runs as that one request; it is classified again before it runs, and a class or a request (its hash, the
  statement's `rh`) that changed since is a conflict.
- **GraphQL** (`POST /v1/connections/{conn}/graphql`, scope `graphql:raw`, and `ops:write` for a document
  the broker doesn't count as a read, body
  `{query, operation_name, variables}`): parsed without a schema. Refused: parse errors, several operations without
  `operation_name`, two operations of one name, subscriptions (a batch can't be expressed). Root fields are resolved
  through fragments, aliases don't hide them, and `@skip`/`@include` fields count as present. A query the manifest
  pins (`graphql.queries`) is a read and goes out exactly as written; any other document is classified by the
  patterns, else by its type (a query is a read unless it selects a field named in `sensitive_roots`, at the root or
  nested at any depth, a mutation a write), and goes out re-serialised, never as the caller's bytes. The broker
  checks a read itself, without a schema (`manifest.QueryOnly`, a small lexer within its dependency budget): a
  pinned query, or a document whose definitions are all queries and fragments (no mutation and no subscription
  anywhere in it, whichever operation `operationName` selects) and in which no name token is a `sensitive_roots`
  entry or a root of a query pattern that classifies a write, is a read; anything else is a write, as is a comment
  holding more than printable ASCII (graphql-java ends one at U+2028 too) or a body that isn't UTF-8. The gateway
  signs a read grant only for a read both agree on, so under `raw: read` free queries run as well as pinned ones,
  and a mutation never does. A cost guard (depth, node estimate) is not built. The audit entry has type, operation
  name and roots, never the query text or variables.

- **Several raw bases** (`raw.bases`): a raw tier may span several API roots, on one host or several. Each base has
  its own prefixes, and a raw path picks its base by the prefix that holds it, so paths are written as the vendor
  documents them (`/gmail/v1/users/me/labels`, `/calendar/v3/...`). A base may be a host root as long as every base
  and prefix lies inside a prefix entry of the default fence (lint `raw_base_not_a_base`); the prefixes of different
  bases never hold a common path, relative or absolute (`raw_prefix_overlap`). Op routes classify raw requests by
  their template below the request's raw base, so a raw Gmail send is `google.message.send` whatever host root the
  raw tier starts from, and once the raw tier names a base other than the routes' own root, typed calls match their
  routes only under their own base. `graphql.base` puts the GraphQL path beside the REST root (GitLab's
  `/api/graphql`): base and path are an entry of the default fence or lie inside a prefix entry. A typed route
  reaches the same URL through a base beside that exact entry (GitLab 1.7.0,
  [above](#gitlab-pipelines-jobs-and-the-work-item-hierarchy-170)).
- **Adding a raw or GraphQL tier is a minor change** ([06](06-broker-protocol-and-grants.md#manifest-versions)): a
  connection's ceiling denies the raw tiers until its owner raises them. Fence entries and OAuth scopes a raw tier
  needs reach an existing connection when an owner refreshes it ([Connector updates](#connector-updates)) and, for
  new scopes, signs in again.

### Switching raw requests off

An operator can switch raw HTTP and GraphQL requests off for a connector on the whole gateway, where a service's terms
don't allow passing its API through: `kelso-gateway serve --raw-off slack` (repeatable; or `KELSO_RAW_OFF`).

- Every raw request to a connection of that connector answers `policy_denied`, dry runs included, whatever the
  policy, the approval and the ceiling say. A request approved before the switch was set doesn't run either.
- Typed ops, watches and the service's own MCP tools go on; the ceiling's `mcp` tier governs the last.
- A connector id kelso doesn't know stops the start: a misspelt one would leave raw requests on unnoticed.
- The gateway enforces it. It is an operator's rule for a working gateway, not a limit on a compromised one: for that,
  hold `raw: deny` on the broker host ([27 Locks](27-platforms-and-tenancy.md#locks)), per connection.

### Account ids per server

The account id comes from the connector's identity probe ([06](06-broker-protocol-and-grants.md#identity-probe)). Some
services count their accounts per server: account 7 of gitlab.com isn't account 7 of a self-managed GitLab. For those the
API gives `account_host` with every connection, the server the id belongs to;
[37](37-managed-workspaces.md#knowing-an-account-again) says how to compare accounts and what each connector's id is.

A connector whose fence takes config says in `account.per_server` which it is: `true` for GitLab and Mattermost, `false`
for Atlassian, whose id is a URL on the site. The lint asks for it, and with `true` for a config value in the host of the
first `default` fence entry (`account_per_server`); a change needs a new major. `account_host` is the host of that entry,
with its port unless that is the scheme's. When a connection goes to another server, its account doesn't go along
([06](06-broker-protocol-and-grants.md#account-pin-and-the-account-index)).

### Steady account ids

An app that keeps something under an `account_id` wants to know whether the id is the account's own: whether it stays the
same whichever OAuth app signs in and when a name or an address changes. The API says it with every connection, in
`account_id_steady`. `false` is an id of an integration, one that holds a name or an address, or an earlier id that the
connection's next check replaces ([06](06-broker-protocol-and-grants.md#identity-probe)). Where kelso can't tell, the field
is left out; an app then treats the id as one that can change.

Every connector says in `account.steady` when its ids are steady, and the lint refuses one that doesn't
(`account_steady`):

| Connector | `account.steady` | `account_id_steady` | Why |
|---|---|---|---|
| atlassian | `never` | `false` | the id is a URL that holds the site's name, and on Data Center the user name; both can change |
| github | `always` | `true` | GitHub's number for the user, with every kind of token |
| gitlab | `sign_in` | `true` after a sign-in with OAuth, absent for a pasted token | the server's number for the user; a project's or a group's access token has a bot user of its own, which goes with the token, and kelso doesn't tell it from a person |
| google | `stable_id` | `true` for the `sub`, `false` for an address | an address can change and later be somebody else's |
| linear | `sign_in` | `true` after a sign-in with OAuth, absent for a pasted token | organization and user; a pasted token can be of an app's own user, and kelso doesn't tell it from a person |
| mail | `never` | `false` | the id is the login and the server |
| mattermost | `always` | `true` | the server's id for the user; a bot account is an account of its own, whatever token it has |
| notion | `stable_id` | `true` for the workspace and the person, `false` for a bot | an integration's bot is another one for every integration |
| slack | `person` | `true` for a person, `false` for a bot, absent while the kind isn't known | the bot belongs to the app that was installed |
| telegram | `always` | `true` | the bot is the account; its number stays when its name or its token changes |

- **Who decides.** For `always`, `never` and `person` the gateway reads the manifest and the account's kind. For `stable_id`
  and `sign_in` only the broker knows how the connection is pinned and signed in: it says so in the answer to a credential
  action and in its reports, with the account id it speaks of. If the broker is from before this field, or the operator gave
  the account by hand and no check has confirmed it, the field is absent.
- **It isn't a promise of the service.** A few things change an id all the same;
  [37](37-managed-workspaces.md#knowing-an-account-again) lists them.
- **The rule isn't part of the pin**, so a minor version may change it.
- **Later: Atlassian.** Its ids would be steady if they were Atlassian's own account id together with the id of the site,
  instead of the URL with the site's name. The answer the identity probe reads has the account id but not the site's id, so
  the probe would need a second request. Connections would then move as Notion's and Google's do, with
  `account.stable_id`. Data Center has no such account id and would stay as it is.

### Connector updates

A connection record holds the fence and credential slots resolved from its connector's manifest when it was created.
A newer minor of the connector may add fence entries (an API root its raw tier reaches: Google Drive, Confluence on
a Jira site, GitLab's GraphQL) and OAuth scopes. An existing connection gets them by being **refreshed** in place,
by an owner: the web admin's connection page (Connector updates), `kelso connections refresh <connection>`
(`--dry-run` shows the plan), or `GET`/`POST /v1/admin/connections/{connection}/refresh`.

- **The plan** names the connector version the connection was created or last refreshed under, the current one, the
  fence entries and slots the refresh adds or drops, and the OAuth scopes the connector asks for now. The fence is
  compared slot by slot: a URL one slot's credential already reached is still added for another slot's credential
  (`added` lists every URL some slot newly reaches). The plan carries `plan`, a digest of the record now, the record
  proposed, both versions and the scopes. A new server ends the use of a pasted credential until it is entered again
  ([06](06-broker-protocol-and-grants.md#a-credential-is-for-one-destination)). A connection whose fence and slots are already the current version's (made
  under a version that had them) but whose recorded version is older isn't `up_to_date`: its refresh only records
  the version (`added`, `removed` and `slots_added` empty), which `sign_in_again` reads, and the CLI says "records
  the version only". A listing of plans tells the three apart by `up_to_date`, then by whether those lists are
  empty.
- **The change** is a `REFRESH` proposal ([06](06-broker-protocol-and-grants.md#change-proposals)) carrying the
  connection's record with the fence and slots the broker's own manifest of that connector and major derives from
  the record's config. The broker derives them itself and refuses any other difference (`invalid_object`): the
  account, the allow-shared-account flag, the ceiling, the scope and the config stay as the broker holds them, and a
  stored credential's slot can't be dropped. A gateway therefore can't widen anything but to the connector's own
  defaults for that config. It is a loosening all the same, so the gateway takes it from an owner only, with a
  passkey step-up over a body that names the plan shown (`{"plan": <digest>}`). The step-up screen (the web dialog
  and the CLI's passkey page) lists that plan's every change under the summary: the version moved to, each URL each
  slot's credential is newly sent to or no longer sent to, each slot added or dropped, and the scopes a new sign-in
  asks for; the gateway refuses the options when the digest isn't its plan now (`conflict`) and refuses the refresh
  the same way, so what the passkey confirmed is what the broker gets. A broker in confirmed mode
  ([27](27-platforms-and-tenancy.md)) takes it only with an owner confirmation of the exact refreshed record
  ([26](26-owner-confirmed-connections.md)), verified against its pinned approvers; a broker in local mode, or a
  connection under a full lock, refuses it, and its host runs `kelso-broker connection upgrade --connection <id> --major
  <its major>`, which re-derives the same way.
- **Kept:** the connection's id, label, account pin, credentials, ceiling, policy entry, watches and tokens, so
  `connector@label` and `connection.id` conditions keep working. The gateway records the version and audits
  `connection.refreshed` with the fence entries and slots added and dropped, and the `outcome`
  ([12](12-audit-log.md#entries-that-could-not-be-written)).
- **OAuth scopes** need nothing at the broker: a sign-in asks for the connector's current scopes. The plan says
  `sign_in_again` when the connector signs in with OAuth and the connection's version changed; the page and the CLI
  offer the sign-in after the refresh.

Why refresh rather than create again under the old label: removing a connection leaves its record disabled at the
broker and its account pinned to it (only `kelso-broker connection delete` on the host frees the account), and a
connection created again gets a new id, which every `connection.id` condition, watch, token and app consent names (a
consent listing connection ids keeps the old one, so the app silently loses the connection until the consent is
renewed). Letting an owner reuse a removed label would keep `connector@label` but still need the host to free the
account, and still break what names the id. Refreshing changes the one thing that went stale and keeps the rest.


### Raw tiers per connector

Every first-party connector has a raw tier. The credential is injected exactly as for its ops (the broker's
`inject`: a header, basic auth, or Telegram's token in the path); the request header allow-list, the size limits
and the rate groups are the manifest's. Responses are screened like every raw response.

| Connector | Raw bases and prefixes | GraphQL | Classification beyond the ops' routes |
|---|---|---|---|
| github | `https://api.github.com`: `/repos/`, `/orgs/`, `/user`, `/search/` | `/graphql`, pin `github.graphql.viewer` | GET reads |
| slack (bot and user tokens) | `https://slack.com/api`: the method families `auth.test`, `conversations.`, `chat.`, `reactions.`, `users.`, `files.`, `search.`, `pins.`, `bookmarks.`, `stars.`, `team.`, `usergroups.`, `emoji.`, `dnd.`, `reminders.`, `bots.` (not `admin.`, `apps.`, `oauth.`, `openid.`, `auth.revoke`) | none | `get_reads: false`; read patterns for the read methods over GET or POST; write patterns for posts (outward), pins, stars, reminders, bookmarks, presence, joins, deletions (irreversible); other methods unknown writes |
| mattermost | `https://{host}/api/v4`: `/users`, `/teams`, `/channels`, `/posts`, `/files`, `/reactions`, `/emoji`, `/preferences` (not the system console's resources, not the WebSocket) | none | GET reads; read patterns for the POST searches and lookups (`/users/usernames`, `/users/search`, `/posts/ids`, `/teams/*/posts/search`, ...); post delete (irreversible), pin, unpin, channel view |
| atlassian (Jira and Confluence on the site) | `https://{host}`: `/rest/api/2/`, `/rest/api/3/`, `/rest/agile/1.0/`, `/wiki/rest/api/`, `/wiki/api/v2/` | none | GET reads; read patterns for the POST searches (`search`, `search/jql`, `search/approximate-count`, `issue/bulkfetch`, `expression/eval`, API 2 and 3); API 3 forms of the ops' writes, issue create among them, with the ops' classes; API 3 issue edit (outward) and issue delete (irreversible); Confluence: the typed ops' v2 and v1 routes classify by op, v1 content create and update and attachment versions (outward) and page and content deletes (destructive) by pattern |
| gitlab | `https://{host}/api/v4`: `/projects`, `/groups`, `/user`, `/users`, `/issues`, `/issues_statistics`, `/merge_requests`, `/todos`, `/search`, `/namespaces`, `/events`, `/snippets`, `/version`, `/metadata`, `/markdown` (not the instance's administration) | `https://{host}/api/graphql` (`graphql.base`); sensitive roots `ciVariables`, `runners`, `runner`, `variables`, `manualVariables`; pins `gitlab.graphql.current_user`, `assigned_merge_requests`, `review_requests`, `todos` | GET reads, except reads of CI/CD variables (a project's, a group's, a pipeline schedule's, a pipeline's; also spelt with GitLab's `.json` suffix), trigger tokens and secure file downloads: high-risk writes (`security`); repository files and blobs are screened decoded (`raw.content` encoded `content`); `POST /markdown` a read; project and issue delete (irreversible), issue create by its op, merge request create (outward), commits, branches; mutation patterns (deletions, notes, issue create with the op's class, issue and merge request fields, award emoji, to-dos); merging stays typed only |
| linear | none (GraphQL only) | `https://api.linear.app/graphql`; sensitive roots `webhooks`, `webhook`, `integrations`, `integration`, `apiKeys`; pins `linear.graphql.viewer`, `assigned_issues`, `notifications` | mutation patterns: `*Delete` and `*Archive` (destructive), comments and issue create (outward), reactions, issue fields, notifications |
| notion | `https://api.notion.com/v1`: `/pages`, `/databases`, `/blocks`, `/users`, `/search`, `/comments`, `/file_uploads` (Notion-Version stays the fixed one) | none | GET reads; search and database query are read routes of ops; page and database create, block update, block delete |
| google (Gmail, Calendar, Drive) | `https://gmail.googleapis.com`: `/gmail/v1/users/me/` `messages`, `threads`, `labels`, `drafts`, `history`, `profile` (not settings, watch, stop, other mailboxes); `https://www.googleapis.com`: `/calendar/v3/`, `/drive/v3/`, `/upload/drive/v3/` | none | GET reads; `POST /calendar/v3/freeBusy` a read; Gmail and Drive permanent deletes (irreversible, risk 4), batch modify, thread modify and trash, label create; Drive create, update, copy, upload; Calendar quick add (outward), import; Drive sharing (permissions) stays unknown |
| telegram | `https://api.telegram.org`: one prefix per Bot API method (not `getUpdates`, `setWebhook`, `deleteWebhook`, `logOut`, `close`, the file host) | none | `get_reads: false`; read patterns for the `get*` methods; sends and edits outward, reactions, pins, chat actions, callback answers writes, deletions irreversible; moderation and settings methods (bans, promotions, invite links, the bot's commands) unknown writes |

Examples (`kelso http <service> <METHOD> <path> [key=value ...]`, `kelso graphql <service> <document>`):

```sh
kelso http slack POST /conversations.history channel=C0123 limit=20    # read pattern (POST)
kelso http slack GET /chat.postMessage channel=C0123 text=hi             # unknown write: refused or asked
kelso http mattermost POST /teams/abc/posts/search --body '{"terms":"deploy"}'
kelso http atlassian GET /rest/agile/1.0/board/7/sprint state=active
kelso http atlassian GET /wiki/api/v2/pages/12345 body-format=storage           # Confluence on the same site
kelso http atlassian POST /rest/api/3/search/jql --body '{"jql":"assignee = currentUser()"}'
kelso http gitlab GET /projects/42/pipelines status=failed
kelso graphql gitlab 'query CurrentUser { currentUser { id username name } }'      # a query: runs under raw: read
kelso graphql linear 'query Viewer { viewer { id name email organization { id name } } }'
kelso http notion GET /blocks/abc/children page_size=50
kelso http google GET /gmail/v1/users/me/labels
kelso http google POST /calendar/v3/freeBusy --body '{"timeMin":"2026-12-10T00:00:00Z","timeMax":"2026-12-11T00:00:00Z","items":[{"id":"primary"}]}'
kelso http google GET /drive/v3/files q="name contains 'roadmap'"
kelso http telegram POST /getChatMemberCount --body '{"chat_id":-1001234}'
```

Pinned queries are sent exactly as the manifest's comment lists them (white space aside): GitLab's `query
AssignedMergeRequests { currentUser { assignedMergeRequests(state: opened, first: 50) { nodes { iid title webUrl
updatedAt project { fullPath } } } } }`, `query ReviewRequests { ... reviewRequestedMergeRequests ... }` and `query
Todos { currentUser { todos(state: pending, first: 50) { nodes { id action targetType body createdAt } } } }`;
Linear's `query AssignedIssues { ... }` and `query Notifications { notifications(first: 50) { nodes { id type readAt
createdAt } } }` (the full texts are in `api/manifests/gitlab/v1.yaml` and `api/manifests/linear/v1.yaml`).

Known limits of the raw tiers:

- **Raw responses are screened like typed ops' outputs** ([10 Field maps](10-content-pipeline.md#field-maps)): every
  string goes through the detectors whatever its length, and Gmail's encoded fields (message parts, `format=raw`
  messages) are decoded, screened and encoded again (`raw.encoded`; a value that isn't UTF-8 text goes through the
  files tier's binary check first); a message, thread or draft is an item, so a sign-in mail is dropped whole under
  the mailbox lock (`raw.content`; the lock the manifest's `defaults` write into the policy when the connection is
  added, [10](10-content-pipeline.md#data-rules)), and what can't be decoded to text is withheld under it. An item
  read without its sender or subject (`format=minimal`, `fields=` that leaves out the headers, a thread list's
  `threads[*].snippet`) can't be told apart from a sign-in mail: under the lock it is withheld as unclassified
  (`[kelso:withheld unclassified]`), as any content the screen can't read is; without a lock its text goes through
  the detectors. Gmail attachments are a download op's file route, which the broker refuses to a raw request
  (`xfer_mismatch`): they are read with the typed download op. Drive's file content (`alt=media`, an export) is
  screened as text when it is text, and a binary body goes through the files tier's binary check as any raw binary
  body does. Injection screening reads an encoded field decoded too (a raw message through its MIME parts); its
  delimiters wrap the encoded value as it is returned.
- **GitLab project paths** must be numeric ids or `%2F`-free: the raw tier refuses encoded slashes.
- **Sensitive GraphQL fields count at any depth**: a query that selects a field named in `sensitive_roots` anywhere
  (GitLab's `project { ciVariables }`, Linear's `team { webhooks }`), under an alias, in an inline fragment or
  behind a fragment spread, is a write at the gateway as at the root, which no read pattern makes a read; the broker
  counts a document that names one anywhere (even as an argument or alias) a write. Pinned queries select none.
- **Confluence** Cloud has typed ops on the `confluence` surface of the `atlassian` connector
  ([31](31-rules-and-reach.md#several-api-surfaces-and-credentials)), and its raw requests go through the same
  connection. A Data Center Confluence is another server and has no connector yet: the Confluence ops refuse a
  Data Center connection with `invalid_input`.

## Third-party connectors

Everyone runs unmodified images ([15](15-open-vs-cloud.md)), and Go has no safe dynamic loading, so:

| Kind | How it is loaded | Status |
|---|---|---|
| First-party Go connectors | compiled in | v1 |
| Data-defined connectors (manifest + data ops) | installed as a signed bundle; interpreted | R4 |
| Code connectors from third parties | **WebAssembly** components run with `wazero` (pure Go): no WASI network or filesystem, only the `kit` host functions (`request`, `do`, `log`); CPU and memory limits | later phase |

A third-party connector's manifest will be installed **at the broker too**, by the broker's local operator
(planned). The gateway can't install one ([06](06-broker-protocol-and-grants.md#who-can-change-it)). With the later
broker-verified approvals, a change statement with evidence can also install it. The broker enforces its fence and
routes, so a malicious connector can misuse only what its connection already allows.

## Conformance kit

Every connector must pass the kit:

- **Manifest lint** (above) and **fence coverage**: every request any op builds in tests lies inside the fence.
- **Fake service**: each connector ships an in-process fake (Go `httptest`) that implements the routes its ops use,
  plus error and pagination edge cases.
- **Golden tests** per op: input → request(s) → fake response → projected output and summary.
- **Read safety**: a property test asserts that no read op, for any generated input, produces a request outside its
  read routes.
- **Secrets in errors**: injected canary secrets never appear in outputs, errors or summaries.
- **Targets**: canonicalisation is idempotent, and all aliases of a target canonicalise to the same value.

## Ending access at a service

`end_access` carries manual guidance in the release manifest: `page` (a public HTTPS settings or help URL) and
`instructions` (one plain sentence, at most 1024 characters). It contains no account names or workspace-specific URLs.
Services people host themselves name the page on their own server in the sentence and link public instructions.
Mail names the provider's account security or app-password controls: there is no universal password-revocation page.

Only GitHub may declare `single_token: {kind: github_app_token, url: "https://api.github.com/applications/{client_id}/token"}`.
The recipe's exact method, authentication, confirmation and eligibility are in [40 Revoking at the service](40-oauth-app-use.md#revoking-at-the-service).
This metadata grants no callable operation and accepts no destination from an order. The first delivery publishes it
without sending revocation requests. The resulting deletion record is specified in [37](37-managed-workspaces.md).

The manifest decoder rejects unknown fields, so brokers must be upgraded before gateways offer these manifest versions.
Before the first release all gateways of an installation are updated together.
