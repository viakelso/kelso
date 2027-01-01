# 36. Contracts: formats, compatibility and shared rules

Other code depends on the files below: clients, brokers of another release, connectors, offline verifiers and data
that is already signed or stored. This document says which files they are, how they may change, and the exact rules
that several of them share. The topic documents say why each format looks as it does; where one of them and this list
disagree, the topic document wins and the difference is a bug to report.

## How a contract may change

**From the first release on**, a contract changes **by addition only**: new fields, messages, routes, codes, ops, or
columns in new migrations. Nothing in it is renamed, renumbered or removed, and no meaning changes. This holds for every
contract at [stability level](17-engineering-standards.md#versioning) `stable` or `beta`. The one way out is a [reviewed
break](#a-reviewed-break). In particular:

- **Generated files** (`api/gen/**`, `api/manifests/**/*.json`, `gateway/internal/httpapi/gen`, the TypeScript types)
  are frozen through their source. Change the source, run `make generate`, commit both.
- **Signed and hashed formats** carry a version or a domain tag. A change that alters the bytes of an existing value
  is a protocol change ([06](06-broker-protocol-and-grants.md)): it gets a new version or tag, and new vectors.
- **Error codes** (`api/problem`): adding a code is additive; removing one or changing its HTTP status is not.
- **Manifests** follow their own rules ([06 Manifest versions](06-broker-protocol-and-grants.md#manifest-versions)). A
  broker's manifest decoder refuses fields it doesn't know, so a manifest that uses a new field needs a broker that
  knows it.
- **Migrations** are never edited once released, comments included: the store checks each file's checksum.

Two forms keep an old word because it is bound into signatures and hashes: the CBOR key `ten` of the signed broker
structures, and the member `tenant` of an audit entry. Both hold the workspace id.

`api/proto/kelso/browserhost` is **not a contract yet**: it is a draft and may change in any way until
[38, annex](38-browser-host.md#testing-both-sides-apart) says otherwise. It belongs to kelso's own browser worker: the
gateway implements a part of it, and nothing connects to it yet.

### Before the first release

Nothing is released yet, so a contract may still change where that makes it better. Such a change:

- is made everywhere at once: the source, the generated code, the test vectors, the documents and all first-party
  clients. No compatibility layer, no old form next to the new one, no code for data of an earlier build;
- still gives a signed or hashed format, or a token profile, a new version or tag when its bytes or its meaning change,
  so that an old value is refused and never read as something else. The old version isn't accepted any more;
- never lets an incompatible gateway and broker misread each other: they must still refuse each other. A change of the
  wire format that one side can't read, or would read differently, raises the protocol major in `Hello` and `Welcome`
  ([06](06-broker-protocol-and-grants.md#failure-behaviour-and-versioning)). Those two messages, and the fields in them
  that carry the major, keep their numbers and types, so that builds of any two majors can read it and refuse;
- never edits an existing migration, because its checksum is verified. It adds one;
- is deliberate. The pull request names each break in a note: what changes, and why it is worth it.

### The contracts check

Built only for the ops of the connectors: their tests compare each op with its committed snapshot
([09](09-connectors.md#operation-definition)). That test is strict already and takes no note, so until it does, a
breaking change to an op needs a new version of the op, before the first release too.

Planned for the other contracts. `api/buf.yaml` holds rules for breaking changes of the proto, but `make check` doesn't
run them, and it doesn't compare the OpenAPI document with an earlier one. Until it does, the author and the reviewer
look for breaks themselves. The finished check must compare the contracts with `main`, and after a release with that
release, and report **every** breaking change, before the first release too:

| When | A breaking change |
|---|---|
| Before the first release | is reported, and passes only with a deliberate note that names it |
| From the first release on | fails the check. Only a [reviewed break](#a-reviewed-break) passes, with its ADR |

### A reviewed break

After the first release, an addition sometimes can't fix a contract, most likely when it has a security flaw. A
deliberate break then needs all of:

1. an ADR that names the exact fields, routes or formats, says why an addition doesn't do, and who is affected;
2. a review of its effect on security and on existing clients, and a maintainer's approval recorded in the ADR;
3. an entry in the changelog under "Breaking", with what a client has to change;
4. where it is safe, the old form next to the new one for the period
   [17](17-engineering-standards.md#versioning) gives its level.

A form that isn't safe can be switched off at once. It is then **refused with an error of its own**, never accepted
with another meaning.

## Where the contracts are

| Path | What | Designed in |
|---|---|---|
| `api/proto/kelso/broker/v1/tunnel.proto` | the tunnel service and its messages, with the reserved numbers | [06](06-broker-protocol-and-grants.md#messages) |
| `api/proto/kelso/broker/v1/pool.proto`, `pkg/poolwire` | a broker pool's own service, the message an offer is signed over, and the digest a store catches up with | [37](37-managed-workspaces.md#pool-and-gateway) |
| `api/cddl/grant.cddl`, `pkg/grant` | grant, request descriptor, credential action, keyset, trust bundle, refusal codes. `appr` holds each evidence map inline, so `pkg/grant` never imports `pkg/evidence`; nil containers encode as empty, never null | [06](06-broker-protocol-and-grants.md#grant-format) |
| `api/cddl/approval.cddl`, `pkg/evidence` | approval statement, batch, evidence (passkey, upstream) | [08](08-approvals.md), [ADR-0027](../adr/0027-confirmations-without-passkeys.md) |
| `api/cddl/receipt.cddl` | broker receipts, versions 1 and 2 | [06](06-broker-protocol-and-grants.md), [12](12-audit-log.md) |
| `api/cddl/broker-local.cddl`, `api/cddl/source.cddl`, `pkg/brokerlocal` | connection record, ceiling, broker settings, change log, watch source record. The narrowing, clipping and derived-field rules are in the package's doc comments | [06](06-broker-protocol-and-grants.md#broker-local-state-and-the-trust-boundary), [23](23-events-and-watches.md#source-records) |
| `api/cddl/gatewayid.cddl`, `pkg/gatewayid`, `pkg/sas` | gateway identity statements, short authentication strings | [ADR-0025](../adr/0025-gateway-identity-key.md) |
| `pkg/hpke`, `pkg/keywrap`, `pkg/aead` | sealing suite and its `info` binding (for a credential it begins with a number of the broker and ends with the connection's destination, `brokerlocal.ConnectionRecord.Destination`), the key interface and purposes, AAD framing | [11](11-data-model-and-keys.md) |
| `pkg/watchwire`, `pkg/eventref`, `pkg/latency` | [watch batches](#watch-batches-on-the-wire), [event and item references](#event-ids-and-item-references), latency classes and event types | [23](23-events-and-watches.md) |
| `api/openapi/kelso.v1.yaml`, `api/problem` | the REST API and the error-code registry (code, status, title, CLI exit code). The API's `ErrorCode` enum equals the registry | [13](13-public-api-and-integrations.md) |
| `api/schemas` | the delivered event, latency classes, the `Kelso-View` object, the CLI's `config.toml` and profile directory, the user assertion of a managing app and the answers it gets (planned) | [23](23-events-and-watches.md), [24](24-agent-interface.md), [37](37-managed-workspaces.md#acting-for-a-user) |
| `pkg/manifest`, `api/manifests`, `connectors/kit` | the manifest schema, the first-party manifests, the connector kit's types | [09](09-connectors.md) |
| `gateway/internal/core`, `screen/types.go` | the gateway's internal ports and types, the content filter's types | [02](02-architecture.md), [10](10-content-pipeline.md) |
| `kelso-release.txt` | the release manifest and its signatures | [`scripts/release/build.md`](../../scripts/release/build.md), [`signing.md`](../../scripts/release/signing.md) |

[`api/testvectors`](../../api/testvectors/README.md) holds fixed vectors for every signed or hashed format and says
which package owns each. An implementation in another language is right when it reproduces them.

## Step-up request hash

A step-up binds one request ([05](05-identity-and-tokens.md#human-authentication)). `request_hash` is SHA-256 over the
RFC 8785 (JCS) form of `{workspace, method, route, params, body, expected_version}`:

- `workspace` is required; the gateway refuses another workspace's with `workspace_mismatch`. A client takes it from
  `GET /v1/me`.
- `expected_version` is the `If-Match` value, for a request that has one.
- `body` is the whole body as sent, except **write-only values**.

**Write-only values.** Before hashing, the value at each of the route's write-only paths is replaced by
`"sha256:" + base64url(SHA-256(JCS(value)))`. The challenge stores, and the confirmation page shows, that bound form
and never the secret. A repeat with another secret has another hash and is refused.

- Write-only is a **position in the route's request schema**, never a name. `openapi.WriteOnlyPaths` lists, per
  operation, the properties its JSON request body marks `writeOnly`, through `$ref`, `allOf` and array items. Only the
  values there are digested, whatever their type; an object or array is digested whole.
- A key of the same name anywhere else, and every key of a free-form object (`additionalProperties`: a policy
  document, a watch's arguments, a connector's config), is hashed and shown as it is. A rule that matches `args.url`
  therefore stays readable to the person who confirms it.
- **Every secret a request body carries is `writeOnly`**; a secret only a response carries is `readOnly`.
- `WriteOnlyPaths` refuses what has no fixed position: a write-only value under `additionalProperties` or
  `patternProperties`, in one member of `anyOf`/`oneOf`, inside a recursive schema, or the whole body. It also refuses
  a property marked both ways, a request body given as a `$ref`, and `writeOnly` in another media type than JSON.
- An `x-kelso-step-up` summary field may not name a write-only path, a field inside one, or an object that holds one.
  `kelso --propose` refuses to record a body with a value at a write-only path.
- **Only the body is digested.** Path and query parameters and the `If-Match` value are stored and shown as sent, so
  no secret may travel in them.
- The stored digest is only as strong as the secret is hard to guess: whoever reads the row can test guesses against
  it. A low-entropy secret must not travel in a step-up's request; stage it first, as a notification destination is
  ([ADR-0054](../adr/0054-approval-notifications.md)).

`make generate` gives both SDKs the paths. In Go, `StepUpRequestHash` binds and hashes, `StepUpBound` returns the
bound form, `StepUpBoundHash` hashes one as given; `sdk-ts` has `requestHash`, `bindTarget` and `boundHash`. Vectors:
`api/testvectors/stepup.json`.

## The Kelso-View header

[24](24-agent-interface.md#the-view-local-choices-the-gateway-applies) says what a view is for: local choices that only
narrow. `sdk/go/view` implements it, `api/schemas/kelso-view.v1.json` is its schema and
`api/testvectors/kelso-view.json` its vectors.

- **One view has one encoding**: base64url without padding of the RFC 8785 form, at most 4096 bytes. A decoder accepts
  only the canonical form, version 1, no unknown members, no duplicates and no nulls. The gateway uses the encoding as
  a cache key.
- **Members:**

  | Member | Value |
  |---|---|
  | `v` | 1 |
  | `profile` | `^[a-z0-9][a-z0-9_-]{0,63}$` |
  | `services`, `accounts`, `ops` | connector ids, connection ids, op globs as token constraints take them |
  | `defaults` | connector id → connection id |
  | `defaults_from` | connector id → `env` or `folder`; absent means the profile, which is never written |
  | `pin` | op ids with an optional `@version`, at most 40 |
  | `budget` | 500 to 200,000 tokens; absent is the gateway's 5,000 |
  | `note` | at most 500 characters |

  Lists are sets: sorted, without duplicates, at most 64 entries. An absent list is unrestricted; an empty one allows
  nothing.
- **Narrowing** (`Narrow(w)`, `w` the nearer layer): services and accounts intersect exactly. Ops intersect as token
  constraints do: a glob is kept when the other side covers it, which is sound but may be narrower than the exact
  intersection. `w`'s defaults replace per service, pins are the union, and `w`'s profile, budget and note replace when
  set. A default outside the narrowed sets is kept, so that the gateway refuses it instead of falling back.
- **Applying a view:** the gateway intersects it with what the token allows. A default is used only when the token can
  see that connection, it belongs to the service and the op is allowed on it; otherwise the call fails
  (`account_unknown`, or `outside_focus`) and never falls back to another account. A request without a view gets no
  narrowing. A child profile's limits are its token's constraints and hold with or without a view.
- **`chosen_by`** on a call's `account` says what picked it: `explicit`, `env`, `folder`, `profile` or `only`.

## The agent catalog

`kelso catalog` prints one line per op for an agent's context
([24 Discovery](24-agent-interface.md#discovery)). Input and output vectors: `api/testvectors/agent-catalog.json` and
`agent-catalog.golden`, byte for byte.

- **Header:** `# profile <name>`, then ` (folder <path as written>)` when a folder entry applies, then ` · accounts: `
  and the services in id order joined by ` · `. A service's accounts are joined by `, `, the default that applies marked
  ` (default)`; `none` without accounts. A reference is `<service>@<alias>` when the profile has exactly one alias for
  the connection, else `@<label>`, else `@<id>`.
- **One line per op id** (its latest version), in op id order: the command words, two spaces, the fields or `-`, two
  spaces, the class.
- **Fields:** the required ones in the schema's order, then the optional ones by name, each in `[…]`. `name=<str>` for a
  property that allows a string, else `<int>`, `<num>`, `<bool>`; an enum of at most 8 strings as `a|b|c`; an array of
  scalars as `name=<T>...`; objects, arrays of objects and `oneOf`/`anyOf` as `name:=<json>`. Nullability isn't shown.
- **Class:** `read` or `write`, then `·critical` for an op with a critical effect (`money`, `destructive`, `security`,
  `irreversible`), then `·deny` when every connection in the view denies it, else `·ask` when any asks.

The item grammar of the generated commands is in [24](24-agent-interface.md#generated-service-commands); every parser
must pass `api/testvectors/cli-items.json`.

## The profile directory

A profile directory holds the CLI's `config.json`, `tokens.json`, `audit.json`, `notice.json` and key, and `profile.json`
(`api/schemas/profile-dir.v1.json`): `version` 1, `name`, `kind`, a login profile's `login_id` (new at every
`kelso login`), and for a child profile `child.parent`, `child.connections` (each connection as `config.toml` wrote it →
the id it resolved to at the first mint), `child.session` (`wsid`, `parent_login_id`, `created_at`) and, for a child with [a login of its
own](24-agent-interface.md#soft-and-hard-limits-per-folder), `child.own`: its `agent`, and what a person confirmed for it
besides the connections (`ops` as `config.toml` had them, `ttl` or `until_ended`). A directory without `profile.json` reads as
a login profile.

`config.toml` decodes to `api/schemas/cli-config.v1.json`; unknown and duplicate keys are refused. The schema's
description lists the rules JSON Schema can't state.

**Joining a work session.** If the presented token's own session has ended, the exchange is refused as a renewal is
(below), whatever `kelso_session` names. Otherwise a session it names is checked for lineage first: a session that is
unknown or outside the caller's lineage is `invalid_request`. One that ended, expired or went idle inside the lineage is
`session_ended` (409). A registered app joins no session: for its own token every session but the token's own is
`invalid_scope`, whether it exists or not, and for an agent it starts, a session named by id is `invalid_request`
([05](05-identity-and-tokens.md#work-sessions)).

**Renewing after a work session.** A request in an ended session is 401 `unauthenticated`, detail `session ended`. A
renewal is `invalid_grant`, with `code: session_ended` and `can_pass: false` for a client that proved who it is, unless the
session is an app's that ended by time: then the renewal succeeds in another session, and `kelso_session` in the answer
names it ([13](13-public-api-and-integrations.md#when-an-apps-access-ends)).

## Event ids and item references

`pkg/eventref` derives them ([23](23-events-and-watches.md#item-versions)):

```
event id = "evt_" + base32(SHA-256("kelso-event-v1" ‖ lp(connection) ‖ lp(item type) ‖ lp(item id) ‖ lp(item version))[:16])
item ref = "itm_" + base32(SHA-256("kelso-item-v1"  ‖ lp(connection) ‖ lp(item type) ‖ lp(item id))[:16])
```

The item version is the service's, as the service writes it. Where one version gives two events that say different things,
`#` and a variant follow it: a fixed word that the watch kind declares (`id_variants`) and that the event always shows. **An
id is made only of what every event with it shows**, whatever a data rule or the subscription's content mode leaves out.

`lp(x)` is the length of `x` as 4 big-endian bytes, then `x`; base32 is lower case without padding; each field is 1 to
4096 bytes. Neither names the source or the watch, so a batch sent again and two overlapping watches give the same event
id, and a subscription's queue keeps one copy.

An **item type** is `<connector>.<noun>` (`<connector>.<surface>.<noun>` where a connector has surfaces). A read op
declares where its items and their ids are (`identity`: `list`, `id`, and `scope` when ids are unique only within a
container named by an argument; the key is then the container and the id). A watch kind's `item.id` must equal its op's
identity, so a result and an event about one item carry the same reference. `kelso` is reserved as a connector id.

## Watch batches on the wire

[23](23-events-and-watches.md#batches-over-the-tunnel) has the frames and the ack rules. The limits
(`pkg/watchwire`):

| Limit | Value |
|---|---|
| pages in a batch | 64 |
| one page, after the broker's size caps | 4 MiB |
| all pages of a batch | 16 MiB |
| `cursor_after` | 4 KiB |
| batches without an ack, per source | 4 |
| polls in one `PollSummary` | 100 |

**Chunks.** The gateway reads tunnel messages of at most 128 KiB. A batch whose frame would exceed 64 KiB is sent as a
`WatchBatch` header (`chunks` = n, no pages) followed by n `WatchBatchChunk` frames of 64 KiB, the last one shorter, in
order and as one unit. The gateway refuses chunks out of order or of another size.

**Refused batches.** A `WatchAck` with `rejected` carries a `reason`: `too_large`, `chunking`, `foreign_source` or
`malformed`.

**Streamed pages.** `WatchBatch.streamed_pages` lists the indices of pages a stream pushed; `batch_hash` doesn't cover
it, and an index out of range is ignored. A streamed batch has no `cursor_after`: committing it leaves the source's poll
cursor alone. Its receipt is a version 2 receipt of the kind's read op whose `rh` is SHA-256 of
`"kelso-stream-v1\0" + connection + "\0" + stream kind`, since a stream message answers no request of its own, whose
`st` is the status of the stream's request (101 for a socket), and whose `respd` is SHA-256 of the encoded pages.

### Service ending at pooled workspace deletion

`RemoveStore.purpose` distinguishes `PURPOSE_WORKSPACE_DELETION` from removal alone; absent and unknown values send no
service request. `StoreRemoved.accesses` reports each connection's service and result, with unknown as the default.
The gateway checks these against its connection inventory and existing epoch-qualified confirmation. The permanent
`ServiceAccess` contract adds nonnegative `ended` and `not_known` counts; `not_ended` may now be zero. The meanings and
retention rule are in [37 Access not ended at services](37-managed-workspaces.md). This prerelease change requires
updating broker pools before gateways, and all gateways together. Provenance is a new optional `issued_here` field
inside an encrypted OAuth token bundle; an absent field is ineligible. A marked store is unavailable to ordinary
operations, even across a restart. Its format and deadline are described in [40](40-oauth-app-use.md#first-step-pooled-workspace-deletion).
