# 35. Client approvals

> **State:** built.

## Problem

By default a held call is approved only on kelso's own approval page, with the person's passkey assertion over
kelso's statement ([08 Evidence](08-approvals.md#who-may-decide)). A registered app
([ADR-0031](../adr/0031-registered-app-clients.md)) that the person uses every day (a dashboard, a phone app) can
only show its own request and open kelso's page, or cancel it. The person then leaves the app they work in for every
approval.

So a client app the person uses may be trusted to approve held calls for the person it acts for. It may be the
person's approval UI: then it decides every held call the person may decide, whoever asked (the person's agents, CLI
agents, other apps), not only its own. The client does its own step-up of the person (its own passkey, TOTP,
password or none) and sends kelso a decision signed with the client's registered key. kelso accepts it when the
owner or an admin turned the client's setting on, the person may decide the approval under policy, and the signed
decision binds exactly the statement kelso built for it. Nothing changes for kelso's own page, for rejections, or
for cancel.

## What the client is trusted with

The client becomes the person's approval surface: kelso trusts it to have shown the person the request (the
approval's summary, bound targets and preview from `GET /v1/approvals/{id}`, which gives an app that may decide its
request the preview as it gives a decider) and to have confirmed that the person, not the client or an agent,
decided. kelso can't check either; it can check, and does, that:

- the client is registered as a confidential client (`private_key_jwt`, ADR-0031 §2) whose admin-attested setting
  allows it, and the decision is signed with a key registered for that client;
- the request comes over the client's own DPoP-bound access token for that person (its subject), which holds
  `approvals:decide` because the admin granted it and the person consented to it;
- the approval is one the client reads in full (its summary, bound targets and preview), so the person never
  decides blind: the client's own request for the person, or, with the scope `approvals:read_all` the admin granted
  and the person consented to, any approval the person may decide; never another person's
  ([below](#eligibility));
- the person may decide the approval: every eligibility rule of kelso's page holds ([below](#eligibility));
- the decision names exactly kelso's statement for this approval (approval id and the statement's hash), is fresh,
  and is used once;
- the step-up the client reports satisfies what policy asks of a client's approval for this action, and an approve
  under the floor or a `human_only` rule names one (never `["none"]`).

What it can't check is the client's honesty about the step-up. That is why the setting is off by default, why
turning it on is a step-up action recorded in the audit log, and why policy can keep chosen actions on kelso's own
page.

## The setting

On the client registration (`oauth_clients`, the app's record):

| setting | default | meaning |
|---|---|---|
| `signed_approval_decisions` | `false` | The client may approve and reject held calls of the person it acts for with a signed decision ([Protocol](#protocol)). Off: the client endpoints refuse with `client_approval_disabled`. |
| `approval_max_age` | `300` (seconds) | How old a signed decision and the step-up it reports may be: `iat` and `auth_time` at most this far in the past, `exp - iat` at most this. Any positive integer; `0` (or absent) is the default. |

**Name.** Comparable registrations name a client's signed request or capability after what it signs, as a client
metadata parameter: `require_signed_request_object` and `request_object_signing_alg` (RFC 9101, JAR),
`backchannel_authentication_request_signing_alg` (OpenID CIBA), `authorization_details_types` (RFC 9396, RAR),
`dpop_bound_access_tokens` (RFC 9449). In CIBA terms the client acts as the person's *authentication device* for
kelso, and in RAR terms the decision is about one authorization detail (the held call); neither spec defines a
parameter for a client that *decides* for the user, so kelso follows the metadata style: `signed_approval_decisions`,
a boolean in snake case. The freshness setting follows OpenID Connect's `max_age` / `default_max_age` and the step-up
challenge of RFC 9470 (`max_age`, `auth_time`), prefixed with `approval_` because it applies to decisions only.
The step-up claims use the OpenID Connect names `amr` and `auth_time` (RFC 8176 method references).

**Who changes it.** An owner or admin (`admin:apps`) on `POST`/`PATCH /v1/admin/apps`, `kelso admin apps add|change --signed-approval-decisions
on|off --approval-max-age <s>`, or, at registration, the host command `kelso-gateway admin apps add --signed-approval-decisions --approval-max-age
<duration>`. Turning it on or raising `approval_max_age` is a **widening**: it needs a step-up (the request's own
passkey assertion, as every widening of an app) and is recorded in `app.changed` with the actor, the step-up and
`widening: ["signed_approval_decisions turned on"]` (or `"approval_max_age raised"`). Turning it off or lowering the
age goes ahead without one, as every narrowing of an app does: the CLI sends a change without a step-up and asks for
one only when the gateway answers `step_up_required` (its detail names why the change widens), so
`--signed-approval-decisions off` with `approvals:decide` dropped from `--scopes` needs no passkey. A change that
widens and narrows at once still needs one. The passkey page lists each item the change widens, with its value,
after the request's summary ("Widens the app: scope added: approvals:decide", "Widens the app:
signed_approval_decisions turned on"; `apps.Registry.ChangeStepUpDetails`), never what it narrows, and the change
applies only while it still widens just that (`conflict` otherwise). `app.registered` records both values.

**The scopes.** An app's token decides only with `approvals:decide`. The scope joins the app scopes, but an app may
hold it only while `signed_approval_decisions` is on: registration and change refuse `approvals:decide` in the
app's scopes otherwise (`invalid_input`), so turning the setting off means removing the scope in the same change.
The person sees the scope on kelso's consent page ("Decide approvals": with their passkey on kelso's page, or, for
an app their admin trusts with signed approval decisions, after the app's own check) and may refuse the
app; a token holds it only when the person consented to it and holds `approvals:decide` themself (a member who can't
decide approvals can't let an app decide them). `approvals:decide` is otherwise session-only (a standard,
refreshable family never holds it, [05 Scopes](05-identity-and-tokens.md)); an app's standard family keeps it
because the token alone decides nothing: every decision needs the app's signature over a fresh step-up.

`approvals:read_all` makes the app the person's approval inbox: it reads, in full, every approval the person may
decide, not only its own requests, and decides them as above ([Eligibility](#eligibility)). It is granted the same
way: an app may hold it only while `signed_approval_decisions` is on and only with `approvals:decide` (otherwise
`invalid_input`), adding it to the app's scopes is a widening (`scopes added`, step-up), the person sees it on the
consent page ("See all your approvals") and may refuse it, and a token holds it only for a person who holds
`approvals:decide` themself. It is not session-only: it reads, and the reads are bounded by the person and by the
setting, which kelso asks on every read, so a token issued before the admin turned the setting off reads only the
app's own requests again.

The app's scopes are asked the same way: on every read, statement and decision kelso reads the app's current
scopes, not only the token's. An app whose admin removed `approvals:read_all` reads and decides only its own
requests at once, with the tokens it already holds; one whose admin removed `approvals:decide` decides nothing
(`insufficient_scope`), sees its own requests as their requester (no preview, `can_decide` false), and a decision
it recorded no longer counts at execution, as when the setting is turned off.

**Name.** A delegated scope that widens a read from the client's own items to everything the signed-in user may
access follows the `*.Read.All` form of delegated permissions (Microsoft Graph: `Mail.Read` reads the user's own
mail, delegated `*.Read.All` permissions reach what the user may access, never more than the user): here
`approvals:read` reads the app's own requests and `approvals:read_all` every approval its person may decide, in
kelso's `area:action` style.

## Protocol

Two calls, both with the client's own access token for the person (DPoP-bound, `approvals:decide`):

1. `POST /v1/approvals/{approval}/client-statement` builds kelso's statement for the approval now, exactly as for
   kelso's page ([06 Approval statement](06-broker-protocol-and-grants.md#approval-statement): workspace, approval,
   connection, op, effects, chain, descriptor and request hashes, bound targets and their hashes, broker, a fresh
   16-byte nonce, `iat` now and `exp` at most 10 minutes later and never past the approval's own expiry), stores it,
   and returns it. No WebAuthn challenge is created. One approval per statement: a client never signs a batch.
   The statement is bound to its builder: only a decision from the same app for the same person may use it, and a
   statement built for kelso's page is never usable by a client.

   ```json
   {
     "approval": "apr_01JF…",
     "statement": "<base64url of the dCBOR statement bytes>",
     "statement_hash": "<base64url of SHA-256(statement bytes)>",
     "broker": "brk_01JF…",
     "expires_at": "2026-12-15T10:10:00Z"
   }
   ```

   The client shows the person the approval (the same fields kelso's page shows, from `GET /v1/approvals/{id}` or
   the list, both with the preview for an approval the client may decide) and may decode the statement to check it
   against what it shows: it is the same CBOR kelso's page decodes (`api/cddl/approval.cddl`).

   With `approvals:read_all`, `GET /v1/approvals?status=pending` is the person's inbox: every pending approval the
   person may decide (each with `can_decide` and the preview) and the app's own pending requests. The list's other
   filters (`connection`, `op`, `requester`, `since`, `until`, `cursor`, `limit`) work as for any caller.

   The inbox also comes as events, so the app shows a new request at once: the app's own subscription
   (`POST /v1/subscriptions` with `system_types`, read by pull, long-poll, SSE or a webhook as any subscription)
   receives the lifecycle events of every approval its person may decide, not only of its own requests:

   | type | `subject` | `data` |
   |---|---|---|
   | `approval.requested` | the approval id | `op`, `connection` (id), `call` |
   | `approval.decided` | the approval id | `verdict` (`approve` or `deny`; for a service's own question `answer` or `deny`) |
   | `approval.cancelled` | the approval id | `by` (who cancelled, or `system`), `app` when an app did |
   | `approval.expired` | the approval id | none |
   | `approval.executed`, `approval.failed` | the approval id | `status`, `code` |

   As every system event they carry ids and codes, never content: the app reads the approval
   (`GET /v1/approvals/{id}`) to show it. Delivery follows `GET`'s rule, checked for each event when it is
   delivered, not when it is queued: the reader must be the app's own token for the person with
   `approvals:read_all`, the app must have the setting on, and the person must be able to decide the approval.
   Another person's approval never reaches the app; a token of the app without the scope doesn't receive these
   events (they stay queued for one with it, until they expire); and once the setting is off, nothing more is
   delivered, not even what was queued before. They are queued (visibility scope `approvals:read_all`) only for the
   subscriptions of apps with the scope and the setting, owned by a person the resolver names as an approver (any
   person without a resolver).

2. After its own step-up of the person, the client signs a **decision** and sends it:

   `POST /v1/approvals/{approval}/client-decision` with `{"decision": "<compact JWS>"}`. The answer is the approval,
   as `POST /v1/approvals/{approval}/decision` gives it.

   A **reject** needs no statement, as a deny on kelso's page needs none: the client may skip step 1 and leave
   `st_hash` out. That is the only way to reject a request too large to be approved
   ([08 Approval fatigue](08-approvals.md#approval-fatigue)), for which `client-statement` answers `invalid_input` with
   the detail `too_large`. An
   approve without `st_hash` is refused.

### The signed decision

A compact JWS (RFC 7515) signed with a key in the client's registered JWKS (inline or from its JWKS URL, the same
keys as its `private_key_jwt` assertions).

Header:

| member | value |
|---|---|
| `typ` | `kelso-approval+jwt` (explicit typing, RFC 8725 §3.11; anything else is refused, so a client assertion, an ID token or a DPoP proof never passes as a decision) |
| `alg` | `ES256` or `EdDSA` (the client key algorithms kelso accepts; never `none`, HMAC or RSA) |
| `kid` | the registered key's `kid` (may be absent only when the client has exactly one key) |

No other key-locating header (`jwk`, `jku`, `x5u`, `x5c`) is accepted.

Claims (all required unless marked; unknown members are refused):

| claim | value |
|---|---|
| `iss` | the client id (`app_…`), the app the access token was issued to |
| `aud` | kelso's issuer identifier, exactly (a string, or an array holding only it) |
| `sub` | the approving principal: the person's user id (`usr_…`), the subject of the client's access token |
| `aid` | the approval id, the same as the path's |
| `st_hash` | base64url (no padding) of SHA-256 of the statement bytes from `client-statement`; a reject may leave it out (`null` counts as left out, an empty text is refused) |
| `decision` | `approve`, `answer` or `reject`. `answer` is for a service's own question (`kind: service`), and only for that: `approve` is refused there |
| `amr` | the step-up methods the client used, a non-empty array of `passkey`, `totp`, `password`, or `["none"]` alone |
| `auth_time` | when the step-up happened (NumericDate); required unless `amr` is `["none"]`, where it is ignored |
| `iat` | when the decision was signed (NumericDate) |
| `exp` | when it stops being valid (NumericDate) |
| `jti` | a unique id, 1–128 printable ASCII characters |

Example (claims, before signing):

```json
{
  "iss": "app_01JF8Q4N3T7W2X",
  "aud": "https://kelso.example.com",
  "sub": "usr_01JF8Q2C6M1K9R",
  "aid": "apr_01JF8QA5V3B6YD",
  "st_hash": "o2Vl7Q4yH0cCq9rM8M9a0mJ3m1kq8vQe3G1nZr4s2bE",
  "decision": "approve",
  "amr": ["passkey"],
  "auth_time": 1765793998,
  "iat": 1765794000,
  "exp": 1765794120,
  "jti": "5b0e1f0c-4b8e-4f7b-9a43-3e6c2d1f8a77"
}
```

```http
POST /v1/approvals/apr_01JF8QA5V3B6YD/client-decision HTTP/1.1
Authorization: DPoP eyJ…
DPoP: eyJ…
Content-Type: application/json

{"decision": "eyJ0eXAiOiJrZWxzby1hcHByb3ZhbCtqd3QiLCJhbGciOiJFUzI1NiIsImtpZCI6ImsxIn0.eyJpc3Mi….MEUCIQ…"}
```

A statement of an answer has `dec: "answer"`, and its `bind` has one member per question beside those the approval shows:
`service_answer.1` and so on, with `choice 2`, `accept` or `decline`. A client that compares `bind` with the approval
compares these with what its user chose.

### Verification

In this order; the first failure answers:

1. **Caller.** The access token is the client's own token for a person: the app is set on it, its subject is a user,
   no agent is in between (an agent the app minted never decides), it holds `approvals:decide` and is DPoP-bound.
   Otherwise `insufficient_scope`.
2. **Setting.** The app is active and `signed_approval_decisions` is on; otherwise `client_approval_disabled`.
3. **Signature.** The JWS parses strictly (three base64url parts, JSON header and claims without duplicate or
   unknown members), `typ` and `alg` as above, `kid` names a registered key of this client (for a JWKS URL, an
   unknown kid refetches the set once, rate-limited, as client authentication does), and the signature verifies.
   Otherwise `client_decision_invalid` with detail `signature`.
4. **Claims.** `iss` is the token's app, `aud` kelso's issuer, `sub` the token's user, `aid` the path's approval,
   `decision` and `amr` valid; otherwise `client_decision_invalid` / `claims`. With `approval_max_age` as *M* and
   the 5 s clock allowance kelso uses for proofs: `exp` is in the future, `iat` not in the future and not older than
   *M*, `exp - iat` at most *M*, and (unless `amr` is `["none"]`) `auth_time` not after `iat` and not older than
   *M*; otherwise `client_decision_invalid` / `expired` (or `step_up_stale` for `auth_time`).
5. **Eligibility** ([below](#eligibility)). The client reads the approval (its own request for the person, or, with
   `approvals:read_all`, any approval the person may decide) and the person may decide it: `not_found` otherwise,
   `insufficient_scope` (`own request`) for the person's own request through the client without `allow_self`.
6. **Policy on client approvals.** The approval's approver spec may require more of a client's approval
   ([Policy](#policy)): `kelso_page_only` refuses with `client_approval_refused` / `kelso_page`; an approve with
   `amr` `["none"]` under the floor or a `human_only` rule, or one whose `amr` doesn't meet a `client_step_up`
   list, refuses with `client_approval_refused` / `step_up`.
7. **Statement, replay, decision** in one transaction, with the approval row locked: the approval is open
   (`approval_expired`, `approval_closed` otherwise, as on kelso's page); a statement kelso built for this approval
   has SHA-256 equal to `st_hash`, was built by this client for this person, is unused and unexpired, and still
   describes the approval exactly (`conflict` / `statement`, or `approval_expired` when it expired; not for a reject
   without `st_hash`, which uses up no statement); the client's
   `jti` is spent (kept until `exp`, in the same per-client table as its assertion `jti`s, under a separate hash
   domain), a second use is `client_decision_invalid` / `replayed`; the statement is consumed; the decision is
   recorded; an approve that reaches the quorum makes the approval `approved`, a reject ends it `denied` and deletes
   its sealed input; the `approval.decided` audit entry is appended.
8. After the commit, waiters wake and `approval.decided` is emitted. An approved approval then executes exactly as
   after a passkey approval: the same claim, re-decision at execution and exactly-once execution
   ([08 State machine](08-approvals.md#state-machine)).

A pending approval is never edited by any of this: the statement binds what the approval holds, and a request that
needs a change is cancelled and asked again.

### Eligibility

A client decides only what it reads in full, so the person never decides blind:

- **its own requests** for the person: held calls the same app made through its own token, for this person or for
  an agent in this person's chain, which the app reads as their requester (ADR-0031 app isolation);
- with **`approvals:read_all`**, every approval the person may decide, whoever asked: the person's agents, a CLI
  agent, another app, another member's request routed to the person. The app reads them as the person's inbox
  ([The setting](#the-setting)): `GET /v1/approvals/{id}` and the list give each with the preview a decider sees.

Anything else is `not_found` to the client endpoints and to `GET`: another person's approval (one only another
person may decide) is never visible to the app, whatever its scopes. Without the setting on, `approvals:read_all`
reads nothing beyond the app's own requests. App isolation is kept by this explicit grant: the admin turns the
setting on and gives the scope with a step-up (audited in `app.changed`), and the person consents to it.

- **Two-person holds** (`kelso.policy.activate@1`, `kelso.settings.*`, `kelso.team.member@1`) are decided through
  a client as on kelso's page: never by their requester's user (their own request isn't theirs to decide, so the
  app doesn't see it), and by another owner or admin, who counts as one decider (quorum counts distinct people).
  They are floor and `human_only` actions, so the approve must report a step-up ([Policy](#policy)).
- **An owner's widening** of their own personal connection (a held activation that widens it) stays on kelso's
  page: the hold sets `kelso_page_only`, so the app reads it but its decision is refused
  (`client_approval_refused` / `kelso_page`).

The decider is the person: `Decider{User: the token's user}`, with every check of kelso's page:

- the approver spec (roles, users, connection owner) and the token's connection and op constraints;
- never the person's own request unless the rule sets `allow_self` (and never under the floor's `human_only`); a
  request the same client made for the person through its own token is the client's, which the person may decide,
  as on kelso's page ([08 An app's request](08-approvals.md#who-may-decide));
- the approvers resolved now: a person whose role no longer qualifies is refused even when the token's
  roles are stale;
- quorum counts distinct people: a client approval and a passkey approval of the same person count once.

### Policy

By default the setting alone decides: any action whose approval the person may decide, the client may approve for
them. A rule's `approvers` may ask more of a client's approval for the actions it matches:

```yaml
rules:
  - id: payments-on-kelso
    match: { connection: [stripe-live], tier: [op] }
    outcome: ask
    approvers: { roles: [admin], kelso_page_only: true }   # only kelso's own approval page, with a passkey
  - id: merges-with-a-strong-step-up
    match: { op: { id: [github.pull.merge] } }
    outcome: ask
    approvers: { connection_owner: true, client_step_up: [passkey, totp] }
```

- `kelso_page_only: true`: the approval is decided on kelso's own page only; a client's approve or reject is
  refused (`client_approval_refused` / `kelso_page`). kelso sets it itself on an owner's held widening of their own
  personal connection. The client still cancels its own requests.
- `client_step_up: [...]`: a client's approve counts only when its `amr` names one of these methods (a reject is
  accepted with any step-up, as a deny on kelso's page needs no passkey).

`amr` `["none"]` stays acceptable by default, except under the floor and a `human_only` rule: there the person
must have been stepped up, so an approve with `["none"]` is refused (`client_approval_refused` / `step_up`) and,
at execution, doesn't count.

Several asking rules combine as approver specs do: `kelso_page_only` if any rule sets it; `client_step_up` is the
intersection of the lists that are set (an empty intersection leaves only kelso's page). Setting either narrows,
removing either is a widening of the policy (step-up, and the two-person rule's hold where it applies).

### Audit

`approval.decided` keeps its members (`approval`, `decider` (the person), `decision` (`approve` or `deny`; for a service's own question `answer` or `deny`),
`statement` (the exact bytes; none for a reject without `st_hash`), `call`, `chain`, `connection`, `op`, `floor`) and adds, for a client decision:

| member | value |
|---|---|
| `via` | `client` |
| `app` | the client id |
| `client_decision` | the compact JWS as received |
| `client_key` | `{ "kid": …, "jkt": RFC 7638 SHA-256 thumbprint of the key that verified it, "jwk": that public key (RFC 7517, without `kid`) }` |
| `amr` | the step-up methods the client reported |
| `auth_time` | the step-up time (RFC 3339), absent for `["none"]` |

`evidence` and `credential_id` are empty (there is no passkey assertion). The decision row
(`approval_decisions`) records the app (`via_app`), the reported step-up methods (`step_up`) and the JWS as its
evidence, so the approval's view shows "approved via <app>" (`via_app` on each decision).

`client_key` alone ties nothing to the app: a forged entry could record any key with a JWS it signed. So kelso
logs the app's key sets. `app.keys_seen` (kind `admin`) records a set the app was registered with, changed to
(inline JWKS or a new JWKS URL, in the same transaction as `app.registered` or `app.changed`), or served at its JWKS
URL, the first time kelso uses it, before accepting anything signed with it:

| member | value |
|---|---|
| `app`, `client_id` | the app |
| `source` | `jwks` (inline) or `jwks_url` |
| `jwks_url` | the URL, for `jwks_url` |
| `keys` | `[{ "kid": …, "jkt": RFC 7638 thumbprint, "jwk": the public key (without `kid`) }]`, in `kid` order |

A set is logged once: `oauth_clients.keys_logged` holds the digest of the last set logged (SHA-256 over each key's
`kid` and thumbprint), and each instance remembers the sets it saw logged. A decision signed with a key of a
fetched set is accepted only after that set's entry is written, so the key's `app.keys_seen` entry always comes
before the decision's `approval.decided` entry.

`app.keys_seen` can't be erased, as `passkey.registered` can't. Retention keeps an app's newest `app.keys_seen`
entry, and an older one until the set that replaced it was logged at least `core.AppKeySetLifetime` (an hour, how
long kelso uses a fetched set) before the cut-off, so a decision still within retention keeps the entry its key
rests on (`audit.Config.AppKeysGrace`).

`kelso audit verify-approval` (a bundle or `--export`) verifies a client decision offline: the JWS against
`client_key.jwk`, the key's thumbprint against `jkt`, the claims against the entry (`iss` the app, `sub` the
decider, `aid` the approval, `decision`, `st_hash` the statement's hash (a reject without one: the entry has no statement), the entry's time within `iat`…`exp`), and
the key against the app's log: an `app.keys_seen` entry of the same app, earlier in the log, must list a key with
that thumbprint (computed from the logged JWK, which must equal the entry's `jkt`). Any earlier set counts, not only
the latest: instances use a fetched set until their cache entry expires. When the app's latest set before the
decision no longer held the key (it was rotated out), the decision still verifies and is flagged: the result names
the replacing entry (`key_replaced_by`) and a note says to check the app's key change. The bundle
(`GET /v1/audit/approvals/{approval}`) carries the app's `app.keys_seen` entries with their inclusion proofs in
`app_keys`, as it carries `passkey.registered` entries in `passkeys`; an export carries them in place. It reports
the method `client`, the app, the key thumbprint, `amr` and `auth_time`, and notes that the step-up is the app's
claim, which kelso can't check. Like the passkey registration a passkey decision rests on, the key entry is the
gateway's word, in the same log: a forger must then forge two entries of the signed log, not write one.

Every refused client decision from an app's token is audited as `approval.client_refused` with `approval`,
`decider`, `app`, `problem` (the code) and `reason` (the detail, or the code when it has none), never the JWS or
the body: an invalid decision (`client_decision_invalid`: a bad signature or claims, expired, a stale step-up, a
replayed `jti`), a body the route doesn't take (`invalid_input`, with a fixed reason that never quotes the body;
only after the caller authenticated as for the route), a statement that isn't the approval's (`conflict`, a wrong
`st_hash`), an approval no longer open, a person who may not decide it and a decision the policy keeps on kelso's
page. So a client sending forged, replayed or malformed decisions shows in the log. A malformed approval id isn't
logged, and an internal error is no refusal. The entry is written on its own, after the refusal, and never fails the
call.

### Errors

| code | status | when |
|---|---|---|
| `client_approval_disabled` | 403 | the client's `signed_approval_decisions` is off, or the app is disabled |
| `client_decision_invalid` | 401 | the JWS fails a check; `detail` names it: `signature`, `claims`, `expired`, `step_up_stale`, `replayed` |
| `invalid_input` | 400 | `client-statement` with detail `too_large`: the request can't be approved, only rejected, without `st_hash` |
| `client_approval_refused` | 403 | policy asks more of a client's approval; `detail`: `kelso_page` or `step_up` |
| `insufficient_scope` | 403 | not the client's own token for a person, or without `approvals:decide` (in the token or, now, in the app's scopes) |
| `not_found`, `approval_expired`, `approval_closed`, `conflict` | as on kelso's page | the approval or its statement |

No error quotes a value from the JWS.

The decision body is read exactly: one object whose only member is `decision`, a non-empty string. Another member,
a repeated one, a case- or Unicode-variant spelling of `decision`, or data after the object is `invalid_input`
before anything is checked. It isn't a step-up body (the app's signature, not a passkey, confirms it); what an
admin confirms with a step-up for an app (`signed_approval_decisions`, `approval_max_age`, `approvals:decide`
and `approvals:read_all` among the scopes) is shown in that step-up's statement, and none of it is opaque.

### What a recorded decision means later

- **Key removal.** A client with a JWKS URL is verified against kelso's cache of that set (fetched sets are used
  for an hour, as for its `private_key_jwt` assertions): a key removed from the set still verifies new decisions
  until the cache entry expires. Any change to the app drops its cached sets on the instance that made it; turning
  the setting off stops new decisions at once.
- **After the decision (today; [a planned change](#what-may-end-an-approval) replaces the part about revoking).** A
  recorded client decision is the person's decision at that time. It still counts at execution after the person revokes the app's grant or the app rotates its key: the re-decision at execution
  checks that the app still has the setting on and that the policy still accepts the decision, not the grant or
  the key. To stop an approved call, turn the setting off, remove `approvals:decide` from the app, or disable the
  app before it runs. The audit entry keeps the key that verified the decision, and the key's `app.keys_seen` entry
  stays in the log, so it stays verifiable after a rotation.

## What stays as it is

- kelso's own approval page, the passkey path (`/v1/approvals/statements`, `/decision`, `/decisions`), upstream
  confirmations and batches: unchanged. A client's statement and a page's statement for the same approval are
  independent; whichever is used first decides, and the other is then refused (`approval_closed`).
- Deny on kelso's page and `cancel` (the client cancels its own requests): unchanged.
- A client with the setting off sees no difference.

## With and without a kelso account

A person may use the app with their existing kelso account, or, in a managed workspace, without having one. The decision
is the same in both cases: a request of its own, made with the person's token and signed by the app, and logged as that
person's decision `via` the app ([Audit](#audit)).

| | With a kelso account | Without one |
|---|---|---|
| State | built | built, with the assertion grant of [37](37-managed-workspaces.md#acting-for-a-user) |
| Turned on by | an owner or admin of the workspace, on the app's registration, with a step-up | the gateway's operator, for the managing app |
| Allowed by | the person, on the consent page | the product, which answers for the person's agreement |
| Ended by | the person (revokes the app), an admin (setting, scope or app) | the product, or the operator (scopes or stop) |

Two things are missing for people with an account:

- **Planned: a choice of its own at consent.** The page lists `approvals:decide` and `approvals:read_all`, but the person
  can only allow or refuse the app as a whole. Both become a separate choice, off until the person turns it on: "let
  this app approve for me". Without it the app is still connected, and opens kelso's page for approvals. The person
  can change the choice later on the Apps page. Turning it on there is a widening and needs a step-up.
- **Planned: an app the operator offers to all workspaces.** Today an app is registered in each workspace, keys and
  scopes included. The operator could register it once. An owner or admin of a workspace then allows it there with a
  step-up, `signed_approval_decisions` named separately, and each person still consents for themself. Offering an app
  gives it no access. A used `jti` is remembered across all workspaces, because the app's keys are the same in each.

### What may end an approval

Planned, together with the two points above. **What an app may do for a person is the intersection of what the operator
offers, what the workspace allowed, and what the person chose.** kelso reads all three at every use, never from the token
alone:

| Change | Effect |
|---|---|
| The operator adds a scope or the approval setting to an offered app | none, until the workspace allows it with a step-up and then the person consents |
| The person turns the choice off, or revokes the app | both approval scopes end at once, for tokens and agents that already exist and for the inbox |
| A workspace turns the setting or the app off | the same, for everybody in that workspace |
| The operator stops the app | all its access ends, in every workspace |
| The app's key is rotated | recorded decisions still count; a removed key verifies no new one once the [cached key set](#what-a-recorded-decision-means-later) expires |

When one of the three ends, the decisions made through it that haven't run yet stop counting, for the deciding person,
workspace and app. This is recorded with the change, so allowing the app again doesn't bring an old decision back.
**It isn't a veto.** Other people's decisions, and the same person's on kelso's page, stay valid. The call runs only if
the decisions that remain satisfy the policy as it is then; otherwise the approval fails, as any that no longer
satisfies its rule ([08](08-approvals.md#state-machine)), and nothing is sent. What was already sent can't be recalled.

This changes a rule that is built: today such a decision still counts after the person
[revoked the app](#what-a-recorded-decision-means-later).

## In a managed workspace

Built ([37](37-managed-workspaces.md#approvals-in-the-product)). The person has no kelso account, and the app gets its
token with an assertion instead of a consent. Every rule above stays the same, with the replay exception below, and:

- the first assertion creates the app's local record. The operator, not an admin of the workspace, allows signed
  decisions by including `approvals:decide` in the managing app's ceiling; the ordinary client's separate setting is
  not read. The default decision freshness is five minutes. `approvals:read_all` is not offered to managing apps;
- the operator's ceiling and stop are checked at the decision and again before the approved call is sent, so stopping
  the app also stops calls it already approved;
- there is no owner, no second person and no kelso page to fall back on. A policy whose approvals nobody could decide
  is refused when it is set;
- the app's decision keys belong to its **act** key set, and a used `jti` is remembered across all of the app's
  workspaces.

**Replay exception for managing apps.** Their keys and app-wide replay records belong to the identity side, which a
workspace transaction cannot access. After signature and eligibility checks kelso durably spends the decision's `jti`
on the identity side first. Then the workspace transaction keeps its own replay check and atomically consumes the
statement, records the decision and appends the audit entry. The transactions never nest and no new database-role
access joins them. If the last step fails, nothing is approved, and the global signature stays spent.

When the answer is lost or the last step fails, the product reads the approval. If it is still pending, it signs a new
decision with a fresh `jti` over a statement that is still valid, or obtains a new statement. Repeating the spent signed
decision gets `client_decision_invalid` with `detail: replayed`, never another decision. A statement is consumed only
by the workspace transaction that records the decision. Public act keys are logged as `app.keys_seen` in that
workspace before a decision using them is accepted, so offline verification uses the ordinary evidence format.

## Fixed bounds

- The statement's lifetime (at most 10 minutes) is the statement's own protocol bound
  ([06](06-broker-protocol-and-grants.md#approval-statement)); a decision can't outlive its statement.
- `ES256` and `EdDSA` only: the algorithms of the client keys kelso registers (ADR-0031 §2).
- The 5 s clock allowance is the one kelso uses for every proof it receives.
