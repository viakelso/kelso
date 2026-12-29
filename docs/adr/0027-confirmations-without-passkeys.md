# ADR-0027: An explicit tenant mode confirms step-ups and approvals with a fresh upstream sign-in instead of a passkey

- Status: accepted
- Date: 2026-12-06; amended 2026-12-16 (§1 `per_person`, §8 deprovisioning events)
- Deciders: owner, maintainers
- Related: [05 Confirmations](../design/05-identity-and-tokens.md#confirmations),
  [08 Who may decide](../design/08-approvals.md#who-may-decide),
  [04 Upstream confirmations](../design/04-threat-model.md#upstream-confirmations),
  [ADR-0010](0010-own-token-service.md), [ADR-0022](0022-broker-verified-approvals-later.md),
  [ADR-0026](0026-one-generic-upstream-oidc.md)

## Context

Every action that widens access or lets a held call run needs a **confirmation**: a fresh act by the person, bound to
the exact thing confirmed. Without this decision that is always a passkey assertion:

- step-up for widening requests (policy activation, credentials, broker approval, adding passkeys), including the
  CLI's browser hand-off;
- approving a held call (the approval statement or batch);
- confirming a device-flow code and the consent page's decision (which also makes a `top` token fresh).

Some deployments can't use passkeys: managed browsers with WebAuthn disabled, shared kiosks, policies that require
the company identity provider for every authentication, or people without a suitable authenticator. Passkeys stay
the default, and a mode must exist where confirmations work without passkeys, through the upstream OIDC provider
([ADR-0026](0026-one-generic-upstream-oidc.md)) with fresh-login checks.

A plain "log in again" weakens three properties a passkey assertion has: it is bound to the exact statement (the
challenge is the statement's hash), it is fresh (a new signature per challenge), and it can't be replayed (the gateway
consumes it). The design below keeps each of them, and states what is lost.

## Decision

### 1. Two methods, and a per-person setting, chosen explicitly

The tenant setting `confirmations.method` is `passkey`, `upstream` or `per_person` (the default):

- `passkey` and `upstream` are **exclusive**: in `upstream` mode the gateway refuses passkey assertions for
  confirmations, and in `passkey` mode it refuses upstream confirmations (`confirmation_method_mismatch`).
- `per_person` lets **each person confirm in the strongest way they have**. A passkey is **always accepted** from
  anyone who has one and is their default: it is never weaker than the provider. Someone without a passkey confirms
  at the provider when its settings can take confirmations (`acr_any` or `amr_any` set, or password-only sign-ins
  allowed: `upstream.Settings.CanProve`). Whether a confirmation at the provider proves enough is decided by **that
  confirmation's own fresh ID token** (the relying party's `acr_any`/`amr_any` check and `upstream.Settings.Proves`,
  the rule of §6), never by an earlier sign-in: nothing is stored about how strong a person's sign-ins were, so a
  weaker sign-in can neither move a person to another method nor lower what a later confirmation needs. People who
  sign in through another company's provider behind a broker usually carry no `amr`: their confirmations at the
  provider are refused, and they confirm with a passkey. Without a provider, or with neither `acr_any` nor `amr_any`
  set (and password-only sign-ins refused), `per_person` is the same as `passkey`, which makes it a safe default.

A caller may ask for either method (`method` on `POST /v1/confirm` and the statement) where the setting takes it; the
provider is refused (`confirmation_method_mismatch`) before any round trip when its settings can't take
confirmations. There is no automatic fallback from a failed provider round trip to anything weaker. `GET /v1/me` names
the caller's default (`confirmation_method`) and says when that is a passkey they don't have yet (`passkey_needed`);
the web admin then asks them to add one. **A sign-in never adds a passkey by itself**: a first passkey takes a step-up
(at the provider, where that confirms), an enrol code or invite, or under the floor passkey an approved
`kelso.passkey.enrol@1` (§7). A session that could add one would turn a sign-in into a credential that confirms
(a weak sign-in followed by a passkey added without a step-up would approve a hold).

The floor passkey of §7 is a separate setting under both `upstream` and `per_person`: it adds a passkey to an upstream
confirmation of a floor action and never replaces one. Sign-in is a separate setting too: upstream sign-in can be on in
`passkey` mode, as 05 always allowed. Statements, `approval.decided` and `step_up` entries name the method used
(`method`), and the settings, CLI and web copy name the three choices.

### 2. Binding an upstream confirmation to the exact thing confirmed

1. The gateway creates a **confirmation challenge** for one user and one purpose (`step_up`, `approval`, `device`,
   `consent`, `link`), holding `bound`, the 32-byte hash that the passkey would have signed: the step-up request
   hash, `SHA-256("kelso-approval-v2" ‖ st)` for an approval statement or batch, or the hash of the device or
   consent decision. A batch is confirmed under the purpose `approval` like a single statement: `st` itself tells
   them apart (a batch is a map with `items`), and its hash is what binds the confirmation. The challenge also
   stores the method, the web session that started it, the hash of the browser's binder cookie, the PKCE verifier
   (encrypted), the `state` (hashed), `created_at` and `exp` (at most 5 minutes, and never after the statement's own
   `exp`), and, for a floor action (§7), `upstream_ok_at` and the hash of the accepted ID token. A challenge is
   started only by a same-origin `POST` from the page that shows what is confirmed. Passkey confirmations use the
   same challenge record, so both methods share one store, one expiry and one single-use rule.
2. The OIDC `nonce` is derived, not random: `nonce = base64url(SHA-256("kelso-upstream-confirm-v1" ‖ lp(purpose) ‖
   lp(challenge_id) ‖ bound))`, where `lp` is a 4-byte length prefix. Anyone holding the audit log can recompute it.
3. The authorization request has `scope=openid` plus the provider's `extra_scopes` (default none; a provider such as
   Zitadel may need one to scope the sign-in to an organization, and a change to them is held like the issuer), so
   the ID token carries few personal claims; `prompt=login`, `max_age=0` (fixed, not a setting),
   `response_mode=query`, the derived `nonce`, PKCE S256, a random `state`, and `acr_values` when the admin
   configured requested values. `acr_values` is only what kelso asks for; what it accepts is `acr_any` below.
4. The callback (`/auth/upstream/callback`) accepts the response only when all of these hold:
   - it is a `GET` with the response in the query; a `form_post` or fragment response is refused;
   - `state` matches an unused, unexpired challenge, and the request comes from the **same browser** that started
     it: it carries the binder cookie whose hash the challenge holds. The binder (`__Host-kelso-upstream`, 32 random
     bytes, `SameSite=Lax`, `HttpOnly`) is set once per browser, only when absent, and reused by every challenge
     that browser starts, so two challenges open in two tabs don't overwrite each other. The web session cookie is
     `SameSite=Strict` and isn't sent on the provider's redirect back, so the binder carries the binding; the
     challenge itself names the user and the session that started it. A stolen or forwarded callback URL is useless
     in another browser;
   - the RFC 9207 `iss` parameter, when the provider advertises it, equals the configured issuer;
   - the code exchange succeeds with the PKCE verifier and the client's authentication;
   - the ID token's signature verifies with a key from the provider's JWKS (algorithms RS256, PS256, ES256, EdDSA
     only; never `none` or HMAC), `iss` is the configured issuer, `aud` contains the client id, `azp` is the client
     id when present, a token with more than one audience and no `azp` is refused, `exp` and `iat` are valid;
   - `nonce` equals the derived value for this challenge;
   - `(iss, sub)` is the challenge user's link;
   - `auth_time` is **present**, not earlier than `created_at − skew` (default 60 s, at most 120 s), and **strictly
     later** than the `auth_time` of the last token accepted for this link (`oidc_links.last_auth_at`, updated in
     the same transaction): the person authenticated at the provider after the challenge existed, and one provider
     authentication confirms at most one challenge, even when two challenges were created inside the skew. A
     provider that omits `auth_time` can't be used for confirmations;
   - `acr` is in `acr_any` and `amr` intersects `amr_any`, for whichever the admin configured. **Unless the admin
     allowed password-only providers** (§6), at least one of the two must be configured, and a token whose `amr` is
     only `pwd` is refused. These hold **confirmations only**: a sign-in's strength is the provider's policy (its
     login policy, its second factor), and a sign-in proves no more than the session it starts. Holding sign-ins to
     them locked people out of providers that send `amr` only after a second factor they ask for on their own
     schedule.
5. The callback exchanges the code and verifies the token **before** it opens a transaction (no provider call holds
   a database transaction). It then **consumes** the challenge (`used_at IS NULL` in the update, so of two concurrent
   callbacks one wins) and does the confirmed thing **in one transaction**: it records the approval decision through
   `ApprovalService.Decide`, decides the device or consent request, or marks a step-up challenge confirmed. It never
   takes the statement or request from the browser: it uses the one stored with the challenge. For a floor action
   with the floor passkey on, it only marks the upstream half (§7).
6. **Step-up** keeps the request in the client, as in R1. The web admin opens the provider round-trip in a popup, so
   the page that made the widening request keeps it in memory. kelso's pages send
   `Cross-Origin-Opener-Policy: same-origin`, so once the popup has been at the provider its `window.opener` is gone
   and the return page can't message the starting page directly. The starting page learns the result from the
   gateway instead: it polls `GET /v1/confirm/{challenge}` with its session, and the return page also posts the
   challenge id on a same-origin `BroadcastChannel` so the poll answers at once; `postMessage` to the opener is used
   only when an opener still exists. COOP is not weakened. The return page then closes. The client repeats the
   original request with a step-up of the form `{challenge_id, method: "upstream"}`, and `VerifyStepUp` spends that
   confirmed challenge against the request's hash, once. The CLI's browser hand-off polls the challenge and then
   repeats its request the same way.

### 3. Replay

- A challenge is single-use (`used_at`), and the SHA-256 of every accepted ID token is kept in a consumed set, so one
  ID token can't confirm twice, even across challenges. Entries are swept once the token's `exp` plus the skew has
  passed, when the token would be refused anyway.
- `auth_time` must move forward per link (§2.4), so a provider session that hands out several tokens for one
  authentication confirms one challenge only.
- The derived nonce makes an ID token useless for any other challenge, purpose or statement.
- An ID token stored in the audit log can't be used to sign in: sign-in needs a fresh `state`, PKCE verifier and
  nonce.
- An approval statement still expires 10 minutes after it is built, and execution after that needs a new
  confirmation, as with passkeys ([08](../design/08-approvals.md#state-machine)).

### 4. Downgrade

- **Changing the method** is either the host command
  `kelso-gateway admin confirmations set passkey|upstream|per_person` (host access is already the root of trust, as
  for enrol codes) or `PUT /v1/admin/settings/confirmations` by an owner with a confirmation in the **current**
  method **and approved by a second owner or admin**, always, whether or not the two-person rule is on. A tenant
  with one admin changes the method with the host command only. It is an audit entry, every user sees a notice for 7
  days, and every open challenge and every built but unsigned statement is invalidated at once (each challenge
  records its method and is checked against the current one when spent).
- Switching to `passkey` through the API is refused unless the acting owner has a passkey, so the API can't lock the
  tenant out. The host command can always switch and prints an enrol code.
- **Weakening upstream requirements** (clearing `acr_any` or `amr_any`, allowing password-only providers, turning
  the floor passkey off, raising the skew, widening the provider's allowed egress hosts) is a widening: a
  confirmation in the current method, approval by a second owner or admin as for the method, and an audit entry.
  Turning the floor passkey off needs the passkey as well (§7).
- **Changing the issuer or the client** is host-only while the method is `upstream` or `per_person`
  (`kelso-gateway admin upstream set`): whoever controls the provider would otherwise confirm the switch to a
  provider they also control. Removing the provider is refused only under `upstream`: under `per_person` everyone
  then confirms with a passkey. In `passkey` mode it goes through the API with a passkey step-up and a second person.
  A new issuer removes every link, so every user links again (by enrol code for the owner, by invite for others). A
  new client at the same issuer keeps the links only when the provider gives the same `sub` to the new client;
  providers with pairwise subject identifiers don't, and the links then stop matching and must be made again. The
  settings page says so before the change.
- **Provider unreachable:** confirmations fail closed with `upstream_unavailable`. Nothing falls back to a weaker
  path. Recovery is the host command.
- **Direct floor ops:** in `upstream` mode, and under `per_person` while the tenant has a provider, `top_direct`
  relaxations are inert: floor ops always go through `ask` ([07](../design/07-policy-model.md#floor)). A policy
  version that adds one can be stored but not activated then. Adding a provider under `per_person` (the default)
  therefore turns existing `top_direct` relaxations off: `admin upstream set` and the web admin's provider form say
  so when a provider is added; `confirmations set passkey` keeps them.

### 5. Evidence and audit

An upstream approval decision is kept in the `approval.decided` entry with the statement and an `upstream-evidence`
record: `{v: 1, kind: "upstream", st, ? i, who, cid, iss, sub, idt}` (`idt` is the compact ID token). The first time
the gateway accepts a token signed by a provider key, it logs the key (`upstream.key_seen` with `iss`, `kid`, the
JWK, its RFC 7638 thumbprint and the `jwks_uri` it came from), so `kelso audit verify-approval` can re-verify the
decision offline:

- the signature, with the key from the `upstream.key_seen` entry that precedes the decision in the chain;
- `exp`, `iat` and `auth_time` against the **decision time** of the `approval.decided` entry, not the time of the
  verification, so a year-old decision still verifies, and `auth_time` against the challenge's `created_at` and the
  statement's `iat`;
- the derived nonce, and the link from the `upstream.linked` entry;
- the single-use rules across the export, whatever the method: no earlier approve entry confirmed the same statement
  item (its approval and nonce), no earlier decision spent the same challenge for another statement, and no earlier
  decision on the same link used the same token or another token with the same `auth_time` (the entries of one batch
  share their challenge and token). The log orders decisions by when they were recorded, not by when the gateway
  accepted their tokens (a floor decision is recorded at the passkey touch, §7), so `auth_time`s are compared for
  equality only; the strictly-later rule of §2.4 is the gateway's. Entries the export redacts (any state but
  present) don't count for these rules;
- the decision's time is no later than the statement's `exp` plus the skew (120 s), as the gateway refuses a
  decision at or after `exp`;
- for a floor decision with the floor passkey on, both evidences; one alone is refused. Whether a decision is a
  floor action is read from the statement the person confirmed, which carries `floor: true` for one, so a log entry
  can't leave it out. A floor decision that lacks an evidence is refused as such (`floor_evidence`) before its entry's
  `floor` is compared with the statement's (`decision_mismatch`).

The verifier reports the method, so nobody reads an upstream decision as a passkey decision. With `--check-jwks` it
also asks the provider whether the key is still published, which is the one online step and optional. Offline
verification proves that a key the gateway recorded signed the token; it is only as good as that key and the
gateway's record of it, because the provider's key isn't anchored anywhere else.

The ID token in `idt` is personal data of the user (it holds `sub` and whatever claims the provider adds). It is kept
with the audit entry under the audit retention of [11](../design/11-data-model-and-keys.md), is shown only in audit
exports and to `verify-approval` run by a person with `audit:read`, and never in the web admin's lists or to an agent or
app. For a decision about a personal connection that person is the connection's owner only: everyone else, admins and
auditors too, gets the decision without its statement and evidence, whatever confirmed it
([14](../design/14-team-mode.md#personal-connection-privacy)). An auditor verifies such a decision from an export, which
the gateway operator writes on the host.

Upstream evidence is a gateway decision. It will **never count as broker evidence** when broker-verified approvals
come ([ADR-0022](0022-broker-verified-approvals-later.md)), like reviewer-agent decisions.

### 6. What the admin is told

The setting screen and `kelso-gateway admin confirmations set upstream` state, before the switch:

- anyone who can complete a fresh sign-in at the provider as a user can approve and widen as that user: the person,
  the provider's administrators, and anyone who takes over the provider or the user's provider credentials;
- the confirmation is only as phishing-resistant as the provider's sign-in. By default kelso refuses providers whose
  sign-in it can't tell from a password alone: `amr_any` or `acr_any` must be set, and a token whose `amr` is only
  `pwd` is refused. The setting `allow_password_only` lifts this only with an explicit acknowledgement
  (`--accept-password-only` on the host command, a typed confirmation in the web admin), and the settings page shows
  it while it holds;
- the provider's page doesn't show what is being approved; kelso's page does, as in `passkey` mode;
- quorum and the second person of the two-person rule count distinct linked users, whom the provider can impersonate
  together: without the floor passkey, two people confirming is no defence against the provider;
- a provider that signs users in silently (single sign-on without user interaction despite `prompt=login`) gives a
  fresh `auth_time` without the person's presence; `amr_any` set to interactive methods is the defence, and the
  provider's own settings must force re-authentication;
- a **broker** provider (Keycloak, Zitadel, Auth0 or another that signs people in through a customer's own identity
  provider) doesn't forward `prompt=login` or `max_age` to the customer's provider, nor its `amr`: a fresh
  confirmation proves a fresh sign-in at the broker, and the `amr` is the broker's, not the customer's. Where people
  sign in through a customer's provider, confirm with passkeys (`--confirm passkey`) and keep the provider for
  sign-in;
- a provider outage stops every approval and step-up;
- evidence is verifiable offline only as long as the provider's signing key wasn't compromised, and only against the
  key the gateway recorded (§5);
- whether floor actions also need a passkey (§7), which the admin chooses at the switch.

### 7. A passkey in addition for floor actions

The tenant setting `confirmations.floor_passkey` (`off` by default) applies in `upstream` mode. When it is `on`,
these **floor actions** need a passkey assertion over the same bound value **in addition** to the upstream
confirmation:

- approving a call to a floor op ([07](../design/07-policy-model.md#floor)), alone or in a batch;
- changing the confirmation settings or the upstream provider (method, requirements, `allow_password_only`, the
  floor passkey itself, issuer or client);
- every **widening** policy activation, and every widening of a connection's masking, trust or taint mode,
  including an owner's widening of their own personal connection's entry (`PUT /v1/connections/{id}/policy`), and
  turning the two-person rule off: otherwise whoever controls the provider could first widen the policy so a floor op
  runs without `ask`, with an upstream confirmation alone;
- adding or removing a passkey of a user who already has one.

Otherwise whoever controls the provider could register a passkey of their own and satisfy the check. A user's
**first** passkey, while the setting is on, needs an enrol code from the host or the approval of a second owner or
admin: the registration is held as the internal op `kelso.passkey.enrol@1` (audit `passkey.enrol_held`), and that
approval is itself a floor action, so the approving admin confirms with their **own passkey** as well; an upstream
confirmation alone never registers a passkey.

**Two phases on one challenge.** The person confirms upstream first: the callback verifies the token as in §2.4,
consumes the ID token, sets the challenge's `upstream_ok_at` and token hash, and executes nothing. The person then
touches the passkey on kelso's page; its assertion is over the same challenge's bound value. The gateway spends the
challenge, records the decision and runs the action in one transaction that requires both halves on that challenge:
an upstream half on one challenge and a passkey half on another never combine, and a passkey half after the
challenge's `exp` (or after the upstream half is older than 5 minutes) is refused. It keeps both evidences
(`[upstream-evidence, webauthn-evidence]`) in the `approval.decided` entry. A user without a passkey can't decide
floor approvals; when no eligible approver has one, the approval stays pending and the inbox says why
(`pending_reason: "floor_passkey_required"`). When a floor action is held for a second owner or admin (a method or
settings change, a widening activation under the two-person rule, a first passkey), the second person gives both
factors as well, so a provider that impersonates both people still lacks two passkeys.

It is **off by default** because the `upstream` mode exists for deployments without passkeys, and `on` would leave
their floor approvals undecidable. Switching to `upstream` asks the admin to choose, and the settings page recommends
`on` wherever the approvers of floor ops have passkeys. Turning it on only adds a factor, so it is a narrowing.
Turning it off is a widening that needs both factors and a second person (§4), so whoever controls only the provider
can't remove it.

### 8. Deprovisioning events

A person deactivated, removed or locked at the provider keeps what kelso admitted until the next recheck of the link
(ADR-0026). The provider can say so at once instead: each provider has an authenticated endpoint,
`POST /auth/upstream/events/{idp}`, that ends what the link of the event's subject admitted, exactly as a definitive
answer of the recheck does: the sessions that began before end, the user's token families are revoked, the link needs
a fresh sign-in (`signin_required_at`), and `upstream.deprovisioned` is audited with the issuer, subject, the
event's type and its SHA-256 (`via: event`). Other gateway processes drop their cached recheck answer (`pg_notify` on
`upstream_ended`).

The endpoint is generic, not a vendor's:

- **Authentication**: the body (at most 64 KiB) is signed with a per-provider secret (`events_secret`, write-only,
  sealed under the workspace key) in a request header named `*-Signature` of the form
  `t=<unix seconds>,v1=<hex HMAC-SHA256 over "<t>.<body>">` (several `v1` values are allowed, for a key rotation),
  which is how Zitadel's Actions v2 sign a target's calls; or, with `events_jwt`, the body is a **Security Event
  Token** (RFC 8417) signed by a key of the provider's JWKS: the JOSE `typ` is `secevent+jwt`, `iss` is the
  provider's issuer, `aud` names the provider's events URL (the audience kelso's events have), `iat` and `jti` are
  set, and `events` holds at least one event type URI, each with a JSON object as its value (RFC 8417 §2.2; as the
  Shared Signals Framework's CAEP and RISC events do). Its time is the signature header's or its `iat`. Any other
  JWS the provider signs, an ID token, an access token or a logout token, fails these checks and is refused, so the
  provider's keys alone don't make a token an event. A JWS whose key the cached JWKS doesn't have makes at most one
  refetch per provider per minute: anyone can post to the endpoint. Every refusal is the same `unauthenticated` (the
  reason is logged only).
- **Work before authentication**: the endpoint reads the provider's settings and, for a token, its keys (cached;
  refetched at most as above); nothing is written and no link is looked up before the event is authentic. kelso puts
  no fixed rate limit on it: the reverse proxy in front of the gateway limits requests per client, as for the other
  unauthenticated endpoints (`deploy/README.md`).
- **Freshness and replay**: the event's time must be at most 5 minutes old (Zitadel's and the common webhook
  tolerance; a fixed bound for the protocol, as the confirmation's own freshness) and not ahead beyond the provider's
  skew. A delivered body is remembered by its SHA-256 while it is fresh, so a retry or replay is answered `202` and
  ends nothing twice (idempotent); after that it is stale. RFC 8935 lets a transmitter retry a SET for longer: a
  retry past the 5 minutes is refused, and the provider's own retries must fall inside them. The bound is kept for
  safety, as a replay window kelso can remember.
- **Subject and type**: `events_subject` is an RFC 6901 pointer into the event (default `/sub`; Zitadel's events
  carry the user at `/aggregateID`; a Security Event Token's subject identifier at `/sub_id/sub`). The subject is
  matched under the provider's issuer: a `sub_id.iss` in a token is not read, since the provider signs the token and
  speaks only for its own subjects. The audit records the event's type: a token's `events` types, or the string at
  `events_type` in a JSON event (default `/type`, as in CloudEvents; Zitadel's `/event_type`). Every accepted event
  answers `202` (as RFC 8935 §2.2 acknowledges a SET), whether or not the subject is linked here, so the endpoint
  says nothing about who has an account. A refusal is kelso's usual problem JSON, not RFC 8935's `err`/`description`
  body. Which events are sent is the provider's configuration (for Zitadel an execution on `user.deactivated`,
  `user.removed` and `user.locked`): any authentic event deprovisions its subject.
- Setting the secret, turning `events_jwt` on or changing `events_subject` (which picks whom an event ends) is a
  step-up, and the secret is never part of a change held for a second person. The secret should be the key the
  provider generates, or at least 32 random characters; kelso refuses one under 16.

The host command `kelso-gateway admin upstream offboard --sub SUBJECT | --user usr_…` does the same by hand for manual
offboarding (`via: host`).

## Consequences

- Deployments without passkeys can run kelso with every confirmation still bound to the exact statement, fresh and
  single-use.
- The provider joins the trust base for confirmations in `upstream` mode. The threat model gains a section and a
  residual-risk row for it ([04](../design/04-threat-model.md#upstream-confirmations)).
- The `evidence` type in `api/cddl/approval.cddl` becomes a choice of `webauthn-evidence` and `upstream-evidence`,
  and a decision may carry both for floor actions (additive; the broker never decodes evidence in v1).
- The CLI's CTAP2 path doesn't exist in `upstream` mode; the browser hand-off covers every CLI confirmation.
- Confirmations take a round-trip to the provider. A provider that keeps a session and ignores `prompt=login` fails
  the `auth_time` check, so such a provider must be configured to re-authenticate.
- The second person of the two-person rule protects against one rogue admin, not against the provider: in `upstream`
  mode without the floor passkey, the provider can be both people.

## Alternatives considered

- **Either method per user, or passkey with an upstream fallback:** convenient, but the weakest method decides, and an
  attacker who controls the provider picks it. Rejected. `per_person` (§1) is not that: each confirmation at the
  provider must itself prove what the settings ask for, the provider path is never a fallback, and the passkey that
  is always taken is the stronger method.
- **Deciding a person's method from their latest sign-in** (an earlier draft of `per_person`): a weaker sign-in then
  moved a person to the passkey path, and with a first passkey allowed without a step-up right after a sign-in, a
  sign-in alone could make a credential that approves holds. Rejected for the confirmation's own token, and a first
  passkey always takes a step-up, an enrol code or invite, or an approved enrolment.
- **Any JWS the provider signs as an event:** the provider's keys sign ID, access and logout tokens too, and any of
  them would end a person's sessions. Only Security Event Tokens for this gateway's events URL are events.
- **Removing the floor passkey once `per_person` exists:** the floor passkey is the one defence against a compromised
  provider for floor actions, so it stays a separate setting under `per_person` too.
- **A built-in second factor (TOTP, e-mail links):** a new factor for kelso to secure and recover, phishable, and
  against the lean core. Rejected.
- **Trusting the provider session without a fresh login:** no freshness, and a stolen provider session would confirm
  anything. Rejected.
- **Random nonces stored beside the challenge:** works, but offline verification would need the stored value; the
  derived nonce needs nothing beyond the statement.
- **OpenID CIBA with a `binding_message`, or RFC 9396 `authorization_details`:** the provider could show what is
  approved. Few providers support either today. Kept as a later improvement on the same challenge record.
