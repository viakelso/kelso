# 05. Identity, authentication and tokens

> **State:** built, except pushed authorization requests, Client ID Metadata Documents, the `reviewer` level for apps
> and token introspection, which are planned ([roadmap](../roadmap.md)). People have accounts with a membership per
> workspace; [29](29-workspaces-and-teams.md) describes them and wins where the two differ.

kelso runs its own token service. Identity products can say *who a human is*. None of them mints delegation
chains whose rights narrow at every step and are tied to connection policies, work sessions and access levels
([ADR-0010](../adr/0010-own-token-service.md)). Humans sign in with passkeys, or optionally through an upstream
OIDC provider. Everything after sign-in is kelso tokens.

## Principals

| Kind | Represents | Authenticates with | Created by |
|---|---|---|---|
| `user` | a human | passkey (WebAuthn); optionally upstream OIDC, then passkey for step-up | invite, or the first-run enrol code |
| `device` | an enrolled machine or app install acting for one user (laptop CLI, phone) | DPoP key generated on the device; refresh token bound to it | device authorization flow approved by the user |
| `agent` | one agent identity under a user or device (`ci-reviewer`, `task-8121`) | tokens minted by token exchange from its parent; its own DPoP key when it has one | the parent, by token exchange |
| `app` | a third-party application (OAuth client) | client authentication (`private_key_jwt`, or none + PKCE for public clients) | admin registration or Client ID Metadata Document |
| `service` | an operator's backend, for example a monitor | `private_key_jwt` client credentials; mTLS optional | admin |
| `broker` | a broker instance | its Ed25519 identity key, mTLS certificate from the workspace broker CA | join token ([06](06-broker-protocol-and-grants.md#registration)) |

Every principal has an opaque id (`usr_…`, `dev_…`, `agt_…`, `app_…`, `svc_…`, `brk_…`; 128-bit random, base32)
and a `workspace_id`.

## Human authentication

- **Passkeys are the default and the only built-in factor.** Confirmations can instead use a fresh upstream sign-in,
  as an explicit workspace mode ([Confirmations](#confirmations)). WebAuthn Level 3: `userVerification: required`,
  discoverable credentials, ES256 or Ed25519. The gateway is the relying party (it issues challenges, verifies
  assertions and stores public keys and sign counts). A web UI only relays ceremonies, so a compromised UI
  container cannot mint a session.
- **Sessions** for the web UI: `__Host-` cookie, `Secure; HttpOnly; SameSite=Strict`, opaque id hashed at rest,
  bound to the page's non-extractable DPoP key, 2 h idle and 12 h absolute by default (configurable per gateway:
  `serve --web-session-idle`, 1 min to 8 h, and `--web-session-lifetime`, at most 72 h: the key persists in the
  browser profile, so these bound what a copied profile plus cookie can use, [04](04-threat-model.md)). `GET /v1/me`
  reports the idle timeout, the current idle expiry and the absolute expiry, so a page reloaded or opened in a
  second tab knows when the session ends; a background poll doesn't move the idle expiry. The page keeps the key
  across reloads ([22](22-user-interfaces.md#security-requirements)). Sign-out and "sign out everywhere" revoke at
  the gateway.
- **Step-up**: any change that widens access needs a fresh assertion bound to the exact request. The challenge is
  `HMAC(session, SHA-256(JCS({method, route, params, body-without-secrets, expected_version, workspace})), nonce,
  exp=120s)`, single-use. The body is the full body as sent, except that a write-only value (a provider's client
  secret) is replaced by its digest, `"sha256:" + base64url(SHA-256(JCS(value)))`: the challenge stores and the
  hand-off shows that form, never the secret ([36 Step-up request hash](36-contracts.md#step-up-request-hash)). What
  needs step-up: secrets entered, any widening of policy, fence or tokens, broker joins, accepting tier-2 tools,
  adding passkeys or approvers. Narrowing needs only a session. **What the person confirms names every widening**:
  the gateway writes the statement shown and signed, the route's summary with each listed body field, and below it
  detail lines, each shown whole. A field that carries a list (scopes, grants, redirect URIs, connections,
  resources, members, rules) is counted in the summary and listed item by item; a value too long for the summary is
  cut there and shown whole below. Then what only the gateway's state says: where each credential of a connection
  created, adopted or refreshed is sent (slot by slot), every loosening of a policy activation, the permission
  settings or an owner's entry of their personal connection. Every other field the body sets is listed below too,
  whole; a write-only field is named and never shown (the bound request holds its digest), and the hash binds it
  whole. A protocol value the route names opaque (`x-kelso-step-up.opaque`: a refresh's plan digest, a passkey
  credential, a PKCE challenge, a sealed credential) is named as one, "not a secret: bound as the request sends it":
  it isn't spelled out in the lines, but it isn't hidden either, as the hand-off page shows the request with it. The
  body's keys are read exactly: the API's decoding refuses a case- or Unicode-folded spelling of a struct field at
  any depth (keys of a value passed through, an op's input or GraphQL variables, are the caller's own and kept), and
  a step-up or a change set's item refuses a top-level key its route doesn't take, so what is shown is what is
  decoded and applied. An adoption names the broker record shown (`record`, the connection's `record_digest`) and is
  refused if the broker reported another since. The touch over a change set lists each item: its request and every
  field of its body (for a new or adopted connection, where its credentials go too); a policy, an activation or the
  permission settings by its diff (the changed lines, the settings, why it widens), the set's digest binding the
  body whole. Nothing is cut: a statement over 64 KiB of details is refused, with its size. The lines the gateway's
  state derived are handed to the change, which compares them under its own lock with what it then derives: an
  owner's entry of their personal connection, and an activation without If-Match, apply only as shown (`conflict`
  otherwise). When the step-up is used, the gateway works the statement out again from the bound request, and
  refuses it (`conflict`, nothing applied) when it differs from the one confirmed, so what is applied is what was
  shown. A stolen session can stop things but cannot widen anything. A step-up is bound to the caller's web session,
  or to the token family of the user's own CLI: its device family (chain = user, device) or its DPoP-bound top
  family from `kelso login --admin` (chain = the user), and only a top family minted for kelso's own device-bound
  CLI client: a top family of any other client is refused. Delegated tokens (agents, apps) never open or use one.
- **Recovery** on self-hosted installs: `kelso-gateway admin enrol-code` on the host prints a single-use 10-minute
  code (on a root install run as root, e.g. `sudo /usr/local/bin/kelso-gateway admin enrol-code`: it reads the
  install's env file and acts as the gateway's user, whose keyring it is). Host access is the root of trust.
  Afterwards, the user must re-enrol passkeys, and the event is an audit entry.
- **Upstream OIDC (optional):** sign in with any OIDC provider (authorization code + PKCE) through one generic
  relying party, configured by issuer, client id and client authentication, with no vendor-specific code
  ([ADR-0026](../adr/0026-one-generic-upstream-oidc.md)). The user is mapped by `(iss, sub)` only, and a link is
  made by a signed-in user with a confirmation, by an enrol code or by accepting an invite. In the default `passkey`
  confirmation mode, passkeys stay required for step-up and approvals; the `upstream` mode is below
  ([Confirmations](#confirmations)). SAML and SCIM are not built in; they belong behind the planned
  `IdentityProvider` interface ([15](15-open-vs-cloud.md#interfaces)). Disabling a user at the upstream IdP doesn't
  by itself revoke their kelso passkeys, sessions or token families. The leave procedure must be triggered
  explicitly ([14](14-team-mode.md#members-leaving)), by an admin or by an IdP hook calling the admin API. As a
  backstop, refreshing a token family rooted at an OIDC-linked user re-checks the link at most once an hour with a
  refresh at the IdP (kelso asks for `offline_access` for this), and so does an upstream web session. A definitive
  answer (`invalid_grant`, another `sub`) means the link needs a fresh upstream sign-in: the user's upstream
  sessions end and their families refresh only after one; the user is never disabled by it. A network error or a 5xx
  fails that refresh with `upstream_unavailable` and changes nothing. A provider that issues no refresh token makes
  such a family need a fresh upstream sign-in at most every 7 days (configurable). Sign-out uses the provider's
  `end_session_endpoint` when discovery advertises it, and a sign-in option `prompt=login` makes every sign-in
  authenticate again, for shared machines ([ADR-0026](../adr/0026-one-generic-upstream-oidc.md)). The provider's
  egress is limited to the hosts of its validated discovery document, pinned when the admin configures it.

**A disabled user.** Disabling a user in kelso stops every token rooted at them at once and ends none of their token
families or app consents: when an admin enables them again, tokens and refresh tokens that have not expired meanwhile
work as before. Only removing the user, or withdrawing the consent, or stopping the app ends them. So a client must be
able to tell the two apart: `user_disabled`, with `can_pass: true`, means wait; `invalid_grant` means sign in again.

- On a request: 403 `user_disabled`, after the token and its DPoP proof verified.
- At the token endpoint: 400 `unauthorized_client` with the members `code` and `can_pass` beside it.
- Only a client that proved who it is learns it: by the key the family is bound to, or as the app's authenticated
  client. A bearer token proves nobody, so its holder gets the answer of a revoked one (401, `invalid_grant`),
  before any other check: a second fault in the request must not tell the two apart.
- Any other fault of the access is answered before it: a family that is revoked or expired, a work session that ended and
  doesn't [go on](#an-apps-session-goes-on), an address outside `ip_allow`, an app's lowered ceiling. The refused
  refresh token stays unused.
- A client that lost the answer of a refresh and repeats it within the grace window still gets that answer. Without it,
  its next try once the user is enabled would count as reuse and end the family. The access token in it is refused
  like any other of the user's.
- `can_pass` is about a refused token. A call or an approval that ended with `user_disabled` is over and doesn't have it.

## Confirmations

A **confirmation** is the fresh act of a person that a widening or a held call needs: a step-up (including the CLI's
browser hand-off), an approval decision (a statement or a batch), a device-flow confirmation, the consent page's
decision (which also makes a `top` token fresh), and linking an upstream identity. Each is bound to one hash, the
**bound value**: the step-up request hash, `SHA-256("kelso-approval-v2" ‖ st)`, or the hash of the device or consent
decision.

The workspace setting `confirmations.method` chooses how ([ADR-0027](../adr/0027-confirmations-without-passkeys.md)):

| Method | The person | Bound by | Evidence kept |
|---|---|---|---|
| `passkey` | touches a passkey | the WebAuthn challenge is the bound value | the assertion (`webauthn-evidence`) |
| `upstream` (explicit) | signs in again at the upstream provider | the OIDC `nonce` is derived from the purpose, the challenge id and the bound value; `auth_time` must be after the challenge was created and after the link's last accepted `auth_time` | the ID token (`upstream-evidence`) and the provider key, logged once |

- The setting is `passkey`, `upstream` or `per_person` (the default). `passkey` and `upstream` are **exclusive**:
  the other method is refused (`confirmation_method_mismatch`), and nothing falls back. `per_person` always takes a
  passkey from anyone who has one (their default), and a confirmation at the provider from anyone when the
  provider's settings can take one; each such confirmation's own ID token must prove `acr_any`/`amr_any` (and the
  password-only rule), whatever earlier sign-ins carried (ADR-0027 §1). The person's default is
  `confirmation_method` in `GET /v1/me`, with `passkey_needed` when it is a passkey they don't have yet; a sign-in
  never adds one by itself (a step-up, an enrol code or invite, or an approved enrolment does). Changing it is the
  host command `kelso-gateway admin confirmations set …`, or an owner's API call confirmed in the current method and
  approved by a second owner or admin (a workspace with one admin uses the host command); it invalidates every open
  challenge.
- In `upstream` mode the gateway stores a confirmation challenge (purpose, bound value, user, the session and a
  browser binder cookie that started it, PKCE verifier, `state`, `exp` ≤ 5 min), sends the person to the provider with
  `prompt=login`, `max_age=0`, `response_mode=query` and the derived `nonce`, and on the callback checks the ID token
  (signature, `iss`, `aud`, `azp`, `nonce`, `(iss, sub)` link, `auth_time`, and the configured `acr_any`/`amr_any`)
  before it consumes the challenge and does the confirmed thing in one transaction. Each accepted ID token is
  consumed once, and `auth_time` must move forward per link, so one provider authentication confirms one challenge.
  A step-up confirmed this way is spent when the client repeats its request with the challenge id.
- **Password-only providers are refused by default:** `amr_any` or `acr_any` must be configured, and a token whose
  `amr` is only `pwd` is refused. The setting `allow_password_only` lifts this only with an explicit acknowledgement.
- **Floor passkey:** with `confirmations.floor_passkey: on` (off by default), approving a floor op, every widening
  policy activation (including masking, trust and modes), turning the two-person rule off, and changing the
  confirmation or provider settings need a passkey assertion over the same challenge in addition to the upstream
  confirmation, in two phases that the gateway spends together; both evidences are kept. Registering a passkey then
  needs an existing passkey, or for a first one an enrol code or a second admin's passkey approval, so the provider
  alone can't plant one.
- In `upstream` mode `top_direct` relaxations are inert, and the CLI confirms only through the browser hand-off.
- A pending step-up hand-off can be **denied** from the browser page (`POST /v1/auth/step-up/{challenge}/deny`): the
  challenge ends, the CLI's poll answers `step_up_denied`, and the denial is an audit entry.
- What the `upstream` mode costs in security is stated to the admin before the switch and in
  [04](04-threat-model.md#upstream-confirmations).

**Planned: an admin window** ([27](27-platforms-and-tenancy.md#admin-step-up-lifetime)), a step-up lifetime the person
chooses on the confirmation page for ordinary widening admin changes, during which a stolen session could make those
changes. It never covers approval decisions: each is a touch, over one request or a group the person saw listed
([30](30-agent-permissions.md#approving-in-bulk)).

On a CLI family whose key is held in software, an agent on the same machine can use the CLI as the person does, so every
change of kelso itself needs a passkey touch through the browser hand-off
([30](30-agent-permissions.md#kelso-changes-from-the-cli)).

## Authorization server

The gateway is an OAuth 2.x authorization server and resource server. It follows the OAuth 2.1 draft
(`draft-ietf-oauth-v2-1`, still a draft in 2026-12) and RFC 9700 (OAuth 2.0 Security BCP): no implicit flow, no
password grant, PKCE S256 required, exact redirect URI matching, refresh-token rotation for public clients.

| Endpoint | Standard |
|---|---|
| `/.well-known/oauth-authorization-server` | RFC 8414 metadata |
| `/.well-known/oauth-protected-resource[/…]` | RFC 9728 protected-resource metadata, one per resource (`/v1`, `/mcp`) |
| `/oauth2/authorize` | authorization code + PKCE; `resource` parameter (RFC 8707) required |
| `/oauth2/token` | grants below; DPoP (RFC 9449) |
| `/oauth2/device_authorization` | RFC 8628 |
| `/oauth2/revoke`, `/oauth2/introspect` | RFC 7009, RFC 7662 (introspection for `service` principals only) |
| `/oauth2/jwks` | token-signing public keys |
| `/oauth2/par` | RFC 9126 pushed authorization requests (required for `top`-level and for confidential apps) |

| Grant | Used by | Notes |
|---|---|---|
| `authorization_code` | apps, MCP clients, the web UI | PKCE S256; consent screen lists scopes, connections and level |
| `urn:ietf:params:oauth:grant-type:device_code` | `kelso login` on a machine, headless agents | user code shown on the device, approved in the web UI with a passkey; the code expires in 10 min, single-use, rate-limited per DPoP key (a request without one: per client address). At the workspace's limit of open requests (`KELSO_MAX_DEVICE_REQUESTS`, default 200) a new one replaces the oldest undecided one of the busiest client network ([16](16-operations.md#request-limits)), so a flood displaces its own requests and not someone's sign-in. The approver may narrow the requested scopes to a non-empty subset (never widen); the step-up hash covers the granted list, and the token response reports what was granted |
| `urn:ietf:params:oauth:grant-type:token-exchange` | minting agent tokens from a user or device token | RFC 8693; produces narrower tokens with a nested `act` claim |
| `refresh_token` | all interactive clients | rotation; reuse of an old refresh token revokes the whole family, except a retry of the token just rotated within 30 s by the same client with the family's DPoP key, which gets the same token pair back (OAuth Security BCP, RFC 9700 §4.14.2: a client that lost the response); the answer is kept in the instance's memory only, so a retry that reaches another instance counts as reuse |
| `client_credentials` | `service` principals | `private_key_jwt` (RFC 7523) only, no shared secrets |

**Consent.** `/oauth2/authorize` never issues a code by itself: a browser navigation carries no DPoP proof, so
the endpoint checks the request, sends client and redirect errors back as RFC 6749 errors, and otherwise
redirects to the web admin's consent page (`/authorize`, with the request as its query). There the user signs in
and sees the client, resource, level and scopes; allowing is `POST /v1/auth/authorize/decision` with a passkey
step-up bound to the decision (which also makes the top level's assertion fresh), and the gateway answers with
the redirect back to the client carrying the code; denying returns `access_denied`. `kelso login --admin` asks for
`admin:audit` only with `--audit`. A loopback redirect (RFC 8252) can be read by any local process, so a request
from kelso's CLI with a loopback redirect must carry `dpop_jkt` (RFC 9449 §10). The consent page shows it only when
that key is one of the user's signed-in devices (by name). A crafted link with someone else's key is refused. For
any client, a code with `dpop_jkt` is redeemed only with that key.

**A browser on another machine.** Over SSH the CLI's loopback port is out of the browser's reach, so
`kelso login --admin --remote` uses the same flow with another redirect: the gateway's own copy-the-code page,
`<origin>/cli/code`, which every device-bound client may use and which, like a loopback redirect, requires
`dpop_jkt`. After the consent the page shows `<code>.<state>` and drops it from the address bar; the user pastes it
into the terminal, which checks the state and redeems the code. The cryptographic guarantees are the loopback
flow's: the consent shows only when `dpop_jkt` is one of the user's signed-in devices, the allow is a fresh passkey
step-up bound to the decision, and the code is single-use, lives 60 seconds and is redeemed only with the CLI's PKCE
verifier and DPoP key. The result is the same top family, bound to the device's key, for the session length the
user chose on the consent page (below).

**Session length.** A top session lasts 15 minutes by default. The command may ask for longer
(`kelso login --admin --ttl 1h`, sent as `kelso_ttl` in seconds); the consent page preselects that and offers 15
minutes, 1 hour, 8 hours and the cap itself, each up to the operator's cap (`KELSO_ADMIN_SESSION_MAX`, default 8h,
from 15m to 24h), and the length chosen there is part of the decision the step-up binds. The gateway refuses a
length over the cap, or one asked for any level but top. Access tokens stay at most 15 minutes: a longer session is
a refreshable top family whose `not_after` is the chosen end, and the refresh token rotates and works only with the
same DPoP key, so a session can't outlive its length or leave the device. `authorization.allowed` records
`session_ttl_s` and `token.family_created` the family's `not_after`. Revoking the family (`kelso logout`, or
Devices) ends it early, and a new `kelso login --admin` revokes the session it replaces. `not_after` counts from the
code's redemption, not from the consent, and is fixed when the family is created: lowering `KELSO_ADMIN_SESSION_MAX`
limits sessions started afterwards, not families already issued (revoke those to end them). A `top_direct` floor
relaxation holds for as long as the top session does, so a longer session also keeps a direct floor op open longer.
A hand-off started elsewhere (`--remote`, or a step-up ticket) preselects the asked length too: the page names it as
the command's request ("keep it only if you ran that command"), its red warning names the length the code would hand
over, and the passkey step-up's summary names the length, so it is never confirmed unseen; the operator's cap bounds
what a phished link can ask for.

What changes is the human channel. A loopback code never passes through a person; this one does, so a person can
be talked into passing it on. The case that matters is a phished device: someone who got a device of the user's
signed in (device-code phishing, RFC 8628 §5.4) holds its key and PKCE verifier, so if they send the user the link
and then get the line the page shows, they get the top level. The flow narrows that as far as it can without a
channel between the browser and the terminal:

- **The device must start the request, minutes before.** Before it prints the link, the CLI calls
  `POST /v1/auth/remote-sign-in` as the device (its DPoP-bound token) with the PKCE challenge. The gateway answers
  with a ticket, a MAC over the device, its user, the challenge, the caller's address and the time, which needs no
  storage. The link carries it as `kelso_ticket`, and the copy-the-code redirect is refused (`access_denied`)
  unless the ticket names the device `dpop_jkt` binds the code to, the user deciding and the request's challenge,
  and is at most 10 minutes old. So a link is not a lasting lure, and a revoked device can't start one.
- **The consent page says what is going on.** For the copy-the-code redirect it shows a warning (continue only if
  you ran the command yourself, just now; never confirm a link someone sent; never send the code to anyone), the
  device, when it signed in (with a "new device" mark under an hour), the address it started the request from and
  when, and the step-up summary repeats the address and, once typed, the check.
- **A check value ties the page to the terminal.** The terminal prints a six-character check derived from the PKCE
  challenge (`XXX-XXX`). The consent page does not show it: Allow stays disabled until the user types the check
  from their terminal, and the page says only whether it matches (so the value can't be copied from the page). It
  is a deliberate pause, not a boundary: whoever sends a phishing link can send its check too. It does stop a user
  who is running the command from approving another request that arrives at the same time.
- **The page with the code says never to send it** and shows nothing else from its query: only a well-formed code
  and the gateway's known error codes, in its own words, so a crafted link can't put text under the gateway's name.

What remains is a user who confirms a link someone sent them and then sends back the line, against two warnings and
a check they have to type. That is the price of a code that crosses machines through a person; the loopback flow,
which never shows the code, stays the default. The device flow (RFC 8628) was not used for `top`: a device code is
approved for whichever key polls for it, with no PKCE, and the top level stays minted only through authorization
code + PKCE.

Client registration: admin-registered clients, and **Client ID Metadata Documents** (the client id is an HTTPS URL
to its metadata), which the MCP authorization spec prefers. Dynamic Client Registration (RFC 7591) is off by
default. Fetching a metadata document goes through the same SSRF guard as broker egress: public addresses only,
size cap, no redirects to other hosts.

## Tokens

### Access tokens

JWT access tokens per RFC 9068 (`typ: at+jwt`), signed with EdDSA (Ed25519) or ES256, lifetime 5–15 min (default
10). They are self-contained, so a separate resource server (a future monitor) can verify them offline. The gateway
additionally reads the token's family chain from the database on every call and caches no revocation state, so
revocation is immediate at the gateway.

```json
{
  "iss": "https://kelso.example.org",
  "sub": "agt_5q2…",
  "aud": "https://kelso.example.org/mcp",
  "exp": 1765000000, "iat": 1764999400, "jti": "…",
  "client_id": "https://client.example/metadata.json",
  "scope": "ops:read ops:write approvals:wait",
  "cnf": { "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" },
  "act": { "sub": "dev_8h1…", "act": { "sub": "usr_2k9…" } },
  "kelso": {
    "wsp": "wsp_7x…",
    "lvl": "standard",
    "fam": "fam_3m…",
    "wsid": "ws_9q…",
    "cv": 4
  }
}
```

- `act` nests from the immediate actor outward (RFC 8693 §4.1); the root (`usr_…`) is the principal on whose
  authority the chain acts.
- `fam` is the token family. It links back to the server-side grant record, which holds constraints too large for
  a token (connection allow-list, op globs, expiry ceiling) and the revocation state. `cv` is the constraints
  version, so a narrowing takes effect at once.
- `wsp` is the workspace; it never changes in exchange or refresh, and the gateway accepts a token only when its
  signing key belongs to that workspace ([29](29-workspaces-and-teams.md#tokens-are-bound-to-one-workspace)).
- `wsid` is the [work session](#work-sessions).
- `lvl` is the [access level](#access-levels).

### Refresh tokens, PATs and other opaque secrets

| Secret | Format | Storage | Lifetime |
|---|---|---|---|
| Refresh token | `kelso_rt_<id>_<secret>` | SHA-256 of secret; family record | 30 days sliding, rotated on each use, DPoP-bound for public clients |
| Personal access token (opt-in, for scripts and MCP clients without OAuth) | `kelso_pat_<id>_<secret>` | SHA-256 | ≤ 90 days; level `standard` max; optional source-IP allow-list |
| Broker join token | `kelso_join_<id>_<secret>` | SHA-256 | ≤ 1 h, single-use |
| Enrol code | 8 × base32 characters | SHA-256 | 10 min, single-use |
| Webhook endpoint secret | `whsec_…` (Standard Webhooks) | encrypted (workspace key) | until rotated |

`<id>` gives O(1) lookup and lets logs name the token. `<secret>` is 256 bits, base62. A 256-bit random secret
needs no slow hash, so SHA-256 with constant-time comparison is enough. The fixed prefixes are
published with regexes so GitHub/GitLab secret scanning and pre-commit scanners can flag leaks.

### DPoP

- `kelso` CLI, `kelso mcp` (the stdio shim), the Go and TypeScript SDKs and the web UI's service worker **always**
  use DPoP. Keys are non-extractable where the platform allows (WebCrypto, OS keychain, TPM via the CLI).
- **Bearer is allowed only where the client can't do DPoP** (many MCP clients today). Such tokens are capped at level
  `standard`, at most 15 min, and the consent screen says so. Policy can require `client.dpop == true` for any
  rule ([07](07-policy-model.md)). Recommended pattern for stdio MCP clients: use `kelso mcp`, which holds the DPoP
  key and talks to the gateway for them.
- Server nonces (`DPoP-Nonce`) are on by default. `jti` is kept in a replay cache for the proof window (60 s). The cache
  is in memory, so what an earlier process may have accepted already is refused after a restart. A nonce is good only
  for the workspace it was issued for, which is the token's, and at the process that issued it: a proof from before the
  restart gets `use_dpop_nonce`, and the client repeats the request with the new nonce, whatever its clock says. (With
  several instances, a client that changes instance repeats a request the same way; route each client with affinity.)
  Actor tokens carry no nonce. Each buys one exchange: its `jti` is recorded in the transaction of that exchange, which
  holds for all processes of a gateway and across a restart. In that transaction the database's time decides whether the
  token has expired, and which `jti`s are deleted: those of tokens that expired more than a minute ago. So the clocks of
  the gateway's processes may differ by any amount without a token counting twice. A token is accepted only while both
  the process's clock and the database's allow it. A refused exchange spends nothing.
  `htu`/`htm` are checked against the normalised request. The `ath` claim binds the proof to the token.

## Act chains

Delegation is how a user hands work to devices and agents. Rules:

1. **Intersection only.** A child's effective rights are its own rights intersected with every ancestor's: scopes,
   connection allow-list, op globs, access level, expiry, IP allow-list. Asking for more is refused at mint time.
   The same intersection is computed again at use time (because an ancestor may have been narrowed since). The root
   user counts as an ancestor: a family's scopes never exceed what the user's workspace roles allow (the web
   session's scopes, plus `http:raw`, `graphql:raw` and `approvals:wait` for a user who may use connections). The
   consent page, the device flow and every use apply that bound, so taking a role away narrows the tokens already
   issued.
2. **Depth ≤ 8** families, exchanged ones for another resource included.
3. **Revoking any ancestor revokes the subtree** (family index; immediate at the gateway).
4. **The chain is recorded** in every audit entry and every grant (root and leaf ids, plus the chain hash).
5. **Root binding:** personal connections are usable only by chains rooted at their owner; no policy can change
   that ([14](14-team-mode.md#shared-and-personal-connections)).

Minting an agent token from a CLI session. The device first starts a work session for the agent
(`POST /v1/sessions {"ttl":"1h"}` → `ws_…`), then exchanges once per resource, each family joining that session:

```
POST /oauth2/token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<device access token>            subject_token_type=urn:ietf:params:oauth:token-type:access_token
actor_token=<agent's DPoP-signed self JWT>      actor_token_type=urn:ietf:params:oauth:token-type:jwt
resource=https://kelso.example.org/mcp
scope=ops:read ops:write
kelso_constraints={"connections":["github-org"],"ops":["github.issue.*","github.pull.get","github.repo.get"],"ttl":"1h"}
kelso_session=ws_…                              (the session the device just created: in its lineage, so joinable)
```

A single exchange could ask for `kelso_session=new` instead (allowed because the subject is a device; see Work
sessions), but the session would then be created by that one new family, outside the lineage of the agent's second
family (`/v1` and `/mcp` are two families), which could not join it. Creating the session as the device first puts
both families in one session, so taint the agent picks up over MCP also holds its `/v1` writes and the reverse.

Declared reads ([09](09-connectors.md#declared-reads)) are the caller's own reads: an op that resolves a target or
checks state with one needs `ops:read` and token constraints that allow the read op too. Every GitHub write (github
1.2.0) looks up its repository's id with `github.repo.get`, so a token for GitHub writes lists `github.repo.get` next to
them (as above) or a glob that covers it; without it the write is refused `target_unresolved`, naming the lookup and
"the token's constraints" (or "the token's scopes (ops:read)").

The CLI wraps this: `kelso agent token review-bot --connections github-org --ops github.issue.list --ttl 1h --out DIR`
writes the agent's key and tokens to a config directory of its own (`KELSO_CONFIG_DIR=DIR kelso mcp` runs as the agent).
It creates the session and joins it as above. The agent gets a **fresh session of its own**, at taint `none`; it never
inherits the device's session (a device login normally has none), so what the user's own CLI read doesn't taint the
agent and what the agent reads doesn't taint the user's CLI. The session lives as long as the family (`--ttl`, so
`--ttl` is at most 168h, the longest session `POST /v1/sessions` creates) and ends earlier after 24h without use (the
session idle limit), and the agent's tokens stop working with it. Without a session an agent's reads would raise no
taint, and its reads of a subscription's events are refused (`insufficient_scope`, detail `session`).
The same path makes **child profiles**: narrower tokens per project folder, minted and renewed from a parent profile
and joining its work session lineage ([24](24-agent-interface.md#soft-and-hard-limits-per-folder),
[ADR-0034](../adr/0034-profiles-and-folder-map.md)).

**Agent identity.** The agent principal is created by the minting client, never by the agent itself:

1. `kelso agent token` (or an SDK on the user's device) generates the agent's DPoP key pair, in the OS keychain or
   TPM where possible, otherwise in a 0600 file handed to the agent process.
2. It registers the agent with `POST /v1/agents {name, jkt}` under the device's token. That creates the `agt_…`
   record with `parent = device`, owned by the device's root user.
3. The agent proves possession by signing the `actor_token`: a JWT with `sub = agt_…`, `cnf.jkt` equal to the
   registered thumbprint, `aud` = the token endpoint, a fresh `jti` and `exp ≤ 60 s`.
4. The token endpoint accepts an `actor_token` only for an agent whose parent is in the subject token's chain, and
   only with the key registered for it. An agent key can't be used under another user's device.
5. **Proof of possession of the subject.** The exchange request's `DPoP` proof is by the **subject token's** key
   (`cnf.jkt` of the subject), over the token endpoint, with `ath` = hash of the subject token. A DPoP-bound subject
   token without that proof is refused. The actor token proves the agent's key separately, and the new family is
   bound to the agent's key. So a leaked device (or agent) token stays useless without its key: an agent that sees
   its device's token can't mint itself a family narrowed only from the device's rights. A subject without `cnf`
   (a bearer client) has no key to prove; there the proof is by the agent's key.

**Agent logins from the web admin.** A user without a CLI at hand gives an agent a login from the web admin
([22](22-user-interfaces.md#screens), Connect a CLI or agent). The page generates the agent's P-256 key, registers
the agent with `POST /v1/agents {name, jkt}` under the web session (`parent` = the user), and asks
`POST /v1/agents/{agent}/login {ttl, connections, scopes, resources}` with a passkey step-up over that request. The
gateway mints, for that agent only, a refreshable family for `/v1` (a new work session) and a child family for `/mcp`,
both bound to the agent's key, rooted at the user (chain user → agent), at the standard level, with the scopes asked
for (default `ops:read ops:write catalog:read approvals:wait`) within the user's roles and never an `admin:*` or
deciding scope, ending `ttl` (1 minute to 30 days) after issue, and sooner with its work session. The answer carries the
refresh tokens once; the page puts them and the key into one file for `kelso agent import` and keeps nothing. The key is
extractable only because
it must leave the browser in that file: the same trust as `kelso agent token` writing a 0600 file for the agent.
`kelso agent import` warns when the file's mode lets other users of the host read it.

**Signed-in devices.** `GET /v1/me/devices` lists the user's devices and agents that hold a live family, with the
union of their families' scopes and connections, the highest level, the latest end, and the time and address of the
last sign-in or refresh (written at most once a minute per principal). `POST /v1/me/devices/{id}/revoke` revokes
every family the device or agent holds with their subtrees; a device's agents are removed with it. Both answer a web
session or the user's top level (`kelso login --admin`), never an ordinary device or agent token: the list shows
where the user's tokens are, and signing other devices out is account management. Revoking is narrowing, so no
step-up. A device signs itself out through `/oauth2/revoke`: revoking its own sign-in family (the root family whose
principal is the device: `kelso logout`, `kelso profile remove`) does what this endpoint does for that device, its
agents included, and audits `device.signed_out`; revoking a child family (a child profile's, an agent's, a `/mcp`
one) or a top-level session's (whose principal is the user) leaves the device signed in. An agent signs itself out
the same way (`kelso logout` in its config directory revokes its refresh tokens): once it holds no live family, the
agent itself is removed, and `agent.deleted` is audited by the agent, so neither `kelso agent list` nor this list
shows it and its name is free again; while another of its families is live (a second login), it stays. Revoking an
agent's access token, which proves only possession of one, ends that family alone and keeps the agent; the agents it
registered keep their registrations either way. A device that holds no live family of its own can never mint again,
so it reads as signed out: the gateway's background work marks every such active device signed out as this endpoint
does, its agents with it, and audits `device.signed_out` by `system`. That covers a sign-in that lapsed (idle expiry
or ceiling) and devices whose sign-in was revoked in any other way. The sweep checks each device again on its locked
families, then its locked row (the order a refresh takes them), so a refresh that renewed the sign-in as the sweep
read it keeps the device signed in.

**Resource exchange (same principal, another audience).** A family is bound to one resource, and a refresh for another
resource is `invalid_target`. A person whose CLI logged in for `/v1` gets a `/mcp` token (for `kelso mcp`) by the
same grant **without** an `actor_token`: `subject_token` = the device's access token, `resource` = `/mcp`, the `DPoP`
proof by the subject's key with `ath`. Only a DPoP-bound subject at the standard level whose leaf is a person (a
user or device) qualifies: an agent's family stays bound to the resource it was minted for. The result is a
new refreshable family for the **same principal and chain**, a child of the subject's family (revoking the login
revokes it), bound to the same key, with scopes narrowed to those the resource serves (asking for any other scope
is `invalid_scope`). The CLI caches that family's refresh token beside the login and refreshes it for `/mcp`; when
it is gone it exchanges again.

The exchanged family stands for the use of the login: while it is renewed, it works also when the login's own 30 days
without a renewal are over, so who uses only one resource stays signed in. Everything else about the login still counts
at each use: revocation, its ceiling, its scopes and limits, its user and its app. An agent's family doesn't stand for the
login that started it. Nothing is written to the login, and its own refresh token still runs out 30 days after its last
use. What only that one could reach is lost then, because an exchange never gives more than its subject has. So a client
renews the login's own token too ([13](13-public-api-and-integrations.md#when-an-apps-access-ends)). `kelso mcp`,
and a long-lived client of the Go SDK that asks for it (`Client.KeepLogin`), do so once a week, in the background, beside a
renewal of the exchanged token. The start is noted in the token store first. After a lost answer that token is given up for
good: it is never sent again, whatever the clock says later, the exchanged token and the login's agents go on, and the
person signs in again for the rest. This is stricter than what 13 allows an app, because the SDK doesn't know which agents
are still needed.

A renewal for a request isn't noted. Its late retry often helps, because the first try may never have arrived; but if it did,
the retry is reuse and ends the exchanged tokens and the agents too.

A registered app exchanges the same way: the new family stores a connection list only
when `kelso_constraints` names one, and otherwise follows its parent's, so the user's changes to the app's consent
([27](27-platforms-and-tenancy.md#changing-a-consent)) reach it both ways.

## Access levels

Levels are ceilings attached to a token family. They decide which policy outcomes can apply.

| Level | Intended holder | Can | Cannot | Minting |
|---|---|---|---|---|
| `standard` | ordinary agents, apps, bearer/PAT clients | everything policy allows | decide approvals; call floor ops directly | any user, device or app within its own rights |
| `reviewer` | a reviewer agent the user trusts to confirm some actions | everything `standard` can, plus **decide approvals** whose rule lists `reviewer` among approvers, outside its own act chain | decide approvals for floor (critical) ops; decide approvals requested by its own chain; mint tokens above `reviewer` | user with a passkey step-up; DPoP required |
| `top` | a human at the keyboard, acting directly | call floor ops **without a separate approval** where an admin relaxed the floor for `top` tokens on that connection and op; everywhere else, floor ops go through `ask` like any request | decide approvals as an agent; be minted for an agent | only through authorization code + PKCE with a fresh passkey assertion (PAR once it exists, R4), and only for kelso's own device-bound CLI client; DPoP with a non-extractable key where the platform allows; access tokens ≤ 15 min; the session 15 min unless the user chose longer at the consent, up to the operator's cap (default 8 h), refreshed with the same DPoP key only |

Policy sees the level as `principal.level` ([07](07-policy-model.md)). The level a **requester** holds doesn't
decide whether it can *ask* for a critical op. Any agent may request one; by default it is an `ask`, which only a
human decides ([07](07-policy-model.md#floor)). `top` matters only for the relaxed direct path.

kelso doesn't claim that `top` keys are hardware-backed. DPoP (RFC 9449) has no key attestation, and the server
can't check where a key lives. What makes `top` strong is the fresh passkey assertion at minting and the bounded
session: 15 minutes unless the person chose longer at the consent, never past the operator's cap, and refreshed only
with the same DPoP key. In the `upstream` confirmation mode the fresh act at minting is a fresh upstream sign-in,
and `top_direct` relaxations are inert, so a `top` token there never runs a floor op without an approval
([Confirmations](#confirmations)).

## Work sessions

The MCP 2026-07-28 revision removed protocol-level sessions, so the gateway cannot rely on an MCP session id to
scope taint and pseudonyms ([ADR-0017](../adr/0017-work-sessions.md)). kelso defines its own:

- A **work session** (`wsid`) is created when a token family is minted with `kelso_session=new`, or explicitly
  through `POST /v1/sessions`. Every token in the family carries the same `wsid`.
- Taint level, confidentiality high-water mark, issued pseudonyms and withheld items attach to the work session.
- A session ends on explicit close, on family revocation, or after its TTL (default 24 h of inactivity, max 7 days).
  Only an app's session that ended by its TTL goes on in another one ([below](#an-apps-session-goes-on)).
- The token endpoint doesn't renew a family whose session has ended: every request with the new token would be refused. It
  answers `invalid_grant`, with `code: session_ended` and `can_pass: false` for a client that proved who it is. The
  refused refresh token stays unused.
- It doesn't exchange a token whose session has ended either, whatever `kelso_session` asks for, and answers the same. If
  the session can still go on ([below](#an-apps-session-goes-on)), it answers `invalid_grant` without a `code`: a renewal
  then gives a token that can be exchanged.

**Who may start or join a session.** If an agent could start a fresh session, it could launder taint: read untrusted
content, then trade its token for a clean one and write. So:

- **Only `user` and `device` principals** may create sessions, through `kelso_session=new` or `POST /v1/sessions`. Apps
  may create sessions for agents they mint, but only if a policy rule grants them `sessions:create`. There is no such
  rule yet, so an app is refused `kelso_session=new`, for its agents and for itself, and `POST /v1/sessions`
  (`insufficient_scope`; at the token endpoint `invalid_scope`). An app's own token never moves to another session
  either: a resource exchange stays in the app's session. Agents and reviewer agents never create sessions.
- **Child sessions for an app's agents** ([23](23-events-and-watches.md#taint-who-read-what)). An app with
  `agents:mint` may mint an agent with `kelso_session=child`: a new session whose parent is the app family's
  session, in its lineage, starting at the highest of the parent's taint, the app's `mint_taint_floor` and the
  taints of the references named in `kelso_taint_from` (event ids and file handles delivered to, or item references read by,
  the same chain within 7 days; any other reference refuses the exchange with `taint_source_unknown`). This is not a fresh
  session: it can't start below its parent.
- **A child family minted from an agent token must inherit** that token's session. Asking for `kelso_session=new`
  with an agent subject is refused (`session_inherit_required`).
- **Joining an existing `wsid`** is allowed only within its lineage: the session must have been created by the
  minting family itself, or by one of its ancestors. A family can't join another lineage's session, so it can't see
  or use that session's pseudonym labels or withheld items.
- **Starting tainted.** A family can be minted with `kelso_session_taint=base` or `high`. This is for agents that also
  browse the open web or read files outside kelso ([04](04-threat-model.md#out-of-scope)), whose context kelso can't
  see. The setting can also be a default per agent name or per device. In a managed workspace it is allowed with
  `kelso_session=child` too ([37](37-managed-workspaces.md#what-the-product-must-do), not built).
- Taint never decreases within a session, a session that inherits starts at its parent's taint, and an app's session that
  goes on starts at the taint of the one before.
- Bearer/PAT clients without token exchange get one implicit session per PAT per day. That is coarse, so the docs
  steer such clients to `kelso mcp`.

### An app's session goes on

A person connects a registered app once, and its access lasts as long as its grant
([ADR-0063](../adr/0063-an-app-outlives-its-work-session.md)). So a renewal of the app's own family starts another
session when the last one has ended by its TTL, or has less left than an access token lives:

- **Whose:** the family the app was connected with, and those exchanged from it for another resource, while they are in a
  session their own grant started. Not an agent the app minted, a child profile or a device. Those end at their limits,
  and nothing starts another one for them by itself.
- **When:** in the renewal's transaction, after the client, the key, the grant and the user were checked. A refused
  renewal starts nothing.
- **What goes along:** the taint, the confidentiality mark and the length the old session was given (at least an access
  token's life, at most the longest a session may have). Pseudonyms and withheld items don't, and the new session is
  not a child of the old one.
- **One line of sessions:** the old session names the new one (`continued_by`), once. A second renewal at the same time,
  and the app's other families, get the same new session. Taint raised on the old session later (a call that was under
  way) is raised on the new one too. An access token issued before acts in the new session until it expires.
- **Closed is closed:** a session that somebody closed never goes on, also when its time had run out before. Closing an
  earlier session of the app closes the one it went on in.
- **Audit:** `session.created` with `continues`, the old session's id.

The family itself has no absolute end.

### How long an access lasts

*Decided in [ADR-0066](../adr/0066-an-access-ends-when-it-is-not-used.md), not built yet. Until then an access lasts while
one of its refresh tokens is renewed at least every 30 days, as described above.*

An access is what a person gave: the consent to an app, or a sign-in on a device. It lasts while it is used:

| | Default | Operator | Workspace |
|---|---|---|---|
| ends after a time without use | 30 days; a person can lift it for one app or device | shorter (at least 1 day), longer or never | only stricter than the operator's |
| absolute end, counted from the consent or the sign-in | none | any | only stricter than the operator's |

Whoever doesn't want an unused access to end sets one line in `gateway.env` and restarts: `KELSO_ACCESS_IDLE_MAX='never'`.
It holds for apps and for people's own sign-ins. A stricter limit of a workspace stays.

- **What counts** is what kelso carried out for the app: a request that was sent, an approved call when it runs, an
  authorized read of an existing subscription's events (also an empty one), an open event stream, a round of a watch it
  holds, a delivery that was accepted, a decision of an approval accepted as new, a change inside kelso that took effect, a
  read of one approval, file or stored result. Renewals, exchanges, refused requests, failed and repeated decisions, dry
  runs, `GET /v1/me`, the state of connections and all lists don't count.
- **Whose use:** the first token, the exchanged ones and the app's agents count for the app's access. A person's agents count
  for the person's sign-in (still open, the owner decides). `kelso logout --keep-agents` ends the person's own part of a
  sign-in: it can then only renew the agents it has.
- **The end** is worked out in one place, for the check, a dry run and everything shown:

  ```text
  end      = min(last_use + lag + idle_limit, consented_at + absolute_limit)
  new use:   recorded when now > last_use + min(lag, lag_now);   then last_use = now, lag = lag_now
  lag_now  = min(1 day, idle_limit / 30)
  ```

  The limits are those that hold now; `lag` is the one stored with `last_use`. A limit that is "never" or not set drops out,
  and `lag_now` is then one day. Example: recorded at hour 0 under 30 days (lag 24 hours), used at hour 23, tightened to one
  day at hour 25. The end is hour 48, not hour 24.
- **Before the end** the person gets a notice, seven days ahead or a quarter of the limit if that is less, on the page and
  through their notification channel. "Keep" counts as a use; "Keep until I end it" lifts the default for that app or device.
- **Enforced** at each request, exchange and renewal. A tightened limit ends accesses at once. A loosened one brings none
  back: what had ended under the old limit is marked first.
- **Ended** means what revoking means: the tokens, the agents and what waits under the access end with it. Its entry stays,
  with the time and the reason (`authorization_inactive`, `authorization_expired`). A new consent begins a new access.
- A change of an app's key that is marked as compromised ends all accesses of the app, as disabling it does.

Tests that the build has to bring:

- the example above, and each limit changed in both directions between a use and its check;
- an app that only shows approvals, one that only decides them, and one that only asks for lists: the third ends;
- a person's work through an agent alone, and the same after `kelso logout --keep-agents`;
- the update: a first token that ran out with a living exchanged one, a consent with nothing living, a second start, and a new
  consent or a looser limit, which revive no old token;
- "never" by the operator with a stricter workspace;
- the notice comes once, and neither an app nor an agent can choose "Keep".

## Scopes

| Scope | Allows |
|---|---|
| `ops:read`, `ops:write` | calling read or write ops (policy still decides per op), and with either, looking up the caller's own Idempotency-Key of a call ([13](13-public-api-and-integrations.md#looking-up-a-key)); a write whose op declares reads needs `ops:read` too ([09](09-connectors.md#declared-reads)) |
| `http:raw`, `graphql:raw` | the raw doors; never implied by any other scope |
| `catalog:read` | listing visible connections and ops |
| `approvals:wait` | waiting on approvals the chain requested |
| `approvals:decide` | deciding approvals (needs level `reviewer` or a user session; an app's standard family holds it only while the app's `signed_approval_decisions` is on, and decides only with a decision the app signed, [35](35-client-approvals.md)) |
| `content:release` | requesting release of withheld items |
| `events:read` | reading and acking the subscriptions the token's chain created (pull, long-poll, SSE); webhook management (R2b) |
| `events:watch` | creating watches on connections the principal may read ([23](23-events-and-watches.md#watches)) |
| `approvals:read` | listing approvals the principal may see, for apps that show them |
| `approvals:read_all` | an app's: reading, with the preview, every approval its person may decide, not only its own requests, and deciding them with `approvals:decide`; only while the app's `signed_approval_decisions` is on ([35](35-client-approvals.md)) |
| `agents:mint` | token exchange for agents with the app as actor (apps only, [ADR-0031](../adr/0031-registered-app-clients.md)) |
| `admin:*` (`admin:policy`, `admin:connections`, `admin:personal_connections`, `admin:brokers`, `admin:users`, `admin:apps`, `admin:audit`) | admin API areas; user sessions only, never agents. `admin:connections` (`connections.manage`: admins and owners) covers every connection; `admin:personal_connections` (`connections.personal`: members) only the caller's own personal connections, so a member never creates, shares or changes a shared connection ([14](14-team-mode.md#roles)). Broker changes that alter what policy sees (creating a group with labels, changing group labels and required assurance, moving a broker) need `admin:policy` as well as `admin:brokers` ([03](03-deployment-and-topology.md#broker-groups-and-binding)) |
| `audit:read` | reading the workspace audit log and proofs |
| `workspaces:manage` | planned: the management routes of [managed workspaces](37-managed-workspaces.md#api), and nothing else; only a managing app gets it, by `client_credentials` with a key of its manage set |

Fine-grained limits (which connections, which ops, which targets) are **constraints and policy**, not scopes. Scopes
stay a short list that consent screens can explain.

## Lifetimes and revocation

| Artefact | Default lifetime | Revocation reaches the gateway | Reaches other verifiers |
|---|---|---|---|
| Access token | 10 min (`top` ≤ 15 min) | immediately (the family chain is read on every call) | ≤ token TTL |
| Refresh family | 30 days without a renewal; a family [exchanged](#act-chains) from it for the same principal has its own 30 days and goes on without it | immediately | n/a |
| Web session | 2 h idle / 12 h (configurable) | immediately | n/a |
| PAT | ≤ 90 days | immediately | n/a |
| Work session | 24 h idle, 7 days max; an app's [goes on](#an-apps-session-goes-on) in another one | immediately | n/a |
| Grant (gateway → broker) | ≤ 60 s, single use | n/a | n/a |

## MCP specifics

- The MCP endpoint is `/mcp` (streamable HTTP). It is an OAuth resource server with its own audience and RFC 9728
  metadata, and it answers `401` with `WWW-Authenticate: Bearer resource_metadata=…` per the MCP authorization spec.
  It never accepts a token issued for another resource, and it never passes a client's token to anything upstream.
  Its metadata's `scopes_supported` lists only the scopes the MCP surface serves (`ops:read`, `ops:write`,
  `catalog:read`, `approvals:wait`, `content:release`, and the raw scopes `http:raw`, `graphql:raw` that its
  `kelso_http` and `kelso_graphql` tools need), so a client that asks for every listed scope never asks for admin
  scopes it can't use there. A /mcp family made from a /v1 login or for an agent keeps the raw scopes that login
  holds, so the raw tools are listed to it; it never gets them otherwise.
- `403 insufficient_scope` is used for step-up (e.g. a call needing `http:raw`) and links to the consent page.
- Approvals are not done through elicitation: the approver is often not the person running the agent
  ([08](08-approvals.md#agent-experience)).
- The authorization part of the MCP spec moves fast (2025-06-18, 2025-11-25, 2026-07-28). kelso pins the revision
  it implements per release and runs the MCP conformance tests in CI ([17](17-engineering-standards.md#testing)).
