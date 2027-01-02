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
| `agent` | one agent identity under a user or device (`ci-reviewer`, `task-8121`) | its own DPoP key and paired login, or tokens minted by token exchange from its parent | a user by passkey-approved pairing, or the parent by token exchange |
| `app` | a third-party application (OAuth client) | client authentication (`private_key_jwt`, or none + PKCE for public clients) | admin registration or Client ID Metadata Document |
| `service` | an operator's backend, for example a monitor | `private_key_jwt` client credentials; mTLS optional | admin |
| `broker` | a broker instance | its Ed25519 identity key, mTLS certificate from the workspace broker CA | join token ([06](06-broker-protocol-and-grants.md#registration)) |

Every principal has an opaque id (`usr_…`, `dev_…`, `agt_…`, `app_…`, `svc_…`, `brk_…`; 128-bit random, base32)
and a `workspace_id`.

### The use of a caller

Some services let AI agents in by another way than other programs. So kelso has to know what a call is **for**, which isn't
the same as who calls. It can't see whether a model stands behind a program that holds a token, so it goes by what is
certain or what somebody stated, and **what it doesn't know counts as an agent's**.

| Caller | Use |
|---|---|
| an agent, or any token with an agent in its chain | an agent's, always |
| any token for `/mcp` | an agent's, always |
| the CLI and other programs of a person, signed in as a device | an agent's, until its person states otherwise |
| a registered app | an agent's, until an admin states otherwise |
| a person in kelso's own pages (web session) | without an agent |
| a watch | that of the access which has it now ([23](23-events-and-watches.md#source-records)) |

- **The statement** is "no AI agent or model is behind it". An admin makes it for an app (`without_agent`), and a person for
  a device of their own, for example one that only runs a nightly script. Each takes a step-up. A device or an app can't
  state it of itself, and nobody can state it of an agent.
- **It holds for what the app or device does itself.** Agents that an app mints, or that work under a device, stay agents.
- **It is shown with the time and who made it,** on the app's page and on Devices, and the audit log records it
  (`app.registered`, `app.changed`, `device.use_stated`). Taking it back needs no step-up and holds from the next request, for a
  watch from its next round, within seconds.
- **How long it lasts.** At a device it belongs to that one sign-in: whoever signs in again, on the same machine too, states it
  again. A machine that goes to somebody else is signed out first. At an app it belongs to the registration: it stays when
  people connect the app again, when somebody else does, and when the admin who made it leaves or loses the role.
- **It doesn't stand beside `automation: automated`,** which says that a model may read under the app's token
  ([23](23-events-and-watches.md#taint-who-read-what)). `interactive` alone isn't the statement: such an app may still pass
  what it reads to a model of its own. The database refuses the two together, and an app counts as without an agent only while
  its automation is `interactive`.
- **An approval doesn't change the use.** What an agent wrote stays an agent's after a person's yes.
- **kelso can't check it.** If an app says "no agent" and gives what it reads to a model, or if an agent runs commands with a
  device that its person stated to be without one, kelso doesn't notice. The pages say so where the statement is made.

`GET /v1/me` says the use of the caller, and the log entry of each call has it. What a service demands for which use, and what
kelso then does, is in [09 A provider's rule](09-connectors.md#a-providers-rule). **Not built yet:** an app that manages
workspaces ([37](37-managed-workspaces.md)) can't carry the statement, so its calls count as an agent's.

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
  exp=120s)`, single-use (10 minutes when the CLI asks for [an agent's login](#an-agents-own-access)). The body is the full body as sent, except that a write-only value (a provider's client
  secret) is replaced by its digest, `"sha256:" + base64url(SHA-256(JCS(value)))`: the challenge stores and the
  hand-off shows that form, never the secret ([36 Step-up request hash](36-contracts.md#step-up-request-hash)). What
  needs step-up: secrets entered, any widening of policy, fence or tokens, broker joins, accepting tier-2 tools,
  adding passkeys or approvers. Narrowing needs only a session. **What the person confirms names every widening**:
  the gateway writes the statement shown and signed, the route's summary with each listed body field, and below it
  detail lines, each shown whole. A field that carries a list (scopes, grants, redirect URIs, connections,
  resources, members, rules) is counted in the summary and listed item by item, one that carries positions
  (`x-kelso-step-up.numbered`: a change set's items) with the numbers a person sees, from 1; a value too long for the summary is
  cut there and shown whole below. Then what only the gateway's state says: where each credential of a connection
  created, adopted or refreshed is sent (slot by slot), every loosening of a policy activation, the permission
  settings or an owner's entry of their personal connection. Every other field the body sets is listed below too,
  whole; a write-only field is named and never shown (the bound request holds its digest), and the hash binds it
  whole. A protocol value the route names opaque (`x-kelso-step-up.opaque`: a refresh's plan digest, a passkey
  credential, a PKCE challenge, a sealed credential) is named as one, or in words of its own for a sealed credential and
  its number, and always as "bound as the request sends it": it isn't spelled out in the lines, but it isn't hidden either, as the hand-off page shows the request with it. The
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
  such a family need a fresh upstream sign-in at most every 7 days (configurable). (Proposed in
  [ADR-0066](../adr/0066-every-access-has-a-life-of-its-own.md): that last rule then holds for the person's own sign-in,
  no longer for agents with an access of their own and for connected apps;
  [what the provider reports](#what-the-sign-in-provider-says) holds for all.) Sign-out uses the provider's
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

### Direct pairing of an agent

`kelso agent pair NAME --out DIR --gateway ORIGIN --gateway-identity FINGERPRINT` uses the existing device flow
without signing a personal CLI in. A local-CA install uses `--tls-binding-only` beside its printed identity,
as the existing CLI login does. The agent's machine creates and retains its own DPoP key. Optional form fields
`agent_name`, `agent_machine` and `agent_connection` ask for pairing; only the built-in key-bound CLI may ask.
The response must include `agent_pairing: true`; a CLI refuses an older gateway's ordinary device response before
collecting it. Names and machine descriptions are untrusted text, displayed in quotes beside the reserved agent id
and key fingerprint. The public lookup never returns the secret device code.

The browser defaults to every personal connection owned by the approving person, including later connections.
This stored `personal_only` selector is resolved again for each verified request and survives refresh, resource
exchange and delegation. It excludes shared connections and another person's personal connections. An offered
connection id enables **Only this account**. Reaching workspace or other people's accessible connections requires
an explicit **Include workspace accounts and other people's accounts** choice. Existing policy and broker limits
continue to decide each action. An agent may exist before its person connects an account.

Approval requires a web session and one passkey confirmation bound to the code, scopes, reach and lifetime choice.
Gateway-derived details name the agent, machine, key, API and MCP use, exact account reach and inactivity or explicit ending.
For one account they also identify its connection, connector, scope, owner and service account as currently known.
A changed review is refused before applying it. **This wasn't me** denies the request without a passkey prompt.
The same key alone can collect the approved code, once. Collection creates an agent directly under its person and
one standard `/v1` login; it creates no personal device. Its root `/v1` family is bound to the built-in CLI client and
may use resource exchange to make a narrower `/mcp` child. The child cannot exchange back to `/v1`. Other agent families, including explicit API-only logins and lent
logins, keep their existing resource boundary.
Agent names remain unique under their parent. Expiry or denial leaves no agent or login. Agent limits preserve the
personal selector unless the person explicitly changes its reach.

The CLI keeps its private pending code with its key in the agent's directory. An interrupted wait resumes with that
key, and a failed final session read finishes with the login already collected. A different pending request or an
unrelated existing login is refused rather than replaced. Once paired, it prints both
Claude Code and codex setup commands with this directory in `KELSO_CONFIG_DIR`. In a terminal it detects the installed
clients and offers to execute the shown commands with one explicit yes that includes any same-name replacement.
With no terminal or `--no-prompts`, it only prints them. It never uses a shell to execute these commands.

**A browser on another machine.** Over SSH the CLI's loopback port is out of the browser's reach, so
`kelso login --admin --remote` (and `kelso browser setup`, when it has to sign in) uses the same flow with another redirect: the gateway's own copy-the-code page,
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
revocation is immediate at the gateway. The token of a managing app is of another type (`kelso-app+jwt`), has no family and
opens only the management routes ([37](37-managed-workspaces.md#acting-for-a-user)).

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
| Refresh token | `kelso_rt_<id>_<secret>` | SHA-256 of secret; family record | as long as its [access](#the-refresh-tokens-end), without a key binding 24 h; rotated on each use, DPoP-bound for public clients |
| Personal access token (opt-in, for scripts and MCP clients without OAuth) | `kelso_pat_<id>_<secret>` | SHA-256 | ≤ 90 days; level `standard` max; optional source-IP allow-list |
| Broker join token | `kelso_join_<id>_<secret>` | SHA-256 | ≤ 1 h, single-use |
| [Agent's browser token](38-browser-host.md#session-tokens) | `kelso_cdp_<secret>` | SHA-256, with its session | until control of the browser changes, its session ends or a new one is fetched |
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
   connection allow-list, what may be done on each connection, op globs, access level, expiry, IP allow-list. Asking for more is refused at mint time.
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

<a id="agents-of-the-workspace"></a>**Agents of the workspace.** A chain starts at a person, or at an agent that belongs to
the workspace (`agt_…`) and has no person behind it. It is for automation that has to outlast a person. How the gateway treats
one:

- It is the root by itself. Its access names it as principal and as root, and a chain in which an agent has another owner than
  the root is refused. A helper that it registers belongs to the workspace too, ends with it and has it as root.
- It has no role. In place of the bound by roles, its scopes never exceed a fixed list: reading the catalog, reads and writes on
  connections, `http:raw`, `graphql:raw`, `content:release`, `events:read` and `events:watch` for its own subscriptions and
  watches, and `approvals:read` and `approvals:wait` for its own requests. It decides nothing and administers nothing.
- It reaches the shared connections that it was given, each by its id or all of them, those added later included. A list that is
  empty gives none. Where a connection lists its members, the list has to name the agent as well. It never reaches a personal
  connection. All of this is read at each use, so a token that exists already loses a connection at once.
- It has no app, and an app that manages a workspace vouches only for the people in it: there is no such agent in a managed
  workspace.
- No identity provider is asked about it, and it goes on when the person who made it leaves. `responsible` names the
  [person to ask about it](#whom-to-ask).
- Policy rules can name it with `principal.of`, and rules about roles treat it with care
  ([07](07-policy-model.md#no-role)).

**Who looks after them.** An owner or admin, with `admin:users` and `admin:connections`, on the Team page, with `kelso team
agent` or with the API (`/v1/admin/agents`). Nobody else sees them there. What gives an agent more takes a confirmation, with
its name and what it gets; what only takes away holds at once, so that stopping an agent never waits for a passkey. Both are
in the audit log.

- **Making one:** a name, the agent's key, its scopes, when its login ends, and the shared connections: some, each by its id
  and with a limit if wanted (`may`), or every shared one. Naming none is refused, so no agent gets everything because
  somebody forgot to choose. The login is shown once, as for a person's agent.
- **Changing its connections** replaces the choice. It holds from the next use on, for logins that exist too. The confirmation
  names the connections that come and go, and before and after where the agent may do more or less. Taking connections away or
  limiting them more needs none.
- **A new key,** as for [a person's agent](#resetting-an-agents-credentials): what it has stops at once, and a code gives a
  new key to the agent's machine. It always takes a confirmation. An agent whose access has ended by itself gets a new access
  with it, with the same rights and the same rules for its end, counted from now. Its id, its choice, the member lists and the
  rules that name it stay, and so does everything that it has read ([10](10-content-pipeline.md#taint)).
  Its watches wait until an owner or admin lets each go on, as a person does for an agent of theirs.
- **Ending it** is for good: the agent, its logins and helpers, its watches and subscriptions, and what waits for an
  approval. It needs no confirmation, no new key brings it back, and it sends nothing. Drafts that it made stay, and kelso goes
  on keeping them, until somebody sends or deletes them at the service; the page says how many there are before the agent ends.

Making one and changing its connections also say which of the chosen connections, or of every shared one, it can't use yet, because their list of who
may use them doesn't name it. Each of these changes reads again, in the transaction that stores it, that the person is active
and still has both rights, and that a CLI's login still holds, and keeps that from changing until it is stored: such an agent
outlasts whoever made it, so a right lost a moment before must not reach it. It compares the confirmation again there too,
while the connections that it names are held as they are.

<a id="whom-to-ask"></a>**Whom to ask about it** (`responsible`) is at first who made it or accepted it. An owner or admin can name another
active member (`PUT /v1/admin/agents/{agent}/responsible`, `kelso team agent responsible`, or the Team page). It is a name for
colleagues and nothing else: it gives no right and takes none, so it needs no confirmation and no consent, and it works only for agents
that the workspace owns already. Somebody's own agent moves only [with that person's consent](#handing-an-agent-over), also when it was
made in a team's workspace.

- **Who is told.** Whoever is named, and everybody who was replaced, reads it for 7 days on Home, and once on a terminal with any command
  of the CLI (`asked_about` in `GET /v1/me`), also when several changes follow each other. Whoever makes a change isn't told of
  being replaced. After that, Devices
  goes on listing the agents that name the person, by name only. No message goes to their notification channels. The audit log has
  `agent.responsible_set` with both people and who made the change.
- **When that person leaves or is disabled,** the agent goes on and keeps naming them, so that it stays known who it was. The Team page and
  the CLI say that they aren't active here any more (`responsible_inactive`). Nobody takes their place by themselves: owners and admins look
  after the agent in any case, and get the notices about its access. What disabling or removing a member does
  ([14](14-team-mode.md#members-leaving)) names these agents first, so that somebody else can be named.

A person's [access bundle](#access-bundles) can't be followed by such an agent, and [the limits of a
login](#limits-on-one-connection) aren't changed for it: its choice is what limits it.

<a id="handing-an-agent-over"></a>**Handing an agent over.** An agent of a person can become one of the workspace, so that it goes on
when they leave. It takes two: its person offers it, and an owner or admin accepts. No role and no setting stands in for the person, also
not when they are removed: what an agent keeps on its machine, and what it was let do, was theirs. An owner or admin who hands over an
agent of their own does both in one step.

1. **The offer** (`POST /v1/agents/{agent}/offer`, `kelso agent offer`, or the Devices page) is a
   [confirmation](#confirmations). It names the shared connections that the agent is to keep, chosen as for a new one; the person has to be
   able to use each of them. It can be offered when the person or a CLI of theirs made it and it has a login of its own; one that an app or
   another agent registered can't. Until it is accepted nothing changes: the agent is the person's, and they can take the offer back.
   It is open for 7 days and ends with the membership and when the person is disabled. Another offer takes its place, under another id. kelso tells
   nobody about an offer; the Team page and `kelso team agent offers` list it.
2. **Accepting** (`POST /v1/admin/agent-offers/{agent}/accept`, `kelso team agent accept`, or the Team page) is a confirmation too, with the
   agent, who offers it, its connections and its rights. It answers the offer that was read, by its id. It can give the agent another name,
   and has to when the workspace has one with this name. The offer, the person's membership and what the confirmation said are read again in the
   transaction that stores it. Declining needs no confirmation and leaves the agent as it was.
3. **At that moment** everything that the agent's key began ends, as with a [new key](#resetting-an-agents-credentials), because its person may
   have a copy of the key: its logins, its helpers, what it is doing and what waits for an approval. Whoever accepts gets a code for the
   agent's machine, good for 10 minutes; another one is a new key for an agent of the workspace.

| What | With the workspace from then on | Ends, or stays with the person |
|---|---|---|
| the agent | its id, and the audit log's entries about it | its person's [access bundles](#access-bundles) don't reach it any more |
| its access | its age, its last use and its chosen end; its scopes, as far as an agent of the workspace may have them; its limits on actions, ops, addresses and session time | its selection of connections: the offer's choice takes its place |
| what it has read | the marks of its sessions ([10](10-content-pipeline.md#taint)): the hand-over is no way to lose one | – |
| its watches and subscriptions | those on shared connections. Each waits until an owner or admin lets it go on, and what was queued for it is dropped | watches on personal connections, and those of its helpers, end |
| connections | the shared ones in the offer | personal ones, always |
| files, drafts and the records of its calls | – | they stay the person's: the agent can't read a file, a result or an approval from before |
| what it keeps on its machine | goes with it, also what it read from personal connections. The offer says so before the confirmation | – |

Each login that followed the former person's bundles instead owns the offer's connection choice after the hand-over. Its action caps
remain on those entries, intersected with the offer's caps, so a helper lent access without naming connections inherits both the choice
and its limits. A login with per-connection action caps needs named shared connections in the offer. The preview and offer refuse every shared
connection and explain the named choice; the page lets the person choose it immediately. Acceptance checks this again because limits may change. Its scopes are bounded by the person's roles at acceptance as well as by what a workspace
agent may hold; moving cannot restore a scope they already lost.

The offer's confirmed connection choice replaces the old selection and may be wider, because both parties confirm it. The limits of
its logins remain; policy rules about its former person do not remain as a hidden second identity. Before acceptance, the page, CLI
and confirmation name restrictive (`deny` or `ask`) rules that hold for the agent now and will no longer hold: those naming the person,
those with `of: person`, and conditions depending on the person. If call-specific facts prevent a definite answer, they say that the rule
may no longer hold. Only connections in the offer are considered. Each warning explains how to keep the rule, with `of: workspace` or
the agent's id. No warning appears when there is none, and none adds a required tick or blocks the move. An owner or admin accepting
their own agent sees the same warning in their combined decision. A person without policy-read permission sees only that workspace
rules about them no longer hold for the agent and that whoever accepts sees which ones. Confirmation details read the active policy
again at acceptance; a changed warning requires confirmation again.

The audit log has `agent.offered`, `agent.offer_closed` with how it ended, and `agent.handed_over` with both owners, both names, the
connections and the scopes.

**Its access ends like any other** ([The clock](#the-clock)): by lack of use, unless an end is chosen or it is kept until somebody
ends it, and at every maximum. The notices of an end that is near and of one that has come go to each owner and admin, marked
`of_workspace`. Any of them can keep the access, and a notice that one has dismissed is gone for all. The preview of a stricter limit
counts these agents apart from the members' (`workspace_agents`).

**Where a person makes an agent of their own** and somebody else is active in the workspace too (`with_others` in `GET /v1/me`), the pages
where one is paired or gets a login file, and `kelso agent token`, say in one sentence that it ends with them, and where an agent is made
that doesn't; the help of `kelso agent pair` says it too. It is no question and stops
nothing. For somebody alone in a workspace the web admin shows none of this until there is such an agent; the API and the CLI always have it.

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

**A login's connections are ids.** `connections` takes labels and ids; the gateway resolves them when it makes the login
and keeps and returns only ids. So the login goes on after a rename, and never reaches a connection that takes a name
later. An entry that names no connection the user can use, or one outside the parent's list, is refused, with the same
words for both: a limited token doesn't learn which others exist. A shared connection with members
([14](14-team-mode.md#shared-and-personal-connections)) counts only for them, here, on an app's consent page and in the
names that Devices shows. Without a list the login reaches every connection the
user can use, now and later; an empty list is refused, as it can't mean that. A login whose list lost all its entries in
the update that changed names to ids reaches nothing, and Devices says so. `token.family_created` records the ids.

<a id="limits-on-one-connection"></a>**What a login may do on one of its connections.** `may`, beside `connections`, names for some of them the only
[categories](30-agent-permissions.md#categories) of actions that may be done there:
`{"connections":["slack-a","slack-b"],"may":{"slack-a":["read"]}}` is a login that reads on one account and does on the
other what its person may.

- It only takes away. The policy's decision comes first, and then every category of the call has to be in `may`,
  those of the operations it [covers](07-policy-model.md#covered-ops) too. No permission, rule or approval opens what it
  leaves out: the refusal is final, `policy_denied` with the rule `hard.constraints_may` and `decided_by` `authorization`,
  and nobody is asked.
- It holds on every way to the service: operations, raw requests by the class kelso gives them (an unknown one that isn't a
  read counts as every kind of change), a service's own tools, watches, downloads and what an answer shows. Opening a browser needs
  all four categories. Withheld content counts as read, whatever its risk.
- Along the chain it is intersected like the rest. Where parent and child have nothing in common, nothing may be done on
  that connection. It is checked again when an approved request runs, so one that waited while its login was tightened isn't
  sent. Who may only read on a connection confirms no change there for others.
- The lists of operations and of a service's own tools leave out what the login can't use on a connection. A call without
  an account doesn't avoid the narrower one: `may` takes no part in choosing the account.
- It is the login's own, also beside [bundles it follows](#access-bundles): a connection it names stays limited when a bundle
  holds it too. One that only a bundle holds can't be limited for a single login, since no entry would keep the limit; that is
  refused.
- **Without `read`** the login changes things and gets only the [outcome](07-policy-model.md#covered-ops) of each. What kelso
  reads for the change is the change's: the lookup of its target, if the login may make the change at all, and what its approver
  sees. From the outcome it can tell whether what it names exists, its state, and whether a value it gives is already there. It
  still gets the definitions of the remote tools it may call. An operation that covers a read, such as sending a mail draft, needs
  `read`, and so does deciding an approval. So does a change that reads something else than its target, such as linking another page
  in Notion; its refusal says so, and nothing is sent.
- `may` without a list, with an empty list of categories, or for a connection outside the list, is refused.

A person gives it on the page that makes an agent's login, beside each connection, or with
`kelso agent token --connections slack-a:read,slack-b:read+write`; what they confirm names each connection that has a limit. Both look
for the limit in the gateway's answer: one that doesn't know limits made a login without them, so it isn't given out and the agent is
removed. An agent
that may only read **everywhere** needs no list: it gets its login without `ops:write` ("only read" on the page, `--read-only` in the
CLI), which holds on connections added later too. A limit for single connections needs the list, so the login is `fixed`
([below](#what-a-login-reaches)), and the page says how many connections that are.

**Changing it later:** `PUT /v1/agents/{agent}/limits`, "Change" beside the agent's connections on Devices, or `kelso agent limits`. It
is for an agent with a login of its own, whose key and login stay; what was [lent](#act-chains) has its lender's limits.

- Only its person, on the web or after `kelso login --admin`. An agent can't change its own limits today.
- The request carries the whole: the list, the rights on each connection, whether it only reads, and the version it was made from
  (`If-Match`). It names connections by their ids, since a name can lead to another one by the time the change is made; the CLI
  takes names and looks them up. `--add` and `--remove` there name single connections: the CLI reads the list, changes it and sends the
  whole with that version. Of two windows the second gets a conflict. Operations, addresses and the end of the login aren't touched.
- The gateway compares every login of the agent before and after. **If each loses or keeps, it holds at once,** without a confirmation: whoever
  takes something away shouldn't be held up. **If any gains anything,** also when the same change takes something else away, it needs a
  [confirmation](#confirmations) that shows before and after, and it can't give more than the person's own login has: its scopes, the raw doors'
  included, and its list count together, for every connection on which the agent can do something new. Nor can it give more on a connection that the person can't use
  now. When the right to
  change things comes back, the confirmation names every connection, since it counts on each.
- All its logins change in one transaction, those for the API and for MCP together. If they had different limits they have the same then,
  unless one of them follows access bundles (below).
- The next request reads the new limits, and so does an approved call before it runs, a watch and a stream. A request that a service has
  already isn't called back.
  What is added can take until the agent's token is renewed, up to 10 minutes.
- What the agent lent to others keeps the limits it was lent with. So it loses what the agent loses, and gets that back if the agent
  does, but never more than it was lent.
- A limit on a connection that is taken off counts as more, also when it named every kind of action there is: one that is added
  later would be outside it.
- A login that [follows access bundles](#access-bundles) goes on following. What it reaches is shown with what is in them. The right to
  change things can be taken and given back; connections can only be taken, and those in the login's own list limited further. What
  is taken stays away from this login whatever is done with the bundle. Anything more is refused: that is a change of the bundle,
  or a new login in place of this one. If its logins differ, each keeps what is left of its own, also
  one that reaches every connection beside one that follows. The right to change things moves only when the person changes it: one
  that only reads doesn't get it because another has it. A login whose last bundle was deleted is still one that follows.
- Audit: `agent.limits_changed`, with before and after.

It is stored in the connection's entry of the list, `{"id":"con_…","may":["read"]}`, and an entry without a limit stays the
plain id. A gateway that doesn't know the form can't read the entry and refuses the login (`invalid_grant`); it never works
without its limit. That can happen while several instances are being updated. The Go SDK and the CLI keep the refresh token then, and it
works again at an updated instance.

A single exchange could ask for `kelso_session=new` instead (allowed because the subject is a device; see Work
sessions), but the session would then be created by that one new family, outside the lineage of the agent's second
family (`/v1` and `/mcp` are two families), which could not join it. Creating the session as the device first puts
both families in one session, so taint the agent picks up over MCP also holds its `/v1` writes and the reverse.

Declared reads ([09](09-connectors.md#declared-reads)) are the caller's own reads: an op that resolves a target or
checks state with one needs `ops:read` and token constraints that allow the read op too. Every GitHub write (github
1.2.0) looks up its repository's id with `github.repo.get`, so a token for GitHub writes lists `github.repo.get` next to
them (as above) or a glob that covers it; without it the write is refused `target_unresolved`, naming the lookup and
"the token's constraints" (or "the token's scopes (ops:read)").

The CLI wraps this: `kelso agent token review-bot --lent --connections github-org --ops github.issue.list --ttl 1h --out DIR`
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

1. `kelso agent token --lent` (or an SDK on the user's device) generates the agent's DPoP key pair, in the OS keychain or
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

**An agent's own login.** A user gives an agent [an access of its own](#an-agents-own-access) from the web admin
([22](22-user-interfaces.md#screens), Connect a CLI or agent) or with `kelso agent token`. The page or the CLI generates the agent's
P-256 key, registers the agent with `POST /v1/agents {name, jkt}`, and asks
`POST /v1/agents/{agent}/login {ttl, until_ended, connections, may, ops, scopes, resources}` with a step-up over that request. Only who
registered the agent can ask, and gives it no more than they hold: the CLI's own sign-in suffices, `kelso login --admin` isn't needed.
From then on the agent's `parent` is the user, also when a CLI registered it. What the CLI's user confirms, perhaps on a phone away
from the machine, names the agent, the machine whose sign-in asks, the connections, what it may do on one that is limited, and the end. The
gateway mints, for that agent only, a refreshable family for `/v1` (a new work session) and a child family for `/mcp`,
both bound to the agent's key, rooted at the user (chain user → agent), at the standard level, with the scopes asked
for (default `ops:read ops:write catalog:read approvals:wait`) within the user's roles and never an `admin:*` or
deciding scope, ending `ttl` (1 minute to 30 days) after issue if one was asked for. Its timed-out work sessions follow each other until then ([below](#an-apps-session-goes-on)); closing one stops the agent for good. The answer carries the
refresh tokens once; the page puts them and the key into one file for `kelso agent import` and keeps nothing. The key is
extractable only because
it must leave the browser in that file: the same trust as `kelso agent token` writing a 0600 file for the agent.
`kelso agent import` warns when the file's mode lets other users of the host read it. It needs no kelso sign-in on that
machine. Where there is one for the same gateway, its pinned identity and its trust in the certificate are used too; otherwise
`--tls-binding-only` trusts a gateway with a private CA by the identity in the file, as at `kelso login`, and the page adds it
to the command where it is needed.

<a id="what-a-login-reaches"></a>**What a login reaches** is chosen when it is made, written with it (`token_families.reach`)
and shown with it (`reach` in `GET /v1/me/devices`):

| | Reaches |
|---|---|
| `fixed` | the connections in its list, and none that is added later |
| `personal` | all personal connections owned by the root person, including later ones; no shared connections or other people's accounts |
| `bundles` | what is in the [access bundles](#access-bundles) it follows, at each use, and the connections in its own list |
| `all` | every connection its person can use, also ones added later; a login made from another one, all that one reaches |

A login that is `fixed` or `bundles` always has a list, also when it is empty, and one that is `all` or `personal` never has one: the database
refuses anything else. So whoever reads only the list, an older gateway say, gives a login that follows bundles its own
connections or nothing, and never everything. A word that a gateway doesn't know is refused. No setting of a workspace, a policy or
a connection turns one into another: that takes a new login, or for `fixed`, `all` and `personal` the person who
[changes the agent's limits](#limits-on-one-connection). Connections and rights are
separate: a login that may only read goes on only reading when a policy or a ceiling is loosened. What is taken away, from the
person, a connection or the policy, is gone at the next request.

<a id="access-bundles"></a>**Access bundles.** A person who gives several agents the same connections saves the selection once,
under a name (`/v1/me/access-bundles`, the Devices page, `kelso bundle`). A bundle by itself gives nobody anything. There are two
ways to make a login from bundles, and from single connections beside them:

- **A copy**, which is what a login gets unless its person says otherwise. They see the sum by name and confirm **that list**: the
  login holds the ids, is `fixed`, and is checked as any other. A change of the bundle reaches no such login, neither later nor
  while the person was looking at the sum.
- **It follows them** (`follow` in `POST /v1/agents/{agent}/login` and in `kelso_constraints`, with the version of each bundle that
  the person was shown). What is added to such a bundle later reaches the login at once. The single connections stay as they are.

For a login that follows bundles:

- A bundle moves only **which** connections it reaches. What it may do with them is its own, and no change of a bundle touches it.
- What is taken out of a bundle is gone at the next request, also for the logins made from that one, for open streams, watches, file
  links and calls that wait for approval. Taking out asks nothing.
- Adding to a bundle that logins follow is a change of what they reach: it takes a passkey, and the confirmation names what is
  added and every agent and device that gets it, and says that what these have lent to others can get it too. One that has lost for
  itself all that is added isn't named, and alone is no reason to ask. Putting back is adding. A login that began to follow meanwhile
  has the person asked again. A connection that is disabled and enabled was never out; one that is removed and connected again is a new one.
- A connection named beside the bundle, for a limit on it say, is the login's own: it stays when the bundle loses it.
- One login can lose a connection that its bundle holds. It stays away from that login, whatever is done with the bundle. Its
  person takes it away where they [change the agent's limits](#limits-on-one-connection).
- An [agent of the workspace](#agents-of-the-workspace) has no person, so it follows no bundle: it can't ask for one, and a login that followed one
  while the agent was a person's has at most the connections in its own list left.
- With nothing left it reaches nothing and goes on, since something may be put back: its principal then carries a list that allows
  no connection, never an empty one.
- A login never reaches more than the one it was made from. One of an agent's own, which outlives the login that made it, can't
  follow bundles when that login is itself limited to some connections.
- What another followed bundle or the login's own list also holds, the login keeps when this bundle loses it or is deleted.
- Deleting a bundle takes from the logins that follow it what they have from it alone. `followers` of a bundle says who they
  are, `loses` what each loses, and `only_this` which of them then reach nothing. `DELETE` names the followers that the person was
  shown, and is refused (`conflict`) when another one follows by then, or one would now reach nothing and wasn't shown so.
- Each change of a bundle that logins follow is an audit entry with what was added and removed and who follows it
  (`bundle.changed`, `bundle.deleted`).
- The lists are read in one place, with the chain of the login, so that no reader can see one without the other.

For every bundle:

- A bundle is its person's alone. Nobody else sees it, owners and admins included, and only their own logins can follow it; what an agent can really use stays visible
  where it was. The routes take the person's own login.
- It holds ids of connections, 1 to 64, as many as a login can have. An entry whose connection was removed or disabled, or
  that the person can't use any more, stays, says so (`state`) and is left out of a login; the page and the CLI name what they
  leave out. One without a label is a connection whose name the person may no longer see. A bundle in which nothing can be used is refused.
- `POST /v1/agents` takes the ids of the bundles a login is made from. That is a note for the person ("made from work"), given by
  the page or the CLI and read by no check.
- Changing a bundle that no login follows takes no passkey, since it changes no access. `PUT` names the version it read, so two open windows don't
  overwrite each other.
- When the person leaves the workspace, their bundles are deleted with their logins.

**Signed-in devices.** `GET /v1/me/devices` lists the user's devices and agents that hold a live family, with the
union of their families' scopes, connections and what they may do on them, whether this gateway can't read the limits of one
(`limits_unreadable`: it refuses that one, and never shows it as unlimited), the highest level, the latest end, and the time and address of the
last sign-in or refresh (written at most once a minute per principal). `POST /v1/me/devices/{id}/revoke` revokes
every family the device or agent holds with their subtrees; a device's agents are removed with it. Both answer a web
session or the user's top level (`kelso login --admin`), never an ordinary device or agent token: the list shows
where the user's tokens are, and signing other devices out is account management. Revoking is narrowing, so no
step-up. An app acts as its user, and yet `GET` and `DELETE /v1/agents` give it only the agents that it registered itself for
that user; the list of the user names the app that registered an agent. A device signs itself out through `/oauth2/revoke`: revoking its own sign-in family (the root family whose
principal is the device: `kelso logout`, `kelso profile remove`) does what this endpoint does for that device, its
agents included, and audits `device.signed_out`; revoking a child family (a child profile's, an agent's, a `/mcp`
one) or a top-level session's (whose principal is the user) leaves the device signed in. An agent signs itself out
the same way (`kelso logout` in its config directory revokes its refresh tokens): once it holds no live family, the
agent itself is removed, and `agent.deleted` is audited by the agent, so neither `kelso agent list` nor this list
shows it and its name is free again; while another of its families is live (a second login), it stays. Revoking an
agent's access token, which proves only possession of one, ends that family alone and keeps the agent; the agents it
registered keep their registrations either way. A device that holds no live family of its own can never mint again,
so it reads as signed out: the gateway's background work marks every such active device signed out as this endpoint
does, its agents with it, and audits `device.signed_out` by `system`. That covers a sign-in that [ended by the clock](#the-clock) and devices whose sign-in was revoked in any other way. The sweep checks each device again on its locked
families, then its locked row (the order a refresh takes them), so a refresh that renewed the sign-in as the sweep
read it keeps the device signed in.

**Resource exchange (same principal, another audience).** A family is bound to one resource, and a refresh for another
resource is `invalid_target`. A person whose CLI logged in for `/v1` gets a `/mcp` token (for `kelso mcp`) by the
same grant **without** an `actor_token`: `subject_token` = the device's access token, `resource` = `/mcp`, the `DPoP`
proof by the subject's key with `ath`. A DPoP-bound standard user or device family qualifies. A directly paired
agent's root `/v1` family, identified by its built-in CLI binding, may also make its `/mcp` child. Other agent families
stay bound to the resource their person chose, and an agent's MCP child cannot exchange back to the API. The result is a
new refreshable family for the **same principal and chain**, a child of the subject's family (revoking the login
revokes it), bound to the same key, with scopes narrowed to those the resource serves (asking for any other scope
is `invalid_scope`). The CLI caches that family's refresh token beside the login and refreshes it for `/mcp`; when
it is gone it exchanges again.

Work done with the exchanged family is [use of the login](#whose-use-it-is), so who uses only one resource stays signed
in, and the login's own refresh token lives as long. Everything else about the login still counts at each use:
revocation, its end, its scopes and limits, its user and its app. The exchanged family itself ends when nothing renews it
for 30 days; then its holder exchanges again. A paired agent's MCP child counts as use of that agent's own login;
a lent agent's family does not stand for the person's login that started it.

The SDK sends the same token again with the next request after a renewal that got no answer. That often helps, because the
first try may never have arrived; but if it did, a late retry is reuse and ends the exchanged tokens and the agents too.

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
  Only the session of an app, or of an agent's own access, that ended by its TTL goes on in another one
  ([below](#an-apps-session-goes-on)).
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
- Taint never decreases within a session, a session that inherits starts at its parent's taint, and a session that
  goes on ([below](#an-apps-session-goes-on)) hands its taint to the next one.
- Bearer/PAT clients without token exchange get one implicit session per PAT per day. That is coarse, so the docs
  steer such clients to `kelso mcp`.

### An app's session goes on

A person connects a registered app once, and its access lasts as long as its grant
([ADR-0063](../adr/0063-an-app-outlives-its-work-session.md)). So a renewal of the app's own family starts another
session when the last one has ended by its TTL, or has less left than an access token lives:

- **Whose:** the family the app was connected with, and those exchanged from it for another resource, while they are in a
  session their own grant started. In the same way an [agent's own access](#going-on-with-a-session). Not an agent the app
  minted, a child profile or a device. Those end at their limits, and nothing starts another one for them by itself.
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

The family itself has no absolute end. If one is wanted, it caps the family's end where a renewal slides it.

## Accesses

*Proposed in [ADR-0066](../adr/0066-every-access-has-a-life-of-its-own.md), not built, except a first part of [the live
check](#the-live-check), [the record of the last use](#whose-use-it-is), [the end after 30 days without it](#the-clock) and
[an agent's next session](#going-on-with-a-session). Until then the rules above and the
[lifetimes](#lifetimes-and-revocation) below hold.*

Four things with four lives:

| | What it is | How long it lasts |
|---|---|---|
| **Identity** | the device, app or agent, with its name and history | until somebody removes it |
| **Access** | what it may do, and for whom: a **root** token family, one without a parent | until somebody ends it, it reaches a chosen end, or it isn't used |
| **Credentials** | key, refresh token, access token | an access token 10 minutes, a refresh token until it is used, a key until it is reset |
| **Work session** | what it has read: taint, confidentiality, pseudonyms, withheld items | 24 hours without use, 7 days at most; then the next one, with the same marks |

- A family with a parent is a part of an access. Either it is the same holder's, for another resource, or it is **lent**
  to an agent. It ends with the access.
- An app's **consent** is the most that all its accesses for a person may do. Several can live under one consent, for
  example from two servers. The person's list shows them under the app. Taking the consent back ends them all.

### An agent's own access

**Setting up an agent offers this first,** on the page and in the CLI, with one [confirmation](#confirmations). The
agent gets a root family: rooted at the person, bound to the agent's key, within the person's roles, and today without
admin or deciding scopes. The same step shows side by side "ends after 30 days without use" and "keep until I end it",
says that the second is for agents that work rarely, and takes a chosen end ([below](#the-clock)). The agent's parent is
the person and not a device, so signing out the device or signing in again doesn't touch it.

- **The confirmation is not a preference.** Without it, whoever has a stolen sign-in could make an access that outlives
  it.
- **The confirmation says what the login really gives:** the agent, the machine, what it may do, the connections and the end,
  and the operations, addresses and interfaces where they are limited. What the request leaves out comes from the sign-in
  that asks. If any of it changes before the confirmation is used, kelso makes no login and the person confirms again.
- **Lending is chosen on purpose,** for short jobs: `kelso agent token --lent`, for 8 hours by default as today. Without
  the option the command asks for the confirmation, and `--ttl` is the chosen end of the agent's own access. It prints the
  link on standard error and waits for as long as the confirmation lives, also without a terminal, since an agent may run
  it for a person who can open the link elsewhere. This confirmation lives for 10 minutes instead of 2, because the link is
  often passed on to somebody who isn't watching; at an identity provider it lives for 5, the most that
  [ADR-0027](../adr/0027-confirmations-without-passkeys.md) allows. If nobody confirms, the command removes the agent it
  registered, fails and names both ways, so no agent is lent by accident and then stops after hours. An
  app's agents are always lent. A lent agent ends with the access it hangs on, and its session keeps its limits.
- A [child profile](24-agent-interface.md#soft-and-hard-limits-per-folder) can be either. `kelso profile init` gives
  it its own access too, unless told to lend, and with it the child needs no person each week.

What ends what:

| Event | The person's sign-in | The agents' own accesses | Apps |
|---|---|---|---|
| `kelso logout`, the device is signed out, a new sign-in | ends, with what is lent from it | go on; the CLI names them | go on |
| the person doesn't sign in for months | ends | go on | go on |
| "sign out everywhere" | ends | asks; preselected: end them too | the same |
| one access is ended | – | ends, with what is lent from it | the same |
| the person is disabled | paused | paused | paused |
| the person is removed | ends | end: each of them is the person's | end |
| kelso has no refresh token from the provider, and the person hasn't signed in there for 7 days | paused until they do, with what is lent from it | go on, unless whoever runs kelso chose otherwise | the same |
| the provider refuses the person's token | paused until they sign in there again | paused too | paused too |
| the provider reports the person as removed, or an admin offboards them | ends | end | end |
| a role is taken away, a policy is tightened, a connection is removed | holds at the next check | the same | the same |

### What the sign-in provider says

For a person who signs in through the host's own provider ([Human authentication](#human-authentication)). An agent's
own access and a connected app don't depend on the person signing in, but they do depend on the person still being
there:

- **What the provider really says holds for all.** A refused token, or an answer that names somebody else, pauses the
  person's sign-in, their agents and their apps until a fresh sign-in there. A deprovisioning event and `kelso-gateway
  admin upstream offboard` end them, as today. Disabling or removing the person in kelso always works, whatever the
  provider says.
- **The answer is stored, and the live check reads it,** so it holds at the next request. Only a renewal asks the
  provider, at most once an hour by default. A watch that delivers without anybody renewing asks in its round, equally
  seldom.
- **Without a refresh token from the provider** kelso hears nothing between two sign-ins. That is so where the provider
  gives none, and also where kelso doesn't ask for one: `--offline-access` is off unless somebody turns it on. The fresh
  sign-in every 7 days then applies to the person's own sign-in and to what is lent from it, and no longer to agents
  with an access of their own or to connected apps. After a refusal kelso has no refresh token either. That is an answer
  and not silence, and pauses them all.
- **The stricter rule can be chosen** for each provider: `kelso-gateway admin upstream set --reauth-agents-and-apps`,
  off by default. Its cost: whoever doesn't sign in for 7 days, on a holiday for example, finds all their agents, apps
  and watches stopped. Turning it off again is a widening.
- **What the default doesn't notice:** a person who was removed at the provider, where kelso has no refresh token and
  gets no events. Their agents and apps go on, and use keeps them alive; today they would stop after 7 days. **Such a
  person has to be disabled or removed in kelso as well.** Better is to turn on `--offline-access` or the events, where
  the provider has them. The page of the provider's settings says so, and so do the notes of the release that changes
  it.
- **What it can't tell apart:** many providers refuse an expired refresh token in the same words as a removed person.
  Then a person who is still there has to sign in once, and all goes on. A provider that doesn't answer pauses nothing,
  but renewals wait for it, as today.

### Whose use it is

Work counts for the access it was done under, once:

| Work | Counts for |
|---|---|
| a call, a raw request, a service's MCP tool, a file | the access of the token that asked |
| the same with an exchanged token, for example only at `/mcp` | the same access |
| the work of an app's agents, or of an agent's helpers | the app's or the agent's access |
| the work of an agent **lent by a person's sign-in** | nobody's: it doesn't keep the sign-in alive |
| an approved call, when it runs | the access that asked |
| a decision about an approval, sent by an app | the access of the app that sent it |
| a round of a watch | the access that each watch it was made for belongs to [now](#the-live-check). A source that several watches of one person share counts for each of them. For the watch of an agent lent by a sign-in: nobody |
| a read of events, an accepted delivery | the access of the reader or of the subscription |

**Use** is work that kelso carried out and that the access was allowed to do:

- a request that was sent, also if the service then fails;
- an authorized read of the events of an existing subscription, also an empty one; a stream when it opens and at each
  check;
- a round of an active watch, also one that finds nothing; a delivery that its receiver accepted;
- a decision that was accepted as new, a "no" too;
- a change inside kelso that took effect: a watch, a subscription, a session, an agent, acknowledged events, a request
  of its own taken back;
- content of something that kelso keeps, when it is handed out: an approval with what it would do, a file, the result of
  an earlier call. A list counts too, when it hands out such content.

**Not use:** what kelso does by itself, such as keeping a scheduled draft from posting or listing a service's MCP tools
before a call; a renewal, an exchange, a refused request, a read of events that is refused, a failed delivery, a failed or
repeated decision, a change that changed nothing, a dry run, `GET /v1/me`, the state of connections, lists without such
content, waiting for an approval that has no result yet, and an open MCP `subscriptions/listen` stream. Clients do these on a timer, with
nothing behind them.

One function records use. One table names every route and every background job and says whether it counts, and a test
fails for one that is missing.

**Built:** all of this. Each token family names the access its work counts for, from when it is made, so a request needs
no further look at the chain. The check of a request says whether a use is due, and only then is one written: about once
a day for each access. A call counts when kelso signs its first order to a broker: nothing reaches a service without one, so
no kind of call can be left out. An internal operation that a person has to approve
counts when it runs, not when it is asked for. A setting that is saved again as it was isn't told apart from a change: a
person does that, and no client on a timer. kelso delivers events only to readers so far, so no delivery counts yet. A use whose record fails holds up no request: the gateway keeps it in memory and writes it with the next round of its
background work. If the gateway ends before that, the use is lost, and the access may end too early: if its next recorded
use comes later than the one before it allows, which is its lag and the limit without use after that. With a limit of 30
days and uses on days 0, 20 and 40, losing the one of day 20 ends it on day 31. The end is built too, with the limits of whoever
runs kelso. **Not built yet:** what a person or a workspace can choose, and the notice.

### The clock

| | At first | The person | Whoever runs kelso | A workspace |
|---|---|---|---|---|
| **default:** ends without use, if the person chose nothing else | 30 days | can lift it for one access ("keep until I end it") | another time from 1 day, or `never`: `KELSO_ACCESS_IDLE_DEFAULT` | none of its own |
| **maximum:** the longest time without use | none | can't go past it | from 1 day: `KELSO_ACCESS_IDLE_MAX` | from 1 day, only stricter |
| **absolute end** | none | can choose one when giving the access | can set the longest: `KELSO_ACCESS_AGE_MAX` | from 1 day, only stricter |

Default and maximum are two settings. **A default never ends an access that its person chose to keep;** a maximum may.
So "90 days, but a person may lift it" is a default, and "90 days, whatever a person says" is a maximum. The idle limit
of an access is the strictest of the maxima and, unless its person lifted it, the default.

```text
end       =  min(max(last_use + lag + idle_limit, not_before),  given_at + absolute_limit,  chosen_end,
                 max(given_at + absolute_limit_of_the_workspace, not_before))
record    when now > last_use + min(lag, lag_now)    then  last_use = now,  lag = lag_now
lag_now   =  min(1 day, idle_limit / 30)
```

The limits are those that hold now. A limit that isn't set drops out; without an idle limit `lag_now` is one day.
`not_before` is a stored date before which neither the idle limit nor a workspace's absolute limit ends anything. [The
update](#the-update) sets it, and a stricter [limit of a workspace](#a-workspaces-own-limits). `lag` is
stored with `last_use`: it says how much later the true last use may have been. So an access never ends early, and at
most `lag` late. The same function serves the check, the dry run and all that is shown.

Two examples, in hours. In both, the use at hour 23 must not be lost:

| | Limit is loose, then tightened | Limit is tight, loosened, then tightened |
|---|---|---|
| 0 | used, recorded under 30 days: lag 24 | used, recorded under 1 day: lag 0.8 |
| 1 | | loosened to 30 days |
| 23 | used; not recorded, 23 < 24 | used; recorded, because 23 > min(0.8, 24): lag 24 |
| 25 | tightened to 1 day | tightened to 1 day |
| **end** | 0 + 24 + 24 = **48** | 23 + 24 + 24 = **71** |
| wrong without | the stored lag: 24.8, ended at once | the smaller of the two in the threshold: 24.8, ended at once |

- **One clock, the database's,** for recording a use, for the end, also a chosen one, and for a change of limits. It is read
  once the locks are held. So a gateway whose clock is fast can't end an access, neither for the others nor for itself. The
  life of a single token and of a proof is judged by the gateway's own.
- **Time in which kelso was off is no time without use:** nobody could use an access then. The gateway stores at each start and
  about once an hour that it runs. If more than a day is missing, the pause is added to the `lag` of every access at the
  next start or round, before anything is marked as ended. Until that has happened the function adds it itself, so a request
  that is first when a machine wakes from sleep gets the same answer. The next use sets the `lag` anew, and the last use that is
  shown stays the true one. A chosen or an absolute end isn't moved, an access that was over before the pause stays over, and
  a client that sends bearer tokens still has to renew once a day. The stored time never goes back: a start with a clock
  that is behind counts no pause. A database restored from a backup counts as a pause since the backup.
  The pause is added to all accesses at once, so while another transaction holds one of them, the round marks no access as ended
  and signs no device out. Going on without it could end accesses too early; those that are over are refused all the same.
- **A use is written only while the access lives,** on its locked row, so a use and an end at the same time have one
  order. A change of limits has an order too, against every access it judges: a use is either recorded before it, under
  the old limits, and seen by it, or after it, under the new ones.
- **A stop holds against any change at the same time.** Whatever stops an access or changes its end locks the access first, and
  then what hangs on it. If the database still ends a stop in favour of something else, the stop is tried again.
- **The stored limits hold, for all gateways.** A gateway that starts with another value than the one last asked for
  stores it as the new wish and says so in its log. Each use is recorded under the stored limits, read in the same
  transaction, so two gateways can't judge one access differently.
- **The first stored limits hold at once.** In a workspace that never had an access they are those that are set; at the update they are
  the built-in ones, so a limit that is set together with the update is a change like any other.
  A workspace that is made while a gateway runs gets that gateway's limits when it is made.
- **After that a looser limit takes effect when the gateway starts, and a stricter one waits,** be it the default, the
  maximum or the absolute end (`KELSO_ACCESS_AGE_MAX`). It waits for `kelso-gateway admin access-limits apply`, which
  shows how many accesses it would end, and asks. Until then the old one holds, and the log and the admins' page say so.
  So a slip such as 1 day for 100 ends nothing. *Later:* it also applies by itself after 7 days, in which the persons
  concerned get the notice.
- **A workspace's stricter limit** holds when it is saved, with a week's notice for each access that it would end sooner:
  [A workspace's own limits](#a-workspaces-own-limits).
- **A loosened limit brings no access back.** Each change of a limit first marks what has ended under the old one, with the
  time and the reason, and then what has ended under the new one, in one transaction with the change of the stored
  limit. An access that is marked can't record a use.
- **Ended** means what revoking means: tokens, lent agents and what waits under the access end with it. The entry stays,
  with the time and the reason (`authorization_inactive`, `authorization_expired`). Giving the access again makes a new
  one.
- **Before the end** the person gets a notice, seven days ahead or a quarter of the limit if that is less, once for each
  time without use: on the page, in the CLI and, if they set one up, through [their own
  channel](../adr/0054-approval-notifications.md), where one message a day covers all that
  end soon and comes at least once for each end. An end that gets later by no more than two hours counts as the one that
  the person was told of, since it moves with the clock until a time in which kelso was off is counted; one that comes
  earlier is told again. The CLI says it on a terminal with any command, at most once a day
  for each access, names the nearest three, and says how many more there are. It looks at most every 5 minutes, and an hour after a look that failed: a look
  that found nothing doesn't hold back the notice of an access that ends within hours. For an end that no use moves, the
  notice says how to give the access again, and whether whoever runs kelso or the workspace sets the longest time. For a
  workspace's limit without use it says the limit in days, because one use now isn't enough for an agent that works once
  a month. An end that the person
  chose for less than a day gives no notice. *Keep* counts as a use now. *Keep until I end it* lifts the default and
  takes a confirmation. It holds for all logins of an agent or an app: for those that live, and for a new one
  that is made while the same person keeps a living one, unless an end is chosen for the new one. A device has no next
  login: each `kelso login` makes a new device, which is kept only if its person says so again.
  Only the person can do either, never the app, and never the agent for itself. The notice ships in the same release
  as the end.
- **The person can take a chosen end off** an agent's login, with the confirmation that making a login without an end takes:
  a new login would give the same agent the same. It then ends by lack of use, or not even so if the agent is kept, and
  still at every maximum of whoever runs kelso. What the agent lent for a shorter time keeps its end. A device's or an
  app's end can't be taken off this way.
- **After an end that came by itself** the person learns what ended and why: on the home page until they dismiss it, and
  once from each of their devices with a CLI. An ended device or agent is no longer in the lists, so without this it would
  vanish without a word. It names nothing whose holder has a newer access, no end chosen for less than a day, and nothing
  that a person ended.
- **The agent says it too,** if the access is its own; a lent one is always near its end and says nothing. While an end
  is near, an answer of `/mcp` carries its date and a sentence to pass on to the person, once a day, and the CLI says it
  on stderr, also without a terminal. Each gateway process remembers for itself what it said: with several gateways, or
  after a restart, the notice may come more than once a day. No answer waits for it longer than a moment. It is said
  only of a chosen or an absolute end: an agent that works moves the idle end by working. `GET /v1/me` tells each holder
  when its own access ends (`access`) and where the person can keep it (`access_page`), so an app can lead them there.
  It can't keep it. After the end each refusal says why, and what the person has to do. The page lists all agents with
  their ends, and offers lent ones an access of their own.
- **An app's key that was stolen:** a key change marked as compromised ends all accesses of the app, as disabling it
  does. A planned change ends none.

#### A workspace's own limits

The admins of a workspace can set two limits for all accesses in it, also for those that exist: the longest time
without use, and the longest time in all. Both are empty at first; kelso never sets one by itself. There is no default
of the workspace beside them: a limit that each person can lift protects nothing.

- **What they protect against.** The time without use ends what nobody works with any more, also an access that its
  person chose to keep until they end it. The time in all ends every access, so it is the one that also stops whoever
  stole a login and uses it.
- **Who sets and lifts them.** An admin with `admin:policy`, on the web admin's permissions page or in the API
  (`/v1/admin/settings/access-limits`). A shorter time needs no confirmation with a passkey; a longer one, or none,
  does. A person can't lift a limit for one of their accesses. A time longer than whoever runs kelso allows is
  refused, and if they become stricter later, the shortest holds; the other time can still be changed.
- **Under the [two-person rule](14-team-mode.md) a longer time waits** for a second owner or admin
  (`kelso.settings.access@1`, `202` with the approval). Until then nothing changes. Once approved it runs only while the
  limits are still those it was asked against. A change that makes one time shorter and the other longer waits as a
  whole; the shorter one alone holds at once.
- **A shorter time ends nothing without a word.** An access that it would end within 7 days goes on for those 7 days,
  or until the end it had if that is sooner, so no access gets longer by it, not even by several changes. Its person
  gets the notice at once, however short the limit is and however little time it had left, and again when before the
  end another time without use is set, or the longest time in all takes its place. A use in that time keeps the access
  only under the limit without use, and only if it is used that often from then on. The longest time in all is moved
  by no use; the person has to give the access again.
- **Before it is saved,** a preview says whom it reaches in those 7 days: the admin's own accesses by name, those of
  other members as a number for each member. Which agents others have is for them to see.
  The page also says that a short time without use ends the access of agents that rest over a weekend.
- **A longer time brings nothing back:** what has ended under the old one is marked first, in the same transaction.
- **Whose limit it is** stands with each access (`limited_by`): the person's own choice, whoever runs kelso, or the
  workspace. Of an access that has ended only the reason is stored, not whose limit it was.
- **What they don't guarantee.** The time without use doesn't stop somebody who uses what they stole, and a watch on a
  timer is use. A renewal alone is none. An access may end up to a day later than the limit without use says (`lag`),
  and a time in which kelso was off is added to it. Personal access tokens, web sessions and managed workspaces have
  other ends. The notice reaches a person only on the page, in the CLI or through a channel that they set up. A login
  that was only lent ends with the one it was lent from.

Personal access tokens, web sessions and top-level sessions have ends of their own. The clock neither lengthens nor
shortens them.

### The refresh token's end

If a refresh token had an end of its own, an access that says "never" would still die with its token.

- **The refresh token of an access lives as long as the access.** So do the other families that an agent was given with
  it, such as the one for `/mcp`: an agent can't exchange for a new one.
- **A family that a device or an app exchanged for another resource** ends alone when it wasn't renewed for the idle
  limit, so that forgotten ones don't pile up. Its holder exchanges again. Without an idle limit none ends. A change of
  limits doesn't mark these families: the access they come from goes on, and marking one would pause the watches made with
  it. So a looser limit lets such a token be renewed again. One whose holder exchanged it further and goes on with that one
  isn't over: that one stands for its use.
- Whether a token is still good is worked out from the limits that hold now, not from a stored date.
- **Bearer clients keep their stricter rule:** without a key binding, a refresh token ends 24 hours after it was issued,
  whatever the access says.
- Rotation at each use, the binding to key and client, and reuse detection stay. No process has to run to keep an unused
  access that never ends.

**Built:** all of this, the three limits of whoever runs kelso with their command, and a workspace's own two. *Keep*
and *keep until I end it* are on the Devices and Apps pages, in the API and in the CLI (`kelso devices keep`). `GET
/v1/me` names what ends soon (`ending_soon`) and what ended (`ended`), only to the person. One function in the
database, `kelso_family_end`, says when a family ends; the check of a request, the background work and all that is
shown read it, and no table stores a date that it works out. So a request that comes before the background work is
refused with the same reason as one after it.

### Going on with a session

What holds for [an app's session](#an-apps-session-goes-on) holds for an agent's own access too: a renewal starts
the next session, with the old one's taint, confidentiality mark and length. It doesn't hold for a lent agent, whose
limits stay, or for a session that somebody closed.

**Built:** that, for the agent logins from the web admin, which are the accesses that agents have today, and the approval
that survives the change, for these and for an app's access. Not yet: the confirmation for a clean session. No call raises or
reads the confidentiality mark yet, and there are no pseudonyms, so an approval has nothing to ask of either.

- **Only a person starts a clean session,** on the page or with `kelso session new`, from their own sign-in and never
  with the agent's token. Neither time, nor a new token, nor a helper gives one. Where the [protection against
  steering](30-agent-permissions.md#protection-against-steering) is on, for the workspace or for a connection that the
  session may use, it also takes a confirmation: that a command wants a terminal is a soft rule, and an agent on the
  same machine could get round it.
- What a helper hands over through kelso keeps its marks. What is handed over outside kelso, kelso can't see.
- The first version walks along the line of sessions, and a test with a line of 1,000 holds its cost. *Later* each one
  names the newest, not only the next.

**An approval survives the change of session,** if at the moment it runs all of this holds:

1. it is the same access, not reset since, and the session is in the same line, with none of them closed;
2. the live check and the policy still allow it with this approval. The policy decides with the taint of now, as it does
   today when the session hasn't changed, and with the confidentiality mark of now, where today it takes the one from
   when the call was held. That they have risen is no reason of its own to refuse;
3. everything its input refers to still exists. Pseudonyms and withheld items stay with their old session, so a request
   that needs one fails and names it (`session_went_on`). So does one of kelso's own operations, which act on what belongs
   to one session. Nothing is put together anew.

**If the session has run out and nobody has renewed yet, running the approval starts the next one,** as a renewal would
and with the same marks. An agent that sleeps over a weekend renews nothing, and its approval still runs on Monday. A
closed session, or one of a lent agent, still starts no next one. A managed workspace keeps [its own
rule](37-managed-workspaces.md#which-work-session-a-token-has) for sessions and what waits in them.

**What an approval covers goes on with it:** the same request [joins](08-approvals.md#state-machine) the one that waits, and the pages
that follow a [long read](39-long-reads.md#one-approval-for-a-whole-read) need no other, also from the next session. A request that
is decided under a taint that has risen since asks for itself.

Otherwise it fails as today, nothing is sent, and the reason is given.

### Resetting an agent's credentials

**Built:** on the Devices page and with `kelso agent key`.

For a key that may have been copied, or a machine that is gone. Only the person whose agent it is can do it, on the web or after
`kelso login --admin`, with a [confirmation](#confirmations) that names the agent and says what stops at once and what stays.
It covers all accesses of this agent; one that only has what a CLI lent it is refused. An admin can end the accesses but not
reset them: whoever redeems the code acts for that person, also on their personal connections.

1. **At the confirmation** (`POST /v1/agents/{agent}/reset`), in one transaction: every token family of the agent is revoked, with
   its access tokens, refresh tokens and lent helpers, as when its accesses are ended. In the place of each access comes one that
   **goes on for it,** with the same limits, [bundles it follows](#access-bundles), chosen end, age and last use, in the same line
   of sessions and so with the same taint and confidentiality mark. It **waits for a key:** no token names it, none is given for it, and every check refuses it
   (`token_families.awaits_key`). The person gets a code: 8 characters, single use, good for 10 minutes, stored as a hash. After
   five wrong ones it is over.
2. **The agent's machine** makes a new key and redeems the code with a proof by that key: `kelso agent key`, which asks for the
   code and replaces the login in the agent's directory, or `POST /v1/agents/{agent}/key`. The command sends the code only to a
   gateway whose identity is pinned or named, and refuses a directory whose login still works. The
   accesses are bound to it, and get new tokens for the same resources in the same line of sessions. The old key is refused.
3. **What was begun under the old key** belongs to a family that is revoked, so the checks that ask whether an access lives refuse
   it for good, also when the agent has a new key long since: a running call before its next order, a stream, a held approval, a
   file link. No check has to know of resets.
4. **The page lists what the agent had set up,** its watches, with the time each was made. Whoever had the old key may have made
   some of them. The reset marks them all in its transaction (`watches.before_reset`), also those whose login had ended before,
   and they pause with the reason `reset`, also those that were paused before. They go on when the person, or for an agent of the
   workspace an owner or admin, says so in their web session, and not before: nobody [takes them over](#the-live-check), and the agent can't resume or change them. The policy
   decides then for the access that has the new key and reaches the connection. Whatever else writes that a watch goes
   on asks for the mark in that same statement, since the reset may come after the watch was chosen.

- **Why the key in the agent's record isn't enough:** each token family has a key of its own, and that is the one a
  request is checked against. Changing only the record would leave the old tokens working.
- A code that ran out changes nothing: the person asks for another one, with another touch, and the one before
  is over then. The clock goes on meanwhile, and a reset is no use.
- A reset begun by mistake can't be undone, since the old key is gone by then: the same machine makes a new key and enters the
  code. The agent stays the same one.
- Of two resets at once, one waits for the other, and only the last code works. A renewal with the old key that arrives
  late gets `invalid_grant`, also within the 30 seconds in which a lost answer is repeated. It doesn't count as a stolen token
  of the access that goes on, whose family is another one.
- An agent that waits for a key counts as living: the background work that removes agents without a living family leaves
  it alone.
- Audit: `agent.credentials_reset` and `agent.key_bound`, with the thumbprints.

### The live check

**Built:** one calculation of an access's rights for each request, for each check of a stream or a long poll of events and
for an approval when it runs; watches, file links, approvals and streams know the access they came from; streams and long
polls of events, file links and an approval that runs read [the policy's version](#the-policys-version) from the database
each time; a file link needs its access; the check before each signed order, and of an approved call's kept result; a watch
has the rights of its access of now, follows [the policy's version](#the-policys-version), and goes to another access when
its own ends.

One function answers what an access may do **now**: it lives, its person is active, the roles, the consent, the limits
of the whole chain, and the policy that is active. If the [policy's version](#the-policys-version) or these rights
changed since a decision, the same request is decided again. Every artefact that outlives its request stores the access
it came from. A stored copy of the rights decides nothing.

**What was begun under an agent's old key stays over** once the agent has a new one. Everything that is begun or waits stores the
family it began under: a running call, a stream, an approval, a watch, a file link. [The
reset](#resetting-an-agents-credentials) revokes that family, and the access goes on in another one. Without that, an operation
begun with the stolen key would go on as soon as the person has redeemed the code. In a [managed
workspace](37-managed-workspaces.md#the-ceiling-and-the-stop) a stop does the same with a number, since there the families live on.

A call from the web admin has no access and is checked against its web session in the same way, and a call in a managed
workspace also against [what holds there](37-managed-workspaces.md).

**Before each order that the gateway signs for a broker,** not only at the start of a call:

- the first request, each repeat, and each further request of an operation;
- the reads with which an operation prepares itself; they get no rights of their own;
- raw requests, a service's MCP tools, mail, and every step of a file transfer.

**One place asks:** the one from which every path gets its signer, and which managed workspaces use for their check.
This widens it to the install's own workspace and to the access. The signer knows who asks but not the request. So it
asks the call.

**The call is judged once more before each order,** with its approval, by the policy in the database, and against the
person, the roles, the consent, the limits of the chain and the connection of now: the caller must still see the connection,
and it must be active. It stops only if that judgement refuses or asks. So an admin who changes an unrelated rule doesn't
leave a write half done. It is always judged, not only if something changed: finding out whether something did needs the same
reads.

- **The taint is that with which the call was decided,** if it needed no approval. Its input was fixed before, so what
  another call of the same session reads meanwhile can't have steered it, and must not leave a write half done.
- **A session that is closed or has run out stops the call,** as it refuses a new one. One that a renewal continued doesn't.
- **A read that an operation declares** is decided for itself right before its order, by the policy in the database and for
  the caller of now, and the call it belongs to is judged as well. One that is bound to the write's own target still needs no
  right to read.
- **A listing of a service's tools isn't judged again.** It is one order right after its own decision. For it the access has
  to live.
- **The check may take 5 seconds.** An approved call has nobody waiting who could end it. Without an answer nothing is signed.

**A read that comes before the judgement,** such as one with which an operation prepares its preview, and a file link that
is being fetched have no call to ask. For them the access has to live.

<a id="the-policys-version"></a>**The policy's version** is that of the policy that really decides: the workspace's
document, the [owners' entries](14-team-mode.md#shared-and-personal-connections) for their personal connections, and
[the way of confirming](#confirmations). The hash of the document alone isn't enough: it stays the same when an owner
sets their connection to "ask" or "never". Streams and watches compare the same version.

**kelso's own orders have no access:** keeping a scheduled draft from posting, deleting what it kept, checking a
credential. They ask only whether the workspace may be used and the connection is there, and [managed
workspaces](37-managed-workspaces.md) say which of them go on during a stop. They act on what was recorded before, never
on new input.

If the check fails between two requests, no further one is signed. What is known of the earlier ones stays: a write that
was done is reported as done, an unknown outcome stays unknown, and the protection against doing it twice stays. The
answer says that the rest wasn't sent, and why. A rule that now asks stops the call; it doesn't ask in the middle.

**How long something can go on after rights were taken away:**

| Place | Bound |
|---|---|
| a new request, a further order of a running call | the next order for a broker, with all three parts of the [policy's version](#the-policys-version): the document, the owners' entries and the way of confirming. An answer that needs no order, such as a list of what an agent may call, may follow a change of the policy up to 5 seconds late, if the message about it was lost |
| an order that is already signed | can't be called back. It may start for 60 seconds, and the broker accepts a clock difference of 30 more. Waiting for its turn at the broker counts into that |
| a request that already runs | it finishes, within 30 seconds by default and 2 minutes at most |
| a waiting approval | when it runs, by the [policy's version](#the-policys-version) in the database and not in a cache |
| the result of an approved call | each answer that has it: the reader still sees the connection, the access that reads covers the call by its own roles, scopes and limits of now, and the policy allows it with the approval it had, on the connection as it is now. That holds as well for a person who reads on their own device what their agent's call brought: it is their content, so the agent's access isn't asked, and its end hides nothing from them. The separate reads that filled a write's answer have to be allowed outright, as when it ran: nobody approved them. Else a read is refused, and a write says how it ended, and for a raw request how the service answered (its HTTP status, or that it reported errors), without the content. What the session has read since doesn't count. A check without an answer hands nothing out, and the error says to wait again. An ended access gets nothing |
| an event stream, a long poll of events | 15 seconds, counted for prepared events from before they were read from the queue: what is older by the time it would go out is prepared again. An event whose sending has begun is finished. The policy's version comes from the database and not from a cache. When the access ends or the person is disabled: at once with the message about it, after at most 15 seconds if that is lost |
| an MCP stream | the same for the access. It says only that the list of tools changed, and every call is decided anew. The list follows narrowed rights after at most 15 seconds, and another change whose message was lost after at most 30, plus the time to build it |
| a watch | its next round, about every 15 seconds; later under load. What it still finds isn't delivered, because delivery has its own check |
| a source shared by several watches | the ended watch leaves it in that round. Others of the same person go on |
| a source at a broker that is offline | the broker may go on asking the service until the source runs out, 24 hours at most. Nothing of it is delivered |
| a file link | the next fetch. A transfer that runs may go on for 10 minutes |
| an uploaded file that waits | decided with the call that uses it |
| an item that kelso keeps alive, such as a scheduled message | **doesn't end with the access.** It belongs to the connection ([09](09-connectors.md#items-kelso-keeps-alive)). Whoever ends an access sees these items and can end them |

These are the bounds with a healthy database. Without one, nothing new starts. If the check of the access gets no answer, a
stream ends after 5 seconds. If only the queue, the policy or the list of tools can't be read, the stream waits and hands
out nothing.

- **A watch and its access.** A subscription belongs to a person and a client, and several accesses may use it: two
  machines with the CLI, two servers of an app. When the access of a watch ends, any living access of the same owner
  that uses the subscription takes the watch over. It is decided anew under that access's rights.
  If one has used it last, that happens in the same round; else the watch is paused until one does. What the policy
  doesn't allow the new one stays paused, and a reset hands nothing over.
- **A file link needs the same access and the same chain,** and the same key as today. The holder's `/v1` and `/mcp`
  tokens can both use it. Another access of the same agent can't, and neither can another agent lent by the same
  sign-in, which shares the access but not the chain.

### The update

Done once, in the migration, and not again at a later start:

- **Living** is an access of which some token could still be used or renewed under the old rules. A first token that ran
  out doesn't matter while one exchanged from it still works. Everything else stays ended, but for the agent logins
  below.
- **The last use** of a living access is the newest renewal or issue of any token in it, unchanged. This is an
  approximation: renewals are what kelso has. `lag` is one day.
- **Nothing ends by the idle limit in the first 7 days,** whatever the limit is: `not_before` is the update plus 7 days.
  The last use isn't moved for it, so nobody is shown a use that never was, and the migration needs to know no limit.
- **A watch whose access has ended** goes to the newest living access of the same owner, decided anew under its rights.
  Without one it is paused until one uses it.
- **A chosen or absolute end isn't moved.**
- **Agents from before stay lent** and keep today's limits: at most 7 days until a person starts their next session. The
  grace of 7 days is long enough for each of them. Nothing makes a lent agent independent by itself: it would then
  outlive the sign-in that lent it. Whoever wants that gives it [a login of its own](#an-agents-own-access), with one touch and at
  any time.
- **Agent logins from the web admin** are roots already. They keep the end that was chosen, and their session now goes
  on until then, also one that had run out by time before the update.
- File links from before keep the old binding for the 10 minutes they live.

### What the first version leaves out

| Left out | Until then |
|---|---|
| a stricter limit that applies by itself after 7 days | the command that shows the number and applies it |
| shortening long lines of sessions | walking along them |

### Tests that the build has to bring

- **Clock:** both examples above; every limit changed in both directions between a use and its check; `never` with a
  stricter workspace; a default that is tightened and an access that its person keeps; a stricter default, maximum and
  absolute end before and after the command, and taken back before it; the first start of a new installation, and an
  update with a stricter limit set; a gateway whose clock is a day fast; a use at the same moment as a change of limits;
  an exchanged family that nobody renews, its watches, and each change of a limit; two gateways with different values and an access that
  is over one of them but not marked; an access that is unused for 400 days without an idle limit and then works with
  new tokens; a bearer client that doesn't.
- **Whose use:** only `/mcp` used; two accesses of one app, of which one is idle; an app that only shows approvals, one
  that only decides them, one that only asks for lists: the third ends; a lent agent that works, and one that has a
  watch, while its sign-in ends.
- **Live check:** an operation of two requests whose access is ended, narrowed or reset between them: the service gets
  no second request, and the outcome of the first is reported. The same when the owner of a personal connection sets it
  to "ask" or "never" between them, and when the way of confirming changes, both with the document's hash unchanged;
  also for a stream. An unrelated rule changed between judgement and signature: the operation goes through. The same for
  a repeat, a preparing read, mail, raw, an MCP tool and a file step. Each row of the table with the message lost, with
  two gateways and with a reader that hangs. Another watch of the same person goes on. A watch made on one machine and
  read on another, when the first signs out; the same where the second may not read it. A file link asked for by another
  agent of the same sign-in.
- **Sessions:** taint and mark after 60 days are those of the first day; a closed session doesn't go on; an approval
  over a weekend runs once, without a renewal before it; one whose taint has risen runs with the protection against
  steering off, and is decided as today with it on; one whose pseudonym is gone doesn't run; a clean session is refused
  without a confirmation where the protection is on.
- **Reset,** with that step: an operation, a stream and a file link begun before it, refused after the new key is bound
  too; a request without a proof while the access waits for its key; a watch it paused, read by another access; old
  access token, refresh token and helper refused from the confirmation on; two resets at once; a late renewal, also on
  another gateway; a commit that fails; limits, end, last use and taint unchanged.
- **Sign-in provider:** a person whose provider gives no refresh token, 8 and 60 days after their last sign-in there:
  their own sign-in and a lent agent wait for a fresh one, an agent with its own access and an app work on, and with the
  stricter rule they wait too. A refused token, also after kelso has dropped it, an event and an offboarding stop them
  all. So does disabling the person in kelso. A provider that doesn't answer ends nothing. A watch that delivers and
  never renews.
- **Agent's own access:** refused without a confirmation, also with a stolen sign-in; `--ttl` without `--lent` sets its
  end; the command without a terminal and without `--lent` lends nothing. The confirmation shows the rights and the limits
  that the request leaves out; when they change before it is used, no login is made. An output that fails after the login is
  saved removes nothing.
- **Update:** a consent with nothing living; a living exchanged token under a dead first one; a second start; a limit of
  1 day, of which nothing ends in the 7 days; a chosen end within them.

## Scopes

| Scope | Allows |
|---|---|
| `ops:read`, `ops:write` | calling read or write ops (policy still decides per op), and with either, looking up the caller's own Idempotency-Key of a call ([13](13-public-api-and-integrations.md#looking-up-a-key)); a write whose op declares reads needs `ops:read` too ([09](09-connectors.md#declared-reads)) |
| `http:raw`, `graphql:raw` | the raw doors; never implied by any other scope. Alone they only read: a raw request that isn't recognised as a read needs `ops:write` too, when it is sent and again when it runs after an approval. So a looser policy or a higher ceiling never turns a login that reads into one that writes |
| `catalog:read` | listing visible connections and ops |
| `approvals:wait` | waiting on approvals the chain requested |
| `approvals:decide` | deciding approvals (needs level `reviewer` or a user session; an app's standard family holds it only while the app's `signed_approval_decisions` is on, and decides only with a decision the app signed, [35](35-client-approvals.md)) |
| `content:release` | requesting release of withheld items |
| `events:read` | reading and acking the subscriptions the token's chain created (pull, long-poll, SSE); webhook management (R2b) |
| `events:watch` | creating watches on connections the principal may read ([23](23-events-and-watches.md#watches)) |
| `approvals:read` | listing approvals the principal may see, for apps that show them |
| `approvals:read_all` | an app's: reading, with the preview, every approval its person may decide, not only its own requests, and deciding them with `approvals:decide`; only while the app's `signed_approval_decisions` is on ([35](35-client-approvals.md)) |
| `agents:mint` | token exchange for agents with the app as actor (apps only, [ADR-0031](../adr/0031-registered-app-clients.md)) |
| `admin:*` (`admin:policy`, `admin:connections`, `admin:personal_connections`, `admin:brokers`, `admin:users`, `admin:apps`, `admin:audit`) | admin API areas; today for user sessions only, not for agents. `admin:connections` (`connections.manage`: admins and owners) covers every connection; `admin:personal_connections` (`connections.personal`: members) only the caller's own personal connections, so a member never creates, shares or changes a shared connection ([14](14-team-mode.md#roles)). Broker changes that alter what policy sees (creating a group with labels, changing group labels and required assurance, moving a broker) need `admin:policy` as well as `admin:brokers` ([03](03-deployment-and-topology.md#broker-groups-and-binding)) |
| `audit:read` | reading the workspace audit log and proofs, and listing visible connections, which its entries name; no ops |
| `workspaces:manage` | planned: the management routes of [managed workspaces](37-managed-workspaces.md#api), and nothing else; only a managing app gets it, by `client_credentials` with a key of its manage set |

Fine-grained limits (which connections, which ops, which targets) are **constraints and policy**, not scopes. Scopes
stay a short list that consent screens can explain.

## Lifetimes and revocation

| Artefact | Default lifetime | Revocation reaches the gateway | Reaches other verifiers |
|---|---|---|---|
| Access token | 10 min (`top` ≤ 15 min) | immediately (the family chain is read on every call) | ≤ token TTL |
| Access (a sign-in, a connected app, an agent's own login), with its refresh tokens | [30 days without use](#the-clock), or its chosen end | immediately | n/a |
| A family [exchanged](#act-chains) from it for the same principal, or lent to an agent | with the access; alone after 30 days without a renewal | immediately | n/a |
| Web session | 2 h idle / 12 h (configurable) | immediately | n/a |
| PAT | ≤ 90 days | immediately | n/a |
| Work session | 24 h idle, 7 days max; an app's and that of an agent's own access [go on](#an-apps-session-goes-on) in another one | immediately | n/a |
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
