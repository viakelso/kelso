# ADR-0031: Before full app registration, third-party apps are admin-registered confidential clients acting for a user

- Status: accepted
- Date: 2026-12-06
- Deciders: maintainers
- Related: [13 Third-party app integration](../design/13-public-api-and-integrations.md#third-party-app-integration),
  [05 Principals](../design/05-identity-and-tokens.md#principals), [ADR-0030](0030-event-ingestion.md)

## Context

Design 13 integrates third-party apps as OAuth clients with Client ID Metadata Documents, PAR, a consent screen that
narrows connections, act-as tokens and an optional `reviewer` level. That is R4. R1's authorization server knows
only kelso's own clients from configuration (the CLI and the MCP shim, public clients with DPoP). Apps that show and
act on a person's work need a way to act for a user before that, without building everything of R4, and without a
shortcut that R4 would have to break.

## Decision

1. **App principal, admin-registered.** An admin registers an app with `kelso-gateway admin apps add` or
   `POST /v1/admin/apps`: name, redirect URIs (exact match), its public JWKS (or a JWKS URL on the allowed hosts), the
   grants it may use (`authorization_code`, `refresh_token`, `token-exchange`, optionally `device_code` for headless
   apps), the most scopes it may ask for, the highest level (`standard`), and its **automation**: `interactive` (no
   model reads content under the app's own token; its agents get their own tokens) or `automated`, with a
   `mint_taint_floor` ([23 Taint](../design/23-events-and-watches.md#taint-who-read-what)). `automation` is required,
   with no default; a record without it counts as `automated`. Granting `agents:mint` shows the floor and its effect
   and asks the admin to confirm or set it. `app.registered` and `app.changed` record both values and who set them,
   and changing `automated` to `interactive` or lowering the floor is a widening that needs step-up. An admin who
   registers an app as `interactive` accepts that writes under the app's own token never meet the taint of what
   that token reads. It becomes an `app` principal
   ([05](../design/05-identity-and-tokens.md#principals)) stored in `oauth_clients`. No Client ID Metadata Documents,
   no dynamic registration, no PAR in R2.
2. **Confidential client.** The app authenticates at the token endpoint with `private_key_jwt` (RFC 7523) only; no
   shared secrets. The assertion's `aud` must be kelso's **issuer identifier** and nothing else (not the token
   endpoint URL), which closes audience confusion between authorization servers as the current update of RFC 7523's
   guidance asks. Its tokens are DPoP-bound to a key the app holds.
3. **A user connects the app** through the authorization code flow with PKCE that R1 already has, on kelso's page:
   sign-in and a confirmation in the tenant's method, then a consent page that lists the scopes and the connections
   the app may use, with the user able to untick connections. The access token's subject is the user and its `act`
   names the app, so policy can match `principal.app` and the audit log says "app X for user Y". The family gets a
   new work session, which goes on in another one when it ends by time
   ([ADR-0063](0063-an-app-outlives-its-work-session.md)). *Extended by
   [27 Connection grant rules](../design/27-platforms-and-tenancy.md#connection-grant-rules-for-apps):* the consent
   may hold rules for connections the user adds later, and the user adds or removes one connection without a new
   consent; the app's families follow the consent's connections at once.
4. **Scopes for the app path:** `catalog:read`, `ops:read`, `ops:write`, `approvals:read`, `approvals:wait` (wait on
   its own held requests, the only approvals an app sees), `events:read` (read and ack its subscriptions),
   `events:watch` (create watches), and `agents:mint` (token exchange for agents with `act` app → agent). An agent
   gets a **child session** of the app's session, tainted by the events the app names (`kelso_session=child`,
   `kelso_taint_from`), as [ADR-0030](0030-event-ingestion.md) §3 decides. An app acts as its user, and yet of the
   user's agents it sees and removes only those it registered itself, and it isn't told of the user's passkeys. The audit
   log names the app as the one who registered or removed an agent. Never `http:raw` or `graphql:raw` in R2.
5. **Approvals stay on kelso's page.** The app receives `approval.requested` events of its own requests (never its
   user's own nor another app's) and opens kelso's approval page (popup or redirect with `return_to` on its
   registered origin). Apps can't decide approvals in R2: the `reviewer` level for apps comes with R4. *Amended by
   [35 Client approvals](../design/35-client-approvals.md):* an admin may turn on an app's
   `signed_approval_decisions` (off by default, a step-up action); the app then sends kelso its person's decision
   signed with its registered key over kelso's statement, after its own step-up of the person. With the scope
   `approvals:read_all` (only with that setting, a widening the admin grants with a step-up and the person consents
   to), the app reads and decides every approval its person may decide, not only its own requests: an explicit grant
   across this isolation, never to another person's approvals.
6. **PATs remain a development path only.** A personal access token can call the API and read the subscriptions it
   created itself, never an app's, but it carries no app identity or `act`, isn't DPoP-bound and can't own watches;
   the docs say so. Subscriptions belong to their creating chain (user and app), so one app can't read another's.
7. **Revocation removes content.** When a user revokes an app or an admin disables it, every family of the app ends
   for that user (or everyone), its watches pause, and its subscriptions are deleted with their keys, so queued
   content doesn't wait for its TTL.
8. **Forward compatible.** R4 adds Client ID Metadata Documents, PAR, the reviewer level and introspection on the same
   `oauth_clients` table and the same consent; an app registered in R2 keeps working.

## Consequences

- An app can act for each user with narrow, revocable, DPoP-bound tokens, and its actions are attributed to
  it in policy and audit.
- An admin step is needed per app. For the first apps (self-hosted, next to the gateway) that is acceptable.
- The consent page and the clients table are built in R2 instead of R4, in their final shape.

## Alternatives considered

- **PATs for the app:** no code, but no app identity, no `act`, bearer tokens that leak easily, and every user has to
  paste a token into the app. Rejected except for development.
- **A `service` principal with client credentials acting for all users:** one credential that can act as anyone;
  breaks per-user consent and personal connections. Rejected.
- **Build R4's full registration now:** CIMD, PAR and the reviewer level are not needed by a self-hosted app the admin
  installs, and would delay the app path. Deferred.
- **Device flow only:** fits headless apps, but a web app has a browser and the code flow gives a better consent.
  Device flow stays allowed per app.
