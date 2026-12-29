# ADR-0041: Workspaces with global accounts and memberships; a workspace's identity provider admits only to that workspace

- Status: accepted; amends [ADR-0026](0026-one-generic-upstream-oidc.md) §3 and §8
- Date: 2026-12-08
- Deciders: owner, maintainers
- Related: [29 Workspaces and teams](../design/29-workspaces-and-teams.md), [14 Team mode](../design/14-team-mode.md),
  [11 Data model](../design/11-data-model-and-keys.md), [ADR-0011](0011-postgres-rls.md),
  [ADR-0026](0026-one-generic-upstream-oidc.md) (amends §3 and §8), [ADR-0027](0027-confirmations-without-passkeys.md),
  [ADR-0034](0034-profiles-and-folder-map.md), [27](../design/27-platforms-and-tenancy.md)

## Context

The schema has had tenants, users, roles and memberships with `tenant_id` and forced RLS since R1, but a gateway
serves one tenant from its configuration, a person is a `users` row inside that tenant, and passkeys, web sessions
and upstream links are tenant rows. One person in several tenants would need something outside the gateway to link
the rows. ADR-0026 allows one upstream provider per tenant and matches people by `(iss, sub)` only.

People work in more than one team, teams have more than one person, and companies want their own identity provider
to be the way into their team without that provider gaining any say elsewhere. Invites, roles, upstream sign-in and
confirmations were not built when this was decided, so they could be built on the right model.

## Decision

1. **Words.** "Workspace" is the one name, in the UI, API, CLI, SDKs, docs, ids (`wsp_…`) and token claims
   (`kelso.wsp`), and internally in Go code and the database. The rename from "tenant" is one mechanical change before
   the first release, without a deprecation window: an install from before it is set up again
   ([29](../design/29-workspaces-and-teams.md#the-name-workspace-everywhere)). A workspace gets a slug, unique per
   instance.
2. **Accounts are global to an instance and open.** An account (`acc_…`) holds a person's passkeys, verified e-mail
   addresses and web sessions. It lives in a separate `identity` schema, reached only by a dedicated role (the
   install's `<schema>_identity`) through one function (`WithIdentity`); the tenant role `kelso_app` has no grant on
   it and the identity role none on tenant tables.
3. **A membership is today's `users` row** plus `account_id`. Its `usr_…` id stays the principal inside the
   workspace (chain roots, personal-connection owners, approvers, audit). One active membership per account and
   workspace. A request is admitted to a workspace only when the identity-side membership index **and** the
   tenant-side `users` row agree.
4. **Two reaches of sign-in.** A passkey proves the account and admits a session to every workspace of the account
   that accepts passkeys. An upstream sign-in is started for one workspace, resolves `(iss, sub)` only among that
   workspace's links, and admits to that workspace only. Linking an upstream identity to an existing account needs a
   confirmation by a method that account already has; verified e-mail can only suggest a link, never make one. A
   passkey registered in a session admitted only by one workspace's provider admits to that workspace only, so a
   provider can't reach another workspace through a passkey it had registered.
5. **Several providers per workspace** (amends ADR-0026 §3), each with its own links, plus an optional instance
   default provider that a workspace must opt into and that still gets per-workspace links. ADR-0026's relying party
   is otherwise unchanged; in the `upstream` confirmation method, adding a provider or changing one's issuer or client
   is host-only, as ADR-0027 §4 decided for the one provider. A workspace can **require SSO**; turning it on revokes
   the token families, PATs and device enrolments of members without a link. Owners keep a logged, announced,
   explicitly chosen passkey bypass by default, which refuses passkeys added or recovered in the last 7 days;
   recoveries are announced to the other owners at once.
6. **Everything else stays workspace-scoped**: connections, credentials, brokers, policy, approvals, audit, watches,
   apps, agents and token families. Personal connections belong to a membership. Confirmation methods and step-up
   are per workspace, bound to the workspace in the bound value.
7. **Tokens are bound to one workspace** (`kelso.wsp`, never changed by exchange or refresh). The instance keeps one
   issuer; signing keys stay per workspace with opaque `kid`s, the public JWKS serves only keys an outside verifier
   needs, and a verifier checks the key's workspace against the claim. Web-session requests name the workspace with
   `Kelso-Workspace`; API paths don't change. Opaque credentials (refresh tokens, PATs, join tokens, invites, codes)
   resolve their workspace through an identity-side locator of their public id before the secret is checked inside
   that workspace. A CLI profile names a gateway, a workspace and an account.
8. **One model for every install.** An install starts with one default workspace and hides the switcher while an
   account has one workspace.
9. **All of it is open**: generic per-workspace OIDC, require SSO, linking, discovery and domain-based auto-join
   ([15](../design/15-open-vs-cloud.md#the-rule)). The workspace stays the only isolation boundary; anything that
   groups workspaces lives outside the gateway and holds no workspace data.

## Consequences

- Every install shares one identity model and one set of isolation tests.
- A second database role, login and pool in the gateway, and a schema outside tenant RLS whose protection is grants
  and a small code path, tested by grant reflection and property tests. Installers create one more role and secret.
- `cfg.Tenant` goes: every component resolves the tenant per request. That refactor touches the tunnel hub, admin,
  HTTP API, the OAuth endpoints, MCP server and file fleet, and needs its own adversarial review.
- A passkey now opens several workspaces at once. Workspaces that want their provider as the only way in use
  `require_sso`.
- The account shape comes first (slices W0 and W1), then the rename (WN), then several workspaces at runtime (W2,
  planned): [29 What is built](../design/29-workspaces-and-teams.md#what-is-built).
- The rename touches nearly every file once. Its risks (RLS policies whose setting name is a literal, PL/pgSQL bodies a
  column rename doesn't reach, generated code) are met by a catalog-driven migration with tests and regeneration in
  the same change.
- A credential id in several workspaces' logs lets their auditors tell one person is in both; accepted, as for an
  e-mail address.
- [11](../design/11-data-model-and-keys.md)'s sentence "There is no global user table in the gateway database" is
  replaced by the identity schema and the two-sided membership check.

## Alternatives considered

- **"Workspace" in the UI and API, `tenant` in code, schema and ids:** no rename work, but two names for one thing in
  every review, log and support conversation, and ids and claims that contradict the product. Rejected: the rename
  costs one mechanical change now and nothing later.
- **An organization as a tenant of tenants:** one more RLS level and queries across workspaces. Rejected; the workspace
  stays the only isolation boundary.
- **Per-tenant users, linked by something outside the gateway:** no cross-tenant table in the gateway, but an install
  could never have one person in two workspaces, and passkeys would be enrolled per tenant.
- **A global `users` table under RLS:** RLS keyed on the tenant can't express "this account's rows across tenants",
  and widening the policy for identity tables weakens the one rule every table follows.
- **Matching upstream identities across workspaces by issuer:** convenient when two workspaces trust one provider,
  but it would let one workspace's provider configuration admit to another. Rejected; links are per workspace.
- **Automatic account linking by verified e-mail:** what many products do, and the usual account-takeover path when a
  provider asserts addresses it doesn't own. Rejected; e-mail only suggests a link.
- **Workspace in every API path:** explicit, but doubles routes and generated clients and adds nothing for tokens,
  which already carry the workspace.
- **A separate issuer per workspace:** clean separation of keys, but MCP and OAuth discovery would need the workspace
  before sign-in; per-workspace keys under one issuer give the same separation.
