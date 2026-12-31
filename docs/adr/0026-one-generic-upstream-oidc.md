# ADR-0026: One generic upstream OIDC sign-in is the only way to plug in external authentication

- Status: accepted; §3 (one provider per tenant) and §8 (enterprise OIDC with discovery) amended by
  [ADR-0041](0041-workspaces-and-global-accounts.md);
  [ADR-0066](0066-every-access-has-a-life-of-its-own.md) (proposed) would amend the fresh sign-in of §6
- Date: 2026-12-06
- Deciders: owner, maintainers
- Related: [05 Human authentication](../design/05-identity-and-tokens.md#human-authentication),
  [15 IdentityProvider](../design/15-open-vs-cloud.md#interfaces), [ADR-0010](0010-own-token-service.md),
  [ADR-0027](0027-confirmations-without-passkeys.md)

## Context

Design 05 has always listed upstream OIDC sign-in as optional and open, and R1 kept the `oidc_links` table without
using it. Self-hosters already run an identity service: a hosted identity product, a self-hosted identity server, or
their workspace accounts. Each of these speaks OpenID Connect. Teams ([14](../design/14-team-mode.md)) want people to
sign in with the account they already have.

Two ways to support them:

- a generic OIDC relying party that any standards-compliant provider plugs into by configuration;
- integrations per vendor (their SDKs, their user APIs, their webhooks).

Vendor integrations grow the core with code nobody can test without the vendor, pull SDKs into the security-critical
gateway, and tie releases to vendor API changes. kelso's core stays small and auditable on purpose
([17](../design/17-engineering-standards.md)).

## Decision

1. **One generic upstream OIDC relying party** is the only way external authentication plugs into the open core:
   OpenID Connect Core 1.0, authorization code flow with PKCE (S256), `state` and `nonce`, discovery from the
   configured issuer, ID tokens verified locally against the provider's JWKS. Every provider is configured the same
   way: issuer URL, client id, client authentication, and optional claim requirements. There is **no vendor-specific
   code, SDK or configuration path in the core**, and no list of supported vendors in the code.
2. **Users are matched by `(iss, sub)` only**, never by e-mail or name. A link is created by a signed-in user (with a
   confirmation, [ADR-0027](0027-confirmations-without-passkeys.md)), by the first-run or recovery enrol code, or by
   accepting an invite (team mode). There is no automatic account creation from a provider's claims in R2.
3. **One upstream provider per tenant** in R2. With one issuer there is no provider mix-up to defend against beyond
   checking `iss` exactly (and the RFC 9207 `iss` response parameter when the provider supports it).
4. **kelso stays the authorization server.** The upstream provider says who a person is. Everything after sign-in is
   kelso sessions and kelso tokens, as [ADR-0010](0010-own-token-service.md) decided. Upstream tokens never reach
   agents, brokers or connectors.
5. **The provider's egress goes through the SSRF guard** with an explicit allowance. When the admin configures the
   provider, the gateway fetches the discovery document from the issuer, refuses it unless its `issuer` equals the
   configured issuer exactly, and takes the HTTPS hosts of the issuer, `authorization_endpoint`, `token_endpoint`,
   `jwks_uri` and `end_session_endpoint`. It shows that host list to the admin and pins it with the provider
   settings. Only those hosts are reachable, a private address only when the admin says so, and nothing else becomes
   reachable. A later discovery document that names a host outside the pinned list is refused until an admin
   accepts the new list, which is a widening (step-up and, in team mode, a second person).
6. **Disabling at the provider is detected, not trusted to propagate.** The backstop of 05 stays: refreshing a token
   family rooted at a linked user, or keeping an upstream web session, re-checks the link with a refresh at the
   provider at most once an hour. kelso asks for `offline_access` when the admin wants these refresh-based rechecks;
   it is the one scope beyond `openid` at sign-in, besides the scopes the admin adds (`extra_scopes`). A **definitive**
   answer (an OAuth error answer with a 4xx status, or a refreshed ID token with another `sub`) ends what the link
   admitted, not the membership: kelso drops the link's refresh token, audits `upstream.reauth_required` with the
   provider's error code, and every upstream web session and token family of the user fails with
   `upstream_auth_failed` until a fresh upstream sign-in. RFC 6749 §5.2 defines no "retry later" for a 400, and
   providers name a user they no longer sign in differently (`invalid_grant`, `invalid_request` for a deactivated
   user, and others), so every error code counts except those about kelso's own client (`invalid_client`,
   `unauthorized_client`: the admin fixes the client) and those that ask to come back later
   (`temporarily_unavailable`, `slow_down`). Providers send `invalid_grant` for an ordinary refresh-token expiry as
   well as for a removed user, and a removed user can't sign in at the provider anyway; disabling would only add
   state that nobody can undo, and could lock the owner out. Disabling a member stays a decision of the workspace
   (TM). A network error, a timeout, a 5xx or one of those excepted answers fails the kelso refresh with
   `upstream_unavailable` (the client retries later) and changes nothing, so a provider outage is not a mass
   lock-out. Without `offline_access` nothing asks the provider between sign-ins: a person deactivated at the
   provider keeps their kelso session until it ends (12 h at most) and their token families until the reauth
   interval, so a team that offboards at the provider turns `offline_access` on with a recheck interval it can live
   with. When the provider issues no refresh token, the family needs a fresh upstream sign-in within the reauth
   interval (7 days by default). Removing a link (unlink, or a new issuer for the provider) ends the upstream web
   sessions it admitted at their next request and revokes the user's token families; the step-up that removes it
   says so first. A passkey registered from an upstream session (provenance `idp`) holds the provider's authority,
   not an independent one: it signs in and confirms only while its user has a link the provider still vouches for
   (`upstream_auth_failed` otherwise), the sessions it admitted end with the link, and only an account passkey
   counts as a way in besides the link: removing the provider, or giving it a new issuer from the API, is refused
   while the links are someone's only way in.
7. **Sign-out ends the upstream session too when the provider allows it.** When discovery advertises
   `end_session_endpoint`, kelso's sign-out redirects there (RP-initiated logout with `id_token_hint` and a
   registered `post_logout_redirect_uri`), so the next sign-in in that browser authenticates again. A sign-in option
   `prompt=login` makes every sign-in a fresh authentication, for shared kiosks. Upstream web sessions keep the
   lifetimes of 05 (now 2 h idle and 12 h absolute by default).
8. **Provisioning goes behind the planned `IdentityProvider` interface** (SAML, SCIM;
   [15](../design/15-open-vs-cloud.md#interfaces)). The open default implementation of it is the generic relying party
   above.

## Consequences

- Any provider that implements OIDC Core with discovery works without a kelso release. Providers that deviate (no
  `auth_time`, no discovery, non-standard claims) are not supported. The docs list the required features, not
  vendors.
- Tests run against an in-process fake provider with fault injection (`conformance/fakes`), never a real service.
- Interop problems with a specific provider are fixed by configuration or by the provider, not by special cases in the
  core. A provider that needs a special case is documented as unsupported.
- Admins must register kelso as a confidential client at their provider and keep its secret (or its
  `private_key_jwt` key) in kelso. The secret is stored encrypted under the tenant key.
- Mapping by `(iss, sub)` means changing the provider (new issuer) needs every user to link again. That is
  deliberate: a new issuer is a new root of trust.
- People are added by invite only. Just-in-time accounts by verified domain or group claims and SCIM deprovisioning
  come later, on this relying party ([14](../design/14-team-mode.md#later-provisioning-from-the-identity-provider)).

## Alternatives considered

- **Per-vendor integrations:** richer user sync, but more code in the TCB, vendor SDKs as dependencies, and tests that
  need real services. Rejected for the core. A plugin behind `IdentityProvider` remains possible.
- **SAML in the open core:** heavier, XML signature parsing in the gateway, and covered by OIDC for every provider in
  scope. Possible behind `IdentityProvider`.
- **Matching users by verified e-mail:** convenient, but e-mail ownership changes and providers differ in what
  `email_verified` means. Rejected; e-mail is display data only.
- **Several providers per tenant in R2:** needs a provider chooser and mix-up defences (RFC 9207 everywhere). Deferred
  until a user needs it; the link table already keys on the issuer.
