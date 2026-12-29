# ADR-0010: kelso runs its own token service with passkeys, DPoP, token exchange and access levels

- Status: accepted; amended by [ADR-0026](0026-one-generic-upstream-oidc.md) (one generic upstream OIDC relying party)
  and [ADR-0027](0027-confirmations-without-passkeys.md) (confirmations without passkeys as an explicit mode)
- Date: 2026-12-05
- Related: [05 identity and tokens](../design/05-identity-and-tokens.md)

## Context

Agents act for users through devices and sub-agents. Their rights must narrow at each step, bind to keys, scope
taint, and carry levels (`standard`, `reviewer`, `top`). Identity products can tell kelso who a human is, but none
mints delegation chains tied to kelso's connections, policies and work sessions. MCP clients expect an OAuth
authorization server with RFC 9728 and RFC 8414 metadata.

## Decision

The gateway is an OAuth authorization server and resource server: authorization code + PKCE, device authorization
(RFC 8628), token exchange with nested `act` (RFC 8693), refresh rotation with reuse detection, `private_key_jwt`
for services, PAR for `top`. Access tokens are short-lived JWTs (RFC 9068) bound with DPoP (RFC 9449) for kelso's
own clients. Bearer is allowed only as a capped fallback. Humans authenticate with passkeys. Upstream OIDC sign-in is
optional. SAML and SCIM are not built in.

## Consequences

- The token service is security-critical code kelso owns: it needs certified libraries where possible, conformance
  tests and the external audit.
- Revocation is immediate at the gateway (the family chain is read on every call) and bounded by token TTL elsewhere.
- Many MCP clients can't do DPoP yet, so `kelso mcp` exists as a local DPoP-holding shim.

## Alternatives considered

- **An identity server such as Keycloak, Zitadel or Ory Hydra/Kratos, or a service such as Auth0:** an extra service
  for self-hosters, licensing or multi-tenancy limits, and still no kelso-specific delegation.
- **Opaque bearer tokens only:** no sender constraint, no offline verification.
