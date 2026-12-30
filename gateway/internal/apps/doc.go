// Package apps is kelso's registry of third-party app clients (ADR-0031; 13 Third-party app integration): apps an admin
// registers as confidential OAuth clients that act for a user, their client authentication, and the users' consents. It
// implements core.AppRegistry.
//
// What it holds and enforces:
//
//   - Registration, by an admin (the API with step-up, or kelso-gateway admin apps on the host): a name, exact https
//     redirect URIs, a public JWKS or a JWKS URL (fetched through the SSRF guard, cached, and refetched once on an
//     unknown kid), the grants it may use, its scope and level ceilings, and the admin's attestation: automation
//     (interactive or automated; required, no default; a record without it reads as automated) and
//     mint_taint_floor (required when agents:mint is granted). app.registered and app.changed record both with the
//     actor. Changing automated to interactive, lowering the floor, adding scopes, grants, redirect URIs or keys,
//     raising the level or re-enabling a disabled app is a widening that needs step-up (Changed says why).
//   - Client authentication with private_key_jwt only (tokens.ParseClientAssertion): aud is the issuer identifier
//     and nothing else, exp is at most five minutes ahead, and each jti is accepted once (oauth_client_jtis, kept
//     until exp). Shared secrets and HMAC are never accepted.
//   - Consent: what the user approved on kelso's consent page, with the connections they left ticked. Grant applies
//     the app's ceilings and the consent at every code redemption and refresh; the ticked connections become the
//     family's connection constraint, which follows every later change of the consent.
//   - Changing a consent (27 Connection grant rules for apps): the user adds or removes one connection or one rule
//     (ChangeConsent), and a connection they add joins the consents whose rules name its connector (ConnectionAdded).
//   - Revocation: a user revoking an app (DELETE /v1/me/apps/{app}) or an admin disabling it ends every token
//     family of the app for that user (or for everyone) with its descendants, and deletes its subscriptions
//     with their keys and the watches feeding them, so nothing queued stays readable.
//
// An app's client id is its app id ("app_…"), so the audit log's client_id and the policy's principal.app name the same
// app. http:raw and graphql:raw are never granted to an app.
package apps
