# ADR-0058: Run staged sign-in flows at the broker from declarative steps; what can't be automated becomes an owner re-auth task

- Status: proposed; not built yet
- Date: 2026-12-09
- Deciders: owner, maintainers
- Related: [31 Staged sign-in flows](../design/31-rules-and-reach.md#staged-sign-in-flows),
  [06 Putting a credential in](../design/06-broker-protocol-and-grants.md#putting-a-credential-in)

## Context

Some services offer no API token or OAuth: a login and password yield a session token that expires, sometimes after
a TOTP code. The broker must sign in without ever showing a secret to the gateway, without locking accounts by
retrying, and without circumventing CAPTCHAs or passkeys.

## Decision

1. An auth variant `kind: flow` lists **steps** from a fixed set: an HTTP request templated over slots and earlier
   extractions, extraction by JSON pointer, header or one named cookie, `{totp}`, a wait. No scripting. Each step's
   URL is in the connection's fence.
2. Passwords, TOTP seeds and session tokens are broker slots, added by the owner in the normal connection setup with
   a plain warning that a seed next to the password makes two factors one. Sessions are derived credentials with
   expiries, leak-scanned, never sent to the gateway. TOTP codes (RFC 6238) are computed in the broker.
3. Each step declares expectation classes, tried in order (first match); a later step runs `after` a named class.
   `bad_credentials` stops until a slot changes, `locked` waits the service's time or the connection's retry wait (a
   setting), transient errors back off, anything undeclared (CAPTCHA, device check, passkey, e-mail code) is
   `reauth_required`. One flow per credential at a time; failures are counted in the broker's store across restarts.
4. Re-auth is an owner task offering what the service allows: OAuth, a token or session sealed to the broker, or the
   flow again.

## Consequences

- Services without tokens become reachable; the broker gains a small step interpreter, tested with lockout and
  CAPTCHA fakes.

## Alternatives considered

- **Scripts or a headless browser in the broker**: large TCB, and an automation of challenges meant for people.
- **Flows in the gateway**: the gateway would see the password.
- **Extra gating for passwords** (lint reasons, per-connection opt-ins): conditions where a plain warning does.
