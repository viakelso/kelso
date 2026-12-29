# ADR-0040: Confirm owner-confirmed connections from the CLI through a browser hand-off

- Status: accepted
- Date: 2026-12-08
- Deciders: maintainers
- Related: [28 Owner confirmations from the CLI](../design/28-cli-owner-confirmations.md),
  [26 Owner-confirmed connections](../design/26-owner-confirmed-connections.md),
  [ADR-0038](0038-owner-confirmed-connection-specs.md)

## Context

An owner can confirm a connection to a self-hosted service only in the web admin (26). The CLI has no WebAuthn
client, and platform passkeys on macOS and Linux aren't available to a CLI. The CLI already confirms step-ups by
handing the passkey ceremony to a browser where the person is signed in.

## Decision

1. The CLI asks for the statement as the web admin does, decodes it with the broker's own decoder, refuses one that
   isn't the connection asked for, and prints everything the passkey signs with a short check code derived from the
   challenge.
2. The gateway keeps a **connection hand-off**: a WebAuthn challenge row of kind `connection` whose challenge is the
   statement's own (`SHA-256("kelso-connection-v1" ‖ statement)`). Only the CLI principal that opened it polls it;
   only a web session of the same owner completes it.
3. The hand-off page decodes the statement itself, recomputes the challenge, and enables the confirmation only when
   the person types the check code their terminal shows.
4. The CLI checks the assertion's clientDataJSON challenge before it sends the create, which then goes through the
   unchanged gateway and broker checks.

## Consequences

- An owner can add a self-hosted service from the CLI, confirming on any device that has the passkey.
- The confirmation is the web admin's assertion over the same challenge; the person also sees the statement in
  their own terminal.
- A new challenge kind and four routes; nothing changes at the broker or in the tunnel.

## Alternatives considered

- **A CTAP2 client in the CLI.** It covers security keys and Windows Hello, not platform passkeys on macOS or Linux,
  and adds a native dependency. It stays the later option; it would sign the same challenge.
- **Reusing the step-up hand-off as is.** A step-up's challenge is a MAC over a request, which the broker can't
  check; the hand-off page would have to show a request instead of the statement.
