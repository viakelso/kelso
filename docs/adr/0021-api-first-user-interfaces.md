# ADR-0021: API-first user interfaces: CLI, embedded open admin, shared open packages

- Status: accepted
- Date: 2026-12-05
- Related: [22 user interfaces](../design/22-user-interfaces.md), [ADR-0019](0019-public-api-rest-openapi-webhooks.md),
  [ADR-0015](0015-open-core-boundary-and-plugins.md)

## Context

People manage kelso and approve agents' actions in the terminal, in the web admin and in other apps built on kelso.
If a UI has private endpoints, other clients can't do what it does. The UIs also handle the most sensitive moments:
entering secrets, widening policy, approving critical actions. Their security has to be designed in.

## Decision

- Every UI and the CLI use **only the public API** and OAuth endpoints. A screen that needs new data adds a public
  route first. CI checks CLI parity for every API operation.
- The **CLI is first-class**: device-flow sign-in, DPoP keys in the keychain or TPM, and passkey steps through the
  platform or a browser hand-off.
- The open **web admin is embedded in the gateway binary** (`go:embed`) and served same-origin. There is no separate
  admin process. It covers connections, brokers, policies, approvals, the audit log, tokens and basic users and roles.
  It works on a phone for approvals and device confirmation, and it is an installable PWA.
- It authenticates with the gateway's passkey session cookie, bound to a non-extractable DPoP key. Release-blocking
  rules: strict CSP with Trusted Types, no inline code or `eval`, untrusted text rendered as plain text, write-only
  secret fields sealed to the broker in the browser, a step-up dialog showing the exact change, and canary tests.
- The screens are built from **open npm packages**, `@kelso/sdk`, `@kelso/ui` and `@kelso/admin`, so another app, open
  or closed, can reuse them instead of re-implementing them. Such an app is an OAuth client of the gateway.
- Only mature, widely used front-end stacks are considered. The recommendation is **React + TypeScript** (Vite, static
  build, no SSR), for its contributor pool, its accessible component ecosystem and how easily a component library can
  be shared. React + TypeScript + Tailwind was chosen ([22](../design/22-user-interfaces.md)).

## Consequences

- Third-party apps can rebuild any kelso screen.
- One binary serves the UI. The UI assets share the gateway's reproducible build and signature, and
  a planned CLI command can check what a server actually serves.
- A JavaScript toolchain (pnpm, Vite, TypeScript) joins the Go build, though only for `web/`. The broker never
  contains UI code.
- The open UI packages become a public interface with semver obligations.
- A compromised gateway can still serve a modified UI. Local credential entry limits what that gains for credentials.
  For actions, broker-verified approvals in an approver the gateway doesn't serve come later
  ([04](../design/04-threat-model.md#compromised-gateway), [ADR-0022](0022-broker-verified-approvals-later.md)).

## Alternatives considered

- **Separate admin service (backend-for-frontend)**: one more process and one more token
  type. Same-origin embedding with DPoP-bound sessions gives the same protection without either.
- **Server-rendered Go templates with htmx:** a smallest client and Go-only contributors. But passkeys, HPKE and DPoP
  still need JavaScript islands, and a component library is hard to share with a separate app.
- **Young or single-maintainer UI frameworks:** excluded for a security-critical project.
