# 28. Owner confirmations from the CLI

> **State:** built ([ADR-0040](../adr/0040-cli-owner-confirmations.md)), except
> [§5](#5-kelso-changes-from-a-cli-with-a-software-key), which is planned.

## Problem

Design 26 lets an owner create a connection to a self-hosted service (a host the provider doesn't run) from the web
admin. The owner confirms the exact connection with a passkey, and the broker checks that assertion against the
owner passkeys it pinned. The CLI has no WebAuthn client
([26 Known limits](26-owner-confirmed-connections.md#known-limits)), so on its own
`kelso connections create --config host=jira.example.com` refuses and points to the web admin or the broker host.

The CLI has no WebAuthn client of its own: platform passkeys on macOS and Linux aren't available to a CLI
([22](22-user-interfaces.md#the-cli)). It already confirms step-ups through a **browser hand-off**: it prints a
short link (with a QR code), the person touches the passkey in a browser where they are signed in, and the CLI
collects the assertion. This design gives owner confirmations the same hand-off, without making them weaker than
the web admin's confirmation.

## What "never weaker" means

The web admin's confirmation (26 §4) holds because:

1. the page decodes the statement from its own bytes and shows everything the passkey signs: label, connector and
   major, scope, config, the fence URLs, the whole ceiling, the broker and the expiry;
2. it recomputes the WebAuthn challenge, `SHA-256("kelso-connection-v1" ‖ statement)`, and refuses options whose
   challenge differs;
3. the passkey signs that challenge for the gateway's origin and RP ID, with user verification;
4. the gateway checks the assertion, and the **broker** checks it again against the passkeys it pinned, the record
   it is about to store, its own workspace and broker id, and the statement's window.

The CLI path keeps all four and adds one more party that renders the statement: the CLI, which the person runs
themself and which the gateway doesn't serve.

## Design

### 1. The flow

```
kelso connections create --group G --connector atlassian --config host=jira.example.com --label jira-dc
 │
 ├─ POST /v1/admin/connections/confirmation          the statement and its WebAuthn options (26)
 │    CLI: decode the statement, check it is the connection asked for, recompute the challenge, print it all
 │         with a check code
 ├─ POST /v1/admin/connections/confirmation/hand-off  {statement} → {challenge_id, expires_at}
 │    CLI: print the link <origin>/confirm-connection/<challenge_id> (QR code, opens the browser on a TTY)
 │
 │    Browser, signed in as the same owner (any device that has the passkey):
 │      GET  /v1/auth/connection-confirmations/{id}   the statement and the WebAuthn options
 │           page: decode the statement, recompute the challenge, show the statement and ask for the check code
 │      POST /v1/auth/connection-confirmations/{id}   the assertion; the gateway verifies it and keeps it
 │
 ├─ GET /v1/admin/connections/confirmation/hand-off/{id}  (poll) → completed with the assertion
 │    CLI: check the assertion's clientDataJSON: type webauthn.get, the challenge it recomputed
 └─ POST /v1/admin/connections {…, confirmation: {statement, credential}}   as the web admin does (26)
```

- **The CLI renders first.** Before it asks for anything, the CLI decodes the statement with the same decoder the
  broker uses (`pkg/brokerlocal`). It refuses a statement that isn't the one asked for: another label, connector,
  major, config, scope or owner, a connection id or broker other than the ones the gateway named beside it, a window
  that is over or longer than the broker accepts, or options whose challenge isn't the statement's. It then prints
  what the passkey will sign: label, connector and major, scope, config, the fence URLs, the whole ceiling (access,
  operations, raw HTTP, MCP, rate, root principals and files when set), the broker and the expiry. With `--json` the
  same goes to standard error, and standard output keeps only the created connection.
- **The check code.** Both the CLI and the page derive a short code from the challenge:
  `base32(SHA-256("kelso connection check\0" ‖ challenge))[:6]`, shown as `XXX-XXX`. The page asks the person to type
  the code their terminal shows and enables the confirm button only when it matches the code of the statement the
  page decoded. So the person confirms the statement on their terminal, not a link someone else sent. The page never
  shows the code itself, but the code isn't secret: anyone who has the statement can compute it.
- **The page renders too.** `/confirm-connection/{id}` decodes the statement bytes itself, recomputes the challenge
  and refuses options whose challenge differs, then shows the same card as the web admin's confirmation (26 §4),
  with who asked (the CLI) and until when.
- **The CLI checks the result.** Before it sends the create, the CLI checks that the assertion's clientDataJSON is a
  `webauthn.get` over the challenge it recomputed, for the gateway's origin. It can't check the signature (it
  doesn't know the passkey's key), but the gateway and the broker do, and a mismatch is refused there anyway.
- **One confirmation, one connection.** The create carries the statement and the assertion exactly as the web
  admin's create does: the gateway's checks, the CREATE proposal and the broker's verification are unchanged. The
  statement names a new connection id, so a replayed assertion meets `connection_exists`.

### 2. The hand-off at the gateway

The hand-off is a WebAuthn challenge row like a step-up hand-off, of a new kind `connection`:

| Column | Value |
|---|---|
| `challenge` | `SHA-256("kelso-connection-v1" ‖ statement)`, the statement's own challenge (not a MAC'd step-up challenge) |
| `bound_hash` | the same challenge |
| `bound_request` | the statement bytes |
| `user_id`, `principal_id`, `session_id` | the owner, the calling principal and its binder (the CLI's top-level token family, as for a step-up) |
| `summary` | "Confirm connection <label> (<connector>)" |
| `expires_at` | the statement's expiry, at most 5 minutes from now |
| `handoff` | the assertion the browser deposited (the WebAuthn credential JSON) |

- **Opening it** (`POST /v1/admin/connections/confirmation/hand-off`) needs what a confirmation needs: an owner
  acting as themself, with a token that may open a step-up (a web session or the CLI's top-level token; never an
  agent's or an app's). The gateway decodes the statement and checks that it is for this workspace, unexpired, within
  the confirmation lifetime, and names an active broker. It counts against the same issue rate as a step-up.
- **Polling it** (`GET …/hand-off/{id}`) answers only the principal and binder that opened it, as the step-up poll
  does; anyone else gets `not_found`. The status is `pending`, `completed` (with the assertion) or `expired`.
- **The page's side** (`GET` and `POST /v1/auth/connection-confirmations/{id}`) answers only a web session of the
  same root user, while the hand-off is pending and unexpired. The deposit is verified as a step-up hand-off's is
  (origin, RP ID, user verification, signature, one of the user's own passkeys), rate-limited, and stored once.
- **What the gateway signs nothing for.** Unlike a step-up challenge, the hand-off's challenge is the statement's
  own: the assertion it collects is valid only as that statement's confirmation, which the broker checks. A
  connection hand-off can't be spent as a step-up (another kind, another challenge), and a step-up can't be spent as
  a confirmation.

### 3. CLI

- `kelso connections create` keeps its flags. It runs the flow above, without the route's step-up, when the
  connector list says the host isn't well-known, and when the gateway refuses a create with `fence_requires_local`
  (a host the list didn't flag) or `confirmation_required` (a `confirmed` broker, any connector). A caller who isn't
  an owner gets the gateway's `level_required` with the broker host's command; `approvers_unpinned` names
  `kelso-broker approvers show` and `approvers pin --expect`.
- Values the gateway sent are cleaned of control characters before they reach the terminal.
- `--no-browser` prints the link and the QR code without opening a browser, for confirming on a phone.
- The CLI waits up to the statement's expiry, polling every 2 seconds.

### 4. Later: remote-confirmed changes

Remote changes confirmed by owners (change statements, which the `confirmed` management mode of
[27](27-platforms-and-tenancy.md#broker-management-modes-and-locks) will require beyond creation) sign other
statements. A create on a `confirmed` broker already uses this hand-off, for every connector. Each is one more `kind`
of the same hand-off with its own statement decoder in the CLI and the page; `kelso connections confirm` is the name
kept for confirming a statement the CLI didn't build itself. A direct CTAP2 client (security keys over USB or NFC,
Windows Hello through the system WebAuthn API, [22](22-user-interfaces.md#the-cli)) can replace the browser later:
it would sign the same challenge locally, and nothing at the gateway or the broker changes.

### 5. Kelso changes from a CLI with a software key

Planned, not built ([30](30-agent-permissions.md#kelso-changes-from-the-cli)). An agent on
the same machine can run the kelso CLI itself, as the same OS user, so a CLI key held in a file (or in a keychain or
TPM that signs without asking for presence) protects nothing against it. With such a key, **every change of kelso
itself** (credentials and access, keys, policies and permission settings, new connections, trust changes, decisions
on other members' requests, confirming an agent's change set) goes through this hand-off, as one more `kind`:

| Column | Value |
|---|---|
| `kind` | `admin` |
| `bound_request` | the admin request (method, route, body digest and the canonical body), or the change set's digest |
| `challenge` | the step-up challenge over that request, as today ([05](05-identity-and-tokens.md#human-authentication)) |
| `summary` | what the change does, rendered by the gateway ("Allow agents to delete GitHub issues without asking") |

- The CLI prints the change and the check code; the page `/confirm-change/{id}` renders the change from the
  gateway's own data (for a policy or permission change, the diff against the active version; for a change set, its
  diff), asks for the code, and takes the passkey touch. A touch on a security key in the terminal (CTAP2) is not
  accepted for these changes with a software key: the terminal is within the agent's reach, the page isn't.
- **Every CLI family counts as software-held** unless its key proves at login, with an attestation the gateway
  checks, that it signs only with the person's presence (a security key, a platform authenticator with user
  verification per use). A CLI's own claim about where its key lives is not enough: an agent can run the same CLI.
- **Admin windows on such a family** are opened only by a passkey touch in the browser (this hand-off, or the
  consent page of `kelso login --admin`), and cover no change of kelso itself
  ([27](27-platforms-and-tenancy.md#admin-step-up-lifetime)). While one is open, any process of the same OS user,
  an agent included, can make the admin changes it covers; the CLI prints that line when it opens the window, the
  web UI shows the window with **End**, and `kelso admin window end` ends it.
- A request that needs the hand-off answers `kelso_change_needs_browser` when sent without one, so an old CLI
  prints the reason instead of failing obscurely.

## Security analysis

| Threat | Outcome |
|---|---|
| A stolen CLI top-level token opens a hand-off and sends the owner the link | the owner must type the check code shown on the attacker's terminal; the owner's own terminal shows no such statement, so they have no code to type |
| The attacker sends both the link and the check code | the check code is not a secret: anyone holding the statement computes it. It binds the confirmation to the statement a terminal printed, so an owner confirms only what their own CLI showed; it doesn't stop an owner who confirms a link and a code someone else forwarded. The page says to confirm only a command the person just ran, shows the whole statement and who asked, and the broker still checks the record, workspace, broker and window |
| The link opened by another user | `not_found`: only a web session of the same root user sees the hand-off |
| The gateway shows the CLI one statement and the page another | the CLI refuses the assertion (its clientDataJSON challenge differs); a compromised gateway serving the page can get one confirmation per touch, as in the web admin (26 Security analysis), and the CLI never sends it |
| A compromised gateway changes the statement the CLI sends back | the gateway is the one receiving it; the broker verifies the record, workspace, broker and window regardless |
| Replaying a deposited assertion | the statement's connection id is new; a second create meets `connection_exists`; the hand-off expires with the statement |
| An agent on the same machine runs the person's CLI to change kelso | it can start the hand-off, but the change waits for a passkey touch in the person's browser, on a page that renders the change itself; it can make only the admin changes an open admin window covers, which exclude every change of kelso itself |
| Spending the assertion as a step-up | impossible: a step-up challenge is a MAC over the binder and the request, not a statement hash |

The CLI path is no weaker than the web admin's: the same assertion, over the same challenge, checked by the same
gateway and broker code, with the page rendering from its own bytes. It is stronger in one way: the person also sees
the statement rendered by their own CLI, and the check code ties the page to it. The code is a binding, not a
secret, and not a second factor: it adds no protection against an owner who confirms a link and code someone else sent.

## Compatibility

- **API.** New routes and schemas only; `confirm_challenges.purpose` includes `connection`. Older CLIs keep
  refusing self-hosted hosts with the hint they print today.
- **Gateways without the hand-off.** The CLI's hand-off call gets `not_found` (an older gateway), and it falls back
  to today's hint.
- **The `upstream` confirmation mode.** Owners may have no passkeys there; the gateway refuses the confirmation as
  today (26 §4), and the CLI prints the hint.

## Tests

- Gateway (real database): opening, polling, depositing and expiring a connection hand-off; refusals for another
  user, a non-owner, an expired statement, another workspace's statement, and a deposit over another challenge; a
  deposited assertion can't be used as a step-up.
- CLI against the fake gateway: the statement is decoded and printed, the check code matches, a statement for
  another connection is refused before the hand-off, an assertion over another challenge is refused before the
  create.
- End-to-end with the real binaries, the fakes and a virtual authenticator: `kelso connections create` for a
  self-hosted Jira, confirmed through the hand-off page's API with the owner's passkey; the broker verifies it and
  the connection is created.
- Admin end-to-end with the mock API and the CDP virtual authenticator: the hand-off page shows the decoded
  statement, refuses a wrong check code and options over another challenge, and deposits the assertion.
