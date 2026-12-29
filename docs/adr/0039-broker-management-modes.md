# ADR-0039: Broker management modes and locks, as first built

- Status: accepted
- Date: 2026-12-08
- Deciders: maintainers
- Related: [27 Broker management modes and
  locks](../design/27-platforms-and-tenancy.md#broker-management-modes-and-locks),
  [26 Owner-confirmed connections](../design/26-owner-confirmed-connections.md),
  [ADR-0038](0038-owner-confirmed-connection-specs.md)

## Context

[27](../design/27-platforms-and-tenancy.md#broker-management-modes-and-locks) lets the broker host choose how much
the gateway manages: modes `remote`, `confirmed` and `local`, and locks, which are ceiling-shaped maxima set on the
host. Part of 27 depends on work that doesn't exist yet: remote widening of existing ceilings up to the remote cap,
change statements for `confirmed`, and the frozen locks written at the upgrade that ships remote widening.

This ADR records the first build: what of 27 it implements, where it differs, and why. It refines 27; 27 stays the
design and says where this build differs.

## Decision

1. **Storage.** The broker keeps one local `management` object in its store's metadata, next to the approver pins.
   It is not a field of `broker-settings` or of `connection-record` as 27 sketches:
   - **No tunnel object can carry it.** Settings and records travel over the tunnel, so a field there needs a rule
     that refuses it in every proposal kind. The metadata travels in no proposal at all.
   - **Older gateways decode records and settings strictly.** A new field would break them on the first report. A
     separate object only adds two `StateReport` fields, which older gateways skip.

   The object is `{v: 1, mode, locks: {con_… => {max: ceiling, ? full: true}}}`, with at most 1000 locks
   (`api/cddl/broker-local.cddl` `management`). Only host commands change it, and the change log records each
   change (kind `settings`, id `management`).
2. **Commands.** The commands follow 27:
   - `kelso-broker manage show | set <mode>`.
   - `kelso-broker lock set <connection> [--access read] [--raw deny] [--mcp deny] [--frozen] [--full]`, which takes
     at least one option. The lock's maximum is the current ceiling, lowered as the options say; `--frozen` keeps it
     exactly. `--ops` isn't offered yet: a host narrows the operations with `ceiling apply` first, then freezes.
   - `kelso-broker lock clear <connection>`.

   27's per-connection mode override (`manage set <mode> --connection`) isn't built. A full lock gives a connection
   the one thing an override would add: its credential stays the host's.
3. **Full lock.** `--full` is the special case of a lock with no maximum to reach: "nothing beyond narrowing and
   disabling". A fully locked connection also refuses every credential change over the tunnel: a sealed put or
   rotate, and an OAuth sign-in the gateway begins. A sign-in the host began (`kelso-broker oauth start`) still
   completes.
4. **What each mode and lock allows.** The broker enforces these on every tunnel change, whatever the gateway
   believes:

   | Over the tunnel | `remote` | `confirmed` | `local` | ceiling lock | full lock |
   |---|---|---|---|---|---|
   | CREATE | within the cap (26 for configured hosts) | only with an owner confirmation (26), for every connector; `confirmation_required` | refused, `mode_local` | — | — |
   | NARROW, disable | yes | yes | yes | only within the maximum, `ceiling_locked` | only within the maximum, `ceiling_locked` |
   | first credential (no account pinned yet) | yes | yes | refused, `mode_local` | as the mode | refused, `ceiling_locked` |
   | re-authorising the pinned account (put, rotate, `oauth.begin` / `oauth.complete`) on a slot probed against the pin | yes | yes | yes | as the mode | refused, `ceiling_locked` |
   | the OAuth app's slot, a socket-mode stream's own slot | yes (an app set on the host stays the host's) | yes (likewise) | refused, `mode_local` | as the mode | refused, `ceiling_locked` |
   | SOURCE, grant executions, credential `check` | yes | yes | yes | yes, within the ceiling | yes, within the ceiling |

   - **Re-authorising in `local`.** It is safe only where the account pin holds the account
     ([06](../design/06-broker-protocol-and-grants.md#account-pin-and-the-account-index)): the slot's credential is
     probed and must name the pinned account, or it is refused (`account_mismatch`). It keeps a token refresh or a
     re-consent possible from the admin.
   - **Slots the pin doesn't hold.** The OAuth app's slot (a client id and secret, with no probe) and a socket-mode
     stream's own slot (an app-level token, probed without an account) name no account. In `local` mode a gateway
     could otherwise install its own OAuth app and receive the next sign-in's code, or swap the stream's app and
     inject another app's events. A local broker therefore keeps them for the host: the broker decides by the slot
     (`manifest.PinChecked`), and the gateway says so before sealing anything.
   - **An app the gateway put before the switch.** Switching to `local` refuses new app credentials over the tunnel,
     but it doesn't drop the one already stored: an OAuth app the gateway put while the broker was `remote` or
     `confirmed` stays usable, and an `oauth.begin` re-authorising the pinned account still sends the sign-in to that
     app. A host that switches to `local` should therefore re-set the app on the host,
     `kelso-broker credential set --connection <id> --slot app --kind app --client-id <client id>` (the secret on
     standard input), which also makes it the host's (`app_secret_local_only`).
   - **`confirmed` and `remote` and those slots.** Both put them over the tunnel as before. The existing rule holds:
     an OAuth app set on the host stays the host's (`app_secret_local_only`,
     [06 OAuth apps](../design/06-broker-protocol-and-grants.md#oauth-apps-and-callback-routing)). `confirmed` adds
     no confirmation for credentials until change statements exist. A host that wants these slots fixed uses `local`
     mode or a full lock.
   - **SOURCE, executions and `check`.** These are allowed under every mode and lock, because they change no record
     and no credential. They stay bounded by the ceiling as before. A source the gateway changes can widen nothing
     a connection may do.
   - **The host is bound too.** A host `ceiling apply` above a lock is refused (`ceiling_locked`, naming
     `lock clear`), so the lock says what it promises. `lock set` narrows the record to the new maximum in the same
     change.
5. **Refusal codes.** Change outcomes use 27's codes: `mode_local`, `ceiling_locked` and `confirmation_required`. A
   credential grant refused under a full lock or a local mode answers `local_only`, because grant refusal codes are
   a closed list ([06](../design/06-broker-protocol-and-grants.md)). Its reason names the rule.
6. **Reporting.** `StateReport` gains `management_mode` (field 5) and `locks` (field 6: connection id, the maximum as
   dCBOR, full). The gateway uses them only to choose a broker and to explain a refusal before anything is sealed or
   granted. It shows an empty mode (a broker before 27) as `remote`, a mode it doesn't know as `local`, and a
   maximum it can't decode as a full lock.
7. **An unreadable object fails closed.** If the stored object doesn't decode (damaged, or written by a newer
   broker), the tunnel reads it as `local` with every connection fully locked. `manage show`, `manage set`,
   `lock set` and `lock clear` then refuse with a hint. `kelso-broker manage reset --mode <mode>` replaces the
   object with that mode and no locks. Listing and deleting connections still work, and a delete drops its lock.

## Consequences

- An owner can lock a connection at read-only on the host. No gateway change then raises it, and with `--full` none
  replaces its credential.
- **`remote` is today's rule.** The tunnel still can't widen an existing ceiling, so 27's host-set-ceiling locks and
  the upgrade's frozen locks aren't needed yet. They ship together with remote widening.
- **`confirmed` covers creation only.** Credential changes and widening wait for change statements.
- **A downgrade drops modes and locks.** A broker from before 27 ignores the `management` object, so while it runs
  the gateway manages that broker as in `remote` with no locks. The object stays in the store, and upgrading again
  applies it again.
- A gateway that reports wrongly only misleads its own messages; the broker refuses regardless.

## Alternatives considered

- **Fields in the connection record and broker settings, as 27 sketches.** Rejected for now, for the reasons in
  Decision 1. 27's wire section can still adopt them once gateways decode them.
- **A boolean lock, as an earlier draft had.** It can't say "at most read-only", which is a common wish. A
  ceiling-shaped maximum with a full flag says both.
- **A gateway-side setting.** That is exactly what a compromised gateway would turn off.
