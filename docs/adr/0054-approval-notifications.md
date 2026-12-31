# ADR-0054: Tell a person on their phone that approvals wait, through a channel they own, without content

- Status: accepted
- Date: 2026-12-09
- Deciders: maintainers
- Related: [08 Delivery](../design/08-approvals.md#delivery), [08 Solo mode](../design/08-approvals.md#solo-mode),
  [15 Plugin interfaces](../design/15-open-vs-cloud.md#interfaces),
  [22 Self-hosted phone approvals](../design/22-user-interfaces.md#self-hosted-phone-approvals),
  [04 Threat model](../design/04-threat-model.md), [ADR-0015](0015-open-core-boundary-and-plugins.md),
  [ADR-0053](0053-mac-and-data-key-rotation.md) (the re-wrap inventory)

## Context

An approval is only useful if the approver learns that it waits. Today a self-hosted user learns it by opening the
admin (the inbox polls while it is open) or by building something on the `approval.requested` event. An agent that
waits an hour for a person who didn't look is the most common way an approval-based setup fails in practice; the
usual reaction is to loosen policy, which is the outcome kelso exists to prevent.

Constraints:

- Approving needs a passkey assertion over the statement on kelso's own page (08 Evidence). A notification must
  never be a way to decide.
- Whatever goes into a notification leaves kelso: Telegram's servers, an ntfy server (often the public ntfy.sh, where
  anyone who knows the topic reads it), a webhook receiver, the phone's lock screen, and the platform push services
  behind them. Approval previews carry service content (mail bodies, diffs), and summaries and arguments can carry
  text an outsider wrote (an issue title, a sender name). Untrusted text on a lock screen is a phishing channel ("Tap
  to approve the security fix") and a leak.
- 15 sketches the `Notifier` interface: ids and a masked summary in, a delivery id out, `Retract` when the approval
  ends. The built-in channels must use the same seam a plugin would.
- The gateway already makes guarded outbound calls (`pkg/netguard`: JWKS fetching); a self-hosted user's ntfy or
  webhook receiver is often on the local network.

## Decision

1. **Per-user notifications, sent by the gateway, through a channel the user owns.** Each user configures at most one
   destination per workspace (`notify_settings`): a **Telegram bot** (the user's own bot token and chat id), an
   **ntfy** topic (server, topic, optional access token) or a **webhook** signed per
   [Standard Webhooks](https://www.standardwebhooks.com/) (URL and a `whsec_` secret kelso generates). It is not a
   kelso connection: a connection is a credential the broker holds for an agent to act with, and a notification
   destination is for the person, written to only by the gateway, never callable by an agent, never covered by policy
   or ceilings. Keeping it out of the broker also keeps notifications working while no broker is connected.
2. **The destination is sealed.** The whole destination (bot token, chat id, topic, URLs, secret) is one JSON value
   sealed under the workspace data key with a fresh DEK, bound by its associated data to the workspace, the table,
   the user and the field (`notify_settings.dest_*`), and re-wrapped by the ADR-0053 job (source
   `notify_settings.dest`). The API never returns it: it shows a hint ("Telegram chat …4821", "ntfy.sh/…") and the
   webhook secret once, when it is made (§7). The topic counts as a secret because on a public ntfy server it is the
   only access control.
3. **Content is minimal by default.** A notification says how many requests wait for the user and links to the
   approvals page of the admin: `kelso: 2 requests wait for you` and `https://<gateway>/approvals`. The opt-in
   level `names` adds, per waiting request (at most 5 lines), who asked (the app or agent name kelso registered,
   control characters removed, at most 40 characters) and the op's action categories (`write`, `outward`, …) and
   service. Never, at any level: previews, arguments, summaries, targets, connection labels, or any text that came
   from a service. Messages are plain text (Telegram without `parse_mode`), so a name can't become markup or a link.
   The link carries no approval id, token or decision material; opening it needs a session, approving needs the
   passkey on the request's page (08 Delivery: links). The webhook body has the same fields as the message, as JSON.
4. **Coalesced, rate-limited, with a reminder and an optional follow-up.** A dispatcher in the gateway looks, driven
   by events, at the pending approvals each user with notifications on may decide (the eligibility of 08 Who may
   decide, with the user's roles). When requests appear that no notification covered yet, it waits a coalescing
   window (5 s from the oldest new one) so that a burst becomes one message, and never sends two messages within the
   minimum interval (60 s). After the configurable reminder time (off by default; 5 min to 24 h) it sends one
   reminder if the same requests still wait. When nothing waits any more, with the follow-up on, it edits the last
   Telegram message (the reminder, if one was sent) in place to say the requests were handled or expired, which
   raises no new alert: there is nothing to do, and the chat no longer shows requests that don't wait. ntfy and a
   webhook, which can't edit, get one short message or event. A user's dispatch is leased in the database
   (`lease_until`), so several gateway instances never send the same notification; a crash between sending and
   recording can send one message twice, never skip one. The dispatcher looks at once when an approval event is
   emitted in this instance or the settings change, and again when the last look found work falling due (a
   coalescing window or the minimum interval ending, a reminder, a retry); a slow safety rescan (once a minute)
   catches what no event here announced, such as a request held by another instance (fix/followups-9; it used to
   poll every 2 seconds).
5. **Failures are visible and bounded.** A failed delivery backs off exponentially (5 s to 10 min) and is retried;
   the settings show the last notification sent, the last test, the last success and the last error code
   (`unauthorized`, `not_found`, `rate_limited`, `unreachable`, `rejected`, `timeout`, `blocked`), never a response
   body or URL. When the channel answers `unauthorized` or `not_found` twice in a row, the destination is marked
   failing: nothing more is sent or retried and the settings show "failing" until the user gives a new destination
   or a test gets through (fix/followups-9). The inbox always has the approval; a notification is a hint, never part
   of the approval's lifecycle.
6. **Outbound calls are guarded.** All three adapters use netguard: https only (an ntfy or webhook URL in its strict
   form, no userinfo, no query), resolver pinning, no proxy, no redirects, a 10 s timeout. Private addresses are
   refused unless the operator lists the host in `--notify-private-hosts` (a LAN ntfy, a tailnet receiver).
7. **Changing the destination or the level is a step-up, and the step-up never sees the secret.**
   `PUT /v1/me/notifications` takes a fresh passkey assertion (04: a new data flow), so a copied web session can't
   redirect notifications. A step-up keeps the request it approves in the clear (the challenge row, the CLI hand-off
   page), so the secret can't travel in that request. A new destination is first staged with
   `POST /v1/me/notifications/destinations`: validated, sealed the same way under its own associated data
   (`notify_staged.dest_*`, the staged id included; re-wrap source `notify_staged.dest`), inert, one per user, for
   15 minutes. The PUT names it by id; the step-up shows its hint ("New destination: Telegram chat …4821"), and the
   PUT takes it once, re-sealing it into `notify_settings`. Staging changes nothing the dispatcher reads, so it
   needs only the session; a webhook secret kelso makes is returned once, by the staging call. Turning notifications
   off (`DELETE`) and the test (`POST /v1/me/notifications/test`, not rate-limited: it is the user's own check) need
   only the session. The admin's Account screen has the settings and "Send a test notification"; the CLI has
   `kelso notify show|set|off|test`.
8. **The seam is the 15 `Notifier`.** `notify.Notifier` has `Channels`,
   `Notify(ctx, Notification) (DeliveryID, error)` and `Retract(ctx, DeliveryID)`; a `Notification` carries the
   recipient, the kind (`pending`, `reminder`, `test`, `ending`), the count, the link and, at the `names` level only, the
   per-request lines. The dispatcher decides when and what; the channels decide only how. A plugin receives exactly
   what the built-in channels receive.
9. **The same channel says that accesses end soon** ([05](../design/05-identity-and-tokens.md#the-clock)). It is the one
   way to reach a person whose agent works alone while they open neither the web nor the CLI. One message covers all
   that end soon: `kelso: 2 of your agents, apps or devices stop working soon`, when the first one does, and a link to
   the home page. Their names come only at the `names` level. There is no switch for it: it follows the
   channel. At most one such message goes out a day, unless an end comes before the next one. Each end is told at least
   once: a message that was delivered but not recorded, for example because kelso stopped in between, is sent again, to a
   webhook under the same `webhook-id`. Its interval, failures and retries (5 s to 1 h) are its own. It never delays or
   stops a message about an approval, also where a receiver refuses only this kind. Such a refusal is in the gateway's
   log, not in the settings.

## Consequences

- A self-hosted person learns within seconds that an agent waits, without leaving anything on a third party's server
  but a count and a link, and without a decision path outside the passkey page.
- Telegram and ntfy.sh learn that the user runs kelso, when approvals wait and how many; at `names`, also agent names
  and categories. The doc and the settings screen say so; the default is the count.
- A new sealed column joins the re-wrap inventory; `TestRewrapSourcesCoverEveryWrappedColumn` enforces it.
- The gateway gains outbound calls on behalf of users. netguard and the per-user lease bound them; the operator's
  firewall can still block them, and a failure is only shown in the settings.
- Quiet hours (08 Approval fatigue) are not built yet; the reminder is off by default.

## Alternatives considered

- **A Telegram connection on the broker** (the Telegram connector exists). It would put the person's notification
  bot next to agent credentials, make it callable under policy, and fail whenever the broker is away. Notifications
  are the gateway's own outbound messages to its users, like mail from a web app.
- **Only webhooks** (22 Self-hosted phone approvals). Correct but leaves every user to build the coalescing, the
  rate limit and the minimal content themselves; most would forward the full event.
- **Rich previews by default.** The useful-looking option, and the one that turns a lock screen into a channel for
  text an outsider wrote. Rejected.
- **Web Push from the open PWA.** Needs the operator's VAPID keys and a browser push service per platform, and on
  iOS an installed PWA; it can join behind the same `Notifier` later.
- **A decision link or "approve" button in the message.** Would make the notification a bearer of authority and
  bypass the passkey; rejected by 08.
