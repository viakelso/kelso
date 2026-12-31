# ADR-0066: End an app's access when it isn't used, not when it isn't renewed

- Status: accepted, except for the part of point 5 that is marked as open; not built yet
- Date: 2026-12-30
- Deciders: owner, maintainers
- Related: [05 How long an access lasts](../design/05-identity-and-tokens.md#how-long-an-access-lasts),
  [13 When an app's access ends](../design/13-public-api-and-integrations.md#when-an-apps-access-ends);
  amends [ADR-0063](0063-an-app-outlives-its-work-session.md) point 7 and extends
  [ADR-0031](0031-registered-app-clients.md) §3

## Context

An app that a person connected stays connected while it renews a token at least every 30 days
([ADR-0063](0063-an-app-outlives-its-work-session.md)). That measures the wrong thing. An app that only renews, and
does nothing else, keeps its access for ever. An app that works every day but renews only the token of one resource
loses the other one. And the person's consent, which is what they gave and what they can take back, has no life of its
own: it hangs on each refresh token's 30 days. Those are a constant that neither the operator nor a workspace can change.

What is wanted: a connected app stays connected while it is in use, without a periodic reconnection. The long-lived
permission is apart from the short-lived tokens and from work sessions, can be revoked at once, and ends when nobody
uses it.

## Decision

1. **The access is the person's consent.** It has one time of last use, for the first token, the tokens exchanged from
   it and the app's agents together. Tokens and work sessions come and go under it. For a person's own sign-in (a
   device), the sign-in takes the place of the consent, and the same rule, defaults and codes hold.
2. **It ends after a time without use, 30 days by default, and has no absolute end by default.** Whoever runs kelso
   can set the time shorter, longer or to "never" (from 1 day), and an absolute end. A workspace can set the same two
   within what the operator allows, so only stricter. The smaller value holds. It is worked out at every request,
   exchange and renewal, and not stored with the access. The absolute end counts from the consent, and only a new
   consent starts it anew; a change of the connections in a consent doesn't. **One line switches the end off** for
   apps and for people's own sign-ins together: `KELSO_ACCESS_IDLE_MAX='never'` in `gateway.env`, and a restart.
   Nobody who runs kelso for themselves needs another setting. Every place that shows the end to an admin names this
   line. "Never" lifts only the operator's own limit: a stricter one that a workspace set stays, and so does an
   absolute end.
3. **Use is work that kelso carried out for the app and that the app was allowed to do:**
   - a call, a raw request, a tool of a service's MCP server or a transfer that was sent, also if the service then
     fails; an approved call when it runs;
   - an authorized read of the events of a subscription that exists and that the app may read, also when the answer is
     empty; an event stream when it opens and at each later check of its access;
   - a round of a watch that the app holds, also when it finds nothing; a delivery that its receiver accepted;
   - a decision of an approval that was accepted as new, for the app that sent it, a "no" as well as a "yes". The call
     that then runs counts for the app that asked for it;
   - a change inside kelso that took effect: a watch or subscription made, changed or removed, events acknowledged, a
     work session or an agent made, a request of its own taken back;
   - a read of one thing's contents that kelso keeps: one approval with what it would do, a file, the result of an
     earlier call. The app must be allowed to read that one thing, and it must exist. This is what a person connected
     the app for, and an app that only shows approvals does nothing else.
4. **Not use:** a renewal, an exchange, a refused request, a read of events that is refused or names no subscription,
   a delivery that failed, a decision that failed or repeats one, a change that changed nothing, a dry run, `GET
   /v1/me`, the state of connections, and all lists: of connections, operations, tools, approvals or watches, also
   where an entry shows a part of the contents. Clients ask for lists on a timer, with nobody there. An open MCP
   `subscriptions/listen` stream isn't either: it only announces changed tools, and `kelso mcp` holds it open with
   nobody there. Nor is waiting for an approval.
5. **Agents keep alive what they work under.** An app is told to read with its agents
   ([ADR-0063](0063-an-app-outlives-its-work-session.md)), so their work counts for the app. **Open, for the owner to
   decide:** a person's agents count for the person's sign-in too. Somebody who works every day, but only through
   their agent, is then never asked to sign in again. The other answer would end that sign-in after 30 days, and the
   agents with it. One function decides whose time a use counts for, so that it can be turned round there.

   **The person's own part of a sign-in can end by itself,** so that a laptop on which only an agent works doesn't
   have to stay open for its person's own commands. `kelso logout --keep-agents` does it, and so does the list of
   signed-in devices. After that the sign-in can do one thing: renew the agents it already has, within the limits they
   have. Everything else asks the person to sign in: calls, settings, decisions, a new agent. The agents stay in the
   list under the device and end with `kelso logout`, or when the device is signed out. By default time doesn't end
   the person's own part alone; an operator can set a time for it.
6. **One function records use,** and every place in point 3 calls it. Each route and each background job is in one
   table that says whether it counts; a test fails for one that isn't in it. Most requests write nothing: a use is
   recorded only when the recorded one is older than a lag of one day, or of a thirtieth of the limit if that is less.
   **The lag is stored with the time,** because it says how much later the true last use may have been. The end is
   worked out from both, by one function with one formula
   ([05](../design/05-identity-and-tokens.md#how-long-an-access-lasts)), for the check, for the dry run and for
   everything that is shown. So no access ends early, also when the limit was changed in between. No process keeps the
   time in memory.
7. **A tightened limit holds at once,** for living accesses too. Whoever sets it sees first how many accesses and
   sign-ins would end now: on the page, and in the API's answer to a dry run, which changes nothing. **A loosened
   limit brings none back.** The change first marks every access that has ended under the old limit, with the time and
   the reason, in the same transaction. For the operator's setting, the gateway does this when it starts with another
   value than it last ran with.
8. **The end can be seen before and after.** `GET /v1/me` and each token answer say when the access ends if nothing
   more happens. The person's list of apps and the admin's show the last use and the end, and afterwards the reason. A
   renewal then gets `invalid_grant` with `code: authorization_inactive` or `authorization_expired`. The CLI and
   `kelso mcp` tell the person which of the two it was and which command signs in again.
9. **The person gets a notice before the end, and can keep the app with one click.** It comes seven days before the
   end, or a quarter of the limit if that is less, once for each time without use. It is on the page and goes through
   the person's own notification channel, if they set one up ([ADR-0054](0054-approval-notifications.md)). It names
   the app or the device, the day, and has a link to two choices:
   - **Keep** counts as a use now. It gives the app nothing that it hasn't got, so it needs no touch. Only the person
     can do it, signed in on the page, not the app or an agent. It is in the audit log.
   - **Keep until I end it** takes the time without use off this one app or device, with one touch. It is offered at
     the consent and in the list too. The 30 days are a default, so the person may lift them. Where the operator or
     the workspace has set a limit, that one holds, and the page says whose it is.

   An app gets no event of its own; it can read the end.
10. **The first refresh token lives as long as the access.** An exchanged one that wasn't renewed for the time without
    use ends alone, so that forgotten copies don't pile up; the app exchanges again. With "never" none ends. Rotation,
    the binding to the client's key and reuse detection stay as they are.
11. **More permissions need a new consent.** A wider registration gives nobody anything until the person consents, and
    the tokens from before keep the scopes they had.
12. **A changed app key can be marked as compromised.** A planned change keeps the accesses. A change that says
    "compromised" ends all accesses of the app, and what waits under them: approvals, held calls and watches, as
    disabling the app does.
13. **Nobody connected is thrown out by the update.** The migration sets the last use of every living access and
    sign-in to its own time, once and not at each start. Living means that by the rules before it a token of that
    access could still be used or renewed: a first token that ran out doesn't matter while one exchanged from it
    works. A consent with no such token stays ended. Nothing brings back tokens of an access that ended: not a new
    consent, which begins a new access, and not a looser limit.

## Consequences

- An app in use never needs a reconnection, and never has to renew for the sake of the time. One that only renews ends
  after 30 days. This is a change for clients of the API.
- `kelso mcp` no longer has to renew the sign-in once a week, and neither does a client of the Go SDK: use through the
  exchanged token counts for the sign-in. `Client.KeepLogin`, its note in the token store and `ErrLoginLost` go. This is a
  break in the SDK, before the first release.
- **An app that holds a watch or keeps a stream open stays connected,** also when nobody looks at what it gets. For an app
  that works in the background that is the purpose. A forgotten one that still runs is found in the lists, by its owner
  or an admin, or ended by an absolute end.
- Whoever has stolen a token together with its key can keep an access alive by using it, as before by renewing it. What ends
  that is revocation, disabling the app, a key change marked as compromised, or an absolute end.
- An app that is quiet for longer than the limit by its nature (once a quarter, say) needs a longer limit from the operator,
  or a person who chose "Keep until I end it". Without either, the person gets the notice and can keep it.
- There is one more write in the database per access and day. Its cost beside a call, and whether it can go into a
  transaction that is written anyway, is measured when it is built.
- Managed workspaces ([37](../design/37-managed-workspaces.md)) have no consent and no refresh tokens. Nothing changes
  there.

## Alternatives considered

- **Keep counting renewals, with a longer time.** An abandoned app that renews by itself would still live for ever.
- **Count each request that has a valid token.** Then asking for the state of connections, which clients do on a timer,
  would keep every access alive.
- **An absolute end by default,** 90 or 180 days. It would throw out apps in daily use, which is the periodic reconnection
  that nobody wants. An operator who needs it can set it.
- **Store the end with each access.** A tightened limit would then not hold for living ones, or a job would have to
  rewrite them all.
- **Some days' notice before a tightened limit holds.** Whoever tightens it usually has a reason. They see the number first.
- **An event for the app some days before the end.** An app that reads events is in use by that, and one that doesn't
  wouldn't see it. The person gets a notice instead.
- **Work out the end from the recorded time and the present limit alone.** Used at hour 0 (recorded) and at hour 23 (not
  recorded, because the limit was 30 days), tightened to one day at hour 25: the access would end at once, two hours after it
  was used.
- **Count only calls to services.** An app in which a person decides approvals all day would end after 30 days.
- **End a sign-in for lack of the person's own use, whatever its agents do.** It would ask exactly those to sign in again who
  let an agent do the work. Whoever wants the laptop closed for their own commands can do that alone.
- **End the whole access at a reused refresh token.** A lost answer looks the same. Reuse ends that token's family and
  everything made from it, as today.
