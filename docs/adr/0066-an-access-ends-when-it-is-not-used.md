# ADR-0066: End an app's access when it isn't used, not when it isn't renewed

- Status: accepted; not built yet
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

1. **The access is the person's consent.** It has one time of last use, for the first token, the tokens exchanged from it
   and the app's agents together. Tokens and work sessions come and go under it. For a person's own sign-in (a device),
   the sign-in takes the place of the consent, and the same rule, defaults and codes hold.
2. **It ends after a time without use, 30 days by default, and has no absolute end by default.** Whoever runs kelso can
   set the time shorter, longer or to "never" (from 1 day), and an absolute end. A workspace can set the same two
   within what the operator allows, so only stricter. The smaller value holds. It is worked out at every request,
   exchange and renewal, and not stored with the access. The absolute end counts from the consent, and only a new
   consent starts it anew; a change of the connections in a consent doesn't.
   **One line switches the end off** for apps and for people's own sign-ins together: `KELSO_ACCESS_IDLE_MAX='never'`
   in `gateway.env`, and a restart. Nobody who runs kelso for themselves needs another setting. Every place that shows
   the end to an admin names this line.
3. **Use is something that kelso carried out and the app was allowed to do:**
   - a call, a raw request, a tool of a service's MCP server or a transfer that was sent, also if the service then fails;
     an approved call when it runs;
   - an authorized read of the events of a subscription that exists and that the app may read, also when the answer is
     empty; an event stream when it opens and at each later check of its access;
   - a round of a watch that the app holds, also when it finds nothing; a delivery that its receiver accepted.
4. **Not use:** a renewal, an exchange, a refused request, a read of events that is refused or names no subscription, a
   delivery that failed, a dry run, `GET /v1/me`, the state of connections, and the lists of connections, operations or
   tools. An open MCP `subscriptions/listen` stream isn't either: it only announces changed tools, and `kelso mcp` holds
   it open with nobody there. Nor is waiting for an approval.
5. **An app's agents count for the app. A person's agents don't count for the person's sign-in.** An app is told to read
   with its agents ([ADR-0063](0063-an-app-outlives-its-work-session.md)), so their work is the app's. An agent that runs
   unattended shouldn't keep a person's laptop signed in. When a sign-in ends for lack of use, its agents end with it, as
   they do today. **The second half is open:** the owner may decide it the other way. One function decides whose time a use
   counts for, so that it can be turned round there.
6. **One function records use,** and every place in point 3 calls it. Each route and each background job is in one table
   that says whether it counts; a test fails for one that isn't in it. The time in the database is moved only when it is
   older than one day, or than a thirtieth of the limit if that is less, by one conditional update. The request has read
   the time already, with the chain of its token, so most requests write nothing. An access ends that much later than the
   limit says, so none ends early. No process keeps the time in memory.
7. **A tightened limit holds at once,** for living accesses too. Whoever sets it sees first how many accesses and sign-ins
   would end now: on the page, and in the API's answer to a dry run, which changes nothing. A loosened limit brings none
   back: an access that ended is marked with the time and the reason.
8. **The end can be seen before and after.** `GET /v1/me` and each token answer say when the access ends if nothing more
   happens. The person's list of apps and the admin's show the last use and the end, and afterwards the reason. A renewal
   then gets `invalid_grant` with `code: authorization_inactive` or `authorization_expired`. The CLI and `kelso mcp` tell
   the person which of the two it was and which command signs in again. There is no event before the end.
9. **The first refresh token lives as long as the access.** An exchanged one that wasn't renewed for the time without use
   ends alone, so that forgotten copies don't pile up; the app exchanges again. With "never" none ends. Rotation, the
   binding to the client's key and reuse detection stay as they are.
10. **More permissions need a new consent.** A wider registration gives nobody anything until the person consents, and the
    tokens from before keep the scopes they had.
11. **A changed app key can be marked as compromised.** A planned change keeps the accesses. A change that says
    "compromised" ends all accesses of the app, and what waits under them: approvals, held calls and watches, as disabling
    the app does.
12. **Nobody connected is thrown out by the update.** It sets the last use of every living access and sign-in to the time
    of the update.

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
  or asks its person again. It can read the end and choose the time.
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
- **An event some days before the end.** An app that reads events is in use by that, and one that doesn't wouldn't see it.
- **End the whole access at a reused refresh token.** A lost answer looks the same. Reuse ends that token's family and
  everything made from it, as today.
