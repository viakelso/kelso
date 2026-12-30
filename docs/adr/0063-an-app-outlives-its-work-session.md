# ADR-0063: Let an app's access go on when its work session ends by time

- Status: accepted; amended by ADR-0066
- Date: 2026-12-30
- Deciders: owner, maintainers
- Related: [05 Work sessions](../design/05-identity-and-tokens.md#work-sessions),
  [13 When an app's access ends](../design/13-public-api-and-integrations.md#when-an-apps-access-ends),
  [08 State machine](../design/08-approvals.md), [23 Taint](../design/23-events-and-watches.md#taint-who-read-what);
  extends [ADR-0017](0017-work-sessions.md) and [ADR-0031](0031-registered-app-clients.md) §3; point 7 is amended by
  [ADR-0066](0066-an-access-ends-when-it-is-not-used.md)

## Context

A person connects a registered app once. The grant slides: every renewal gives it another 30 days. The app's work
session, which carries its taint, ends after 24 hours without a request and after 7 days in any case. After that every
request got 401, while the token endpoint went on renewing tokens that no request accepted. The app couldn't start
another session, so the person had to connect it again after a day away, or after a week of daily use.

The limits exist for agents. A session that ends and is followed by a clean one without a person would be a way to wash
off taint by waiting. That reason speaks against a **clean** session, not against another one.

## Decision

1. **A renewal continues an app's session.** When the session of a registered app's own family has ended by time, or has
   less left than an access token lives, a renewal starts another one of the same grant and moves the family to it, in
   the renewal's transaction and after every check of the client, the key and the grant. A refused renewal starts
   nothing and leaves the refresh token unused. "Own family" is the one the app was connected with and those it exchanged
   from it for another resource, in a session that the grant itself started.
2. **The new session starts where the old one was:** with its taint and its confidentiality mark. Pseudonyms and withheld
   items stay behind, so the new session is not a child of the old one. The old session names the new one
   (`continued_by`). It is continued once, so two renewals at once end up in one session. The new one is given the length
   the old one was given, so a short session doesn't become a long one.
3. **Both are one session for taint.** What a call that began in the old session reads is raised in the new one too, and a
   decision still made under the old one sees the taint of the new one. Access tokens issued before the change act in the
   new session until they expire.
4. **A session that was closed stays closed.** `closed_at` tells it apart from one that ran out. The token endpoint
   answers `invalid_grant`. Closing an earlier session of an app closes the ones it went on in. A token of an ended
   session can't be exchanged either, for the app or for an agent and whatever session is asked for, so an exchange
   opens no way past the end.
5. **Nobody else's session goes on.** Agents, child profiles and all others keep the limits, and a person starts their
   sessions. But the token endpoint renews nothing that every request then refuses: it answers `invalid_grant`, with the
   cause `session_ended` for a client that proved who it is.
6. **An approval belongs to the session it was asked for in.** It isn't carried out once the session went on.
7. **The grant gets no absolute end here.** Whether it should have one is a question of its own. If it gets one, that is
   one setting that caps the family's end where a renewal slides it, and nothing in this decision has to change.

## Consequences

- An app stays connected as long as its grant lives: until the person or an admin ends it, or it doesn't renew for 30
  days. Until now the 7 days also ended an app that nobody remembered. What ends one now is the list of the person's
  apps, and the admin's.
- **An automated app keeps its taint for as long as it stays connected.** It reads under the session it writes in, and
  neither time nor the app itself gives it a clean one: an app starts no session and its token stays in its own
  ([05](../design/05-identity-and-tokens.md#work-sessions)). Until now the end of the session led to a new sign-in, and so
  to a clean session, after 7 days at the latest. Where the protection against steering is on, its outward writes then always
  ask, after a detector hit every write asks, and opaque writes are refused; its agents start at its taint. That is what
  the protection is for. Such an app should read with its agents and not with its own token
  ([23](../design/23-events-and-watches.md#an-app-that-keeps-its-taint)). Only a person gives it a clean session, by
  connecting it again.
- A pending approval is lost when the session goes on, at the latest after 7 days. The app asks again.
- An agent that an app starts shortly before the app's session ends has a short life, as before. The app starts another.
- An agent that an outdated client keeps alive by renewing only now fails at the token endpoint and no longer at the
  request. The answer is one that OAuth clients know.
- Managed workspaces ([37](../design/37-managed-workspaces.md#which-work-session-a-token-has)) have no refresh tokens, so
  nothing there goes on by a renewal. There the next assertion goes on with the work, by the same rule: with the taint and
  the mark of the session before.

## Alternatives considered

- **Longer limits, or none, for the sessions of apps.** The limit also bounds how long pseudonyms and withheld items can
  be used, which should stay short. With a longer limit the app would still stop one day for no reason a person can see.
- **Sliding the end of the same session.** The same, and one session would hold a person's reads of years.
- **A clean session for the app at each renewal,** or on the app's request. Waiting would wash off taint.
- **Letting the app ask for the new session** instead of making it part of the renewal. Every app would have to build
  that, and those that don't would stop after a day.
- **Copying the taint only.** A call under way during the renewal would raise the old session alone, and the app could
  then write untainted after what it read.
- **Refusing access tokens of the old session at once.** Simpler, but it cuts off requests of an app in use, which
  usually holds one token in several processes.
