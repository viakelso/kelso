# ADR-0066: Give every access a life of its own, apart from sign-ins, tokens and work sessions

- Status: proposed; partly built ([05 Accesses](../design/05-identity-and-tokens.md#accesses) says what)
- Date: 2026-12-31
- Deciders: owner, maintainers
- Related: [05 Accesses](../design/05-identity-and-tokens.md#accesses) has the rules in full;
  amends [ADR-0063](0063-an-app-outlives-its-work-session.md) points 5 to 7 and
  [ADR-0026](0026-one-generic-upstream-oidc.md) §6; extends
  [ADR-0017](0017-work-sessions.md) and [ADR-0031](0031-registered-app-clients.md) §3

## Context

Three things that should be independent hang together today:

- **A person's sign-in and the agents.** An agent made by the CLI is a child of the device's sign-in. It ends when that
  sign-in ends or is replaced.
- **A work session and the permission to work.** An agent's session ends after 24 hours without a request and after 7
  days in any case, and the agent stops with it. Only a registered app's session goes on (ADR-0063). An agent login from
  the web admin may be given for 30 days, but its session ends after 7.
- **Renewing and using.** An access lasts while a token is renewed every 30 days. One that only renews lives for ever.
  One that works every day can still lose the token of an address it forgot to renew. The 30 days are a constant.

Besides, a call, a watch or a stream can outlive the moment in which its rights were read. Some places read the rights
again, others go on with what they stored.

What is wanted: a trusted agent works for months without a person, while its tokens still expire and rotate. Taking its
access away holds everywhere, within a time that kelso can state. A stolen key can be replaced without losing the agent.

## Decision

1. **An access is a root token family.** It is what a person gave: to a device by signing in, to an app by consenting,
   to an agent by authorizing it. Identity, access, credentials and work session are four things with four lives. No new
   table stands for the access.
2. **An agent can have an access of its own.** It takes a person's confirmation, because otherwise a stolen sign-in
   could give itself an access that outlives it. It doesn't end with the person's sign-in, and doesn't wait for a fresh
   one at their sign-in provider. What that provider reports about the person holds for it all the same. Setting up an
   agent offers this first, on the page and in the CLI; lending is chosen on purpose. An agent without an access of its
   own is *lent*: it is a child of somebody else's access, ends with it, and keeps today's limits.
3. **An access ends when it isn't used,** after 30 days by default. A person can lift that for one access. Whoever runs
   kelso can set another default, which never ends an access that its person chose to keep. They and a workspace can set
   a maximum, which may. There is no absolute end by default, and one can be chosen. A renewal is no use.
4. **Each piece of work counts for one access,** the one it was done under. The work of an app's agents counts for the
   app. The work of an agent lent by a person's sign-in **doesn't count** for that sign-in.
5. **The last use is stored with how inexact it is.** One formula gives the end, and one threshold says when a use is
   written. Changing a limit never ends an access that was used within the new limit, and never brings back one that had
   ended. All gateways use the stored limits and the database's clock, and a stricter limit from whoever runs kelso
   waits for a command that shows what it ends.
6. **The refresh token has no end of its own** where the holder couldn't get another one without a person.
7. **An agent's session goes on as an app's does:** with its taint and confidentiality mark. Only a person starts a
   clean one, with a confirmation where the protection against steering is on. An approval survives the change if the
   policy still allows it, and running it starts the next session where a renewal hasn't.
8. **One live check** says what an access may do now. It runs at each request, **before each order that the gateway
   signs for a broker**, and wherever something outlives its request. Each of these places has a stated bound. It
   compares the version of the policy that really decides, owners' entries and the way of confirming included. A call
   whose policy changed is judged once more and stops only if that refuses or asks. It uses the one place that hands out
   signers, and asks there for managed workspaces too.
9. **A person can reset an agent's credentials,** in a later step of its own. The old ones end at the confirmation, not
   when the new ones arrive. Each access has a number that this raises, and what began under an older one is refused.
   Limits, clock and taint stay. An agent can't replace its own key yet.
10. **The update throws nobody out and brings nobody back.** What had ended stays ended, and a stored date keeps the
    idle limit from ending anything in the first 7 days. One exception: an agent login from the web admin whose session had
    run out, but not its chosen end, works again. A person had chosen that end, and removing the agent stops it.

## Consequences

- An agent can run unattended for as long as its person wants. What ends it is the person, an admin, a chosen end, or
  not being used.
- **"In use" doesn't mean that a person is there.** A watch on a timer is use. The end without use tidies up; it is no
  protection against a thief who uses what they stole. Against that stand the key binding, revocation, the reset and an
  absolute end.
- **An unattended agent keeps its taint** for as long as its access lives. With the protection against steering on, it
  asks before outward writes for months. That is what the protection is for. It should read with helpers
  ([23](../design/23-events-and-watches.md#an-app-that-keeps-its-taint)).
- A person who works only through agents is asked to sign in again after 30 days, and after 7 where kelso has no refresh
  token from their sign-in provider, which is so unless `--offline-access` is on. Agents with an access of their own go
  on.
- **Without that token a person removed at the provider isn't noticed any more,** unless it sends events. Today their
  agents and apps stop after 7 days. After this they go on until somebody disables the person in kelso as well. Whoever
  runs kelso can choose the stricter rule for a provider; then all agents and apps of a person stop who hasn't signed in
  for 7 days.
- An app that only renews ends after 30 days. This changes the contract for API clients
  ([13](../design/13-public-api-and-integrations.md#when-an-apps-access-ends)).
- `Client.KeepLogin` of the Go SDK, its note in the token store and `ErrLoginLost` lose their purpose, since use through
  an exchanged token counts for the sign-in. They go with the clock, not before. That breaks the SDK before the first
  release.
- `kelso agent token` no longer lends unless `--lent` is given. Scripts that nobody watches have to say so.
- One more read before each signed order. Its cost is measured when it is built, together with the reads that the check
  of managed workspaces adds there.
- One more write for each access and day at the default of 30 days. A shorter limit costs more: at 1 day, up to 30
  writes a day for an access in constant use.
- The first version is smaller than the design.
  [05](../design/05-identity-and-tokens.md#what-the-first-version-leaves-out) lists what it leaves out.
- Managed workspaces ([37](../design/37-managed-workspaces.md)) have no refresh tokens and no consents, so the clock
  isn't for them. The live check is.

## Alternatives considered

- **Agents keep the person's sign-in alive.** Nobody would be asked to sign in again who lets an agent work. But then an
  agent with few rights keeps alive a sign-in with all of them, and the two still can't end apart.
- **The clock at the consent.** An app may hold several accesses for one person, for example from two servers. An unused
  one would live on by the other's work, and agents and devices have no consent.
- **A longer or endless work session.** Pseudonyms and withheld content would live as long, and they should be
  short-lived.
- **A clean session after some time.** Waiting would wash off taint.
- **Tokens that never expire.** Simple for agents, but a copied one works for ever, and rotation would no longer show a
  copy.
- **An absolute end by default,** after 90 or 180 days. It would stop agents in daily use. Who needs it can set it.
- **Storing the end with each access.** A tightened limit then wouldn't hold for living ones without rewriting them all.
- **The recorded time and the present limit alone.** The first example in
  [05](../design/05-identity-and-tokens.md#the-clock) would end an access two hours after it was used.
- **The weekly sign-in at the provider for agents too.** It would notice a removed person everywhere, but every agent of
  a person on holiday would stop. It stays as a choice.
- **Comparing the hash of the policy document.** It doesn't change when the owner of a personal connection narrows it.
- **One limit instead of default and maximum.** Who sets 90 days to be generous would end what persons wanted to keep.
- **Taking a stricter limit from the environment at the next start.** A slip would end accesses that nothing brings
  back.
- **Refusing an approval because taint has risen since.** The same approval runs today if the session hasn't changed.
- **Checking only at the start of a call.** An operation of many requests would go on after its access was taken away.
- **Letting an agent replace its own key** now. Whoever has stolen the key could do it first. A person's reset is enough
  to begin.
