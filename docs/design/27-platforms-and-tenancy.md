# 27. App grants, broker management and the admin window

Three settings decide how much a person hands over, and for how long:

- which connections an app may use, now and later ([Connection grant rules for apps](#connection-grant-rules-for-apps));
- how much of a broker the gateway may manage ([Broker management modes and locks](#broker-management-modes-and-locks));
- how long one confirmation covers admin changes ([Admin step-up lifetime](#admin-step-up-lifetime)).

They share two principles. The default path asks for no setup a person must understand, and stronger guarantees are
opt-in, in steps that each keep the previous ones: a broker of one's own, then locks and management modes, then a
gateway of one's own ([03](03-deployment-and-topology.md#placements)). And a limit never removes a protection: at a
limit kelso refuses the new thing, and never weakens screening, approvals, audit or broker checks
([15](15-open-vs-cloud.md#the-rule)).

## Connection grant rules for apps

> Built, except what [Later](#grant-rules-later) lists.

A user's consent lists the connections an app may use (`app_consents.connections`). Without more, a connection added
later is invisible to the app until the user consents again ([ADR-0031](../adr/0031-registered-app-clients.md) §3):
a chore at every new account. So the consent may also hold **rules**, and one connection can be added to it with one
short confirmation. The practice followed is that of GitHub App installations ("all repositories" or a selection the
user edits later, on GitHub's own page) and of OAuth incremental authorization (Google's `include_granted_scopes`: a
later grant adds to the earlier one).

### Rules at consent

Under the list of connections, the consent page offers **Connections you add later**: one checkbox per service, none
ticked on a first consent. A rule is a connector id and nothing else:

```yaml
# one consent: user usr_…, app app_…
connections: [con_github_work, con_slack_team]      # what the app may use, now
rules: [github]                                      # new GitHub connections the user adds join connections
```

- **A rule acts once, when the user adds a connection.** Creating or adopting a connection of a ruled connector writes
  it into `connections` in the same transaction. `connections` stays the one list of what the app may use, the same
  list the user reads, policy reads and the audit log records; nothing is evaluated at use time. Connections that
  existed before the rule don't join.
- **Only the consenting user's own additions count.** Not another member's shared connection, not a personal
  connection of someone else, not a connection an app or an agent adds, not a change set the user confirms for an
  agent and not setup mode ([30](30-agent-permissions.md)). A creation whose outcome is unknown joins nothing; the
  user adds the connection from its page.
- **Never more than the consent.** The app gets the scopes it has; approvals, policy and the connection's ceiling
  apply as to any call.
- **A new rule names a connector the gateway knows**; another id is refused, so a typo isn't kept as a rule that never
  matches.
- The new-connection form names the apps a connection will join, and the creation's step-up signs one line for each
  ("App "Board" may use it too, by your rule for github."). A host an owner confirms
  ([26](26-owner-confirmed-connections.md)) has no such lines: the passkey signs the connection statement, which names
  no app, so there only the form tells. To keep one connection from an app, take it off that app
  afterwards, on the connection's page; it has no credential until its account is connected.
- Removing a rule stops later additions. What joined by it stays, as an explicit connection, until it is removed.
- A later consent page starts from the current choice: the connections the app has are ticked, its rules too. The
  decision replaces both; a client that sends no `rules` keeps them.

### Changing a consent

The user changes one connection or one rule at a time, on the Apps page and on a connection's page, without the app
taking part:

| Change | Route | Step-up |
|---|---|---|
| add a connection, add a rule | `PUT /v1/me/apps/{app}/connections/{connection}`, `PUT /v1/me/apps/{app}/rules/{connector}` | yes, bound to the request; the signed lines name the app, the connection or service and the app's scopes |
| remove one | `DELETE` on the same paths | no |

Only the user calls them, through kelso's own clients: never an app or an agent. A change is **in force at once, both
ways**: the app's token families for the user hold exactly the consent's connections, and every call reads them. The
app doesn't refresh or sign in again. A token it exchanged for `/mcp`
([05](05-identity-and-tokens.md)) follows too, unless the app asked for a narrower list of
connections, which it keeps. The agents the app minted keep the connections they were given: a removal reaches
them, an addition doesn't. Removing a connection pauses the app's watches on it for the user, as unticking it at a new
consent does; its other watches go on. An app whose last connection is removed can do nothing until one is added.

Every change is the audit entry `app.consent_changed` (`change`, `connection` or `connector`, and `by`: `user` or
`rule`). For a connection added this way the app gets the event `connection.granted`
([13 Events](13-public-api-and-integrations.md#events)) on its own subscriptions for the user.

### The add-account link

An app sends its user to kelso's new-connection form:

```
https://<gateway>/connections/new?app=<client_id>&connector=github&return_to=<url>
```

1. The form opens with the service filled in and names the app that sent the user, taken from the user's own consents.
   For an app the user never connected it says so, and the rest of the link is ignored.
2. The user creates the connection (its own step-up) and connects its account on the connection's page.
3. That page asks **Let *App* use it**: one step-up, the `PUT` above. A rule that matched makes this step unnecessary.
4. The page offers the way back, only to a `return_to` that `GET /v1/me/apps/{app}/return?to=` accepts: an https URL
   on the origin of a redirect URI registered for the app, as for an approval
   ([13](13-public-api-and-integrations.md#third-party-app-integration)). It appends the outcome, never anything
   secret:

   | `result` | `connection` | When the user goes back |
   |---|---|---|
   | `connected` | yes | the app may use the connection and it has an account |
   | `pending` | yes | the app may use it, but no account is connected yet (state `disconnected`); the page says so before |
   | `cancelled` | no | the app may not use it, or none was created |

   The parameters are a hint: the app reads `GET /v1/connections`.

The link grants nothing by itself: every step is the user's, signed in, on kelso's page. The confirmation is a step of
its own, not a box in the creation form, so it is the same for a host an owner confirms
([26](26-owner-confirmed-connections.md)) and for a connection that existed already. The tab remembers the link
for the connection, so an OAuth sign-in in the same tab keeps it. A user who isn't signed in keeps it through the
sign-in, with a passkey or at an identity provider; only a link whose path and query exceed 512 characters (the limit of
the provider sign-in's `return_to`) ends on the home page there, and the user follows the app's link again.

If no broker offers the service named in `connector`, the form says so and picks no other.

The link works for a plain member. The form reads its services and broker groups from `GET /v1/catalog/connectors`
(`catalog:read`), never from the admin's broker routes, and offers a member only a personal connection, the one kind
they may create ([14](14-team-mode.md#shared-and-personal-connections)).

### Grant rules: later

- **Tags.** Rules that also match a connection tag wait for tags to exist.
- **A prompt for shared connections someone else adds.** Until then a consenting user adds one on the Apps page or on
  the connection's page.

## Broker management modes and locks

> Built as [As first built](#as-first-built) says: modes and locks, without remote widening.

The broker host decides how far the gateway may manage it. That matters most when the gateway and the broker are run
by different people. The host already holds every widening
([06 Who can change it](06-broker-protocol-and-grants.md#who-can-change-it)): the creation cap bounds what the
tunnel creates, ceilings are widened only on the host, configured hosts need the host or an owner confirmation
verified by the broker ([26](26-owner-confirmed-connections.md)), and narrowing always applies. Modes and locks make
that a choice the operator makes once, instead of a fixed rule.

### Modes

Set only on the broker host, broker-wide with a per-connection override
(`kelso-broker manage set <mode> [--connection <id>]`, shown by `kelso-broker manage show` and reported to the
gateway):

| Mode | Over the tunnel, beyond narrowing | Typical use |
|---|---|---|
| `remote` (broker command default) | create connections and **widen ceilings up to the remote cap** without a broker-verified confirmation, except ceilings the host set ([below](#host-set-ceilings-are-locks)); configured hosts as in [26](26-owner-confirmed-connections.md) | an operator who wants everything in the UI |
| `confirmed` (fresh local passkey install) | the same, but **every** widening change (a creation, a ceiling raise, a first credential beyond the cap) needs an owner confirmation the broker verifies against its pinned approvers | an operator who trusts the gateway's UI for convenience but not for authority |
| `local` | nothing: no creation, no widening, no first credential; re-authorising an account already pinned (`put`, `rotate`, `oauth.begin` for the same account) stays allowed | an operator who manages this broker only on its host |

- **In every mode** narrowing, `disable` and grant execution work: a stop button must always reach the broker.
  SOURCE changes and credential `check` work too, under every mode and lock: they change no record and no
  credential, and the ceiling bounds them as before.
- **Remote widening** (planned, [ADR-0043](../adr/0043-remote-widening-up-to-the-cap.md)): in `remote`, the tunnel
  may widen an existing connection's ceiling **up to the remote cap**, and never above a lock or a ceiling set on
  the host, whatever the mode or confirmation; connections that exist at the upgrade are frozen
  ([Wire and compatibility](#wire-and-compatibility)). The cap is already the operator's statement of what the
  gateway may create, so it bounds what the gateway may widen too.
- **The remote cap** is today's `creation_cap` ([06 Object formats](06-broker-protocol-and-grants.md#object-formats))
  with one more use: in `remote` and `confirmed` it also bounds remote widening of existing connections. Its default
  stays read-only, so writes still need the host until the operator raises the cap.
- **`confirmed`** generalises the connection statement of [26](26-owner-confirmed-connections.md) to the change
  statement already sketched for broker-verified approvals: kind, object, `prev` and `new` digests, a nonce and a short
  expiry ([06](06-broker-protocol-and-grants.md#approver-pins-and-remote-changes)), with the approver pins of 26. Its
  limit is 26's: the page that asks for the passkey is gateway-served, so a compromised gateway can show one change and
  get a signature over another while the owner is confirming one. An approver the gateway doesn't serve closes that
  later ([06](06-broker-protocol-and-grants.md#approvers-the-gateway-doesnt-serve)).
- **Approvals** are a separate setting: `require_evidence` decides which calls need broker-verified evidence
  ([06](06-broker-protocol-and-grants.md#the-setting)). The two share the pinned approvers. The installer suggests
  `require_evidence: critical` with `confirmed` once that feature ships.

### Locks

A **lock** is a ceiling-shaped maximum on one connection, set only on the host (`kelso-broker lock set <connection> --access
read [--ops …] [--raw deny] [--mcp deny]`, or `--frozen` for "the current ceiling, exactly"):

- No change from the tunnel can take the ceiling above the lock, in any mode, with or without an owner confirmation.
  A connection pinned read-only at its maximum lock can never be raised from outside.
- Only `kelso-broker lock clear` on the host removes it. The lock is part of the connection record, so its digest is in
  the state report, and the UI shows it on the connection: "Locked on the broker host: read-only. Changing it needs
  `kelso-broker lock clear` on <broker>."
- In a [broker pool](37-managed-workspaces.md#when-an-accounts-lock-ends) a lock also belongs to the account, and outlives
  the connection there.

#### Host-set ceilings are locks

A ceiling the operator sets on the host is a statement about that connection, and remote widening must not undo it.
So `kelso-broker ceiling apply`, `connection add` and every host narrowing also write a lock at the ceiling they set
(`--no-lock` opts out, explicitly). Remote widening therefore reaches only connections whose ceiling only the tunnel
ever set, and only up to the remote cap. A narrowing sent over the tunnel writes no lock, so the gateway may widen
back what it narrowed itself.

This weakens one v1 property, and only in `remote`: a compromised gateway can widen a connection created over the
tunnel, and never set on the host, up to the remote cap, where in v1 it could only create a new connection at the
cap for an account no connection holds. It still can't move an account pin, exceed the cap, or lift a lock.
Operators who want the v1 property choose `confirmed` or `local`, or keep the cap read-only (the broker command's
default). A fresh local passkey installation selects `confirmed` and lets the owner choose access in the first
connection form; interactive or remote installations retain the host's creation-cap choice
([16](16-operations.md)). Existing brokers keep their mode and limits.
[06](06-broker-protocol-and-grants.md#account-pin-and-the-account-index) and
[04](04-threat-model.md#compromised-gateway) carry this caveat.

### Wire and compatibility

- `broker-settings` gains `mode`; `connection-record` gains `? mode` and `? lock: ceiling`. Like `allow_shared_account`,
  both are set only by the local operator: the narrowing check (`pkg/brokerlocal/narrow.go`) treats them as
  immutable, and a tunnel CREATE that carries either is refused (`invalid_object`), so a gateway can't create a
  connection in a looser mode than the broker's. A stricter mode over the tunnel isn't offered either: the stop
  button is narrowing and `disable`, which every mode accepts, and the mode stays the operator's statement.
- Refusals: `mode_local` (the mode forbids the change), `ceiling_locked` (it exceeds a lock),
  `confirmation_required` (`confirmed` mode without a statement); `fence_requires_local` and
  `widening_requires_local` keep their meanings.
- **Upgrading changes nothing that exists.** Remote widening of existing ceilings is new in `remote`. It ships in one
  release together with the frozen locks: that release writes a `--frozen` lock on every connection that exists at
  the upgrade, so those keep exactly today's rule (widened only on the host), and only connections created afterwards
  follow the mode. Earlier releases that already decode `mode` and `lock` keep today's rule whatever the mode says.
  The upgrade note says so and names `kelso-broker lock clear`.
- Where the gateway and the broker have the same operator, modes and locks protect against a compromised gateway
  process, not against that operator.

### As first built

[ADR-0039](../adr/0039-broker-management-modes.md) records the first build. It follows this section's names, codes
and lock shape, and differs as follows:

- **Storage.** Mode and locks are one broker-local `management` object in the store's metadata, not fields of
  `broker-settings` and `connection-record`. No tunnel proposal can carry it, and older gateways, which decode records
  and settings strictly, aren't broken. `StateReport` reports it (`management_mode`, `locks`).
- **Full lock.** `kelso-broker lock set <connection> --full` adds "nothing beyond narrowing and disabling": the
  credential too stays the host's. A sign-in the host began still completes. The per-connection mode override isn't
  built; a full lock covers what it would add.
- **`remote` is today's rule.** The tunnel still can't widen an existing ceiling, so host-set-ceiling locks and the
  upgrade's frozen locks wait for remote widening, and `confirmed` confirms creation only until change statements
  exist.
- **Re-authorising in `local`** covers only slots whose credential is probed against the account pin. The OAuth
  app's slot and a socket-mode stream's own slot name no account, so a local broker keeps them for the host
  (`mode_local`); otherwise a gateway could install its own OAuth app or swap the stream's app.
- **Grant refusals.** A credential grant refused by a mode or a lock answers `local_only`, because grant refusal codes
  are a closed list. Its reason names the rule. Change outcomes use the codes above.
- **Unreadable object.** A management object the broker can't decode makes the tunnel see `local` with every
  connection fully locked, until `kelso-broker manage reset --mode <mode>`.
- **Downgrade.** A broker from before this build ignores the object: modes and locks don't apply while it runs, and
  apply again after an upgrade.

## Admin step-up lifetime

> Planned; not built.

Every widening change needs its own step-up, a fresh confirmation bound to that exact request, valid 120 s
([05](05-identity-and-tokens.md#human-authentication)). That is safe and tiring for an admin who is setting things up.

**An admin window.** A confirmation may open an **admin window** on the web session or on the CLI's admin family,
for a lifetime the person chooses on the confirmation page: **15 minutes** (preselected), **1 hour** or **8 hours**,
never above the workspace's cap `admin.window_max` (**1 hour** by default; an owner may raise it up to 8 hours,
which is a widening and needs a fresh confirmation; lowering it applies at once and shortens open windows). The page
offers only lifetimes within the cap. While it lasts, ordinary widening admin changes proceed without a further touch.

- It is bound to the session or family and its DPoP key, never outlives them, and ends at sign-out, "sign out
  everywhere", "End admin window" (a button in the banner that shows the time left) and any change of the workspace's
  confirmation settings. On the CLI, where the family's DPoP key may be a software file rather than in a keychain or
  TPM, the window is capped at 1 hour whatever the workspace cap.
- **On the CLI with a software-held key** ([30](30-agent-permissions.md#kelso-changes-from-the-cli)):
  an agent on the same machine can run the CLI itself, so the key file protects nothing against it. There, an admin
  window may only be opened by a passkey touch in the browser (the consent page or the browser hand-off of
  [28](28-cli-owner-confirmations.md#5-kelso-changes-from-a-cli-with-a-software-key)), and it covers no change of
  kelso itself: credentials and access, keys, policies and permission settings, new connections, trust changes and
  approvals of other members each need a passkey touch through the hand-off. The residual risk: while the window is
  open, any process of the same OS user, an agent included, can make the admin changes it does cover. The web UI
  shows the open window with **End**, and the CLI says so when it opens one.
- It breaks the old sentence "a stolen session cannot widen" ([05](05-identity-and-tokens.md#human-authentication))
  for its lifetime: a stolen session with an open window can make the changes it covers. That is the accepted trade,
  kept small by the list below; [04](04-threat-model.md) states it.
- Every change made under it is an audit entry that names the window, and the window's entry names the
  confirmation that opened it, so the log still says which touch authorised what.
- **Never covered by an admin window**, always a fresh confirmation bound to the request: approval decisions (each
  is a touch over one request or a group the person saw listed, [30](30-agent-permissions.md#approving-in-bulk), and
  an admin window never stands in for it); owner confirmations that a broker verifies
  ([26](26-owner-confirmed-connections.md)); passkeys, approvers and the confirmation settings; owner transfer and
  the two-person rule; floor relaxations for `top`; policy versions that turn an `ask` into `allow` or remove an
  approver; loosened permission settings, the protection against steering turned off included
  ([30](30-agent-permissions.md#permission-settings)); confirming a change set or opening setup mode
  ([30](30-agent-permissions.md#agent-driven-setup)); widening an app's consent (a grant rule, a tag that matches
  one, "Also let *App* use it"); registering an app. A second admin's approval, where the two-person rule asks for
  one, is still needed.
- **The CLI splits `--admin` and `top`.** Today `kelso login --admin` opens a `top` family
  ([05 Access levels](05-identity-and-tokens.md#access-levels)). With the admin window,
  `kelso login --admin [--for 15m|1h|8h]` gives a `standard` family with `admin:*` scopes whose step-up may open a
  window, and `kelso login --top` gives the `top` family.
- **`top` stays as it is.** The CLI's `top` level, which may call relaxed floor ops directly, keeps its lifetime: 15
  minutes by default, longer only as chosen on the consent page
  ([05 Access levels](05-identity-and-tokens.md#access-levels)). An admin family opened for an hour is at `standard`
  with `admin:*` scopes, and `--admin` no longer implies `top`: an hour of admin work shouldn't carry the
  floor-relaxing level. `kelso login --top` is the only way to `top`, and it opens no admin window.

## The managed user

An admin can add a member who has no account (`POST /v1/admin/users`, step-up): a membership
([29](29-workspaces-and-teams.md#membership)) with a display name and roles, never `owner`. It has no passkeys, no
upstream link and no web session, so nobody can sign in as it. People join through
[invitations](29-workspaces-and-teams.md#invitations) instead.

## Security analysis

| Attacker | Can | Can't |
|---|---|---|
| A compromised gateway, broker in `remote` | create, and (once remote widening is built) widen up to the remote cap connections whose ceiling the host never set | exceed the cap; lift a lock or a host-set ceiling; move an account pin ([06](06-broker-protocol-and-grants.md#account-pin-and-the-account-index)) |
| A compromised gateway, broker in `confirmed` | the same only with an owner's touch it obtains by deception while the owner is confirming something | anything without that touch |
| A compromised gateway, broker in `local` | narrow, disable, run grants within the ceiling ([04](04-threat-model.md#compromised-gateway)) | create or widen anything |
| A stolen web session with an open admin window | ordinary widening admin changes until the window ends | the changes listed as never covered; anything after sign-out everywhere |

A registered app holds only what the consent lists. A rule adds a connection only when the consenting user adds one,
and the add-account link grants nothing by itself.
