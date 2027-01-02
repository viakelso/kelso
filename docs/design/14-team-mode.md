# 14. Team mode

A workspace can have several members, with roles, shared and personal connections, approvals by role and
member-scoped audit views. All of it is open ([15](15-open-vs-cloud.md)). Accounts, memberships, invitations and sign-in
are described in [29](29-workspaces-and-teams.md).

## Members and connections

### Roles

Built-in roles with fixed permissions. Policy may refer to roles, but roles don't replace policy:

| Role | Can |
|---|---|
| `owner` | everything; there is at least one; transfer needs step-up by both |
| `admin` | manage connections, policies, brokers, apps, members (except owners); widening needs step-up |
| `approver` | decide approvals where rules name `approver` |
| `member` | create personal connections, mint agent tokens for themselves, use shared connections as membership allows |
| `auditor` | read the full audit log and proofs; no changes |

A member's sessions hold `admin:personal_connections`, not `admin:connections`
([05](05-identity-and-tokens.md#scopes)): the gateway lets a member create, adopt and change (rename, narrow, disable,
remove, set a credential, sign in) only their own personal connections. Creating or adopting a shared connection, or
changing one, is an admin's or owner's (`level_required` otherwise); members see and use shared connections as policy
and membership allow.

There are no custom roles. Finer distinctions are expressed in policy rules
(`principal.roles`) and connection membership.

### Shared and personal connections

| | Shared connection | Personal connection |
|---|---|---|
| Owned by | the workspace | one user |
| Credential | a team account, bot or app installation | the user's own account (their mail, their GitHub) |
| Who can use it | principals listed in `connection_members` (users, roles), and agents those principals mint; an [agent of the workspace](05-identity-and-tokens.md#agents-of-the-workspace) that was given it and, where members are listed, is one of them; under policy | **only act chains rooted at the owner** |
| Who can manage it | admins | the owner. Admins can disable or delete it (e.g. when someone leaves) but **cannot use it, see its content or change its policy to admit others** |
| Broker group | any group the admin chooses | any group the owner may use; policy may require a group labelled `owner=<user>` (their laptop broker) |
| Audit visibility | admins, auditors, and members for their own calls | the owner; admins and auditors see metadata entries (op, time, outcome) but not summaries, statements or evidence, in the list and in an approval's evidence (`GET /v1/audit/approvals/{approval}`) |

**A member list** names people and agents of the workspace (`users`, `agents`). Naming one more is a widening and takes a
confirmation. A person's agent can't be named: it goes by its person. A change that leaves `agents` out keeps those that are
listed, so the last person can go while an agent stays; a list with nobody left is refused. The page says which agents were
given the connection and aren't on its list. Ending an agent, like a member's leaving, never turns a list into none.

<a id="default-scope"></a>**Which one a new connection is.** Whoever creates it says so. A create that names no scope
gets a personal connection while its creator is the workspace's only active member, and a shared one otherwise. Alone,
the two differ only later: a shared connection would open to whoever joins, without anybody having decided it. The page,
the CLI and the API have the same default; the connector list names it (`default_scope`), and the page and the CLI send
the one they showed. A request that names none is made with the scope its passkey, its owner confirmation, its change
set or the setup mode's log showed, never with the default worked out again, so somebody joining before the create
changes nothing. The adopt form starts at the same default unless the broker's record is personal; when the page can't
learn the default it chooses nothing and asks. In a workspace of one
the page doesn't ask: it says that the connection stays the person's, and offers to share it instead. When a second
person joins, the connections made before stay as they are; a shared one is then a new connection, and the invite page
says how many are personal. The newcomer can't use them. A member doesn't see them either; an owner or
admin sees that they exist and who they belong to, marked as personal.

<a id="who-sees"></a>**Who sees that it exists.** Only somebody who can use a connection finds it: in the lists of the
page, the CLI and the API (`GET /v1/connections`, its health, the events about it) and by its id or name. To anybody else,
and to their agents and apps, it answers like one that isn't there: they learn no name and try nothing that can't work.
An owner or admin sees all of them, since they manage them, and an auditor every shared one, whose log entries they read
and compare with the brokers' receipts ([12](12-audit-log.md)). One they can't use themselves is marked (`no_access`) and
isn't offered for their agents and apps. An approval names its connection to whoever may decide it.

The wider view is the person's, in the web admin and with their own CLI, and goes to an agent only with `admin:propose`, whose
proposals are about these connections. Every other agent and app of an owner, admin or auditor finds what its person may use,
within the limits of its own token.

<a id="person-token-shared"></a>**A person's token on a shared connection.** A chat account whose probe says it is a
person (a Slack or Mattermost user token: `account.kind`, [06](06-broker-protocol-and-grants.md#identity-probe))
reads that person's direct messages and posts as them; shared, it would let everyone it is shared with act as them.
The workspace setting `shared_person_accounts` (off by default; `GET`/`POST /v1/admin/workspace-settings`,
`kelso workspace set`, the admin's connections page; changing it takes an admin or owner and a passkey, and is
audited) decides it. While it is off, the gateway refuses a shared connection whose account is a person's
(`person_token_shared`, 403): its calls and its watches' events (the catalog's resolution, which both go through),
its adoption as shared, and the connection's view, health report and admin card say so. A probe that finds a person
behind a shared connection is audited (`connection.person_token_shared`). The ways out are a personal connection of
the person, a bot's token, or the setting, for a team account that happens to be a user. It fails closed: on a
connector with `account.kind`, an account of unknown kind (a broker too old to report it, an account whose kind
hasn't arrived) counts as a person until a check finds a bot; a connection with no account yet holds no token and
isn't refused; a connector without `account.kind` has only a stored person refused.

<a id="personal-connections"></a>The personal binding is enforced in three places:

1. **Policy engine, as a hard invariant** ([07](07-policy-model.md#outcomes-and-evaluation)): a chain rooted
   elsewhere gets `deny`, whatever the rules say.
2. **Grant:** `chain.root` is signed into every grant.
3. **Broker ceiling:** `root_principals: [usr_owner]` is set when the connection is created, by the admin or with
   `kelso-broker connection add --scope personal --owner usr_…` ([06](06-broker-protocol-and-grants.md#ceiling)). The
   broker also derives the binding from the record's `scope` and `owner`, so a personal record runs only chains rooted
   at its owner whatever its ceiling lists. The one exception is the `oauth.complete` of an OAuth flow its local
   operator began (`kelso-broker oauth start`): the broker admits it because the state is one it holds as begun
   locally, not because of anything in the grant, so a gateway can't claim it by signing another chain root.

How far each place protects:

- **An admin who uses the API and the UI** can't use another member's personal connection. The invariant is in
  code, and the API has no path around it.
- **Whoever controls the gateway** (a compromised gateway, or on a self-hosted install an admin with access to the
  gateway host) signs `chain.root` themselves. The broker can only check that the root is the one in its ceiling. So
  that person can make reads on the connection, and can read its content in transit. That person can also make
  writes, within the ceiling.
- **What limits it.** A narrow ceiling on the personal connection, set by the owner's broker. Keeping the connection
  on the owner's own broker (a group labelled `owner=<user>`) keeps the credential on hardware the owner controls,
  and only that broker's local operator can widen the ceiling.
- **Binding writes to the owner** comes with the later broker-verified approvals: on personal connections, the broker
  then needs evidence from the owner, signed in an approver the gateway doesn't serve
  ([06](06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement)).

Members should know this before connecting personal accounts to a team install. The UI says it when a personal
connection is created.

### Membership and policy

```yaml
connection: github-org            # shared
members:
  - { role: member, access: read }
  - { user: usr_lead, access: read_write }
policy:                           # this connection's entry in the workspace policy document (07-policy-model.md#rules)
  shortcut: approve-writes        # permission settings, 30-agent-permissions.md#policy-shape
  rules:
    - { id: members-read, match: { op: { kind: read } }, outcome: allow }
    - { id: lead-writes-ask-reviewer, match: { op: { kind: write }, principal: { roles: [admin] } },
        outcome: ask, approvers: { roles: [approver], reviewers: true } }
```

Membership decides who can *see* the connection. Policy decides what they may *do*. Both apply to the whole act
chain: an agent of a member sees what the member sees, narrowed by its own constraints.

<a id="personal-connection-privacy"></a>**A personal connection stays its owner's** on every path, not only for use:

- its approvals and content releases go to the owner only, whatever the approver spec says; a spec the owner alone
  can't meet ends as a deny (`no_eligible_approver`); previews, statements and withheld originals are shown to the
  owner only, also in the evidence of a decision made earlier (`GET /v1/audit/approvals/{approval}`,
  `kelso audit verify-approval`), which anyone else gets as metadata. An auditor who has to verify such a decision uses
  an [export](12-audit-log.md#export), which the gateway operator writes on the host;
- its `connection_members` holds only the owner, and its `scope` can't change after creation;
- its policy entry is the owner's (`PUT /v1/connections/{id}/policy`, step-up when it widens). The workspace-wide policy
  narrows it for everybody (deny, ask, masking rules, locks, disable) and widens it only with its owner's own touch.

<a id="kept-settings"></a>**When the workspace is loosened**, by a policy version or the permission settings:

- **By the owner.** One touch of theirs counts for their own personal connections, whichever way they made the change:
  over that request, over a [change set](30-agent-permissions.md), by opening the setup mode the change is made in, by
  undoing a set, or by asking for an activation that the two-person rule then holds. The set, or the mode's log, lists each personal
  connection that loosens and why. One that it didn't list keeps its settings. An agent alone never does this: without
  its owner's touch over the set or the mode nothing counts. The activation's audit entry names the connections
  (`owner_widened`).
- **By somebody else.** A personal connection **keeps** its permission settings (the categories, "Send as you", who
  confirms, single actions, requests kelso doesn't recognise, marked actions, tool definitions, the protection against
  steering) and the rules that name
  an exact action, which protects its owner from another person's loosening, and only the owner can give them up; what
  the workspace set for everybody besides **loosens for it too** (other rules, content rules, files, the mode, one touch
  for several risky actions), because that protection is the workspace's to give and take back, and the owner can set
  rules of their own. **Refused**, with the connections named, is what would let a stranger's text steer the owner's agent
  or change what a request counts as (more trusted authors, reads that no longer taint, request patterns, pinned tools):
  that protects the owner's data, and only the owner can make the change for their connection.

How it works:

- **Kept settings are rules.** In the transaction of the activation, each former value that would loosen becomes a rule
  that asks or refuses in the owner's entry, its id beginning with `kept-` and its reason saying since when. The strictest
  rule wins, so it holds through later versions, and **every tightening holds** as before. A rule that the owner changes is
  theirs and loses the mark. The database lets anyone but the owner only add such rules: nothing removed, nothing changed,
  and an entry stays with its connection. A kept ask leaves what `top_direct` let a top token call directly as it was,
  and nothing that the loosening itself put on that list. A list too long to name in the rule's condition (4096 bytes,
  about a hundred ops) is left out, and those calls ask until the owner follows the workspace again.
- **An exception for unknown requests waits for the owner.** Where [unknown writes
  ask](31-rules-and-reach.md#unknown-requests) because an action is stricter, a workspace rule that somebody else adds to allow
  them doesn't count for the connection. An edit of one that holds there keeps nothing where the new one is no wider for
  this connection: it has the same condition or one more, and the same matchers, shorter lists of them or more of them. A
  wider one waits as a whole, so what the old one let run asks as well, also after the edit is taken back, until the owner
  follows the workspace again. A second rule beside the old one leaves the old one alone. The kept rule names the
  exception and matches no call itself, so which calls ask is still decided at each call.
- **Through what an op covers.** When somebody else sets an op by name, a category of what it
  [covers](07-policy-model.md#covered-ops) no longer counts. For a personal connection that category's former value is
  kept on the op itself, and where only [some calls](07-policy-model.md#covered-ops) reach the covered op, only for
  those: after an update of an issue is allowed by name, one that closes it still asks, and one that changes the title
  doesn't. A raw request counts as reaching it, as there. A kept category is a rule, so it holds for every op that
  covers one of the category, also one whose own setting had set the category aside: such an op can ask where it didn't
  before, until the owner follows the workspace again.
- **One moment.** A decision uses the version and the entries that were in force together. An older version beside a newer
  entry could let through what neither moment did.
- **Trust for the shared connections only.** `trust.connectors.<service>.shared` names authors who are trusted on the
  service's shared connections, those made later too, and on no personal one
  ([10](10-content-pipeline.md#source-trust)). An admin whose version is refused for trusting a whole service takes that
  form in one step on the page or with `kelso policy apply --trust-shared`.
- **Who is told.** The step-up, the page, the CLI and the answer (`keeps_settings`) name the connections that keep their
  settings; the audit log has an entry on each (`connection.settings_kept`). The owner sees a notice on the connection with
  what it keeps and what loosened for it too, and one button, *Follow the workspace again*
  (`POST /v1/connections/{id}/policy/follow`, `kelso connections policy follow`): it removes the marked rules and the
  notice, with the owner's step-up when that loosens something. Nobody else can do it, whatever their role, and nothing
  does it by itself.
- A version without an entry for the connection stops it, as it stops a shared one. Writing an empty entry back later
  gives it what it had and no more.

### Approvals in a team

- Approver specs by role, user list or `connection_owner` ([08](08-approvals.md#who-may-decide)).
- Quorum: 1 by default (first valid decision wins). A rule can require N distinct approvers. With the later
  broker-verified approvals, brokers enforce the same number for evidence. Any deny ends the approval.
- No self-approval by default. A member's agents' requests on a shared connection go to approvers, not the member.
  A member's agents' requests on their personal connection go to the member, since they are the owner.
- **Two-person rule for policy changes** (setting `team.two_person`, off until somebody turns it on): while it is
  on and the workspace has two owners or admins, a widening policy version needs a second admin's approval, in the workspace's confirmation method, before
  it becomes active. Turning the rule off is itself a widening, and so is raising an approval limit
  (`pending_approvals_per_principal`, `joiners_per_approval`, [08](08-approvals.md#state-machine) rule 4) and lifting
  or lengthening the workspace's [limits on accesses](05-identity-and-tokens.md#a-workspaces-own-limits). A sole
  admin isn't blocked. Once a second owner or admin joins, the Team page asks whether the rule should hold; until
  somebody answers, each of them can widen alone, with their own confirmation and an audit entry. The rule doesn't
  start by itself, or changes the first admin makes alone would be held from the day a second one joins.
- **It covers members too.** While it holds, these wait for a second owner or admin (`kelso.team.member@1`):
  - giving any role but `member`, to anybody, and any role to oneself;
  - re-enabling somebody who has more than `member`;
  - taking `owner` or `admin` from another member, disabling or removing them.

  So nobody alone becomes the one who decides approvals or reads the audit log, or gives that to a second account of
  their own. A new user joins as `member` only and is given more afterwards; an older invite with more is refused when it
  is used, and stays open. Taking other roles away, and giving up one's own, goes ahead at once.

### Members leaving

`DELETE /v1/admin/users/{id}` (step-up), or the member's own `POST /v1/me/memberships/{workspace}/leave`; either
ends that one membership, and the account's other workspaces are untouched
([29](29-workspaces-and-teams.md#leaving-removal-and-the-last-owner-rule)):

1. Revoke all their token families, those of their agents too, sessions, PATs and device enrolments (immediate).
2. Disable their personal connections. The drafts kelso keeps at a service with them are deleted there first, while the
   broker still has the credential, or they would post by themselves
   ([09](09-connectors.md#items-kelso-keeps-alive)); the answer names what is left, and the owners and admins are told.
   At the broker, disabling is a narrowing change, which it applies at once; one that is away is told until it has. Destroying the credentials is
   `credential.delete`, which the broker's local operator runs: on request of the user, or after a grace period
   (default 30 days). With broker-verified approvals, a change statement from the broker's `configure` approvers can
   do it remotely ([06](06-broker-protocol-and-grants.md#who-can-change-it)). kelso lists the services where the
   credential should also be revoked.
3. Cancel the requests of theirs, their agents and their apps that wait for a decision
   ([08](08-approvals.md#state-machine)), and reassign their approver slots in the others. Decided approvals stay in the log.
4. Remove them from connection memberships (and, once broker-verified approvals exist, as pinned approvers at
   brokers). Brokers get a narrowing ceiling proposal, which applies at once.

**What it does to others is shown before.** `GET /v1/admin/users/{user}/leaving`, the page's dialogs for disabling and
removing, and `kelso team leaving` name:

- the shared connections that may use the member's account at the service, each with its reason: it is the account of one of
  their personal connections, or they last signed it in or pasted its credential. The second says who signed in and not whose
  account it is, so a team's or bot's account can stay. Shared connections aren't switched off, because
  colleagues work with them: kelso goes on using the account until somebody disables the connection or the service ends the
  access. A connection keeps its account ([06](06-broker-protocol-and-grants.md#account-pin-and-the-account-index)), so
  another account is connected as a new connection;
- apart from those, the shared connections of which kelso knows neither whose account it is nor who signed it in. A bot's
  account is in neither list where the connector tells a bot, nor is one that somebody else signed in;
- what ends: their agents with their last use, the apps they let in, their personal connections, and how many watches, drafts,
  waiting requests and open invites. An agent that its person offers to the workspace is marked (`offered`).

**Their agents end with them,** whatever colleagues rely on. Only the member can [hand one
over](05-identity-and-tokens.md#handing-an-agent-over) before; the page and the CLI say so with the agents' names. Nobody does it in their
place, and a removal doesn't wait for it: an open offer ends with the membership, so an owner or admin accepts it first if the agent is to
go on. An agent of the workspace that names the member as [the person to ask](05-identity-and-tokens.md#whom-to-ask) goes on. It is named
before the change too (`asked_about`), so that an owner or admin can name somebody else.

While a member is disabled, their agents, apps and personal connections rest, and go on when they are enabled. Their watches
are paused until somebody resumes them. Their requests wait on, but one that is approved meanwhile ends without running. Their
open invites are revoked for good, and so are their offers of an agent to the workspace.

The gateway records the person with the credential of a connection's default slot (`connection_activity.credential_set_by`).
A renewal by the broker and a check change nothing there. A sign-in begun on the broker's host names nobody. A credential
typed in on that host isn't reported, so whoever was recorded before stays, unless the host reports another account. It is information: nothing is refused because
of it, and no confirmation is added.

## Later: provisioning from the identity provider

R2 adds people by invite only. A later phase adopts the usual practice for external identity providers, on the
generic OIDC relying party of [ADR-0026](../adr/0026-one-generic-upstream-oidc.md). Design note, to be settled in an
ADR when it is scheduled:

- **Just-in-time accounts.** On a first upstream sign-in with no link, the gateway creates the user when a
  provisioning rule matches, and links them by `(iss, sub)` as always:
  - by **verified domain**: a claim the provider asserts about the account's domain (configured by claim name), or
    `email` with `email_verified: true` only when the admin states that this provider is authoritative for the
    domain. Never e-mail text alone;
  - by **group claims**: a configured claim (for example `groups`) contains a configured group.
  A rule grants `member` by default; `approver`, `auditor` or `admin` only through an explicit group mapping; never
  `owner`. Rules are workspace settings, and adding or widening one is a widening (confirmation and a second person).
  Each creation is an audit entry (`user.provisioned`).
- **Keeping roles in step.** Group-mapped roles are re-read at each upstream sign-in and at the hourly recheck of 05.
  Leaving a mapped group removes the role at once; leaving every provisioning rule disables the user and starts the
  leave procedure after a grace period the admin sets.
- **SCIM 2.0 deprovisioning.** A `/scim/v2` endpoint (Users, Groups) for the provider's push, authenticated as a
  `service` principal with `private_key_jwt` ([05](05-identity-and-tokens.md#principals)). `active: false` or a
  delete runs the [leave procedure](#members-leaving); creates and updates follow the same rules as just-in-time
  accounts. SCIM is not in the open build today, which [15](15-open-vs-cloud.md#promises) names as the one
  exception.
- **Session end from the provider:** OpenID back-channel logout ends the user's web sessions; it doesn't revoke token
  families, which the leave procedure does.
- **Risks to address in the ADR:** trusting the provider's domain and group claims (a provider admin can mint members),
  large group claims (size caps), and the delay between a change at the provider and its effect in kelso.

## Not built

Groups, custom roles, approval routing beyond roles and quorum, and policy review workflows are not built. Where
someone adds them, they use the open interfaces of [15](15-open-vs-cloud.md#the-open-interfaces) and **never weaken**
the guarantees above: a router can't add deciders who don't meet the rule's spec, and a policy from anywhere goes
through versioning, widening detection and step-up.

## Scaling notes

Design limits for the open build: 1 000 users per workspace, 500 connections, 50 broker groups, 10 000 rules.
