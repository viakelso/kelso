# 29. Workspaces and teams

One model for every install: **one person can belong to many workspaces, and one workspace has many people**, with
sign-in that never lets one workspace's identity provider reach another workspace
([ADR-0041](../adr/0041-workspaces-and-global-accounts.md)).

> **State:** accounts, memberships, invitations, leaving, passkey provenance and one identity provider per workspace
> are built. A gateway serves one workspace. Several workspaces on one gateway, several providers per workspace,
> "require SSO", login discovery and verified domains are planned. [What is built](#what-is-built) has the list, and
> the sections below say "planned" where it matters.

## Words

| Term | Meaning |
|---|---|
| **Workspace** | The unit of isolation: everything a team shares lives in one workspace. Ids are `wsp_…`. Some older ADRs call it a **tenant** ([The name "workspace"](#the-name-workspace-everywhere)). |
| **Account** | One person on one kelso instance (`acc_…`): their passkeys, verified e-mail addresses, web sessions and the list of their memberships. Global to the instance, not to a workspace. |
| **Membership** | An account's presence in one workspace: a `users` row (`usr_…`), with roles, status and personal connections. The `usr_…` id stays the principal id inside the workspace: chain roots, connection owners, approvers and audit entries keep naming it. |
| **Instance** | One gateway deployment: one origin, one database. |
| **Workspace identity provider (IdP)** | An upstream OpenID provider that one workspace trusts for sign-in ([ADR-0026](../adr/0026-one-generic-upstream-oidc.md)), configured in that workspace. |
| **Instance default IdP** | Planned. A provider configured once for the instance that each workspace can choose to trust. Trust is still per workspace. |

## Goals and non-goals

Goals:

1. One person, many workspaces; one workspace, many people; one model wherever kelso runs.
2. A workspace's administrators, policies and identity providers can affect **only that workspace**.
3. Passkeys stay the default way in, belong to the person, and work in every workspace that accepts them.
4. Generic OIDC per workspace, more than one provider per workspace, "require SSO", step-up by fresh upstream
   sign-in ([ADR-0027](../adr/0027-confirmations-without-passkeys.md)).
5. A solo install stays simple: one workspace, no switcher, no extra step.

Non-goals: a level above workspaces in the data plane (the workspace is the only isolation boundary); sharing a
connection, policy or broker between workspaces; SAML ([ADR-0026](../adr/0026-one-generic-upstream-oidc.md)); custom
roles ([14](14-team-mode.md#roles)).

## Model

```mermaid
erDiagram
  ACCOUNT ||--o{ ACCOUNT_PASSKEY : has
  ACCOUNT ||--o{ ACCOUNT_EMAIL : has
  ACCOUNT ||--o{ ACCOUNT_SESSION : "signs in with"
  ACCOUNT ||--o{ MEMBERSHIP : "is member through"
  WORKSPACE ||--o{ MEMBERSHIP : has
  WORKSPACE ||--o{ IDP : trusts
  MEMBERSHIP ||--o{ OIDC_LINK : "linked by (iss, sub)"
  IDP ||--o{ OIDC_LINK : asserts
  MEMBERSHIP ||--o{ ROLE_BINDING : holds
  MEMBERSHIP ||--o{ PERSONAL_CONNECTION : owns
  WORKSPACE ||--o{ SHARED_CONNECTION : owns
```

### Workspace

A workspace is a `workspaces` row with a **slug** (lowercase, unique per instance, changeable with a redirect kept
for 90 days) and a display name. Everything in [11 Tables](11-data-model-and-keys.md#tables) that carries
`workspace_id` is workspace-scoped, under row-level security. A workspace has its own keys, audit log, policy,
brokers, settings, identity providers and confirmation method.

`kelso-gateway init` creates the instance, its **default workspace** (slug `default`) and the owner's account. Planned:
more workspaces, by the host command `kelso-gateway workspace create`, and by signed-in accounts only when an instance
setting allows it. The creator becomes the first owner (a [managed workspace](37-managed-workspaces.md),
proposed, has none). The switcher stays hidden while an account has one workspace, and URLs need no slug, so a solo
install never sees the word "workspace".

Deleting a workspace (planned) is an owner action with a fresh confirmation and a typed phrase, runs the leave
procedure for every member, and crypto-shreds the workspace
([11](11-data-model-and-keys.md#deletion-and-crypto-shredding)) after a grace period (default 7 days, during which
an owner can undo it and gets the connections back as they were). Accounts survive; their other memberships are untouched. One
that nobody can reach afterwards goes [after a time](#accounts-nobody-can-reach).

### Account

An account is the person, once per instance:

- **passkeys** (credential ids unique per instance, so one credential belongs to exactly one account);
- **e-mail addresses**, each `unverified` or `verified` with how (`code` sent by the instance's mailer, or
  `idp:<workspace>/<idp>` for an address a workspace's provider asserted for a domain that workspace verified,
  [Account linking](#account-linking-by-verified-e-mail));
- **web sessions** ([Sessions](#web-sessions-and-the-switcher));
- an index of its **memberships**, for the switcher and sign-in.

An account holds no workspace data: no roles, no connections, no policy, no audit content. An account can exist with
no membership (after leaving its last workspace, or between signup and the first workspace) and (planned) can be
deleted by its holder when it is not the last owner of any workspace
([last-owner rule](#leaving-removal-and-the-last-owner-rule)). Deleting an account runs the
[leave procedure](#leaving-removal-and-the-last-owner-rule) in each of its workspaces first. Disabling an account at
instance level (planned) sets each of its memberships to `disabled` in that workspace's own transaction and ends its
sessions: token verification reads only the workspace side, so an account status alone would leave the account's
token families, PATs and agents working.

A [managed user](27-platforms-and-tenancy.md#the-managed-user) is a membership without an account.

#### Accounts nobody can reach

An account is removed, with everything kept of it on the identity side, when for 30 days without a break

- it has belonged to no workspace (a disabled member still belongs), **and**
- there has been no way to sign in to it: no passkey that wasn't removed, no web session that hasn't ended, no passkey just being
  registered.

Whoever can still sign in keeps their account, in a workspace or not. A disabled account stays too, since it can be enabled again.

- **A provider that is down, or was taken out of the configuration, never leads to this.** A workspace's provider signs in only
  its members, and a member's account isn't removed. So a provider that answers with errors or not at all starts no time, and an
  operator who removes one by mistake loses no account.
- **The time starts again** when something that keeps the account comes back, also if it has ended again before kelso looked.
- **Only time in which a gateway ran counts,** by the database's clock, and none of it twice: a gap of more than an hour between two
  looks adds nothing, and neither do two gateways that look at once or a clock that is set back.
- **Before a removal every workspace is asked on its own side,** which decides who is a member, when the last membership of this
  account there ended. The index of memberships can lack one, and then the time began although the person was a member. If a
  membership ended after the beginning, the time starts at its end; if it lasts, or nobody knows when it ended, it starts
  from zero; and if a workspace can't be asked, nothing is removed. A workspace that is being deleted settles this right after
  its seal, while its members are still known.
- **The transaction that removes the account** locks its row and checks once more what the identity side has: the index of
  memberships, passkeys, sessions, registrations and the time. It can't ask the workspaces, since no transaction spans both sides.
  Somebody would have to join a workspace between that question and the removal, a moment later. A new account that joins has an
  id of its own, and an existing one joins only by a confirmation with one of its passkeys, which has to be there still when it is
  checked. An account with a passkey isn't waiting, so that confirmation would have to be 30 days old. Even then the member
  would keep their membership: writing its index row makes the account again if it is missing, and an enrol code gives a way in.
- **An account that can't be removed doesn't hold up the others.** Its next try is put off before each one, by 5 minutes and then for
  longer each time, up to an hour. Until it is gone, the log names its id and since when it is due.
- **The operator sees it before it happens:** `kelso-gateway admin unreachable-accounts` lists how many accounts may be removed,
  which, and the earliest time for each. They are candidates by the identity side's index; the workspaces are asked only before a
  removal. The gateway also logs a warning when it finds new ones.

The home workspace's audit log gets `account.removed_unreachable` with the account's id, and no name or address. What the workspaces keep of a former
member (their `users` row and the entries of their logs) isn't touched.

### Membership

A membership is a `users` row with an `account_id`. It keeps its `usr_…` id, `handle`, `display_name` (copied from
the account at join, editable per workspace), `status` (`active`, `disabled`, `left`) and role bindings. One account
has at most one active membership per workspace (a partial unique index on `(workspace_id, account_id)` where the
status is `active`).
The first owner has no display name until they type one with their enrol code. A later code changes none.

The `usr_…` id is the principal inside the workspace: act chains are rooted at a membership,
personal connections are owned by a membership, approver specs name memberships, and the audit log never names an
account. A workspace's admins see the membership's handle, display name and the e-mail the member chose to show
there; **they never learn which other workspaces the account belongs to.**

### Roles

The five built-in roles of [14](14-team-mode.md#roles) are held per membership, with their fixed permissions
(`store.BuiltinRoles`): `owner`, `admin`, `approver`, `member`, `auditor`. Roles are additive.

There is no `agent-manager` role. What it would cover already has a home: each member mints, lists and revokes
agents and child profiles rooted at themselves (`tokens.mint_own`), and admins revoke anyone's token families as
part of `members.manage`. Registered apps are `apps.manage`. A role that manages other members' agents without
being an admin would be a custom role, which kelso doesn't have.

### Invitations

An invite is a token (`kelso_inv_<id>_<secret>`): a hash at rest, single-use, valid for 7 days by default, for one
role. It travels in a body field and in the page's URL fragment, and kelso sends no mail.

1. Opening an invite shows the workspace, its sign-in requirements and the role.
2. **With an account already signed in** (passkey), accepting is a confirmation in that account's passkey; the
   membership is created for that account. With "require SSO" on in the workspace, the person also signs in at one
   of the workspace's providers during the accept, which creates the link. An account whose only ways in are
   another workspace's providers (and passkeys registered through them) can't accept into a second workspace that
   way: see [passkey provenance](#passkey-provenance).
3. **Without an account**, accepting creates one: a passkey registration, or, where the workspace allows it, a sign-in
   at one of its providers (the link is created and the account may register a passkey later, which then admits to
   that workspace only, [passkey provenance](#passkey-provenance); or never, if the workspace's confirmation method
   is `upstream`).
4. Planned: an invite may be **bound to an e-mail address**. A bound invite is accepted only by an account with that
   address verified by code, or, for an invite into the workspace that verified the domain, through one of that
   workspace's providers asserting it (a provider-verified address counts only in its workspace). An unbound invite
   is a bearer link, and the admin page says so.
5. An invite grants at most `admin`. `owner` is granted after joining, with step-up by the granter and a confirmation
   by the grantee ([14](14-team-mode.md#roles)).
6. Accepting never merges accounts. A person who accepts into a fresh account and later wants it on their existing
   account uses [account linking](#account-linking-by-verified-e-mail).

### Leaving, removal and the last-owner rule

- **Leaving:** a member leaves with `POST /v1/me/memberships/{workspace}/leave` (fresh confirmation). It runs the
  [leave procedure](14-team-mode.md#members-leaving) for that membership only: token families, sessions' grant for
  that workspace, PATs and device enrolments in that workspace end; personal connections there are disabled;
  pending approvals are reassigned. Other memberships of the account are untouched.
- **Removal:** an admin's `DELETE /v1/admin/users/{user}` (step-up) runs the same procedure. Admins can't remove
  owners; an owner can remove another owner with step-up.
- **The membership row stays** with status `left`, so the audit log keeps resolving `usr_…`. Rejoining creates a new
  membership with a new `usr_…`; old personal connections stay disabled and never come back to life.
- **Last-owner rule:** a workspace always has at least one active owner. The last active owner can't leave, be
  removed, be demoted, be disabled, or delete their account (`last_owner`, 409). They transfer ownership first, or
  delete the workspace. The rule doesn't apply to a [managed workspace](37-managed-workspaces.md#who-may-do-what)
  (proposed), which has no owner. An account disabled at instance level doesn't count as an active owner; the
  workspace's page shows "no active owner" and recovery goes through the instance's recovery path
  ([Recovery](#recovery)).
- **The check is made under a lock.** Every change that can end an active owner (leave, removal, demotion,
  disabling, account deletion, a membership ended by an instance-level disable) locks the workspace's owner bindings
  (`SELECT … FOR UPDATE`) in the workspace transaction that makes the change, so two owners leaving at once can't both
  pass the count. Account deletion checks each workspace in that workspace's transaction before any membership ends.

## What is workspace-scoped and what is per person

| Thing | Scope | Notes |
|---|---|---|
| Connections, shared and personal | workspace | a connection never spans workspaces; the same service account in two workspaces is two connections |
| Credential slots, OAuth apps (BYO) | workspace, at the workspace's brokers | as [06](06-broker-protocol-and-grants.md) |
| Brokers, broker groups, join tokens, the broker CA | workspace | a broker serves one workspace |
| Policy document, versions, data rules, presets | workspace | the two-person rule counts the workspace's admins |
| Approvals, decisions, withheld items, releases | workspace | [routing below](#approval-routing-among-several-people) |
| Audit log, checkpoints, witnesses | workspace | account-level events are copied in as metadata (below) |
| Watches, sources, subscriptions, event queues | workspace | as [23](23-events-and-watches.md) |
| Registered apps, consents | workspace | an app registered in one workspace doesn't exist in another |
| Agents, devices, token families, PATs, work sessions | workspace | every family is bound to one workspace ([Tokens](#tokens-are-bound-to-one-workspace)) |
| Settings: confirmation method, two-person rule, sign-in policy, identity providers, limits | workspace | |
| Roles, membership status, display name in the workspace | membership | |
| Personal connections and their policy entries | membership (inside a workspace) | below |
| Passkeys, verified e-mail, web sessions, recovery | account | |
| CLI profiles, folder map | the person's machine | a profile names one workspace ([CLI](#cli-profiles)) |

**Account events in workspace logs.** A workspace must see what changes who can act in it. A passkey added to the
account is logged as `passkey.registered` (with the public key, which approval evidence rests on) in every workspace
it can confirm in. The credential id and key are then the same in several workspaces' logs, so auditors of two
workspaces who compare logs can tell one person is in both. That trade-off is accepted, as the same holds for an
e-mail address. These account events are appended, as metadata only, to the log of **every** workspace the account
is an active member of: `account.passkey_added`, `account.passkey_removed`, `account.recovered`,
`account.email_verified`, `account.linked` (a link of the account to another sign-in method). An entry never names
another workspace, its providers, or an address the member doesn't show in this workspace: it says what kind of
change happened and when, so that a workspace's log can't be used to learn the account's other memberships. Sign-ins
and step-ups are logged in the workspace they were for. The instance also keeps its own identity log (operator only)
for account events that concern no workspace, and for requests refused before a workspace was resolved.

### Personal connections inside a workspace

Unchanged from [14](14-team-mode.md#shared-and-personal-connections), with the membership as the owner:

- usable only by act chains rooted at the owning membership: the owner's devices, agents and the apps the owner
  consented to; nobody else, whatever their role, and never from another workspace, even by the same account;
- admins can disable or delete them, never use them, read their content or widen their policy: loosening the workspace
  leaves their permission settings as they are
  ([privacy rule](14-team-mode.md#personal-connection-privacy));
- leaving disables them at the broker with a narrowing change; rejoining doesn't revive them.

Planned, per workspace: a setting `connections.personal` = `allowed` (default) | `off`. A company workspace that wants
no personal accounts in it turns it off; existing personal connections are then disabled (narrowing, applies at
once), and turning it back on is a widening. Restricting by connector (`allowed_connectors`) is a later addition
if asked for.

### Approval routing among several people

[08 Who may decide](08-approvals.md#who-may-decide) and [08 Team mode](08-approvals.md#team-mode) stay the rules.
Several people and several workspaces add these:

1. **Who can approve:** an active membership **of the approval's workspace** that the rule's approver spec selects
   (role, user list, `connection_owner`) at decision time. A role removed or a member who left loses eligibility at
   once, and pending approvals are re-resolved (`ApprovalService.ReassignFor`).
2. **A decision is made in the approval's workspace.** The decision request carries that workspace; the web session
   must hold a grant for it that meets its sign-in policy ([require SSO](#require-sso)), and the evidence is in that
   workspace's confirmation method. A passkey touch for workspace A never decides in workspace B: the approval
   statement includes the workspace (`ten`) and the bound value covers the statement.
3. **Quorum counts distinct memberships**, which within one workspace means distinct accounts. Several passkeys of
   one account count once; a credential belongs to one account; in `upstream` mode distinct links of distinct
   memberships count.
4. **Self-approval:** the request's chain root may not decide it unless the rule sets `allow_self` (off by default,
   step-up to enable, never for floor ops). Nothing changes for one person with memberships in two workspaces: each
   approval lives in one workspace and has one root there. Two accounts held by one person can't be detected, which
   is the reason quorum rules should name people by role and user list.
5. **Hooks:** `ApprovalRouter` and `Notifier` are the seams. A router may narrow, order and raise the quorum, never
   add deciders ([08 Routing hooks](08-approvals.md#routing-hooks)).
6. **One inbox across workspaces** (planned) is a client feature: the web app lists approvals per workspace the
   session has a grant for, and the CLI per profile, and both show them together, labelled by workspace. The gateway
   offers `GET /v1/me/inbox` to web sessions only, with counts per workspace the session holds a grant for, computed
   by one workspace-scoped query per workspace; it never runs a query across workspaces. A token is bound to one
   workspace and never sees another's counts.
7. **Personal connections:** their approvals go to the owner only, whatever the spec.

## Identity

### Two kinds of sign-in, two reaches

| Method | Proves | Admits the session to |
|---|---|---|
| **Passkey** (default) | the account | every workspace of the account whose sign-in policy accepts passkeys |
| **Workspace IdP** (upstream OIDC) | an `(iss, sub)` the workspace linked to one of its memberships | **only the workspace the sign-in was started for** |

This is the core of the design. A passkey belongs to the person, so it opens the person's workspaces. An upstream
identity belongs to the workspace that trusts that provider, so it opens that workspace and nothing else. **A
workspace's IdP can never assert access to another workspace**, because:

- an upstream sign-in is always started for one workspace (from [login discovery](#login-discovery) or the
  switcher), and the callback resolves `(iss, sub)` only among that workspace's links, inside that workspace's RLS
  scope;
- the resulting session grant names that workspace only. Entering another workspace needs a method that workspace
  accepts: a passkey, or that workspace's own provider (which may be the same issuer, with its own link);
- linking an upstream identity to an **existing** account needs a confirmation from a method the account already
  has ([Account linking](#account-linking-by-verified-e-mail)), never only the provider's word.

So an administrator of workspace A who controls A's provider can mint any subject at that provider and can sign in
as A's members (they already can: they administer A), but can't reach the same people's memberships in B, and can't
attach a new way in to anyone's account, provided passkeys registered through A's provider reach only A
([passkey provenance](#passkey-provenance)).

### Passkey provenance

An account created through a workspace provider has no passkey, and A's provider is then its only proof. If a
passkey registered in a session admitted only by A's provider opened every workspace of the account, whoever
controls A's provider could sign in as the person, register a passkey, and enter every other workspace the person
joins later: exactly the reach the previous section rules out. So each account passkey records **how it was
added**:

- `account`: registered at account creation by passkey, from a session admitted by another `account` passkey, or
  with a recovery or enrol code. It admits to every workspace that accepts passkeys.
- `idp:<workspace>`: registered from a session whose only proof is a provider grant of that workspace. It admits to
  that workspace only, confirms only there, and is offered as an approver
  ([26](26-owner-confirmed-connections.md#3-pinned-approvers)) only there. It holds the provider's authority, not an
  independent one ([ADR-0026 §6](../adr/0026-one-generic-upstream-oidc.md)): it signs in and confirms only while the
  user has a link there the provider still vouches for, the sessions it admitted end with the link, and removing the
  user's last link counts only `account` passkeys as another way in.

An account whose passkeys are all `idp:` passkeys is **anchored** to that workspace. It joins another workspace only
by first gaining an `account` passkey through a path the provider doesn't control (a recovery or enrol code, or a
code to a verified address outside the domains that workspace verified), or by accepting into a fresh account and
[linking](#account-linking-by-verified-e-mail) later (anchored accounts are not barred from other workspaces, but A's
provider alone never gets them there).

### Workspace identity providers

ADR-0026's generic relying party (code flow with PKCE, discovery, pinned hosts, `(iss, sub)` only, no
vendor code, rechecks, RP-initiated logout) belongs to a workspace:

- **Providers of a workspace** (`identity_providers`, `idp_…`; one today, several planned): each with issuer,
  client, client authentication, claim requirements (`acr_any`, `amr_any`), pinned hosts, and a display name for the
  sign-in page. Links (`oidc_links`) name their `idp_id`. Two providers of one workspace must have different
  issuers; mix-up defences are the exact `iss` check and the RFC 9207 `iss` parameter, which the relying party
  already does, plus a `state` that names the `idp_id` it was started for.
- **The instance default IdP** (planned). The operator may configure a provider once for the instance. It is offered
  to every workspace as "trust the instance provider"; a workspace that opts in gets a provider row pointing at the
  instance configuration, and its **own** links. Opting in is a widening of that workspace's sign-in (step-up, and a
  second person when the two-person rule is on).
- Adding a provider, or accepting a changed host list, is a widening; removing one is narrowing and ends the sessions'
  grants made through it.
- **Changing a provider's issuer is a new provider**: everyone links again (ADR-0026).
- **In the `upstream` confirmation method, adding a provider, opting into the instance default IdP, or changing a
  provider's issuer or client is host-only**, as
  [ADR-0027 §4](../adr/0027-confirmations-without-passkeys.md#4-downgrade) decided: otherwise whoever controls one
  provider confirms a second provider they also control, and keeps a way in after losing the first. Changes to the
  instance default IdP itself are host-only in every method and are logged in every workspace that opted in.

### Account linking by verified e-mail

> Planned.

People end up with two accounts: one from a passkey invite, one from a provider sign-in in a company workspace. The
rule for joining them:

1. **Only verified addresses count**: an address verified by a code from the instance's mailer, or asserted
   (`email_verified: true`) by a workspace provider for a domain **that workspace has verified**
   ([Domain verification](#domain-verification-and-auto-join)). An address a provider asserts for any other domain
   is display data only, as ADR-0026 says. A provider-verified address counts only in that workspace: e-mail-bound
   invites and linking in any other workspace count code-verified addresses only.
2. **Linking is always offered, never automatic.** When a provider sign-in finds no link and its verified address
   matches an existing account, the page offers "This looks like your kelso account `a…@example.org`. Link it?"
   The link is created only after a **confirmation by a method the existing account already has** (a passkey, or a
   sign-in at a provider that is already linked to it, for the same workspace). Without it, nothing is linked and the
   person continues as the invite or auto-join rule allows.
3. **What linking does:** the provider identity is linked to the existing account's membership in that workspace (or
   creates that membership when an invite or auto-join admits it). Accounts are never merged automatically; merging
   two accounts that each have memberships is an explicit action, confirmed in both, that moves memberships from one
   to the other where the workspaces allow it, and is logged in every workspace concerned.
4. Removing a link is allowed while another way in remains (`DELETE /v1/me/identities/{identity}`, step-up; refused
   for the last way into a workspace that requires SSO).

### Require SSO

> Planned.

A workspace setting `signin.require_sso` (off by default):

- **On:** a session is admitted to the workspace only through one of its providers. A passkey sign-in no longer
  grants it; the switcher shows "Sign in with <provider>" for it. Turning it on ends every passkey grant to the
  workspace at once and **revokes the token families, PATs and device enrolments of members who have no link**
  (the settings page lists them first); linked members keep theirs, under ADR-0026's rechecks.
- Confirmations are unchanged by it: the workspace's `confirmations.method` still decides whether step-ups and
  approvals use a passkey ("provider to sign in, passkey to confirm") or a fresh upstream sign-in
  ([ADR-0027](../adr/0027-confirmations-without-passkeys.md)).
- **Turning it on** is a narrowing for the workspace's members but can lock people out, so the settings page lists
  every member without a link, and the change needs an owner with a link. **Owners keep a passkey break-glass** by
  default (`signin.owner_passkey_bypass`, on): an owner may still enter with a passkey, each use is an audit entry
  and is announced to the other owners. Turning the bypass off is allowed when at least two owners have links. The
  bypass is never taken implicitly: a passkey sign-in doesn't grant a `require_sso` workspace, and the owner enters
  it by choosing "break-glass" for that workspace, with a fresh passkey assertion bound to that choice. Only
  `account` passkeys ([provenance](#passkey-provenance)) can do it, and the bypass refuses a passkey added or
  recovered in the last 7 days.
- Turning `require_sso` off is a widening (step-up; second person under the two-person rule).

### Step-up and confirmations per workspace

Step-up is per workspace, as the request it confirms is:

- **`passkey` method:** a passkey assertion over the bound value, which includes the workspace. Approval statements
  carry the workspace as `ten` ([06](06-broker-protocol-and-grants.md#approval-statement)); the step-up request hash
  ([36](36-contracts.md#step-up-request-hash)) and the device and consent decision hashes cover the workspace. A
  passkey can confirm in every workspace whose method is `passkey` and that its provenance reaches, but each
  confirmation is bound to one request in one workspace. The verifier reads the passkey from the identity side
  (below), so the confirmation path, not only sign-in, uses `WithIdentity`.
- **`upstream` method:** a fresh sign-in at **one of the workspace's providers**, as in
  [ADR-0027](../adr/0027-confirmations-without-passkeys.md): `prompt=login`, `max_age=0`, derived `nonce`,
  `auth_time` after the challenge and increasing per link, `acr_any`/`amr_any` required, password-only refused by
  default. With several providers the person picks one they are linked by; the challenge records the `idp_id`, and
  the callback checks the link is of that provider. `confirmations.floor_passkey` stays a workspace setting.
- The planned admin window of [27](27-platforms-and-tenancy.md#admin-step-up-lifetime) is per workspace
  grant: opening one in A opens nothing in B.

### Login discovery

> Planned.

The sign-in page offers two ways, in this order:

1. **"Sign in with a passkey"**: a discoverable-credential ceremony with no identifier. It admits the session to
   every workspace of the account that accepts passkeys; the person lands in the last one used, or the only one.
2. **"Continue with your work e-mail or workspace"**: one field. `POST /v1/auth/discover {"q": "…"}`
   - a **slug** (`acme`, or the workspace URL) answers that workspace's options: its providers (display names), and
     whether passkeys are accepted;
   - an **e-mail address** answers by its domain: workspaces that have **verified** that domain and enabled discovery
     for it, with their providers. The address itself is never stored or matched against accounts here.

   The answer is the same shape whether or not anything matched ("no workspace found; ask your admin for an invite"
   only after the person picks), it is rate-limited per address, and a workspace may turn domain discovery off.
   Slugs and verified domains are not secrets, but the endpoint doesn't confirm whether an e-mail address has an
   account.

An instance with one workspace and one provider shows "Sign in with <provider>" directly.

### Domain verification and auto-join

> Planned.

- **Verified domains** (`workspace_domains`) belong to a workspace. A domain is verified by a DNS check (a TXT record
  with a per-workspace token) that `kelso-gateway workspace domain verify` runs, or by the operator's assertion with the
  same command (`--assert`, logged as such), because the operator controls the instance anyway.
- A verified domain enables three things, each a separate workspace setting, all off by default:
  1. **discovery** by e-mail domain (above);
  2. **trusting a provider's `email_verified` for that domain** (needed for linking and auto-join through that
     provider);
  3. **auto-join**: a person who signs in through one of the workspace's providers with a verified address at the
     domain gets a membership without an invite. The default action is **request to join** (an admin approves in the
     inbox); `join` (immediate) is an explicit choice. Auto-join grants `member` only, never more
     ([14 Later: provisioning](14-team-mode.md#later-provisioning-from-the-identity-provider) adds group-mapped roles).
- Two workspaces can verify the same domain (two teams of one company). Discovery then lists both; auto-join in each
  is that workspace's own choice.
- Enabling auto-join or trusting `email_verified` is a widening (step-up, second person). Each auto-joined member is
  an audit entry (`user.provisioned`, with the rule).

### Recovery

- `kelso-gateway admin enrol-code` on the host prints a code that lets the person register a new passkey on their
  account. Host access stays the root of trust. The event is logged in every workspace of the account
  (`account.recovered`).
- With `require_sso` (planned), a workspace can make recovery visible but not block it: since recovery restores a
  passkey, a workspace with `require_sso` (no owner bypass) is unaffected, because passkeys don't admit to it. With
  the owner bypass on (the default), recovering an owner's account would be a way into that workspace as owner. So a
  recovery is announced at once to the other owners of every `require_sso` workspace where the account is an owner,
  and the bypass refuses the recovered passkey for 7 days, which gives them time to act.

## Sessions, tokens and clients

### Web sessions and the switcher

- **One web session per account and browser**: a `__Host-` cookie with the page's DPoP key, and idle and absolute
  limits. The session holds **workspace grants**: `{workspace, method (passkey | idp_…), at, expires}`. A
  grant from a provider sign-in also follows the provider rechecks of ADR-0026 §6; a grant ends when the membership
  ends, when its provider is removed, or with sign-out.
- **The switcher** (planned) lists the account's workspaces. Switching to one the session already has a grant for is
  instant; otherwise it runs the method that workspace accepts (a passkey prompt, or a redirect to its provider). It
  is hidden while the account has one workspace.
- **URLs carry the workspace** for people (planned): `/w/<slug>/approvals`. With one workspace, plain paths resolve
  to it, so links without a slug keep working.
- "Sign out" ends the whole session; "Sign out of <workspace>" drops one grant. "Sign out everywhere" ends every
  session of the account.

### How a request names its workspace

- **Tokens already name it.** Access tokens carry the workspace in the `wsp` member of the `kelso` claim; a token
  request needs nothing else.
- **Web-session requests** may send `Kelso-Workspace: <workspace id or slug>`. Once a gateway serves several
  workspaces it is required when the session holds grants for more than one workspace (`workspace_required`, 400),
  and defaults to the only grant otherwise.
- **The header must agree** with the token whenever both are present (`workspace_mismatch`, 403), so a client can
  always send it. With a web session, the header must name a workspace the session holds a grant for: a workspace
  the account isn't in is `workspace_unknown` (404), and one it is in without a grant (not yet entered, or
  `require_sso` not met) is `sso_required` or a prompt to enter it, never a default.
- **Opaque credentials don't name it.** Refresh tokens (`kelso_rt_<id>_<secret>`), PATs, broker join tokens
  (`kelso_join_<id>_<secret>`), invites (`kelso_inv_<id>_<secret>`), enrol codes, device and user codes and
  authorization codes carry no workspace. Each one gets a **locator**: an identity-side row mapping its public `<id>`
  (never the secret or its hash) to the workspace id, written with the credential. The token endpoint, the PAT
  authenticator, the join and invite routes read the locator, then verify the secret inside `WithWorkspace` of that
  workspace only. A locator that can't be written fails the request before anything is committed: a rotated refresh
  token nobody can present would make the client's retry a reuse, which ends the family. A refresh token's locator is
  written between two runs of the grant, never while a transaction is open: the first checks everything and is rolled
  back, the second checks it all again, since the credential may have been revoked or used meanwhile. A refresh token without a
  locator is one from before they had them and is looked up in the gateway's own workspace. A device authorization
  started without a workspace (`kelso login` with no `--workspace`) is held on the identity side until the approval page
  names the workspace, and its family is created there. Enrol codes, invites, join tokens and refresh tokens have
  locators today; the others follow with several workspaces. A broker CA has one too, by its key id: it is how the
  tunnel finds the CA of a client certificate. A locator whose credential expired a day ago is deleted,
  and a join token's when its broker has joined; while a broker waits for its approval, its token's doesn't expire. A
  used refresh token of a workspace other than the gateway's own is unknown after that day, so its reuse is refused as
  ever but no longer ends the family. Neither does revoking with it, although a family exchanged from it may live on: a
  client that ends its access revokes every refresh token it has.
- The **API paths don't change.** Putting the workspace in every path (`/v1/w/{ws}/…`) would double the OpenAPI
  document and the generated CLI and SDKs, and gain nothing for token callers, whose workspace is in the token.
- **New routes** are listed under [API changes](#api-changes).

Today the gateway takes its one workspace from its configuration. With several, the authenticator resolves the
workspace per request, and every component takes it per call. The broker tunnel does so already: it authenticates a
broker under one workspace's CA, so a tunnel resolves its workspace from **the CA that verified the client
certificate**, then requires the broker row to exist in that workspace:

- **The gateway verifies the certificate itself**, inside the TLS handshake and in a resumed session too
  (`VerifyConnection`), and again at each request. A TLS library given a pool of every workspace's CA would accept a
  certificate without saying whose it is, and would send the names of those CAs, which hold workspace ids, to anyone who
  connects. The certificate's authority key id only selects the CA to verify against, and that CA is the only root. The
  workspace is the one the CA is registered for; what a name, a header or a message says is never used for it.
- **A CA is registered once**, as a locator with its key id, and is used only while its workspace's own record
  (`broker_cas`) holds the same CA. A new or a removed CA counts from the next handshake or request, without a restart.
- **A refusal doesn't say why**: an unknown CA, a removed one and a wrong signature get the same alert. Whoever holds a
  CA's key id, or a copy of a broker's certificate, can still find out whether that CA is in use
  ([04](04-threat-model.md)).
- **Lookups are bounded.** A stranger's certificate, or join token, costs at most one lookup, and few run at once. A broker whose CA the
  gateway knows doesn't wait among strangers, also not after a restart, when the gateway first reads the CAs it has
  ([16](16-operations.md#broker-handshakes)).
- **Removing a CA ends its open sessions** when each session's admission is next read, a little over a minute later at most,
  unless whatever removes it also disconnects them. While the store can't be read, a session goes on for at most 5 minutes
  after its last confirmed check ([06](06-broker-protocol-and-grants.md)). A renewal that is under way is refused: it
  never gets a certificate of the workspace's next CA. Nothing in the product removes a CA yet.
- The join token alone counts for joining. Everything else in the tunnel needs a broker's certificate; one shown while
  joining is verified in the handshake and gives nothing more. Sessions, lookups and renewals use the pair of workspace
  and broker: a broker id is the hash of a key, which may be registered in several workspaces.

**Every route says where its workspace comes from**, so that a handler that still uses the configured workspace is never
open to a caller of another one:

| Class | Workspace | A caller of another workspace |
|---|---|---|
| `home` | the one the gateway is configured with | refused (`unauthenticated`), whether they hold a token or a web session |
| `any` | the caller's own, or none | let through by the class |
| `credential` | the one the request's credential belongs to (a code, a token, an invite, a state, a broker's certificate); the route takes no signed-in caller | none to check |

A route is registered together with its class, through one function (`gateway/internal/routes`) that every route of the
gateway goes through; the linter refuses a `net/http` mux anywhere else in the gateway. It does not catch another router
or a hand-written dispatch on the path; that is for the reviewer to refuse. The class of an API operation is its
`x-kelso-workspace` in the OpenAPI document, each procedure of the tunnel has its own, and any other route (`/mcp`, the
static files, one written by hand) names it where it is registered. A route or a procedure without a class stops the
start. A route becomes `any` in the change that makes its handler use the caller's workspace, with a test of the
refusals.

Today a gateway serves these to every workspace in its database, and the rest to its own only:

- the tunnel;
- refresh, token exchange and revocation, in the workspace of the refresh token or the subject token. Authorization codes
  and device codes are still looked up in the gateway's own workspace, because the pages that hand them out are;
- with an access token, the operations of class `any`: catalog, calls, approvals as the caller sees them, stages and
  files, work sessions, agents, token families, watches, subscriptions and idempotency keys. `/v1/me`, connections,
  decisions, the admin routes and `/mcp` stay `home`;
- no web session of another workspace.

What a request leaves behind follows the caller: a DPoP nonce is good for one workspace, and a refusal tells the client
the nonce of the token's; an answer or an event is screened under the settings of the workspace it belongs to, and under
the strictest ones when none is known; a refusal of an authenticated caller is logged in the caller's workspace, under a
limit of the caller's own (user and app) rather than of the address that many callers may share. Setup mode belongs to
the gateway's own workspace and elevates nobody else. The [background work](16-operations.md#background-work) runs for every
workspace.

### Tokens are bound to one workspace

- Every token family is a row of one workspace (`token_families` has `workspace_id`), and every access token carries
  the workspace claim. Token exchange, refresh and resource exchange never change it (`workspace_mismatch`).
- **Signing keys are per workspace** (`workspace_keys`, purpose `token-sign`). The instance keeps **one issuer**
  (its origin) and one AS metadata document. The gateway maps each `kid` to its workspace and accepts a token only
  when the key's workspace equals the token's workspace claim. `kid`s are **opaque** (they don't name or hint at the
  workspace), and the public JWKS serves only keys an outside verifier needs, so it is not a list of the instance's
  workspaces. This keeps MCP and OAuth discovery at one well-known URL, and lets the consent page choose the
  workspace.
- **Device flow and consent choose the workspace** (planned). `kelso login` may pass `kelso_workspace=<slug>`;
  otherwise the approval page asks which workspace (only those the session has grants for). The family is created in
  that workspace. A registered app client belongs to one workspace, so its consent page has no choice to make.
- **Agent tokens** are minted from a family of one workspace and stay in it: an agent is a principal of that
  workspace, its chain is rooted at a membership there, and nothing it holds works elsewhere.
- **PATs** are per membership, per workspace.

### CLI profiles

[ADR-0034](../adr/0034-profiles-and-folder-map.md) supports several profiles and several gateways; a
workspace is one more field of a profile, not a mechanism of its own. The field exists; choosing among several
workspaces is planned:

```toml
[profile.acme]
gateway   = "https://kelso.example.org"
workspace = "acme"                 # slug; the profile pins the workspace id at first login
account   = "acc_4k2…"             # pinned at first login, shown by `kelso status`

[profile.home]
gateway   = "https://kelso.example.org"
workspace = "home"
```

- `kelso login --workspace <slug> [--profile <name>]` signs in for one workspace. Without `--workspace`, an account
  with one workspace gets it; with several, the device approval page asks and the profile records the answer. A new
  profile's default name is the workspace slug (or `<host>-<slug>` when two gateways share a slug).
- The profile pins the workspace's id and the account; a later login that would land in another workspace or
  account is refused (`profile_workspace_changed`), like a changed gateway identity today.
- **Two kelso accounts of one person** on the same gateway (a personal and a work account) are two profiles that
  differ in `account`; the folder map picks between them as it picks between gateways.
- **Several accounts of one service** inside a workspace are unchanged ([ADR-0035](../adr/0035-account-selection.md)):
  account selection runs inside the profile's workspace and never reaches another.
- Child profiles inherit the parent's workspace; a child can't name another.
- There is no global "current workspace", for the reason ADR-0034 gives for profiles. A planned
  `kelso workspace list` shows the account's workspaces and which profiles point at each.
- A profile without `workspace` belongs to the gateway's only workspace.

### Apps and MCP

- A registered app (ADR-0031) is registered in one workspace; its consents, tokens, subscriptions and events stay
  there. An app that serves a person in two workspaces is registered in both and consented in each. An app the
  operator allows to run [managed workspaces](37-managed-workspaces.md) gets its local record on the first assertion grant.
  Its keys, stop and ceiling remain authoritative on the identity side, shared by every workspace it runs.
- `kelso mcp` runs per profile, so per workspace. A remote MCP client authorises at the instance's issuer and picks
  the workspace on the consent page; its token then works only there. Stored views (planned) are per membership.

## Storage and RLS

### The identity schema

Accounts span workspaces by nature, so they can't live under the workspace RLS policy. They live in a separate schema
named after the install's own (`<schema>_identity`, `public_identity` by default):

| Table | Holds |
|---|---|
| `accounts` | `acc_…`, display name, status (`active`, `disabled`, `deleted`), created and last sign-in |
| `account_emails` | address (normalised), verified_at, verified_by (`code`, `idp:<workspace>/<idp>`) |
| `account_passkeys` | credential id (unique per instance), public key, alg, sign count, transports, AAGUID, backup flags, name, provenance (`account` or `idp:<workspace>`, [Passkey provenance](#passkey-provenance)) |
| `account_sessions` | cookie hash, DPoP thumbprint, idle and absolute expiry, revoked_at |
| `session_grants` | session, workspace id, method, `idp_id`, at, expires |
| `memberships` | account, workspace, `usr_…`, status: the **index** for the switcher and sign-in |
| `workspace_directory` | workspace id and when it was listed; planned: slug, display name, sign-in summary (passkeys accepted, provider display names, discovery on/off), verified domains with discovery on |
| `gateway_leases` | the running gateway processes: a random id each, and until when it counts as running ([16](16-operations.md#background-work)) |
| `webauthn_ceremonies` | sign-in and registration challenges that run before a workspace is known |
| `unreachable_accounts` | accounts that belong to no workspace and that nobody can sign in to, since when, how much of that time counts, and the next try to remove them ([Accounts nobody can reach](#accounts-nobody-can-reach)) |
| `credential_locators` | the public `<id>` of an opaque credential (refresh token, PAT, join token, invite, enrol code, device code), its kind and workspace id; never a secret or its hash |
| `managing_apps`, `managing_app_keys` | the apps that may run workspaces, with ceiling and stop, and their public keys, retired ones included ([37](37-managed-workspaces.md#the-ceiling-and-the-stop)) |
| `managing_app_jtis`, `managing_app_counts` | the signatures an app has used, until they can't be accepted any more, and whom and what its hourly limits have counted, as hashes ([37](37-managed-workspaces.md#keys)) |
| `broker_pools`, `pool_stores`, `former_pool_stores` | the broker pools with their pairing, keys and newest connection, which pool holds a workspace's store, and the stores it had before. The last two stay after the workspace is deleted, because a backup of the pool may bring the store back ([37](37-managed-workspaces.md#pool-and-gateway)) |
| `pending_device_authorizations` (planned) | device flows started before a workspace was chosen, until the approval names one |

- **A separate database role**, `<schema>_identity` (one per install, named after the install's schema and granted
  only its own identity schema, so several installs on one database are kept apart by access), owns the gateway's
  access to this schema. `kelso_app` has **no grant** on it, and `<schema>_identity` has none on workspace tables.
  The gateway opens a second, small pool with **its own login and connection URL** (`KELSO_IDENTITY_DATABASE_URL`,
  created by the installer like the other roles); neither login may be a member of the other's role, since a member
  can `SET ROLE`, and the store's role check refuses one that is. The pool is reachable only through
  `Store.WithIdentity`, used only by the authenticator, the passkey verifier of confirmations, the managing
  apps, the broker pools, the credential locators and the account routes; the same lint rule that confines `Queries` to `WithWorkspace`
  confines identity queries to `WithIdentity`.
- **Two-sided membership.** A request is admitted to workspace W for account X only when **both** hold: the identity
  index has an active `(X, W, usr)` row, and, inside `WithWorkspace(W)`, the `users` row `usr` is active with
  `account_id = X`. The workspace side is authoritative for status and roles; the index is a directory. A disagreement
  denies and is reported (`membership_inconsistent` in the operator log), so a bug or a compromised write in one side
  alone admits nobody.
- **Directory, not data.** `workspace_directory` holds which workspaces there are, for the background work, and
  (planned) what a login page shows before anyone is signed in. The row is written before its workspace is made and
  removed after everything else of the workspace, so no workspace goes without background work. A row alone proves
  nothing: its workspace may never have been made. What a login page shows is written by the workspace-side settings
  handlers in the same request (two transactions, the workspace one first; a failed directory write is retried from the
  workspace settings, which are authoritative).
- **Workspace tables keep their rules**: `workspace_id` first in every key, FORCE RLS, explicit filters, the isolation
  suite.
- **Tests**: the isolation suite has a grant reflection test (no workspace role reaches the identity schema, no
  identity role reaches workspace tables). Several workspaces on one gateway add (a) a property test that an
  account's session never yields a grant or a query result in a workspace without both membership sides, and (b) one
  that a provider configured in A never admits to B, also when A and B trust the same issuer and have links for the
  same `sub`.

### The instance record

`kelso-gateway init` writes one instance record: the WebAuthn RP ID and origin that every account passkey is bound to.
The gateway refuses to start when its configured RP ID or origin differs from that record, so passkeys keep working.

Approval evidence carries the credential id only; the public key comes from the workspace log's `passkey.registered`
entry, which `kelso audit verify-approval` reads with its inclusion proof. So every passkey that can confirm in a
workspace has such an entry in that workspace's log, naming the membership's `usr_…`: one is appended when a passkey is
added, for each workspace its provenance reaches, and for each existing passkey when the account joins a workspace.
The approval service resolves the credential through the identity side and checks that its account is the deciding
membership's account.

## API changes

Built:

| Route | Purpose |
|---|---|
| `GET /v1/me` | names the account and the request's workspace |
| `GET, POST, DELETE /v1/me/passkeys…` | the account's passkeys, only for the person themselves, never for an app or an agent; one added without an `account` passkey, a recovery code or an enrol code gets `idp:` provenance ([Passkey provenance](#passkey-provenance)) |
| `POST /v1/me/memberships/{workspace}/leave` | leave one workspace |
| `GET, POST /v1/admin/identity-providers`, `…/{idp}` | the workspace's provider |
| `GET, POST /v1/admin/users`, `…/{user}`, invites, roles | members ([14](14-team-mode.md)) |

Planned:

| Route | Purpose |
|---|---|
| `GET /v1/me/workspaces` | the account's workspaces: slug, name, role names, grant state; web sessions and device families only, never agents or apps |
| `GET /v1/me/inbox` | pending approval counts per workspace with a grant |
| `GET, POST /v1/me/emails`, `POST /v1/me/emails/{e}/verify` | addresses and code verification (needs a mailer) |
| `POST /v1/me/identities/link` | finish an offered link with a confirmation of the existing account |
| `POST /v1/auth/discover` | login discovery by slug or e-mail domain |
| `POST /v1/auth/passkey/begin` (no workspace), `POST /v1/auth/upstream/begin` (gains `workspace` and `idp`) | sign-in |
| `GET, PATCH /v1/admin/workspace` | name, slug, `signin.*`, `connections.personal` |
| `GET, POST, DELETE /v1/admin/domains`, `POST …/{d}/verify` | verified domains and their switches |
| `GET, POST /v1/admin/join-requests`, `POST …/{r}/approve` or `…/deny` | auto-join requests |

Problem codes: `workspace_mismatch` (403), `workspace_unknown` (404, also for a workspace the account isn't in, so
membership isn't disclosed), `last_owner` (409), `membership_inconsistent` (403, logged),
`user_disabled` (403, passes once the user is enabled again; [05](05-identity-and-tokens.md)). Planned:
`workspace_required` (400), `sso_required` (403, with the providers to use), `link_confirmation_required` (403) and
the CLI's `profile_workspace_changed`.

## Security analysis

| Attacker | Can | Can't |
|---|---|---|
| The admin of workspace A, or whoever controls A's IdP | everything an admin of A can; sign in as any of A's members through A's IdP; register passkeys on accounts anchored to A, which reach only A | reach any member's other workspaces; link a new sign-in method to an existing account without that account's confirmation; turn a passkey registered through A's IdP into a way into B ([provenance](#passkey-provenance)); verify a domain they don't control (the DNS check, or the operator's assertion); see which other workspaces a member belongs to |
| A member of A | what their roles in A allow | use another member's personal connection; carry a token, grant or confirmation from A into B |
| A stolen web session | act in the workspaces it holds grants for, as far as a session can (no widening without a step-up) | enter a `require_sso` workspace it has no grant for; widen anything without a confirmation |
| A stolen passkey (with user verification bypassed) | sign in to every workspace of the account that accepts passkeys and its provenance reaches, and confirm there; enter a `require_sso` workspace as owner through the break-glass, logged and announced | enter workspaces that require SSO with the owner bypass off |
| Whoever passes the instance's account recovery | what a stolen `account` passkey gives, including the owner break-glass | enter `require_sso` workspaces with the bypass off |
| A bug in a workspace-scoped query | what RLS and the explicit filter allow, as today | read or write identity tables (no grant) |
| A bug or compromised write on the identity side | write a membership index row | admit anyone without the workspace-side `users.account_id`; read workspace data |
| Enumeration through discovery | learn that a slug or a verified domain exists and its provider names | learn whether an e-mail address has an account or membership |
| Whoever controls the gateway process or host | everything, in every workspace of the instance, as today ([04](04-threat-model.md#compromised-gateway)) | — (brokers' ceilings and locks still hold) |

The trade is that a passkey opens several workspaces at once. That is the point of a personal credential,
and a workspace that wants its own provider to be the only way in says so with `require_sso`.

## The name "workspace" everywhere

"Workspace" is the one name, publicly and internally: ids are `wsp_…`, access tokens carry it as the `wsp` member of the
`kelso` claim, and tables have `workspace_id`. The earlier name, "tenant", stays in three places:

- older ADRs;
- the CBOR key `ten` in signed structures (grant, approval statement, evidence);
- the audit entry member `tenant`, which is hashed into every entry.

The last two are wire and hash formats. They change only with a new version of each format
([36](36-contracts.md)). `scripts/no-tenant.sh`, part of `make check`, fails on any other use in the code.

## What is built

Comments in the code name the slices.

| Slice | State | Delivers |
|---|---|---|
| **W0, W1: accounts** | built | the identity schema, accounts, memberships, invitations that attach a membership to an account, leaving and the last-owner rule, passkey provenance, the credential locators' table (used for enrol codes, invites, join tokens, refresh tokens and broker CAs so far), `Kelso-Workspace` checked against the caller's workspace, one provider per workspace, a workspace class on every route, the setup of a workspace apart from its first owner (nothing offers it yet) |
| **WN: the rename** | built | "tenant" became "workspace" in ids, claims, code and schema |
| **W2a: many workspaces, runtime** | partly built | tokens resolve their workspace, refresh tokens and broker CAs have locators, the tunnel and background jobs serve many workspaces, the public OAuth callback locates a pool workspace by its unique broker id before checking state, and managed workspaces wait for their store and first job rounds. Unconverted routes stay home-only. Locators for the remaining credentials and `kelso-gateway workspace create` remain |
| **W2b: many workspaces, people** | planned | sign-in without a configured workspace, several session grants, the switcher and `/w/<slug>` URLs, the workspace choice in device flow and consent, the inbox across workspaces; opening an account without an invite and creating a workspace, both only when an instance setting allows it (off by default) |
| **W3: identity per workspace** | planned | several providers per workspace, the instance default IdP, `require_sso` with the owner bypass, account linking by verified e-mail, discovery by slug, `connections.personal` |
| **W4: domains and provisioning** | planned | verified domains, discovery by domain, request-to-join and auto-join, then the group-mapped roles and back-channel logout of [14](14-team-mode.md#later-provisioning-from-the-identity-provider) |

W2a replaces the one configured workspace on every path a token, a broker or a job takes, so it needs an adversarial
review of its own. Until W2b, web sessions and passkeys work only in the workspace the gateway was set up with, and
every route that needs one refuses other workspaces. W2 needs no new version of the signed structures: they already
carry the workspace id, under the key `ten`. [Managed workspaces](37-managed-workspaces.md) need W2a only.

Opening accounts without an invite is planned only for an instance whose operator configured one outside identity provider
for all of it. Sign-up, its protection against abuse, sign-in and getting back in after losing a passkey or password are
then that provider's work. kelso offers no passkeys and no [recovery](#recovery) of its own in that mode. An ADR that
amends [ADR-0026](../adr/0026-one-generic-upstream-oidc.md) must come first.
