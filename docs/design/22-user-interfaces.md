# 22. User interfaces

kelso has two user interfaces: the **CLI** and the **web admin** embedded in the gateway binary. Both are clients of
the public API. Neither has an endpoint of its own ([ADR-0021](../adr/0021-api-first-user-interfaces.md),
[ADR-0019](../adr/0019-public-api-rest-openapi-webhooks.md)).

## Principles

1. **API first.** Every screen and every command calls documented `/v1` routes and the OAuth endpoints of
   [05](05-identity-and-tokens.md#authorization-server), nothing else. If a screen needs data the API doesn't offer,
   the API gets a route first, with the same review, stability level and tests as any other route. Then anyone,
   including third-party apps ([13](13-public-api-and-integrations.md#third-party-app-integration)), can build the
   same screen.
2. **The CLI is first-class.** Anything a person can do in a web UI they can also do with `kelso`. Some things are
   CLI-first (broker host setup, recovery, `kelso mcp`, scripting). CI checks parity: every OpenAPI operation is
   tagged with the CLI command and the UI screen that use it. An operation with a screen but no command fails the build
   unless it carries an explicit `x-kelso-cli: none` with a reason.
3. **The UI holds no authority.** Passkey ceremonies are verified by the gateway, which is the relying party. A
   compromised UI cannot mint a session or a step-up proof
   ([05](05-identity-and-tokens.md#human-authentication)). Widening changes always need a passkey touch bound to the
   exact request.
4. **Reusable packages.** The admin is built from open packages, so that another app can reuse its screens instead of
   forking them.
5. **Phone-ready where it matters.** Approvals, the device-flow confirm page and sign-in work at 360 px width with
   one hand. The full admin is responsive but optimised for larger screens.

## The CLI

If `kelso agent token` finds its name already taken, its error points to `kelso agent list`. The person can identify an
interrupted attempt and end it with `kelso agent remove <id>`, or choose another name. A conflict never removes an
existing agent by itself.

The root help starts with the Connect page or the installer's login line before listing commands. A first login
without an address gives the same direction. Command-specific help can explain its results; `kelso call --help`
explains the `⟦untrusted:…⟧` markers, including service text written by the caller and read back.

Before `kelso permissions set` saves, its summary begins **If saved**. A denied, held or dry-run change gets no
saved message; a successful write names its saved version and prints the resulting settings.

`kelso` (in `cli/`, built on `sdk/go`) is the reference client. Its use by agents (the `key=value` grammar, the agent
catalog, profiles with a central folder map, several accounts per service, and `kelso mcp` per profile) is designed
in [24](24-agent-interface.md):

- Commands for ops are generated at runtime from the catalog. Admin commands are generated from the OpenAPI document,
  and a hand-written layer adds friendly names, tables and `--json` output.
- Sign-in uses the device flow ([05](05-identity-and-tokens.md#authorization-server)). Its DPoP key is kept in the OS
  keychain or TPM when the platform has one.
- Passkey steps (approvals, step-up) work in two ways:
  - **Directly, with roaming security keys over CTAP2** (USB or NFC, through a libfido2-class library). This works
    on Linux, macOS and Windows. On Windows the CLI can also use the system WebAuthn API, which covers Windows
    Hello. Platform passkeys on macOS and Linux are not available to a CLI: macOS reserves them for entitled apps
    associated with the RP ID's domain, and Linux has no platform API.
  - **Through a browser hand-off** in every other case. The CLI opens a short URL on the web admin, with a QR code
    fallback. The user touches the passkey there, and the CLI continues when the gateway reports the proof. An
    owner confirmation of a connection to a self-hosted host uses the same hand-off, with the statement decoded and
    printed by the CLI and a check code that ties the page to the terminal ([28](28-cli-owner-confirmations.md)).
  - In v1 every approval, from the CLI or the web admin, is a gateway decision. A CLI that renders from the exact
    bytes it hashes is one candidate approver for the later broker-verified approvals
    ([06](06-broker-protocol-and-grants.md#approvers-the-gateway-doesnt-serve)).
- `kelso bundle list|show|create|edit|delete` keeps [access bundles](05-identity-and-tokens.md#access-bundles), and `kelso agent
  token --bundle work --bundle private --connections extra` gives an agent their sum, which it prints. Each
  `--bundle` is one id or name as it stands, commas included, and an id goes before a name. `--connections all` beside a bundle
  is refused: it is unclear which was meant. With `--follow` the login follows the bundles instead of getting a copy of them.
  `kelso bundle edit` has the person confirm what it adds to a bundle that logins follow, and `delete` says what each of those
  logins loses and goes on only with `--yes`.
- Exit codes follow [13](13-public-api-and-integrations.md#errors).
- Lists filter as the API does, with `--json` for scripts. `kelso approvals list` takes `--status` (pending by
  default; every status when a history filter below is given), `--connection` (an id or a label, resolved to the
  id), `--op` (with or without `@version`), `--requester` (an id anywhere in the chain), and `--since`/`--until` (a
  duration back from now such as `24h` or `7d`, a local day that `--until` includes, or an RFC 3339 time).
  In `approvals list` and `show`, a registered name is quoted with its kind outside the quotes; its ID stays
  separately beside it. Table output may shorten the name within the quotes, never the ID. `--plain` keeps the
  complete name and gives each ID its own column or field; an unnamed requester has only its unquoted ID.
  Approval tables omit a column when every row leaves it empty; an empty list keeps its headings. `--plain` keeps
  its fixed columns, including empty values.
  `kelso audit list` takes `--since-seq`, `--kind`, `--connection`, `--principal`, `--since`/`--until` (the same
  forms, by the time the database inserted the entry, `created_at`) and `--limit` (100 by default, at most 10000),
  and pages through the entries in sequence order; it shows what the gateway serves, and `kelso audit verify` checks
  it.
- `kelso oauth-app setup <connector> [--variant V] [--connection C]` prints the web admin's OAuth app setup wizard
  step by step (or as JSON): the service's pages, this gateway's callback URL from discovery (a placeholder when not
  signed in), the scopes, the commands that give the broker the app, and what each error means
  ([06](06-broker-protocol-and-grants.md#the-setup-wizard)). It sends nothing; the secret goes in with the commands
  it prints.
- `kelso connections oauth <connection> [--variant V] [--scopes a,b] [--no-browser]` connects an account with OAuth
  (top level and a passkey step-up): it prints the service's address, opens it in the system browser on a terminal,
  and waits for the answer at the gateway, so the browser can be on another device; it explains a failure with the
  result page's codes and warns when fewer scopes were granted; signing in again keeps the kind of sign-in the connection
  has, and it says which kind runs
  ([06](06-broker-protocol-and-grants.md#signing-in-from-the-cli)).
- Agent-driven setup ([30](30-agent-permissions.md#agent-driven-setup)). The global `--propose` flag records the
  `/v1` changes an admin command would make into `proposal.json` in the profile's directory instead of sending them;
  its reads, previews and checks still go out. It records only a change on the change-set allowlist (a local copy of
  the gateway's, kept equal by a test) and refuses any other, and it never reads or records a secret: a command that
  would read one (a credential, a notification destination's token or topic) is refused before it reads, and a
  request with a `writeOnly` field is not recorded (`change_set_not_allowed`). A second change to the same settings
  warns that it replaces the earlier item (each command builds on the state now, not on the draft).
  `kelso admin propose [--title T] [--notes N]` sends the draft as one change set (scope `admin:propose`, which a
  device login asks for) and prints its review link; `--dry-run` shows the draft and `--discard` drops it.
  `kelso admin change-sets list|show <id>` follow sets; `confirm`, `deny` and `undo [--item N]` are the person's (items count
  from 1, as on the page; the API's `index` starts at 0),
  with a passkey step-up for confirm and undo. `kelso admin setup-mode show|end` shows and ends setup mode; it is
  turned on only in the web admin.
- `kelso tui` (an interactive approvals inbox in the terminal) is a later addition on the same API.

## Open web admin

Shipped in every gateway build and served by the gateway at `/` on its own origin. Static files are compiled at build
time and embedded with `go:embed`. There is no server-side rendering, no separate admin process and no runtime asset
download.

### Screens

| Area | What the user does | Notes |
|---|---|---|
| Home (`/`, first in the navigation, and the wordmark) | is everything ok, and what needs me: approvals waiting and the oldest; connection health issues, each with its fix; brokers online or offline with where their credentials live (on the host or sealed at the gateway), their management mode ([27](27-platforms-and-tenancy.md#broker-management-modes-and-locks), as a connected broker reports it) and the host's in-flight cap, and brokers waiting for approval; accesses that ended by themselves, with the reason and the way to give them again, until dismissed, and those that end soon, with the way to keep them ([05](05-identity-and-tokens.md#the-clock)); for 7 days, that the person is now [whom to ask](05-identity-and-tokens.md#whom-to-ask) about an agent of the workspace, or no longer; watches whose source is slow or failing (with the reason, such as `poll_budget`) or that something other than their owner paused; recent policy activations (a widening one marked), credential, connection and broker changes; how long the session has left, with "Stay signed in"; every area links to its page. On a new install it leads with the setup steps, each done or not from the gateway's state and linking to its page: join and approve a broker (the installer approves the one on its own computer: while none is online and there is no connection, the page looks every 3 seconds, for two minutes, and an owner sees the card for the first account with a line that it waits for the broker, or the steps on request), choose what agents may do (done only once somebody saved a choice, the defaults included; with an active connection and no choice it names the shortcut in force, with a link to change it, and holds up nothing), add a connection (a pending one still waits for review), give it a credential, and connect a first CLI, agent or app (`/v1/me/devices`, `/v1/admin/apps`). The steps go away when all are done, or when the owner hides them in this browser (a UI preference); the verdict joins them once a connection works. Without the steps a line says which permission settings are in force, with a link to them. They speak the browser's language when kelso ships it (English only so far), as the permission settings page does | no endpoint of its own: each area reads its page's list (`/v1/approvals?status=pending`, `/v1/admin/connection-health`, `/v1/admin/brokers`, `/v1/watches`, each of those two at most 5 pages of 200, shown as "more than" past that, and the `config` and `admin` audit entries of the last 7 days (`since`) among the latest 2 000, as served and not verified: the Audit page verifies; a poll reads only the entries after the last it read). An area the role's scopes don't reach isn't requested and says so; the others still show. Polls are background calls |
| Sign-in and enrolment | passkey sign-in, enrol code, optional upstream OIDC, manage own passkeys and sessions; `/enrol`, where the installer and `admin enrol-code` send the holder of a code, shows the code form alone, with links to the provider and to the sign-in; it looks the same whether or not somebody has enrolled, so it tells a stranger nothing; signing in there leads to Home | adding a passkey needs step-up |
| Recovery key (Account, owner only; offered after a connection works) | make the gateway's recovery key in the browser, see it once, copy or download it, tick "I saved it", set it with the passkey; afterwards see its fingerprint and when it was set | [ADR-0045](../adr/0045-recovery-key-handover-in-the-web-admin.md): WebCrypto X25519 only; the private half is never stored, logged or sent; set once (replacing is the host's `kelso-gateway recovery-key new --replace`); without X25519 the card names the host command |
| Approvals inbox | waiting requests with who (registered device or agent name and person first, with ids beneath; names are quoted and display-escaped as other people's text), connection, op, targets, risk labels and the write's content; deny with a reason from the list; approve on the request's page, alone or together (groups by account, service and action with "approve all", [Approvals in bulk](#approvals-in-bulk)); live updates; history with filters (status, connection, op, requester, days) | phone layout first, every action on the keyboard (`j`/`k`, `o`, `x`, `d`, `?`). The approval page renders the **approval statement** the passkey signs ([08](08-approvals.md#approval-fatigue)), not a separate summary, and enables Approve once every statement was on screen. Targets and bodies go through the outbound normaliser, and confusables and hidden characters are shown visibly ([04](04-threat-model.md#approver-deception)) |
| Device confirm | enter or confirm a device-flow code, see which machine and client asked, untick scopes it doesn't need | the page shows the client (for a pairing: that an agent asks for a login of its own), address and requested level, and each requested scope with a plain-language description. Once approved it says to go back to the terminal, and no longer when the code would have ended. The approver may narrow the scopes: the device gets exactly the ones left ticked, the step-up covers them, and `kelso login` prints what was granted and what wasn't |
| Devices | the CLIs the user signed in and the agents under them, the web session or an app that made them: name, client, signed in, last used and from where, level, scopes, connections with what it may do on one that has a [limit](05-identity-and-tokens.md#limits-on-one-connection), whether it also reaches connections added later, with "Change" for an agent that has a login of its own, the [bundles](05-identity-and-tokens.md#access-bundles) it was made from or follows, and when it ends, with *keep it* where that is near, *keep until I end it* (a passkey) and the way back, and for an agent with a chosen end *take this end off* (a passkey); for an agent with a login of its own *new key* (a passkey), which says first what stops at once and what stays, and then shows the [code](05-identity-and-tokens.md#resetting-an-agents-credentials) with the command for the agent's machine; beside colleagues also *hand over* (a passkey), which [offers the agent to the workspace](05-identity-and-tokens.md#handing-an-agent-over) and says first what goes with it, what stays and what stops, and while it is offered *take it back*; for a CLI also [who is behind it](05-identity-and-tokens.md#the-use-of-a-caller), which its person can state with a passkey; one whose work session was closed shows as stopped, to be removed; sign one out (a CLI takes its agents with it); the code entry for a waiting `kelso login`; the agents of the workspace that name the person as whom to ask; the person's access bundles, to make, edit and delete | "last used" is the last sign-in or token refresh (access tokens live 10 minutes), recorded at most once a minute. Signing out is narrowing: the session suffices. The same list is `kelso devices list` after `kelso login --admin`, with the connections and limits; `kelso devices keep` keeps one that would end for lack of use, or takes the chosen end off (`--without-end`) |
| Connect a CLI or agent | the CLI first: where the installer put it, and the builds for other computers; then the `kelso agent pair` line, which needs no sign-in of the CLI; then, as optional, the exact `kelso login --gateway … --gateway-identity kelso-gw:…` line with a copy button, and a login for an agent made here (name, connections, from access bundles too when the person has one, as a copy (preselected) or following them, what it may do on each: everything, only read, or chosen kinds of actions, whether it may only read everywhere, scopes, when it ends: unused, only when the person ends it, or at a chosen time, `kelso mcp` and/or `kelso call`) | with a certificate that no public authority vouches for the line also has `--tls-binding-only` (`Me.install`, which only a web session gets), and at a localhost address the commands start with the path of the CLI there (`Me.install.cli`), since a bare `kelso` may be none or another one; the identity comes from discovery, so it protects the CLI against a different server at this address later, not against this one; the page says to compare it with the installer's "Gateway identity" line when someone else installed the gateway. Downloads are the release's builds copied by the installer (`serve --cli-downloads`), served as public attachments, with links to the release's licences and third-party notices. Their checksums come from the same gateway, so they catch a broken download only; the page says so and points to the release's signed `SHA256SUMS` ([ADR-0029](../adr/0029-release-signatures.md)) for real verification. The agent's P-256 key is generated in the page, registered with its thumbprint, and the login (step-up) is bound to it; the page shows it once as a file for `kelso agent import` and keeps no copy |
| Consent (`/authorize`) | where `/oauth2/authorize` sends the browser (`kelso login --admin`): sign in, see the client, resource, level and scopes, choose how long an admin session lasts (15 min, 1 h, 8 h up to the operator's cap, preselecting what `--ttl` asked for; the step-up names it), then allow with a passkey step-up or deny; for `kelso login --admin --remote`, which `kelso browser setup` also starts, a warning that names both commands (the request does not say which one ran, and its word would prove nothing), when the device signed in, where and when it started the request, and a field for the check its terminal shows, which must match before Allow (the page never shows the check) | the gateway re-checks the request on each call and returns the redirect back to the client; the page follows only an http(s) URL. For a registered app it also lists the connections the app may use, and under **Connections you add later** a checkbox per service, unticked on a first consent ([27](27-platforms-and-tenancy.md#connection-grant-rules-for-apps)); the step-up names both |
| Copy the code (`/cli/code`) | where the consent sends the browser for `kelso login --admin --remote` or `kelso browser setup` (the browser on another machine): shows `<code>.<state>` to paste into the terminal with a warning never to send it, or the refusal | reads the response once and drops it from the address bar; shows nothing for another issuer and only known error codes, never text from the query; the code is useless without the CLI's PKCE verifier and DPoP key ([05](05-identity-and-tokens.md#authorization-server)) |
| Connections | list, status, the new-connection and adopt forms (no service is chosen for the person while there are several; the form asks for the service, the label and the access, and what has a default, such as the broker group, is folded under **Advanced settings**, which names what is in it; for a connector whose fence takes a host, the new-connection form asks it with the manifest's description, shows where the credential will be sent, and says whether the host is the provider's, created with the step-up, or the owner's own, confirmed with a passkey over the statement the page decodes itself, [26](26-owner-confirmed-connections.md#4-gateway-and-admin); the permission shortcut is explained with the connector's own ops, by action category: reads, writes, writes other people see, risky actions; for each, whether it runs, asks the owner, asks a reviewer, asks a person with a passkey, or is refused, from [30 Shortcuts](30-agent-permissions.md#shortcuts)), connect (OAuth at the broker, in a new window or this tab, with the result shown on the connection's page: connected as the account, or why not, with "Try again"; sealed token entry) the token form first, where a token works, with sign-in by an OAuth app of one's own folded beside it as the other way; with the connector's setup guide (folded under "Replace credential" once an account is connected, and opened again by a sign-in that failed); for an OAuth connector the guide is a three-step wizard, create the app at the service (its console pages, this gateway's callback URL with a copy button, the scopes and consent-screen settings), give the broker the client ID and secret, then test the sign-in, which picks the kind of sign-in when there are several, opens the step that fixes a failure with the service's own explanation, and lists every error it can explain ([06](06-broker-protocol-and-grants.md#the-setup-wizard)); the connection's page leads with "connected as <account> · checked <time> · ok/failed", says what `unknown` and each failure code mean, and offers "Check now" ([06](06-broker-protocol-and-grants.md#identity-probe)), adopt locally created connections, rename (step-up; the policy holds the id and stays as it is, [07](07-policy-model.md#policy-lifecycle)), rotate, disable, remove | secrets are sealed to the broker in the browser ([06](06-broker-protocol-and-grants.md)); write-only fields. "Remove" marks the gateway row removed and disables the broker record. The record keeps its account pinned until the broker host runs `kelso-broker connection delete --connection <id>`, which also destroys the secret; the screen and the removed connection's page show that command ([06](06-broker-protocol-and-grants.md#account-pin-and-the-account-index), [06](06-broker-protocol-and-grants.md#who-can-change-it)). The OAuth app's client id and secret can be entered here like a token (sealed in the browser with the client id, passkey step-up), with one line on the trade-off and the stricter `kelso-broker credential set --slot app` command for the broker host next to it ([06](06-broker-protocol-and-grants.md#oauth-apps-and-callback-routing)). Disabling is one-way from the UI; the screen shows the local command to re-enable |
| Confirm a connection (`/confirm-connection/{id}`) | where `kelso connections create` sends the owner for a self-hosted host: see the connection the passkey will confirm (decoded from the statement's own bytes: label, connector, scope, config, the fence URLs, the whole ceiling, the broker and the expiry), type the check code the terminal shows, confirm with a passkey ([28](28-cli-owner-confirmations.md)) | the page recomputes the challenge and refuses options over another one; the button is enabled only when the typed code is the code of the statement the page decoded; the page never shows the code |
| Sign-in result (`/oauth-done`) | where `/oauth/callback` sends the browser: in a window the connection's page opened, it tells that tab on a `BroadcastChannel` (same origin; unaffected by the service's Cross-Origin-Opener-Policy, which cuts `window.opener`), which shows the result and acknowledges, and the window closes or says it may be closed; with no answer it goes on to the connection's page, which shows the result | codes only from the query, mapped to fixed text; the connection's page accepts a message only while its own sign-in window is out, and only for its connection; the window is opened blank, its opener cleared, then sent to the service; "Account connected" shows only for a sign-in this tab started (its pending state in sessionStorage, at most 15 minutes old) and once the reloaded connection shows a newer check, so a link that says `result=connected` claims nothing |
| Health | per connection: working, needs attention, failing, unknown or inactive; the credential (probe, how it was set, expiry when known), the broker's tunnel (offline: when it was last seen, and why the gateway refuses it if it does), the last successful call, the last failed one (error code, refusal, op, call id and the problem's safe detail), the service's rate limit, about how much of its [daily limit](09-connectors.md#a-daily-limit) is used, the watches and their event sources with the last event; every issue with one fix: sign in again, paste a new credential, add one, check now, a policy rule (with the `kelso policy explain` line), the broker's page, adopt, or the broker-host command | pending connections need attention until adopted; disabled ones are inactive. The gateway decides the issues and fixes; the page and `kelso connections status` show the same report. Call outcomes come from `connection_activity`, written in the call's audit transaction ([11](11-data-model-and-keys.md)): no secret, no body, no upstream text: codes, the op, the call id that names the audit entry, and the problem's safe detail (a rule id, a path or a refusal code, never values; at most 200 characters) the caller already got. Polls are background calls |
| Brokers | groups (explained in one paragraph: interchangeable brokers serving the same connections; labels and assurance are what policy tests), join tokens, pending brokers, presence, assurance level, ceilings; edit a group's name, labels and required assurance; name a broker; move a broker to another group, first saying which connections move with it and what changes for them ([03](03-deployment-and-topology.md#broker-groups-and-binding)) | joining, group changes, renaming and moving need step-up; each is audited (`broker_group.updated`, `broker.renamed`, `broker.moved`). A pending broker is approved by typing the SAS its host printed (never shown on the page); the step-up names the broker, host, address, waiting time and group. The UI narrows ceilings; for widening it shows the `kelso-broker ceiling apply` command to run on the broker host |
| Policy | the active version (author, time, its rules grouped by every connection and each connection with its preset, its lint findings and save-time warnings); the versions with a line diff against the active one, and activate (a rollback included); an editor for the next version, checked as it is typed (the first error with its line, then the lint findings of [07 Lint](07-policy-model.md#lint), each with a "go to line" and, where there is one, its fix); a form for the common rules (allow one explicit op on a connection, read-only, ask for writes, optionally only for one app's calls); "Test against recent decisions" (the dry run, the last 7 days); save as a new version | the editor and form never store anything: saving creates a version, activating it is a separate step. Activating a version that widens the active one takes a passkey step-up whose dialog names the version it replaces and why it widens; the request carries the active version's ETag, so an activation over a newer active version fails. A connection's page lists its connector's explicit ops with their coverage by the engine's matchers ([07 Coverage](07-policy-model.md)): needs a rule, some calls, allowed or asked, refused, with the rules that decide; "Add rule" opens this page with the narrow allow for that op drafted. "Explain a call" picks a connection, one of its ops, a what-if caller (kind, level, app; empty is the admin) and an input, and shows the outcome, the deciding rules, every matched rule, and the floor, taint and hard limits, from the gateway's engine against the active version or the draft; an answer for other choices is never shown as the current one's. The editor's condition reference lists the `when` variables and functions, examples to try or copy, and a field that compiles a condition as it is typed (in a one-rule document of the chosen outcome, scoped to an op when one is given); a check error in a `when` points to it |
| Agents: what agents may do | the four categories with their three-way controls, the summary sentence, shortcuts, the protection against steering, Advanced per service and action; proposed change sets and setup mode | [Agent permissions](#agent-permissions) below; change sets and setup mode built, the rest designed |
| Apps | the user's connected apps: when the access ends, with the same choices as on Devices, scopes, connections and grant rules, each connection or rule removable with one click, one more added with a passkey, and Revoke; for an admin the registrations ([ADR-0031](../adr/0031-registered-app-clients.md)). A connection's page shows the same per connection ("Apps that may use it"), and says which app sent the user there by an [add-account link](27-platforms-and-tenancy.md#the-add-account-link), with the way back | the app is named from the user's own consents, never from the link; the way back is offered only when the gateway accepts it for the app |
| Tokens and clients | apps, PATs, token families, work sessions, revoke | mint shows a token once, then never again. Devices and agents have their own screen (Devices) |
| Content | withheld items, releases, data rules, masking profiles | real values only with a session and the step-up setting of [10](10-content-pipeline.md) |
| Browser profiles, from Connections | create with a name and an automatically selected sole worker; list and open a profile; rename, pause/resume, change sites, delete, review uncertain provider runs | [38](38-browser-sessions.md#managing-profiles-now); all public sites and ordinary connection permissions by default; a single passkey review for deletion or release; confirmed deletions leave the list, unconfirmed removed profiles can be put away without claiming destruction |
| Audit log | search (kind, From and To days, kept in the page's query), entry detail with the current names of the people, devices, agents and connections that the reader's other pages show (each list read once; an id without a name stays) and the ids in the raw entry one click away, for a refused call whose limit it was and where it can be changed, checkpoints, verify, witness status, erasure | verify runs in the browser against the API's proofs as well as on the server |
| Users and roles (basic) | invite, roles of [14](14-team-mode.md), shared and personal connections, leave procedure | owner transfer needs step-up by both owners |
| Team: agents of the workspace (`/team/agents`) | the [agents that belong to the workspace](05-identity-and-tokens.md#agents-of-the-workspace): what each may use, when it was last used and from where, whom to ask about it, when its login ends, with *keep it*; make one, change its connections, give it a new key, name another person to ask, end it; what members offer, with *accept* (a passkey) and *decline* | for owners and admins; whatever gives an agent more takes a passkey, taking connections away and ending it don't. The page names the [rules about roles](07-policy-model.md#no-role) that hold for them, or open nothing for them, before the button. An agent whose access has ended stays listed, and a new key brings it back. Somebody alone in the workspace sees the tab only once there is such an agent |
| Workspaces ([29](29-workspaces-and-teams.md#web-sessions-and-the-switcher)) | the **switcher** (enter another workspace by passkey or its provider; sign out of one), "continue with your work e-mail or workspace" discovery on the sign-in page, the inbox across workspaces labelled by workspace; admins: workspace name and slug, identity providers, require SSO, domains, join requests | hidden while the account has one workspace; URLs carry the workspace as `/w/<slug>/…`, and plain paths resolve to the only one |
| Tier-2 MCP servers | import, classify, accept tools by `tool@hash`, stop | tool descriptions shown as plain text |
| Settings and health | instance info, build digest, release verification status, plugin endpoints, backups status | read-mostly |

Until they connect their first device or agent, a new member's Home links directly to Connect a CLI or agent and to Team. An approval list offers **View request**
when the person cannot decide it, and **Review and approve** when they can. A device's address is labelled as what
reached the gateway; it may belong to a container or proxy and does not identify a computer or person.

### Pair an agent

`kelso agent pair` opens the existing device confirmation page with `agent=1`. It shows the name and machine as
quoted text chosen by the requester, then the reserved id and key fingerprint. The person compares these with their
terminal; **This wasn't me** ends the request. Personal accounts, including later ones, are selected by default;
**Only this account** is one click away when the command offered an account. Including workspace or other people's
accounts is a separate choice. One passkey confirmation shows the gateway's exact rights, reach, machine and key.
The agent's machine then collects its own login and offers the shown Claude Code and codex setup commands. A personal
CLI login is not a prerequisite. The existing login-file flow remains available.

### First account for an agent

When there is no connection or client yet, Home leads with **Connect an account for my agent** from the start: while the
broker that the installer approves is awaited (two minutes at most) the button waits and the card says for what, and
**Show the setup steps** is there for a broker elsewhere. The ordinary pages remain available. Once the setup is over,
Home names the permission setting in force. The new-connection form keeps its service, broker and account controls; it
suggests a label and folds the permission choice into this visit. A first, unset workspace offers **Full access** with
**Ask for changes** one click away. The full-access warning names reading, changes, sending, deleting and sharing
without asking, including direct requests and service tools, the workspace defaults and future connections, and the
broker limits and policy refusals that still apply. Existing settings stay unless the owner chooses a change. Stricter
and custom settings remain on Permissions.

Changed permissions use their own gateway review and signature; unchanged settings cause neither a write nor a
confirmation. The connection record and sealed credential retain their existing separate confirmations. After a changed
permission setting is saved, the page says that one of two confirmations is done, keeps the choice marked and brings the
second one into view. A failed connection leaves saved permission settings in place and says so. Changing any form
choice discards its prepared confirmation and any preparation still under way. An incomplete connection remains at its
own URL with the credential form, which comes first on the page, and existing provider sign-in flow; it does not offer
pairing until its credential works. Then the pairing card comes into view with the focus, unless the person has typed in
the last seconds; with reduced motion the page doesn't glide. Websites link to `/connections/website` and its existing
browser-worker setup, without another website flow.

A working account offers pairing directly until its person has an agent, even after a provider returns in this tab
or the first tab closes. Later it keeps a small **Pair your agent** link to the same card (`?for_agent=1`); this
presentation needs no stored journey marker. The account's health, rather than a callback code, decides when it works.

The working account offers `kelso agent pair` with the gateway identity, account id and a separate agent directory.
Options come before `--` and the name, so a name beginning with a hyphen remains a name.
The agent's key is made on its machine. The CLI handles interruptions and offers client registration; the page also
shows both Claude Code and codex commands with `KELSO_CONFIG_DIR`. The person finishes by asking the agent for an
available action and one read request. Personal CLI sign-in is optional. Recovery remains available on Account and
is offered on Home once a connection works.

### Agent permissions

Built in the web admin ([30](30-agent-permissions.md#permission-settings),
[ADR-0044](../adr/0044-agent-permissions-by-category.md)). **As built:** the page is **Permissions** in the main
navigation at `/settings/permissions` (`?connection=<label>` opens that service's block); the navigation's one item
covers it and the policy editor, which share a two-tab switch (*What agents may do* · *Policy rules*), so the header
stays on one line, in the browser's language when kelso ships it (English only so far), with the category names,
action labels and summary from the gateway in the same language. The protection against steering is a switch for the
workspace and a three-way *As above / Off / Ask* per service. Under the rows, **What changes** compares the
gateway's preview of the saved settings with the draft's, action by action ("Will run without asking: …"), and says
whether saving loosens anything. On a phone the service blocks open in place rather than as full-screen sheets. Not
built yet: the same block on each connection's page, the per-row "A policy rule asks before …" (the page names the
rules that apply, with a link), the read-only view for members in a team (reading the settings needs `admin:policy`,
as changing them does), and the summary's count of exceptions. One page, **Agents → What agents may do**
(`/settings/permissions`), for the workspace, and the same block on each connection's page for that service. It
replaces the preset picker of the new-connection form, which shows the workspace's settings for the new service with
"Change for this service".

**Desktop.**

```
What agents may do                                              Shortcuts: [Read only] [Ask for changes]
                                                                           [Balanced ✓] [Full access]
┌──────────────────────────────────────────────────────────────────────────────────────────────────────┐
│ Agents can read and write; they ask before messaging people or deleting.                             │
└──────────────────────────────────────────────────────────────────────────────────────────────────────┘

 Read          See issues, messages, files and mail.             [ Allowed ✓ | Ask me | Forbidden ]
 Write         Create and change things inside a service:        [ Allowed ✓ | Ask me | Forbidden ]
               label an issue, move a card, save a draft.
 Outward       Reach people: send mail and messages, comment     [ Allowed | Ask me ✓ | Forbidden ]
               where others read, publish.
 High-risk     Delete, make changes that can't be undone, or     [ Allowed | Ask me ✓ | Forbidden ]
 actions       give someone access: delete an issue, merge,
               pay, share a document.

 Protection against steering agents through other people's text   [ Off | Ask ✓ | Per service ]
               Partial protection: kelso asks before an agent that read other people's text through kelso
               sends or publishes. It can't see what agents read elsewhere, or stop data leaving through
               tools that don't go through kelso.

 ▸ Advanced: per service, who confirms                                          2 services differ

 Always yours  Credentials, keys, these settings, new connections, trust and other people's approvals.
               An agent can change some of them, but only after your passkey: when you confirm what it
               proposes, or for a short time in setup mode.
```

- **Rows.** Four rows, one per category, each with a three-way segmented control (`radiogroup`, arrow keys move,
  the selected segment has a check mark as well as a colour) and a one-line explanation under the name that uses the
  connected services' words where it can. Hovering or focusing a segment shows what it means in one line below the
  row: *Allowed* "Agents do it without asking. Every call is still logged."; *Ask me* "Agents wait until you
  confirm."; *Forbidden* "Agents can't do it; they're told why." On *Risky actions*, *Allowed* adds "kelso can't
  undo what an agent deletes, pays or shares."
- **Summary sentence**, live, at the top: built from the four values in plain words by the gateway
  (`POST /v1/admin/permissions/preview`) so the app, the CLI and a client app say the same thing: what agents can do,
  what they ask before, what they can't, and the exceptions ("Agents can read and write; they ask before messaging
  people or deleting. In Mail they can't send anything."). Translated through the message catalog like every string.
- **Shortcuts** as chips above the rows, named for people: *Read only* (`read-only`), *Ask for changes*
  (`approve-writes`), *Balanced* (`trusted-writes`, marked "default"), *Full access* (`full-access`); *Reviewer assists*
  (`reviewer-assisted`) sits under Advanced, beside who confirms. *Balanced* is the one default ([30
  Shortcuts](30-agent-permissions.md#shortcuts)). The new-connection and adopt forms start at *As the workspace*, no
  shortcut of the connection's own, say in place what the workspace's permissions do now (`workspace_permissions` of the
  connector list, which a member may read too), and mark *Balanced* as the default among the shortcuts they offer. A
  chip is checked when the four rows match it; otherwise a *Custom* label shows. Choosing a chip moves the controls and
  the summary but saves nothing.
- **Before the first connection** the page shows the defaults and saves what is chosen, so that a workspace can be
  read only, or fully open, before an account is connected. Every connection added later follows it. The defaults can
  be kept with a button, which saves them as the workspace's choice.
- **Saving.** Changes are a draft until **Save**. A tightening saves at once. A loosening opens the passkey dialog,
  which lists the changes category by category ("Risky actions: Ask me → Allowed") and the summary sentence after
  them; *Full access* shows its warning there ([30](30-agent-permissions.md#shortcuts)). From a CLI with a
  software key the same dialog is the browser hand-off page.
- **Still held back.** Where all four are allowed and [how far that reaches](30-agent-permissions.md#how-far-allow-reaches)
  is set stricter, one line under the shortcuts names what stays shut, with one button that opens it. The four settings
  themselves are in Advanced, for all services and in each one's block.
- **Protection against steering** ([30](30-agent-permissions.md#protection-against-steering)) is a three-way
  control under the rows with its honest description always visible, not in a tooltip. *Per service* moves the
  choice to each service's block in Advanced. *Off* is a loosening, with a touch.
- **Rules that win.** Where a policy-editor rule is stricter than a row, the row says so under its control ("A
  policy rule asks before GitHub merges · View rule").
- **Always yours** is a fixed block at the bottom, not a control: the kelso changes no setting delegates, with a link
  to proposed change sets waiting for review.

**Advanced** (a disclosure, closed by default; its header says what differs):

```
 ▾ Advanced
   Services                                         Read      Write     Outward    High-risk
   GitHub · github-org                              ·         ·         ·          Forbidden      [Edit]
   Mail · mail-work                                 ·         ·         Forbidden  ·              [Edit]
   Calendar · cal                                   ·         ·         ·          ·              [Edit]
   (· = as above)

   GitHub · github-org                                                               [Reset to workspace]
     Read         as workspace: Allowed      [ Allowed ✓ | Ask me | Forbidden ]
       List issues and pull requests ............................. as Read
       Read files in repositories ................................ as Read
     Write        as workspace: Allowed      [ Allowed ✓ | Ask me | Forbidden ]
       Label issues .............................................. as Write
       Move issues between statuses .............................. as Write
       Create branches ........................................... [ Allowed | Ask me ✓ | Forbidden ]
     Outward      as workspace: Ask me       [ Allowed | Ask me ✓ | Forbidden ]
       Comment on issues ......................................... [ Allowed ✓ | Ask me | Forbidden ]
       Open pull requests ........................................ as Outward
     High-risk    this service: Forbidden    [ Allowed | Ask me | Forbidden ✓ ]
       Delete issues ............................................. as High-risk
       Merge pull requests ....................................... [ Allowed | Ask me ✓ | Forbidden ]
     Explicit (need a choice before agents can use them)
       Search all repositories ................................... [ Allowed | Ask me | Forbidden ] not set
     Protection against steering   as workspace: Ask   [ Off | Ask ✓ ]

   Who confirms        Write, Outward: [ Only me ✓ | Me or a reviewer agent ]    High-risk: always a person
```

- **Per service**, the table first shows only where a service differs from the workspace; **Edit** opens the
  service's block, which repeats the four rows and lists the service's **actions** under each, by the label and
  description from the connector manifest ([09](09-connectors.md#operation-definition)), in the UI's language
  (English when a connector has no translation; kelso ships English only so far). An action follows its category
  ("as Write") until set; setting it shows the three-way control, and "as Write" brings it back. The description is
  the action's tooltip and its screen-reader description. Actions with the same label are one row.
- **Explicit ops** have their own group with no default: agents can't use them until a choice is made. Unmatched raw
  requests and tier-2 tools are not listed here; they need a policy rule, as `allow` never reaches them.
- **Changed since you set it.** An action whose override stopped applying because a new connector version put it in a
  stricter category shows that line and its category's control until the person sets it again.
- In a team the page is the admins'; members see it read-only.
- The summary sentence counts the exceptions ("… 3 exceptions in GitHub").

**Phone** (below 640 px): one column, the segmented control under the row's name and explanation at full width,
three equal segments with short labels; the summary sentence stays at the top and sticks under the header while
scrolling; shortcuts become a horizontal scroller; Advanced lists services as rows that open a full-screen sheet per
service, with each category as a section and each action as a row whose value opens a three-option bottom sheet.

```
┌───────────────────────────────┐
│ ← What agents may do          │
│ Agents can read and write;    │
│ they ask before messaging     │
│ people or deleting.           │
│ [Read only][Ask…][Balanced ✓]›│
│                               │
│ Read                          │
│ See issues, messages, files   │
│ and mail.                     │
│ [Allowed ✓][ Ask me ][Forbid.]│
│                               │
│ Write                         │
│ Create and change things      │
│ inside a service.             │
│ [Allowed ✓][ Ask me ][Forbid.]│
│                               │
│ Outward                       │
│ Send mail and messages,       │
│ comment, publish.             │
│ [Allowed][ Ask me ✓ ][Forbid.]│
│                               │
│ Risky actions             │
│ Delete, irreversible changes, │
│ give someone access.          │
│ [Allowed][ Ask me ✓ ][Forbid.]│
│                               │
│ Protection against steering › │
│ Ask · partial protection      │
│                               │
│ Advanced                    › │
│ Always yours                › │
│ ┌───────────────────────────┐ │
│ │           Save            │ │
│ └───────────────────────────┘ │
└───────────────────────────────┘
```

**Change sets and setup mode** ([30](30-agent-permissions.md#agent-driven-setup)). Built as a third tab,
**Changes**, next to the permissions tabs (Permissions in the main nav stays current on it). `/change-sets` lists the
sets, those waiting for the person first, with their state (applied, denied, expired, narrowed, undone, or from setup
mode). `/change-sets/{id}` shows, in order: **What kelso checked**, which the gateway worked out from the changes
themselves (what loosens what agents may do, or that nothing does); the agent's title and notes, labelled as its own
words that kelso didn't check; and each change with its diff (a policy as a line diff, other changes as their
fields), a "loosens" tag and an **Include** box. **Confirm with passkey** applies the set in one step-up; with
boxes unticked it reads "Confirm N of M" and first narrows the set (a new set replaces it), then the touch confirms
the narrowed one. **Deny** asks once and needs no touch. After applying, broker join tokens are shown once, here
only, and **To finish** lists the steps the touch can't cover (credentials, OAuth sign-ins, broker-host commands).
A set offers **Undo all** (and **Undo** per change) with a passkey while one of its changes is applied; changes that can't be reversed say
"undo by hand". A set confirmed over a newer policy fails and asks the agent to propose again.

**Setup mode** is turned on at `/setup-mode`: an agent picker (the person's signed-in agents), a 15, 30 or 60 minute
choice, what the agent may do while it's on and what it never may (trust, classifying unknown requests, turning
steering protection off, approvals, tokens, credentials), and **Turn on with passkey**. While it's on the page
offers **Extend** and **End now**, and a banner under the header on every page names the agent and the time left
with **Review what it changed** and **End now**. When it ends the page says why and links to the set of what it
changed, which has **Undo all**. Not built yet: the Home card for a waiting set, turning setup mode on from an
agent's row on the Devices screen, and the two-person rule (a workspace with it offering change sets only).

### Approvals in bulk

Built ([30 Approving in bulk](30-agent-permissions.md#approving-in-bulk)); until action labels exist a group names
its op id. "1 new, not included" is not shown: the review page lists the requests it was opened with. The inbox
groups the pending requests the person may decide; there is no setting behind it.

```
Approvals                                                               [ Approve all 23… ]
 Work mail · Send mail                    6   ›
 GitHub org · Label issues               14   ›
 GitHub org · Delete issues               2   ›
 Calendar · Create events                 1   ›
 One by one
   Jane's agent · GitHub org · Merge pull request    another member's request   ›
   Work mail · Send mail          after reading an untrusted mail (steering)  ›
```

```
← GitHub org · Label issues (14)
 [✓] *triage-agent* · Label #412 "Login fails on Safari" as bug
 [✓] *triage-agent* · Label #413 "Docs typo" as docs
 …                                                      (all 14 listed; content a tap away)
 1 new request arrived, not included                                  [ Show ]
 [ Deny 14 ]                                            [ Approve 14 with passkey ]
```

- **Groups** by account, service and action, with counts, from the gateway's `group` on each request. Requests that
  can't be grouped (another member's, internal ops, ones held by the protection against steering) are listed under
  *One by one*, each with its reason, and open their own page.
- **Opening a group lists every request** with who asked, the summary, targets and recipients and risk labels, the
  content a tap away; all ticked. Approve is enabled once the whole list was on screen, as for a single statement.
- **One touch approves exactly the ticked requests**: the button names the count, the page builds the batch statement
  when it is pressed, and a request that arrives meanwhile is shown as "not included" and stays pending. More than
  20 are approved in parts ("Approving the first 20 of 140").
- **Approve all** opens the same list for every groupable request, grouped with headers, and approves them with one
  touch over one statement.
- **Phone**: groups as rows; a group opens full-screen with the list and a sticky Approve button at the bottom.
- The CLI approves one request per touch; `kelso approvals list` shows the groups and links to the inbox.

### Authentication to the API

- The admin is same-origin with `/v1`. It signs in with a passkey and gets the `__Host-` session cookie of
  [05](05-identity-and-tokens.md#human-authentication) (`Secure; HttpOnly; SameSite=Strict`, 2 h idle, 12 h
  absolute by default, configurable per gateway).
- At sign-in the page creates a **non-extractable WebCrypto key** and the session is bound to it, so every API call
  carries a DPoP proof. A stolen cookie on its own is not enough to make calls.
- **The session survives reloads, typed addresses and new tabs.** The key is kept in IndexedDB as a non-extractable
  `CryptoKey` (Browser storage below). At load the page reads it and asks `GET /v1/me`; the gateway answers only for
  the live session bound to that key, and a `401` deletes the key and shows the sign-in page. Tabs share the key and
  the cookie; sign-out in one tab tells the others on a same-origin `BroadcastChannel` (naming the session's key, so
  a tab that signed in since keeps its newer key and session), and they show the sign-in
  page too. Before a tab acts on its own idle deadline it asks the gateway (a background call that doesn't count as
  activity), so an idle tab never signs out a session another tab keeps alive. Passkey step-up for widening actions
  is unchanged: a restored session can stop things, never widen them without a touch.
- CSRF defence on every non-GET request: SameSite=Strict, `content-type: application/json`, a custom request header,
  and an `Origin` check against the configured origins. The gateway also checks `Host` against the same list, which
  stops DNS rebinding.
- An idle warning appears two minutes before the session expires. Sign-out and "sign out everywhere" revoke the
  session at the gateway. The page keeps the session's key until that request has been sent and signed, and sends no
  request without a proof. When the gateway didn't confirm the sign-out (it was unreachable), the sign-in page says that
  the session may still be live there until it expires.

### Security requirements

These are tested and release-blocking:

- **CSP** on every page: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src
  'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for
  'script'; trusted-types kelso`. No inline script, no inline `<style>`, no `eval`, no CDN. Trusted Types have been
  Baseline in all major engines since early 2026 (Chromium, Safari 26, Firefox 148). The policy named `kelso` admits
  no data-derived HTML.
- **Build check** (CI, blocking): the built `index.html` has no inline script or style, the loaded bundles have no
  `eval`/`Function()`, and the source uses no raw-HTML API (`dangerouslySetInnerHTML`, `innerHTML` and the like).
  Scripts carry Subresource Integrity hashes.
- **Other headers:** `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`,
  `Cross-Origin-Resource-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `Permissions-Policy` with everything
  off except `publickey-credentials-get/create=(self)`, `Cache-Control: no-store` on API answers, HSTS when served
  over TLS. No CORS on the admin origin unless an admin lists app origins
  ([13](13-public-api-and-integrations.md#third-party-app-integration)).
- **Untrusted text** (tool descriptions, account names, log summaries, service content in previews) is always
  rendered as text. It is never Markdown or HTML, and links are never built from it. Long values are cut, with a
  "show all" control that still renders text. Markers such as `[kelso:removed otp]` are rendered as styled tokens from
  the `screening` block, never by parsing text.
- **Connector setup guides:** each first-party connector has a guide per auth variant next to its manifest
  (`api/manifests/<id>/setup.yaml`, display only, outside the enforced manifest and its digest; a test requires one
  for every variant). The gateway returns it with the connection (`Connection.setup`, joined with the manifest's
  kinds and scopes) and the connection page shows it as numbered steps: the service's pages to open, this gateway's
  callback URL and address, the scopes, where the client id and secret are, which token to paste, the broker host's
  commands, each with a copy button, and what the person sees once it worked. Links come from the admin bundle's
  copy of the guides, never from the gateway's string.
  Before a new connection has an account, its tools panel explains a missing credential as setup still to do. It
  reloads when the account appears and offers a retry; failures of an existing account and unrelated failures stay errors.
- **Write-only secret fields:** they are never filled from a read. Their value is kept out of component state, URLs,
  drafts and storage. It is sealed with HPKE to the target broker's key in the browser, for the servers the form shows
  ([06](06-broker-protocol-and-grants.md#a-credential-is-for-one-destination)), cleared on submit, on unmount and when
  those servers change, and sent once. A canary test plants known secrets through every write route and asserts they never appear
  in responses, logs, rendered pages or browser storage, raw or encoded.
- **Agent launch commands:** after issuing a login that can use MCP, Connect gives the Claude Code and codex
  registration commands with the imported agent's own `KELSO_CONFIG_DIR`. The CLI gives the same commands after
  `kelso agent token`, with its actual saved directory quoted for the shell. API-only logins get no MCP commands.
- **Step-up dialog:** permission-setting reasons use plain English instead of configuration paths. Connection, action,
  pattern and tool identifiers stay quoted; every reason stays present, and an unknown reason stays whole. A connection that
  loosens as far as the whole workspace is named in the workspace's line instead of in one of its own. One with its own
  value for the setting, or a new one that starts from another value, keeps its line, which says from what to what. The
  admin shows its own dialog with the summary of the exact change before the OS passkey prompt. The gateway logs that summary
  with the step-up ([12](12-audit-log.md)). The OS prompt names only the site,
  so the dialog is what tells the user which action they are confirming. For a loosening of what agents may do (the
  permission settings, activating a policy version) the gateway's step-up options also carry every reason it
  loosens, in the page's language; the dialog lists them in full under its own account of the change, as what the
  passkey signs. The page loads them before enabling one confirmation: its own full account and every gateway line
  form one review list, without cutting action names or leaving any line out. Each change is shown once: where both name
  the same one, the page's "from → to" stands behind the gateway's line. That confirmation starts the passkey prompt.
  A challenge too close to expiry is refreshed on the click; unchanged
  gateway details proceed to the prompt, while changed details are shown and need confirmation again. The gateway
  heading applies only to its own lines, after the page's account. Adopting or creating a connection
  carries who may use it the same way (shared: the workspace's members; personal: only its owner and agents acting
  for them), and the dialog's own account names the choice too. An adoption also says when the account's details are not
  known ([06](06-broker-protocol-and-grants.md#change-proposals), Lost outcomes).
- **Recovery reminder:** after the first working connection, Home and the approval inbox remind its owner until the key is set or the reminder is dismissed. Its offered/hidden state is a browser UI preference scoped to workspace and owner, and remains when health later fails or cannot be read. Account offers the key before and after the reminder.
- **Browser storage:** only UI preferences (theme, table density), and the audit log's public integrity anchors: per
  gateway origin, the pinned audit log keys with their windows and the last checkpoint verified (signed note), so
  every later audit fetch must prove consistency with it, as the CLI does ([12](12-audit-log.md)). Since R2 also the
  admin's DPoP key, as a **non-extractable** `CryptoKey` in IndexedDB, so a reload doesn't sign out; it is deleted
  on sign-out, and at the next load after the session ended (a closed page can't delete anything; the gateway's
  session end already makes the key useless). Script running in the page could use the key either way, but can't
  export it through WebCrypto. The browser does write the key material into the profile's IndexedDB files, so a
  copied profile plus the cookie is a working session until it ends (idle 2 h, absolute 12 h by default, at most 8 h
  and 72 h); privileged actions still need a passkey step-up, and the Devices page shows when this browser's session
  ends ([04](04-threat-model.md)). No tokens, no other API data. The anchors live on the gateway's origin: they
  catch history rewritten in the gateway's database, not a compromised gateway serving modified page code, against
  which the CLI is the independent check. Storage is optional: reads and writes are wrapped, and without it the
  anchors last for the page only. The service worker caches only the static shell.
- **Agents driving browsers:** the docs recommend a browser profile that agents do not automate. Narrowing actions
  need only a session, so a hijacked tab can only stop things. That is all logged and reversible.

### Integrity of the served UI

A compromised gateway could serve a modified admin. This is the residual risk noted in
[04](04-threat-model.md#compromised-gateway) and [06](06-broker-protocol-and-grants.md). To make that visible:

- The UI assets are part of the reproducible, signed gateway build ([17](17-engineering-standards.md)). The release
  attestation lists their digests.
- Planned: `/.well-known/kelso` publishes the asset manifest, and a CLI command fetches the served assets and compares
  them with the signed release.
- Credentials that matter most go in through paths that don't trust the UI: the broker's local prompt or local
  OAuth start ([06](06-broker-protocol-and-grants.md#putting-a-credential-in)). A token pasted into the web admin is
  sealed to whatever broker key the gateway supplies. Against a compromised gateway, that path protects nothing. The
  connect screen says so next to the paste field, and it offers the local command instead.
- **Approvals signed on the web admin are not "what you see is what you sign" against a compromised gateway.** The
  authenticator signs a hash that the page computes, and the OS prompt shows only the site name. A compromised
  gateway could show one action and run another. In v1 that is accepted and stated in
  [04](04-threat-model.md#compromised-gateway): approvals are gateway decisions. Later, broker-verified approvals are
  signed only in an approver the gateway doesn't serve
  ([06](06-broker-protocol-and-grants.md#approvers-the-gateway-doesnt-serve)).

### Self-hosted phone approvals

The admin is an installable **PWA** (manifest and service worker). On the user's own network or VPN, a phone opens
the approvals inbox, signs in with a synced or hardware passkey and decides there. There is no Web
Push, but the gateway tells each user that requests wait through a channel the user owns: their own Telegram bot, an
ntfy topic or a Standard Webhooks endpoint ([ADR-0054](../adr/0054-approval-notifications.md); the Account screen's
"Approval notifications" card with "Send a test notification", and `kelso notify`). The message is a count and a link
to the inbox, never content and never a way to decide. The channel also says when agents, apps or devices of the user stop
working soon, with a link to the home page. The inbox polls while it is open.

## Other apps

Another app, open or closed, can show kelso's screens by using the packages below. It is a registered OAuth client
([13](13-public-api-and-integrations.md#third-party-app-integration)): it uses the public `/v1` API with DPoP-bound
tokens, holds no session cookie on the gateway's origin, and the gateway verifies every passkey ceremony itself.

## Shared open UI packages

| Package (npm, Apache-2.0) | Contents |
|---|---|
| `@kelso/sdk` | generated API types and client, auth helpers (device flow, PKCE, DPoP with WebCrypto, step-up), SSE and webhook helpers ([13](13-public-api-and-integrations.md#sdks)) |
| `@kelso/ui` | design tokens, accessible components (tables, forms, dialogs), the security components: `PlainText`, `SecretField` (write-only, HPKE-sealing), `StepUpDialog`, `ApprovalStatementView`, `ScreeningMarkers`, `JsonDiff`, `PolicyDiff`, `IdleWarning` |
| `@kelso/admin` | the admin's screens as composable route modules, plus the app shell that the open build uses |

- Lives in `web/` as a pnpm workspace (`web/packages/{sdk-ts,ui,admin}`, `web/apps/admin`).
- The packages follow the API's stability levels. Breaking changes to `@kelso/ui` or `@kelso/admin` follow semver, and
  an external app should pin exact versions.
- Accessibility target: WCAG 2.2 AA, checked in CI with automated audits plus keyboard-only and screen-reader
  journeys for sign-in, approvals and policy save.
- Strings go through message catalogs (ICU MessageFormat). kelso ships English only; the mechanism (a table per
  locale, `?locale=` and `Accept-Language`, `manifest.Locales`) is in place for the permission settings, the
  connectors' action labels ([Agent permissions](#agent-permissions)) and the translated screens, so a locale can be
  added later ([CONTRIBUTING](../../CONTRIBUTING.md)); right-to-left layouts are supported from the start (logical
  CSS properties).
- Tests: component tests, end-to-end journeys against a built gateway with fake services (`conformance/`), and the
  CSP/bundle and canary checks above. Screenshots at phone and desktop widths.

## Frontend stack

The project needs a stack that is mature, widely used, has a strong security record and a large contributor pool.
Frameworks that are young or maintained by one person are excluded. The stack must:

- work under the CSP above, including Trusted Types;
- run passkey ceremonies, HPKE sealing and DPoP in the browser (these need JavaScript in any stack);
- support a rich policy editor (structured rules, CEL validation, live dry-run diff);
- build to static files small enough to embed in a Go binary;
- be shareable as a component library with other apps.

| Stack | Adoption and contributors | Security under strict CSP / Trusted Types | Bundle and embedding | Shared component library | Fit |
|---|---|---|---|---|---|
| **React + TypeScript** (Vite build, no SSR) | the largest pool of front-end contributors and the most mature ecosystem of accessible headless components (e.g. React Aria) | escapes by default. Raw HTML only through an explicit prop that the build check bans. Works with Trusted Types when that prop and libraries that inject `<style>` are avoided; the check verifies this | runtime ~60 KB gzipped, a typical admin 200–400 KB gzipped, static files embedded with `go:embed` | natural: npm packages of components and screens | **recommended** |
| **Go `html/template` or `templ` + htmx** (server-rendered) | attractive to Go contributors. htmx is widely used but the pool for complex UIs is smaller | Go's contextual auto-escaping is excellent. htmx features that `eval` (`hx-on`, `js:` values, trigger filters) must be off, and inline style writes need care. WebAuthn, HPKE, DPoP and the policy diff still need hand-written JS islands, so there are two paradigms to secure | smallest client (~15 KB), but the gateway gains a server-rendering surface for the UI | weak: another app would need Go rendering against the API and shared templates across repos. The PWA needs JS anyway | good for a small admin, poor for a shared library |
| **Angular + TypeScript** | large, enterprise-heavy pool, fewer open-source drive-by contributors | strongest built-in story: a sanitiser by default and first-party Trusted Types support | heavier runtime and build. Embeds fine | good (Angular libraries) | solid runner-up if built-in Trusted Types support is the deciding factor |
| **Vue 3 + TypeScript** | large pool, mature | escapes by default. `v-html` must be banned. Runtime-template compilation needs `unsafe-eval` (use pre-compiled templates only) | small runtime, embeds fine | good (component packages) | viable |
| **Svelte 5 + TypeScript** | growing, smaller pool, mature compiler | escapes by default. `{@html}` must be banned. Compiled output works under strict CSP | smallest of the SPA options | good | viable, smaller pool |

**Decision: React + TypeScript + Tailwind CSS**, built with Vite to static files, no SSR, no CDN, embedded with
`go:embed`.

- **Components:** shadcn/ui on Radix primitives is the base. Its components are copied into `web/packages/ui` as
  source, so kelso owns and reviews them like its own code. The bar for visual design and interaction is at least
  that of base shadcn/ui: consistent spacing and type scale, light and dark themes, visible focus, keyboard support
  everywhere, and responsive layouts with the approvals inbox designed for phones first.
- **Styling:** Tailwind compiles to one static stylesheet at build time, so `style-src 'self'` holds. Design tokens
  (colours, radii, spacing) are CSS variables in that stylesheet.
- **Strict CSP and Trusted Types** stay as specified above. The build check fails on `dangerouslySetInnerHTML`, on
  dependencies that create `<style>` or `<script>` elements at runtime, and on any Trusted Types violation reported
  by the end-to-end tests, which run with the production CSP in report-and-enforce mode. A component that needs a
  runtime `<style>` element gets a static stylesheet instead, or is replaced.
- Preact with its compatibility layer stays an option if bundle size ever matters on small devices.

## Roadmap placement

What each phase of the build brings:

- **R1:** CLI (full); web admin with sign-in, approvals (phone layout), device confirm and connections. `@kelso/ui`
  security components with the CSP and canary checks. Policies are edited as YAML with `kelso policy test/explain`.
- **R2:** upstream sign-in and confirmations, users, invites and roles, connection members, the leave procedure,
  member-scoped audit views, content release in the approvals inbox, a read-only view of the active data rules.
- **R2b:** PWA install. Planned: the check of the served assets.
- **R4:** policy editor with preview and diff, content screens, tier-2 MCP screens, published npm
  packages, ICU catalogs, RTL, WCAG journeys in CI.
- **R5:** the approver for broker-verified approvals.
