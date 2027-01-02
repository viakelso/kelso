# Changelog

What changed for people who install kelso, write policies for it or build on its API. Versions follow
[semantic versioning](https://semver.org/); before 1.0 a minor version may break something, and says so here. What may
change in a contract, and how, is in [36 Contracts](docs/design/36-contracts.md).

## Unreleased

- A customer of a product who connects an account again but chooses another one at the service now ends that connect session with
  `failed` and `other_account`, as documented. It was `cancelled` and `access_ended`.
- Customers of a product can connect Telegram, Mattermost and GitLab by pasting a token on kelso's page, also for their own
  Mattermost or GitLab server. The browser encrypts the token for the broker, so the gateway passes on what it can't
  read, and the page shows whose token it was before the person goes back to the product. A wrong server or token is corrected in place.
  This needs JavaScript; signing in at the service still doesn't. The pool's host first admits servers with
  `kelso-broker pool sign-in-servers apply`.

- Customers of a product can connect a mailbox too, with its password or an app password, on the same page. For Gmail, Fastmail, iCloud,
  Yahoo, GMX and WEB.DE the address is enough; for other providers the page asks for the servers. Outlook.com and Microsoft 365
  don't take passwords any more, and the page says so first. The pool's host admits mail servers with the service `mail`.

- Changed contract: each way in `sign_ins` of `listManagedConnectors` has `method`, `oauth2` or `sealed`, and a connect session
  can fail with the reason `tries_exhausted`. A way with `sealed` is used like the others.

- Connecting GitLab with OAuth in a managed workspace works. Before, every such sign-in ended with an error of kelso.

- With Docker Compose the broker connects again by itself after the gateway, its container or the computer was restarted.
  Before, an installation on `localhost` lost its broker then: searches worked, calls didn't, until the broker's
  container was made anew. Run the installer again once to get this; data, connections and logins stay. The broker's
  container no longer shares the gateway's network, and can't reach Postgres now. `KELSO_BROKER_NETWORK` in `.env` is
  gone. If you put a broker pool of your own beside an installation on `localhost`, make its container anew after that,
  since it shared the gateway's network too: the installer names it and prints the command. Its volume stays.

- The installer checks the gateway's port before it writes anything. If another program uses it, the installer names an
  address with a free port. Before, it stopped half-way with Docker's message and left a folder, containers and volumes
  behind. An installation keeps its address; for one that was never finished the installer now prints how to remove it,
  once its database says that nobody enrolled and no broker joined. If the database doesn't answer, the installer says
  to look first.

- `kelso agent pair` adds kelso to Claude Code for every folder of yours (`--scope user`), as it did for codex, and
  replaces an entry from an earlier pairing. Before, Claude Code knew kelso only in the folder where the pairing ran.
  The output says how to limit it to one project. If you paired in other folders before, their own entries still count
  there: remove each with `claude mcp remove --scope local kelso`, run in that folder.

- At a localhost address the commands on the pages start with the path of the CLI that the installer put there, not with
  a bare `kelso`. Changed contract: `Me.install` in the API has an optional `cli`. The gateway reads it from
  `KELSO_CLI`.

- After you stored a connection's token, the page goes to "Pair your agent". The second confirmation of a first
  connection comes into view too, says "1 of 2 saved", and your choice of access stays marked. A connection without a
  credential shows the place for it near the top.

- `/enrol` asks for the enrol code alone. Signing in and the identity provider are a link away.

- Home says which permission settings are in force once the setup is over. While the installer starts its broker, Home
  shows the card for your first account at once and says what it waits for; before, another list stood there for some
  seconds.

- `--untrust-ca` removes the right certificate when two installations on one computer have a CA of the same name;
  before, it stopped for the older one. New CAs have names of their own.

- The installer ends with the address and the next step; what is for later comes before. Run again with the same version
  it says "Already on", not "Upgraded to". Its folder has a `.gitignore`, so that a repository around it doesn't take
  its keys.

- The passkey dialog for a token says in words what "sealed" and "number" are. The sign-in hint for a second gateway
  repeats the identity and `--tls-binding-only` that you gave.

- [Build a product on kelso](docs/setup/product.md) is a guide from nothing to the first customer's call. Its small product starts with
  `pnpm sample-product FOLDER` in `web/packages/sdk-ts`. The buttons of the fake gateway's pages now work in a real browser.

- The installer no longer stops on macOS with `unbound variable` while it waits for the gateway.

- A service's own question in Approvals is answered, not approved. The button says "Send this answer with passkey", and the
  page, the history and the audit log name what was chosen, also when it was "Don't allow". Hard to read addresses get a
  second line, marked as kelso's reading, below the service's exact words. The time until which the service waits is shown
  as a time, a request of a service's tool names the tool, and the service's question appears on the page of the approved
  call without a reload.

- Changed contract: a decision on a service's question has the verdict `answer`, with the chosen `service_answers` for
  those who may decide it. `approve` is refused there, in the gateway's own decision and in an app's signed one, and the
  statement to sign has `dec: "answer"` and names each choice in `bind` (`service_answer.1`). The event `approval.decided`
  and the audit entry of that name also say `answer` there instead of `approve`: an app that reads only `approve` and `deny`
  has to learn it. Audit entries already written stay as they are and still verify.

- No release has had service questions yet. Who runs a build from between releases that has them stops every gateway before
  this update and starts them after it, rather than one by one: a new gateway refuses the `approve` that an older one's page
  sends for a question, an older one doesn't count an `answer`, and migration 0107, which renames the decisions already
  recorded, locks the table of decisions while it runs. A page that had such a question open builds its statement again.

- Questions of a service end when nobody can answer them any more: when the agent or its person loses access, when the person
  is removed from a managed workspace, or when the use of the account is no longer agreed to. That happens within about
  a minute, and later while a managed workspace is suspended or its app stopped. Before, they stayed in Approvals until their
  deadline and kept their place at the broker. A right or a connection that is taken away ends none: it may be given back in time.

- An agent whose service question got no answer now reads why in a sentence, and that no answer was sent; the problem has
  `unanswered: true`. Before, it read a code, and that the service may have received the request. `service_code` is empty
  when nothing failed.

- The answer to a held call (`approval_required`) has `page_url`, kelso's page where a person decides, and agents get it in
  the text too. Managed workspaces have none.

- An approval has `tool`, the name of the service's tool that the call uses.

- A connection from before its connector had a credential slot says "Update the connector first" on its page, with the way
  there, and has `update_first` in the API. Before, its page showed "The broker refused the change".

- `kelso-broker connection set` asks for `--account ''` only where the account really has to be named again, not for a
  setting such as `one_app`.

- Any text can be typed and pasted into a browser profile's live picture: accents, Cyrillic, €, emoji and other scripts,
  also in password fields, the address bar and on pages that forbid pasting. Nothing of it goes through the browser's
  clipboard. A few rare characters can't be typed; the page names them. Run `kelso browser setup` on the worker's machine
  to update it. Until then the page sends plain English letters, digits and common symbols only, and says so.

- A new connection asks less: you choose the service yourself, the label is suggested, and what has a default is folded under
  "Advanced settings". Where a service takes a token, its page starts with that; an OAuth app of your own is the other way,
  folded below.

- "Connect a CLI or agent" starts with what most people want: get the CLI, then pair an agent. Signing in the CLI for yourself and
  making a login file are marked optional. After you approve a pairing, the page says to go back to the terminal.

- The confirmation of looser permissions shows each change once: the accounts it holds for are named with the change, not in a
  line each, and the change "from → to" stands beside it. An account with a setting of its own keeps its line, which says from
  what to what. It says that new connections can only read where that is so on the
  brokers, and no longer where it isn't.

- The first sign-in at the printed address leads to Home, and the menu has Home. While the installer approves its broker, Home
  says so and goes on by itself within seconds. Home no longer calls "what agents may do" done when nobody chose it: it says
  what is in force, with a link to change it. A connection made within the broker's own limits is no longer shown as failed.

- `make local-release` builds everything an installation from source needs in one step: this machine's programs, the CLI
  and, in this machine's Docker, the images. A local registry is no longer needed. The installer accepts an image named by its
  id alone only from a release on this machine, and only if this Docker has it.

- The installer puts the `kelso` CLI beside the installation (`~/kelso/kelso` with Docker Compose), prints its path and uses
  it in the commands at the end. Docker Compose installations now offer the CLI on "Connect a CLI or agent" too.

- The installer shows the address and the enrol code once the gateway answers, says before the trust question what yes does,
  and ends with the next step: Connect an account for my agent.

- `deploy/README.md` says how to remove an installation: what is lost and what stays.

- With Docker Compose, an installation made with `COMPOSE_PROJECT_NAME` keeps that name in its `.env`, so `docker compose`
  in the install folder always means this installation, and a later run of the installer doesn't need the variable. For an
  installation from before, run the installer once more: until then `docker compose down -v` there could remove the data of
  another one. A second installation on one computer needs a `COMPOSE_PROJECT_NAME` of its own: before, two folders could
  share one name and with it their data. The installer now refuses that before it writes anything.

- A change set of permission settings proposed before this update can still be confirmed. But it may leave out your own personal
  connection, where that has its own value for a setting that the set loosens: the connection then keeps its stricter settings,
  because the reasons stored with the set lack the new "from … to …". Propose the change again for that connection.

- The installer doesn't install into a repository any more, as happened when kelso was cloned to `~/kelso`, its default
  folder. An installation that is in one is still updated, with a warning.

- With Docker Compose the installer now sets `KELSO_CLI_DOWNLOADS`, the CLI builds that "Connect a CLI or agent" offers.
  A value of your own in `gateway.env` no longer counts.

- Without `certutil`, the installer's trust question says that it would install it, for the whole computer. `--untrust-ca`
  says when the trust was removed.

- `kelso agent pair` prints the address to confirm at on a line of its own. `kelso --help` starts with a first call and with
  pairing an agent, and `kelso call` without an op says how to list them.

- Agents are no longer told that critical ops always need a person's approval: the policy may run, hold or refuse them.

- Signing in again to a browser profile no longer clears its other sign-ins unasked. Once a browser has run on the profile,
  the page asks whether to start empty or to keep what is there, says what each does, and waits for the answer. So does
  `kelso browser profiles sign-in`, which takes `--start-empty` or `--keep-sign-ins` and needs one of them in scripts.
  In the API, `clean` may be left out only for an unused profile or to join your running session; `used` tells
  whether a browser has run on the profile.

- When nobody confirmed the new worker within two minutes after the build, `kelso browser setup` asks whether to ask again
  instead of ending.

- The name an owner types with the first enrol code is kept and shown to others. Before, only the passkey had it.

- The audit log shows browser workers by name, and the pages where you confirm a command's sign-in or request name
  `kelso browser setup` too when it may have asked.

- `kelso agent import` works on a machine without a kelso sign-in. For a gateway with a local or self-signed certificate it
  has `--tls-binding-only`, as `kelso login` does, and the page puts it into the command.

- `kelso agent pair` and `kelso agent key` work on a machine without a kelso sign-in too. Before, the command that the page
  gives for such a machine ended with "no profile yet". `kelso agent key` also has `--tls-binding-only` now, for a gateway
  with a local or self-signed certificate, and the page puts it into the command.

- When a browser worker is paused or withdrawn, `kelso browser open`, the sign-in page, the profile list and the
  profile's own page say so and what helps: resume a paused worker; a profile whose worker was withdrawn can't be opened
  any more and needs a new one. Before, an agent was told to resume the profile, which changed nothing.

- A website account or browser profile can be given any name: the page makes a usable one from it ("my shop" becomes
  `my-shop`) and shows it, with the rule, before your passkey.

- Typing into a browser profile's live picture: capitals with Caps Lock and characters of other keyboard layouts (German
  Shift+7, a plain `*`) arrive. What can't be typed is named and stays named, both on the picture and in Keyboard.

- A browser profile stays signed in to sites that use a cookie without an end date, also after its browser was ended and
  opened again. Tabs of the session before don't come back. Run `kelso browser setup` again to rebuild the image.

- A browser worker's image built from a checkout with a strict umask (such as 077) keeps Chromium's password and card
  prompts off. Before, Chromium could not read its policy and said nothing. Run `kelso browser setup` again to rebuild.

- A running broker pool takes up the workspaces that it refused before as soon as its host allows their app (`pool managing-app
  allow`) or ordinary workspaces. Before, they waited until the pool was restarted.

- A broker pool with Docker Compose names commands that run there: `./kelso-pool` in the install folder instead of
  `kelso-broker pool`. For that, a `pool.yaml` made by [the guide](docs/setup/product.md#5-put-a-broker-pool-beside-the-gateway)
  needs one more line, `KELSO_COMPOSE: "true"`, and then a new container: `docker compose -f compose.yaml -f pool.yaml up -d pool` in
  the install folder. Without the line everything works as before, and the messages say `kelso-broker pool`. `kelso-gateway admin broker-pools token` prints `--binding-only` where no public
  authority signed the gateway's certificate, and `pool status` says how a setup that waits is approved and resumed.

- `kelso-broker pool managing-app allow APP --allow-changes` lets the accounts that a product's customers connect from now on be
  changed, in all its workspaces at once: also with uploads, requests kelso doesn't recognise (raw requests) and the services' own tools.
  Without the flag they stay read only, as before, and the command says so. Accounts that are connected already keep what they may do.
  One store can have its own cap: `settings apply` with another one, or `--own-cap`; `settings apply --follow-app` goes back.
  In `pool status`, `managing_apps` is now a list of objects with the app, whether it gets new stores, its creation cap and a
  `problem` if that can't be read; before, it listed only the ids.

- An account of a managed workspace that was disconnected and is connected again in the same connection gets no more than the host allows then.

- A managed connection says `limited: true` also where the pool's host allows less than was asked for, such as reading only.
  Before, it said `false` there.

- `kelso browser setup` signs a new machine in by itself: it asks for the machine's sign-in first and the admin sign-in
  after it, and over SSH takes a pasted code. Before, it ended in a refusal after the browser step. While it builds the
  worker's images it names each one and the time passed, and a failed build says at which step, why, and how to see
  Docker's own messages.

- `kelso browser open` works with a gateway whose certificate is self-signed or from a local authority, without a setting and
  without the started command trusting anything more. The command gets an address on the same computer, and the CLI checks the
  gateway and passes the connection on. Only the command gets the address, which ends with it. With a public certificate the
  command connects to the gateway itself, as before.
- Closing the terminal ends `kelso` in order, as Ctrl-C does: `kelso browser open` stops its command and closes the browser.
  Under `nohup` it goes on.

- The Browser profiles page can pause a whole worker and resume it, apart from the pause of one profile. Without a worker it
  shows the complete setup command with the gateway's address.

- An agent's name can be typed freely in the admin page: it makes a usable name from it and shows it before anything is
  made. A refused name is answered with the rule and an example.

- The audit log shows the names of people, devices, agents and connections instead of their ids, where you may see them.
  The ids are in the raw entry, one click away.

- The confirmation of a remote sign-in and the page with its code name `kelso browser setup` beside
  `kelso login --admin --remote`, since both can have started it.

- Changed contract: `ManagedConnection.service_access` replaces `provider_revocation` with a per-connection state,
  reason and available manual revocation guidance. It currently says `not_attempted`, with a reason for a disconnected
  account, a removed user and a credential out of reach: the person may still need to remove access at the service.
  No compatibility field is retained.

- People connect accounts to a managed workspace: a product sends them to a page on the gateway in its own style, they
  sign in at the service, and the product completes the session with a one-use code. The five connect-session and
  connector operations answer, and discovery names `connect_sessions`. `listManagedConnectors` takes an optional `workspace`;
  without it `offered` is absent where only a workspace's pool knows. A session can fail with `refresh_required`.

- A product can choose how its customer signs in: at Slack as the person, only to read or also to write, or as the app's bot; at
  GitLab and Linear only to read; at Google narrower sets. `listManagedConnectors` names the offered ways in `sign_ins`, and
  `createConnectSession` takes one as `sign_in`. Without it the default is used, as before; signing in to a connection again keeps
  its way. kelso's page says what was chosen. An account that is first connected only to read stays so in that workspace until the
  pool's host opens it.

- `listManagedConnectors` says for every way to sign in what the service asks the person for, also at Slack, GitLab, Linear, Notion
  and Google, and without a `workspace` too, so that a product can explain it to somebody new.

- In a managed workspace, an account that is signed in to again only to read isn't changed any more while that sign-in is in use, at every service and for
  operations, raw requests, GraphQL, MCP tools and files: `use_not_permitted`, with the new reason `signed_in_to_read` or, if the service gave more than was chosen, `scopes_not_agreed`. Signing in again
  to a named `connection` without naming a way never asks for more than before: where kelso can't tell how the connection is signed in
  to, it refuses with `check_unavailable`, and with `invalid_input` where there is no way to keep, as with a pasted token. The broker refuses too.
  A session that names no `connection` takes the default, also for an account that is connected already.

- The fake gateway for products (`kelso-fake-managed`) offers Slack beside GitHub, with the bot and the person, also only to read, and
  can play a host that lets new accounts only be read. Its README says how to reach each case.

- Completing or cancelling a connect session answers after about 5 seconds at most, with 202 when the broker hasn't decided yet.
  Before, it could take 20, and callers that gave up earlier never saw the 202. The work goes on, and repeating the call is safe.

- A product and its customer learn before connecting that the pool's host allows new accounts only to be read: `new_accounts` in
  the list of connectors and in a new connect session, and a sentence on kelso's page. Absent means not known, as with a broker
  that doesn't report it yet.

- Changed contract: `asks_for` and `asks_to_write` of `listManagedConnectors` are now in each entry of `sign_ins`. A connect session
  for an app's bot that another user has connected fails with `bot_already_connected` instead of `already_connected`.

- A managed user's token and its derived agents can read their identity and their own accepted personal accounts
  in the authenticated workspace, without what concerns only the operator. Reads follow token constraints and the host's
  connector ceiling; ordinary apps keep their existing consent checks.

- The managed Connect engine now uses the real pool staging protocol and schedules its retries and cleanup. Public OAuth
  callbacks find the pool workspace, and accepted completion publishes the account transactionally. Accepted activation
  retries recover after a lost answer without extending deadlines. Settled unused proposals follow ordinary removal,
  and policy entries and default locks are written only for a newly activated account.

- Unused managed connection proposals release their policy entries and default locks through keeper cleanup, including
  after restart. A removed or ending connection gets no new entry, and concurrent permission changes are preserved.
  Adopting a connection that is disabled meanwhile is refused; before, it was reported as adopted.

- A managed sign-in can be cancelled even when its begin answer was lost, without reopening sign-in after access ends.
  The broker accepts an unknown-number drop with the original binding and expires cancellations for never-begun attempts.

- Live browser paste and Keyboard now send printable ASCII with the correct Shift state. Unsupported non-ASCII
  text is refused explicitly before sending any of it, instead of silently changing or dropping characters.

- The managed-account session engine now keeps repeatable broker orders and transactional cleanup, with host-controlled
  return addresses and branding (`admin managing-apps connect-settings`). Ended attempts discard callback and unaccepted account data
  immediately; broker retries run concurrently after local deadlines, and an explicit same-browser retry can replace
  an unaccepted return code without extending its deadline. Unchanged polls do not rewrite stored data.

- A person can also answer, in approvals, a confirmation that an MCP server of protocol 2025-06-18 or 2025-11-25 asks in
  the middle of a tool call. The call stays open at the service meanwhile and is never sent again; if the service stops
  waiting, or the broker restarts, the approval closes and the call's outcome is unknown. At most 16 such calls wait per
  connection and 256 per broker store. A yes or no, an optional choice and one with a default can be answered too. A
  request for anything else gets a protocol error, and the tool goes on. Between broker and gateway, `McpCall.can_ask`,
  `Health.service_question_end` and `ServiceQuestionDrop` are new.

- A person's response to a stateless MCP service confirmation can be given in approvals. The page shows the service's
  exact ordered choices as plain text; lasting choices also require connection-settings permission. Interrupted calls
  and requester-only results are sealed and retained for 24 hours by default, configurable with
  `--service-question-retention`. Late or duplicate answers send nothing again; uncertain outcomes remain unknown.
  Data-entry or URL forms remain unsupported. Google manifest 1.27.0 declares its documented
  confirmation lifetimes and choice coverage. Upgrading requires stopping every gateway sharing the database before
  migrations, then starting only the new version.

- Watches of a managing app in its own managed workspace use its live authority instead of requiring an ordinary-app
  consent entry. Ordinary apps retain their existing consent checks.
  Event reads by agents of interactive apps raise the session they write under, so later writes may need approval.
  Managing apps use their current interactive or automated setting for event and operation reads, including tokens
  issued before the setting changed.

- A managing product can sign approval decisions with its act key for the person it acts for, using the existing statement and decision routes. The operator controls the approval scope, and replay protection covers all the product's workspaces.

- Event reads mark only what is handed out, using the session from the last live check. Unread stream buffers and events
  refused by the final live check leave no session mark or read reference. A failed session mark returns no events.

- Managing apps can exchange profile-v1 user assertions for DPoP-bound tokens, within the operator's ceiling and hourly user limit. New assertions keep separate reader and agent work without clearing taint or confidentiality marks; work keys remain unavailable. Calls and approvals identify the user as the product's statement.

- Discovery now advertises `managed_workspaces` with a stable database `history`.

- Pool brokers offer Slack OAuth with shared app/workspace rate limits, staged activation and rotating tokens.
  A read-only connection can retain accumulated Slack rights while the broker still refuses writes; ending one
  store leaves other stores using the same installation intact.

- A staged sign-in at Google that brings no refresh token is refused with `refresh_required`. Before, the account was
  accepted and stopped working after an hour. A connection that is being signed in again keeps its credential. Ordinary
  sign-ins are unchanged.

- Pool brokers can stage sealed mail passwords with editable per-try servers and one login/password for IMAP and
  optional SMTP. Activation makes them usable; probes send no test message. Offers include local provider defaults,
  app-password help and a warning that personal Microsoft mail does not support password sign-in. The
  page where a product's customers connect accounts doesn't offer this yet.

- A managed workspace activates promptly after its pool enrolment and first background rounds finish. These completions
  wake the gateway that handled them; periodic discovery still recovers work after an interruption.

- Pool brokers can stage sealed Mattermost and GitLab access tokens for admitted HTTPS servers. Read-only probes
  identify the account before activation; GitLab reports verified API scopes or unknown rights. Reconnecting to
  another server requires a new connection. Copied tokens need manual revocation at the service. The
  page where a product's customers connect accounts doesn't offer this yet.

- Broker pools can use OAuth apps whose limits are shared by app. Calls, polling and background reads share the
  provider's budget by app, service workspace and method group, with turns for waiting stores and a shared `429` wait.
  Socket Mode content events remain unavailable in pools; connection abilities explain this in the API, page and CLI.
  Polling watches retain their documented gaps. Ending one store's access leaves other stores' installation intact.

- The broker remembers the MCP version negotiated for each connection's server endpoint. Later calls to a stateless
  server need no initialize or discovery request. A refused version is learned again before a tool call, and legacy
  endpoints are probed again after 24 hours to detect upgrades. Ordinary tool-definition and permission checks still run.

- Managed workspace deletion now records per-service counts of accesses kelso did not end, with the service's manual
  revocation page and instructions. The managed workspace API adds `service_access` entries with `service`, `not_ended`,
  `page` and `instructions`, as specified in [the managed workspace design](docs/design/37-managed-workspaces.md). Every service manifest adds
  `end_access.page` and `end_access.instructions`; GitHub alone also declares the single-token recipe in
  `end_access.single_token`. This change sends no revocation requests and retains no account names. Upgrade brokers before gateways:
  older manifest decoders reject these new fields; update every gateway of the installation together before the first release.

- Upgrading an installation built from main now completes pending workspace deletions whose grace period has expired; they
  cannot be restored. Before starting the upgraded gateway, an operator who is unsure should use its
  `kelso-gateway admin managed-workspaces list --state deleting` command and check `CAN BE RESTORED`; `no more` means the deletion
  cannot be taken back. The gateway names these pending deletions in its startup log before continuing them. There has been no
  release yet. The database seal rechecks present and former pool stores; a return before it requires removal again and a
  new confirmation or settlement, and the final credential outcome follows that decision. Earlier former-store records without
  an epoch or an operator's settlement need a new confirmation or a fresh settlement after their pool is revoked.

- Browser profiles have a page and `kelso browser profiles` commands for creating, listing, renaming, pausing, resuming,
  changing sites and deleting them. A sole eligible worker is selected automatically; all public sites and existing
  connection permissions are the defaults. Deletion removes access immediately and reports worker data deletion as
  unconfirmed until the worker explicitly answers. Confirmed deletions leave the list; a manager can put an unconfirmed
  removed profile away while its record keeps the distinction. A single passkey review carries the deletion or release
  warning. Exceptional review of an uncertain provider run shows only run information, outside the ordinary profile list.

- Connect website accounts from the account list, with the setup command when a worker is needed and the live
  sign-in controls after creating a profile. The installer offers the same optional setup command.

- Browser setup can carry the first CLI sign-in, open the profile page after enrolment, and wait for a person
  to finish signing in before updating. An unknown sign-in count leaves the worker running; an unclean stop names
  the risk to unsaved profiles. The handoff selects its worker in the form.

- Sign in to browser profiles through an exclusive live viewer, reopen after a lost connection, and wait for the worker
  to confirm saved sign-ins before agents use them. Each viewer keeps its issuing login; the picture accepts plain-text
  paste and coalesces pointer movement.

- Browser images pin dated Debian package sources and export package, source and license inventories. The JPEG view
  keeps only its required GStreamer plugins; local builds no longer choose package versions from the current day.
  Chromium's password, address and card saving prompts are disabled; website cookies and storage are retained.

- A managed workspace's deletion counts an earlier store as destroyed only when its pool confirmed the removal. An operator's
  settlement leaves it unconfirmed, and a store that returns from a backup needs a new confirmation. Earlier records that kept
  no distinction count as unconfirmed until the pool confirms again; sealed deletion records stay as they were. Before the first
  release, update all gateways of an installation together; running older and newer gateways together is not supported.

- After restoring a gateway database that serves outside products, keep every gateway stopped and run
  `kelso-gateway admin restored` before starting services. It changes both histories, revokes managed token families,
  ends pending managed work and stops every managing app for review. It refuses to lower the recorded cutoff unless
  the operator explicitly corrects a wrongly recorded time. Ordinary-workspace authority is unchanged.
  Products must repeat their removals before serving customers under the new history; the operator and product guides
  describe the sequence. Restoring only a pool store still catches up automatically.

- Broker pools now try to end an independently issued GitHub token before destroying a deleted workspace's store.
  The pool host sets `service_ending_for` in `broker.json`: seven days by default, a positive duration such as `24h`, or
  `none` for one attempt of at most ten seconds. Other services, pasted or older tokens and refresh pairs name their
  manual page. The API adds `ended` and `not_known` counts to `service_access`; `not_ended` may now be zero. Pool removal
  orders carry a purpose, absent or unknown means removal only, and confirmations carry service outcomes. Upgrade broker
  pools before gateways and update gateways together before the first release. See [the first step](docs/design/40-oauth-app-use.md#first-step-pooled-workspace-deletion)
  for retries, restoration and existing app-secret destination pins. Standalone brokers keep their existing behavior.

This will be the first public release. **There is no upgrade path from an install made before it:** install afresh.

- Pool operators can set server admission once per service with `kelso-broker pool sign-in-servers`: public
  servers plus any listed trusted private origins, or only a list. The command explains what is open and what is
  closed. This prepares staged mail, Mattermost and self-run GitLab; it does not enable those sign-in methods yet.

- The offline `admin restored` command ends open connect sessions and commits their cleanup before resetting managed
  authority. Supply both runtime database logins as well as the schema owner's login; it prints the number ended and
  safely repeats after interruption without changing already ended sessions.

### Services

- Slack message and DM lists can read from the beginning with a zero start, without sending a timestamp Slack rejects.

- Connectors for Atlassian (Jira and Confluence Cloud), GitHub, GitLab, Google (Gmail and Calendar), Linear, mail over
  IMAP and SMTP, Mattermost, Notion, Slack and Telegram.
- Notion connects with a sign-in (your own Notion OAuth integration) as well as with a pasted integration secret. After a
  sign-in, or with a personal access token, `account_id` is the workspace and the person, so it stays the same with
  another integration. A connection made before gets this id at its next check: after the update, check each Notion
  connection once, while its credential works. A sign-in at Notion that names no person is refused.
- A Google account's `account_id` is Google's stable id, not the address, which can change; `account_label` keeps the
  address, and rules go on naming it. A connection made before gets the new id at its next check, not at a sign-in: after
  the update, check each Google connection once, while its credential works. If the address changes later, the connection
  asks for a new sign-in.
- `account_id_steady`, beside a connection's `account_id`, says whether the id is the account's own, so that it stays the
  same whichever OAuth app signs in and when a name or an address changes. It is absent where kelso can't tell, for example
  for a pasted GitLab or Linear token.
- GitLab.com connects with a sign-in (your own GitLab.com application) as well as with an access token. A self-managed
  instance takes an access token.
- Google Calendar saves only 8192 characters of an event's description and 1024 of its title and of its place, and doesn't say so.
  kelso now refuses to write longer ones (`invalid_input`), and names a text of that length in `truncated` when it reads one.
- `null` in `truncated` can also mean that the service cuts at this length without saying so: the field may then be whole.
- Background work, such as a long read, comes after a connection's other requests. When it gets no room for more than a
  minute beyond the wait it was told, its `rate_limited` answer says so in `detail`, with the number of minutes.
- `--all` on the command line reads every page of an operation that has pages: one JSON item a line on stdout, everything
  else on stderr. It waits when it is told to. An interrupted read goes on with the short command it prints,
  `kelso continue <read>`; items may then come twice, but none is left out. An input field named `all`, as of
  `github.notification.list`, now has the flag `--in-all`.
- `github.repo.activity.list` reads everything written or changed in a GitHub repository since a time, page by page: issues,
  pull requests with their reviews, comments and review comments. The last page gives a `resume` to read on from later, and
  every page says in `not_covered` what such a read can't show or may have missed, for now also that reviews may be
  missing. A rule against one of the reads whose content it returns holds for it too, and where reading asks, one
  approval covers the whole read. It takes at most half of GitHub's limit. Update the brokers before the gateway: an older
  broker runs it without that bound.
- `slack.channel.activity.list` reads a conversation's messages and thread replies between dates, page by page, with a
  position to continue after an interruption. Every page names its fixed end and thread lookback; the last page gives
  a resume position and says what was covered alongside what such a read cannot show. The existing permission for
  whole histories applies, and ordinary reads stay as they are. A real Slack trial passed message-by-message comparisons
  with interruption and changing content.
- A connection says in `abilities.history` whether such a read is possible and permitted for whoever asks, and if not, why
  and who can change it: in the API, on its page and in `kelso connections show`. Where it isn't, it isn't offered. For a
  service that ties these reads to the OAuth app, as Slack does, your own app or a pasted token needs nothing more on an
  installation of your own. Whoever runs kelso for others opens them for each service with `own_apps` in the host's list;
  a broker from before this refuses a list with that field. No Slack operation reads that way yet.
- `github.link.resolve` takes a pasted link and gives the repository it names, and the issue, pull request, comment or review
  it points to. The link itself is never opened, and one of another host is refused. A rule against `github.repo.get` holds
  for it too.
- `github.repo.get` and `github.repo.list` give `owner` and `name` in lower case, as every GitHub operation takes them.
  Before, those of a repository with capital letters were refused by the next operation.
- `slack.link.resolve` does the same for a Slack link: it gives the conversation, and the message or reply it points to. A link of
  another Slack workspace is refused. A rule against `slack.channel.get` holds for it too.
- Raw requests for a GitHub repository's list of all issue comments or all review comments now also count as reads of
  what they return. Before, they counted only as reads of a single issue or pull request. So a rule against reading issue
  comments or pull requests refuses the first list too, and one against reading reviews the second. A token or a ceiling
  limited to certain operations needs those reads for them as well.
- Typed operations with a risk class and a preview each; raw HTTP and GraphQL requests to the same services, classified
  before they are sent; and a service's own MCP tools through kelso, where it has them.
- A new connection's tools panel asks you to connect the account before listing its tools, instead of treating its
  missing credential as a failed change. The list reloads when the account appears and can be retried in place.
- A service's MCP server may speak the version 2026-07-28, which has no sessions; kelso finds out by itself. If such a server
  asks a question instead of finishing a call, the call ends as `tool_error` with `input_required` and the question's text,
  and kelso sends no answer.
- A connector can name several MCP servers of its service. A tool of one of them is written with the server's name,
  `mail/search`, in lists, calls, pins and patterns; Google's does. `GET /v1/connections/{connection}/mcp/tools`
  returns `servers` in place of `server`, with an `error` for each one whose tools are missing, and `complete`.
- An operation of kelso's own can be carried out by a tool of a service's MCP server. When the
  service changes the tool in a way the operation would notice, the call ends as `definition_changed` and says what is
  missing.
- A service's MCP servers can have an OAuth app and a sign-in of their own beside the connection's, for the same account.
  In the SDKs, `SealApp` and `sealAppCredential` take the slot.
  If the one app of a connection is marked for AI agents at Google, state that with the setting `one_app`: kelso then uses its one
  sign-in for Google's API and for Google's MCP servers.
- A connector can keep a server's own tools closed while a connection holds sign-in codes, links and keys back, where kelso
  can't recognise those as well in what the tools return, as with Gmail's. Letting them through
  (`sensitive: mark`) opens the tools too. Closed tools are refused with `policy_denied`, and the list marks their server
  `closed`.
- A connector's manifest can carry a rule of the service's provider that lets AI agents in only by its MCP server from a date on
  (`provider_rules`); Google's does. A call that has no way left ends as `provider_rule` (403), before anyone is
  asked to approve it. The log entry of each call says for what `use` it was, and by which `way` it went.
- **From 1 February 2027 on, AI agents use Google only through Google's MCP servers.** Google's terms ask for that of outside
  agents, and no setting of kelso changes it. Google exempts certified internal use; kelso doesn't support that yet and applies the
  rule to every agent. What nobody stated to be without an agent counts as one, the CLI and `kelso mcp` included.
  - An agent's call goes there as soon as the connection holds the sign-in for these servers, also before that day, and never
    steps back to Google's API. Logins and apps stated to be without an agent stay with the API; kelso can't check the statement.
  - Until more of Google's tools are connected, agents only read from that day on: mail, labels, calendars and files. They lose sending, drafts,
    changes of labels, the trash, changes of events, attachments of a mail, the mailbox history, watches and raw requests.
  - The connection's page, `kelso connections show` and the health report (`agent_sign_in_missing`) say so beforehand, with the
    sign-in that is missing and the next step. A sign-in that Google's servers refuse, that has expired or that lacks a permission is
    named with its slot and the command, in the refusal and in the health report. New in the API: `abilities.agents` of a connection, and `provider_rule` of an
    operation's connection in the catalog.
  - An agent's tool list leaves out what the rule takes away; `kelso_session_info`, `kelso_ops_search` and `kelso_op_describe` name it.
  - To do: update each Google connection, then follow [the guide](docs/setup/google.md#an-app-for-googles-mcp-servers).
- Where a service allows only a number of calls a day on its MCP server, the health of a connection says about how much of it is
  used today, by whom, and warns from 80 percent on (Health, `kelso connections status`). Google has such a limit.
- Mail, conversations, labels and calendars at Google can be read through Google's MCP servers too, with an OAuth app marked for AI
  agents and a sign-in of its own. Message summaries and `google.message.get` say with
  `headers_missing` whether the mail's headers were read, and a page made from a search of conversations says
  `by_conversation` and names those with more messages (`conversations`). `size` of a mail attachment and `access` of a calendar are absent
  where Google doesn't give them. A list of events made that way holds the occurrences of a series and states the time it covers
  (`range`). A conversation of which Google gives fewer messages than it counts isn't `complete`. The tool paths stop when a
  definition removes or changes the type of a field the operation uses.
- The cursor of a page that came by a service's API is refused (`cursor_invalid`) in a call that goes by its MCP server, and the
  other way round: the read begins again.
- Agents can find files in Google Drive (`google.drive.file.search`), see their details (`google.drive.file.get`) and read the text of a
  document (`google.drive.file.text.get`). Raw requests to a file, its content, its revisions, its comments and the file list now count as these
  operations; before, they counted as unknown reads. The three operations can also go through Google's Drive MCP server, with an OAuth app marked for AI agents and a
  sign-in of its own.
- A raw read with a `/` too many at the end of an operation's path now counts as that operation too, besides being a request
  kelso doesn't recognise: a rule on the operation holds for it. Write the path without the `/`, and it needs the operation alone.
  One that waits for an approval during the update has to be asked for again.
- `kelso-gateway serve --raw-off <connector>` (`KELSO_RAW_OFF`) switches a service's raw requests off on the whole
  gateway.
- Scopes a service reports are shown only if the connector knows them; `others` stands for the rest.
- An operation the connection's sign-in lacks the scope for (a write on a read-only sign-in) isn't offered to agents.
- Google has two narrower sign-ins beside the full one: calendar and sending mail, without a scope Google restricts, and
  mail and files.
- Linear has a read-only sign-in (`oauth_app_read`) beside the full one, with the same OAuth application: Linear itself
  then refuses every change.
- Before a sign-in, the page and `kelso connections oauth` say what it asks the service for, and that kelso still limits
  the connection. `--scopes` takes a scope with a comma in it as it reads: `--scopes read,write` for Linear.
- Signing in again keeps the kind of sign-in the connection has, for example the read-only one; before, it ran the
  connector's first. Another kind is a choice (the page, `--variant`), and both say which one is about to run. If kelso
  doesn't know the present kind, it asks. Both also say when a sign-in asks for more than was granted last time. In the API, `beginConnectionOAuth` without `variant` then answers
  `invalid_input`, and `credentials[].variant` names the kind.
- A sign-in that comes back with a permission that only another kind asks for is refused at every service, not only for
  Slack's user tokens.
- Slack has a sign-in as the person without the scope `search:read` (`oauth_user_no_search`). With it kelso can't search
  Slack, and new direct messages take longer to arrive unless Socket Mode is set up.
- Several accounts per service. A call that doesn't name one never picks silently between them. A connection says which
  account it holds: `account_id`, and `account_host` where the id is unique only within one server (GitLab, Mattermost).
  `kelso-broker connection set` and `connection upgrade` don't take an account to another server unless `--account` says
  which one it is there.
- A pasted token or OAuth app secret is only for the servers shown where it is typed, a service's file hosts included. If the connection gets another
  server, by a config change or a connector update, before the token is stored or at any time after, the broker doesn't
  send it (`credential_moved`, naming the old and the new server) until it is entered again. Fewer servers change nothing.
  Credentials that a broker stored before it recorded this are bound, at its first start with this version, to the servers
  their connection has then. A broker from before that can't read credentials stored by this version: after going back to
  one, delete and enter them again, or return to this version, which reads them again. What the older broker stored
  meanwhile is bound at the next start of this one.
- The broker records which OAuth app made a credential, and for whom the person agreed to it. If the
  caller may not use the credential, nothing is sent: the new error `use_not_permitted` (403) says why in `reason` and
  in its text who can change it, and a watch's source says it too. If you run kelso for yourself, this refuses
  nothing. After going back to a broker from before that, the credentials that signed in or renewed since can't be
  read: delete them there and sign in again, or return to this version. Pasted tokens aren't affected.
- `kelso-broker host-list apply` says which apps belong to which product, on a host that serves several. It only decides
  what the broker records about a sign-in. An install without a list needs none.
- `"hosted": true` in the list of `kelso-broker host-list apply` says that the broker serves other people's workspaces.
  A credential that somebody made for one product is then refused to everybody else. If you run kelso for yourself, you
  set nothing.
- `kelso-broker consent list` shows for whom people agreed to the use of each credential, and `consent withdraw` ends
  that for one product or for the workspace. The service isn't told and the credential stays. After a restore from an
  older copy, withdraw again: the command prints how.
- What the gateway has already follows a withdrawn consent too: results that wait, previews, withheld values, queued events
  and the log's content came by the connection's credential, and aren't handed out once whoever they came for withdrew
  from it. It isn't erased, and comes back when they agree again; only queued events are dropped, and a `subscription.gap` with
  the reason `use_not_permitted` says so. An approval and a log entry have `withheld` with the `reason` and who can change
  it, and nobody is asked to approve a call that the broker would refuse. `kelso audit reconcile` lists such entries in
  `withheld_receipts` with the `reason`. An export on the gateway's host holds everything.
- `kelso-broker ceiling apply`, `settings apply` and `connection add` refuse an input with anything after the JSON
  document.
- A sign-in that begins in the admin page or the CLI is recorded as the workspace's, if gateway and broker are both of
  this version. With an older one on either side it works as before, without that record.
- Gmail requests count by what Google charges for them: reading a whole message is thirty times as much as asking for news.
  Together they stay within Google's limit of 6,000 units a minute for each person. An idle connection can read 50 whole
  messages at once and then 50 a minute; before, Google could refuse requests that kelso had let through.
- Files: downloads and staged uploads, with size limits and a check of what is sent against what was approved.
- A file link works only for the access that made it: for the `/v1` and `/mcp` tokens of that sign-in or agent login, but
  no longer for another app or a later sign-in of the same person on the same device.
- `github.file.get` gives a file's `sha` sealed, and `github.file.put` takes only that to replace a file; GitHub's own
  blob sha is a `conflict`. `gitlab.file.get`'s `blob_id` is sealed too. Each read gives another value: to see whether a
  file changed, compare `commit`.
- Whoever asked for the download of a repository file, and can't decide the approval, sees fewer details of it: no
  `bind.sha`, and in the audit log and the approval's evidence no statement. `kelso audit verify` and `reconcile` still
  work for them; `verify-approval` answers `audit_withheld`.
- Lists say when they are not complete, and why. A write the service didn't confirm ends as `unknown_outcome`, never as
  an error that invites a second try. So does a write the service answered when kelso then fails to finish the call; a
  `not_found` after an answer is always the service's own.
- A call that was running when its gateway stopped is in the audit log too, with outcome `unknown` and the code
  `gateway_restart`, and a retry with its `Idempotency-Key` gets `unknown_outcome` instead of a second write. This needs a
  database that can be written: without one no call reaches a service. Reads that an operation declares, downloads and
  credential actions aren't covered yet. `kelso audit reconcile` lists uploads that ended this way as `files_unfinished`; an
  older `kelso` reports `file_mismatch` for them, so update the CLI with the gateway.
- An open event stream ends when its access token expires or is revoked, its person signs out or its user is disabled,
  with `event: error` and `unauthenticated` or `user_disabled`. An API client gets a new access token and opens the
  stream again with `Last-Event-ID`; it misses no event. The Go and TypeScript SDKs and `kelso events tail` do that by
  themselves. A waiting long-poll ends the same way, with 401, and so does a wait for an approval
  (`GET /v1/approvals/{approval}/wait`).
- A running call is checked again before each request it sends to the service: whether its access still lives and its work
  session is still open, what it may do, whether it may still use the connection, and what the policy says now. If that no
  longer allows the call, or would ask for an approval, nothing more is sent. A write that had already sent something ends
  as `unknown_outcome`, and says that the rest was not sent and why. A change that takes nothing from the call doesn't stop it.
- The result of an approved call, which kelso keeps for 15 minutes, is handed out only while its reader may still have it.
  If the policy, the access or the connection no longer allows that, a read is refused; a write still says that it was
  done, with `[kelso:withheld read-not-allowed]` in place of what the service answered. For a raw request the service's
  HTTP status stays.
- An MCP `subscriptions/listen` stream ends when its access token expires or its access ends, and after 10 minutes at
  most. A client that doesn't open a new one shows its old tool list until it asks again. `kelso mcp` opens the new one
  for its client, except where it serves several profiles, which has no such stream yet.
- `kelso` and the Go SDK finish a token renewal that was started, also when its request is cancelled or `kelso mcp` loses its
  client. Before, the login could be lost.
- A 401 for a refused access token says `error="invalid_token"` in `WWW-Authenticate`, so that a client whose clock is
  behind gets a new token too. A 401 for another reason doesn't say it.
- You can state that no AI agent or model is behind an app (`without_agent`; the app's page, `kelso admin apps change
  --without-agent on`) or behind a CLI sign-in of your own, for example of a nightly script (Devices, `kelso devices
  without-agent`). It takes a confirmation, and kelso can't check it. Everything else counts as an agent's, except what you
  do in kelso's own pages. `GET /v1/me` says which in `use`. It counts at services that let agents in by another way than
  other programs.
- A watch says for what use it reads, that of the app or sign-in that has it (`use` on a watch, and on the Watches page). Where a service
  has a rule about AI agents, that rule ends an agent's watches and nobody else's: watches of different uses stop sharing a source
  as soon as kelso knows the rule. If the connection has no room for that, or its broker has to be updated first, they go on sharing and
  `source_reason` says so (`no_own_source`, `broker_outdated`). A watch that has to move and finds no room is paused as `no_room`
  until there is some. Such a rule also refuses a new watch of an agent, and says whose
  rule it is and what you can do. Without such a rule nothing changes for the sources. A broker
  that has stored a source without an agent doesn't start any more with an older release.
- A service's rule about AI agents also covers what kelso keeps for a while: events that wait in a queue, the answer of an approved
  call, and withheld values. An agent doesn't get what came by the service's API once the rule holds, and hears whose rule it is and what
  you can do. Events stay queued, and a page of events says so in `held_back`;
  `kelso events list` and `tail` print it, and the Go SDK's consumer tells it to `OnHeldBack`. Content from before the update counts as the API's.
- Watches turn changes at a service into events, by polling and, where the service offers one, a stream. Apps read
  events from durable queues, by long-poll or server-sent events.
- Watches on connections that share a service's rate limit share one budget in kelso: those of one GitHub user, and those
  of one Slack app in one workspace, also without Socket Mode when they signed in with the app. **Watches on two such
  connections can then be polled later than before,** also because of calls on the other one, and new ones refused with
  `poll_budget_shared`. The connection
  page shows a watch that falls behind as degraded. Remove watches you don't need, or give them a longer
  `max_latency_s`. A Slack app used in several workspaces now has a budget in each. kelso no longer refuses a call because
  another connection of the same Slack app was busy.
- A watch shows `covering_since`: from then on each change reaches it as an event or shows as a gap, so a client knows
  when a read of the past and the watch meet. It is absent until the watch's source has polled once or its stream is up,
  and with a broker of an earlier release: update the brokers to get it.
- Slack and Mattermost watches report edits, deletions and reactions, added and removed. Slack's come only over Socket
  Mode and need the `reactions:read` scope for reactions; the setup guides say what is lost when a stream is down.
- Slack drafts no longer post by themselves after their connection is removed or the member who made them leaves: kelso
  deletes them at Slack first, and names those it couldn't delete with the time they post. Disabling a connection
  deletes nothing and says how many drafts wait and when the first one posts. A notice about a draft of a member who has
  left goes to the owners and admins. Nor do they post when a stricter rule is saved later, or when whoever made one is
  taken off the connection: kelso goes on moving it to a later time until somebody sends or deletes it, or the connection
  is removed. When the connection may no longer be used for a draft, as after a withdrawn consent, kelso deletes it at
  Slack once it would have to be moved, and tells you; update the brokers for this. A notice about a draft that kelso
  can't move or delete says when it posts. A failed cleanup stays recorded for another try. The ending notice says
  nothing was posted only when deletion was confirmed for every recorded part, including a pending copy.
- Removing a connection stops it at the gateway at once and at its broker once its drafts are deleted. The gateway goes on
  telling a broker that was away or didn't answer until it has confirmed; before, a connection removed while its broker was
  away stayed enabled there. `disabled_at_broker` on a connection says whether the broker has it disabled. To stop a
  credential you suspect at once, disable the connection: that works on a removed one too, by its id, until its broker has
  confirmed. Connections that an older version removed are stopped at their brokers once. The database migration for that
  holds the table of connections: an installation with very many of them stands still for some seconds during the update.
- A connection that was deleted on its broker's host before it is disabled or removed no longer stays "not yet disabled at
  the broker" for good: the broker says that it has no such connection, the gateway stops asking, and
  `deleted_at_broker` on the connection says so. If the record comes back, as from a restored store, the broker is told
  again. Both need this version; until the broker is updated, the gateway goes on asking.
- When a broker comes back with a store from a backup, a disabling or removal since that backup is owed again,
  and an edit on the host doesn't enable the connection before the broker has confirmed it. The audit log says
  `broker.store_restored`.
- An event's id is made only of what the event always shows. The ids of Mattermost's reaction events therefore change
  with this version: one that was read before the update can arrive once more under its new id. Two reactions to one post
  within the same millisecond are now one event. A subscription without content names `left_involvement` in `changes` for
  a Jira issue that left the account's involvement. A service event the gateway can't check, and an item
  without a usable id, time or version, is reported as a gap. `subscription.gap` reaches every subscription that lost
  something, whether or not `system_types` names it: every client must expect it, and must ignore a system type it
  doesn't know.

### Control

- `kelso browser open [profile] --purpose "..." -- command` waits for a browser and passes its address through the
  command's environment, then closes the session when the command ends or is interrupted. Without a command it prints
  the address for another tool; redirected files must be private. `kelso browser close` ends such a session.
  A live wrapper owns an identical local request. Automatic cleanup preserves person control at the gateway; unread
  output cannot hold cleanup up. Stdout stays direct; masked diagnostics stream with ordinary pipe backpressure, and
  session cleanup precedes the final drain. A silent inherited pipe can close without changing the command's exit code;
  read diagnostics that could not be delivered give an explicit notice and failure. POSIX commands with a controlling
  terminal keep shell job control even with piped input; otherwise cancellation gives their process group ten seconds
  to finish before forcing it. Windows does not stop descendants; their browser access ends with the session. It also
  warns that file access rights cannot be verified there.
- Agents can open a browser session, read its state, fetch its address and close it through `/v1/browser-sessions`.
  Repeating the same request finds the session already opened or waiting for approval. The profile may be omitted
  when the login has access to only one.
- The gateway decides, and never holds a service credential; a separate broker holds it and makes the call.
- Agent permissions by category (read, write, outward, high-risk), per service and per action, and a policy language
  with conditions for what they don't cover.
- Three settings say how far an allowed category reaches, for the workspace and for one connection: `marked: follow` lets
  the actions a connector marks (such as GitHub's search) follow their category, `unknown: allow` does the same for
  requests kelso doesn't recognise, and `tool_definitions: any` lets a service's own tools run without pinning each
  definition. The defaults stay strict. `kelso permissions set` has a flag for each, and the permissions page shows them
  under Advanced. Update the CLI together with the gateway: an older one sets them back to the default with any change of
  the settings.
- **Full access is full.** The shortcut now writes those three settings out as well, for the workspace, a service and a
  personal connection. Nothing changes for settings that allow everything today: the page says in one line what is still
  held back and opens it with one button. Every other shortcut sets the three back to their defaults.
  Settings with the categories of another shortcut and a further reach show as *Custom*, with a line on what goes beyond.
  Page and CLI name the connections that keep their own values when the workspace's change.
  **If you keep a policy as text with `shortcut: full-access`,** it gets the wider meaning the next time you save it: the
  confirmation lists what loosens. `--shortcut approve-writes` and the others set `unknown` back to `deny` unless you give
  `--unknown` too.
- A passkey change has one complete review list and one confirmation before the passkey prompt. The page loads the
  gateway's details first, keeps every line and every changed action, and starts no ceremony if loading fails or is cancelled.
  A challenge close to expiry is refreshed on confirmation; changed details are shown for another review.
- Permission confirmations explain categories, reviewer choices and removed action overrides in plain English.
  Connection, action, pattern and tool identifiers stay quoted; every reason stays present, including unknown details.
- Before you loosen a permission in the web admin, the confirmation names your signed-in agents and connected apps that it
  reaches at once.
- `kelso permissions set` labels its preview "If saved", so a refused, pending or dry-run change does not read as
  the current settings. The saved version and result are still printed after success.
- **You decide about codes and keys.** A fourth setting, `sensitive`, says what becomes of sign-in codes, sign-in links and
  keys that kelso recognises in what a service returns: held back as before (`hold`), or let through to the agent and marked
  (`mark`), in files too. *Full access* sets it; the log and the previews never show the text. Existing connections stay as
  they are until somebody saves *Full access* again or sets the value. kelso marks what it recognises and can miss some, and
  whoever tricks such an agent can use a code. The stored credentials and kelso's own tokens never pass where kelso
  recognises them, whatever is set; it can't look into archives, unknown encodings or parts beyond the limit.
- What an agent sends or uploads through kelso is refused when it carries one of kelso's own access tokens, as it was
  already for refresh, personal access and join tokens.
- A new connection follows the workspace's permissions unless you pick a shortcut for it; the page used to preselect
  *Balanced*, whatever the workspace said. While you are the workspace's only member it is personal, and stays yours when
  others join; name the scope `shared` to share it. Page, CLI and API have the same default. The forms say what the
  workspace's permissions let agents do now. **If your app creates connections and relies on them being shared, send
  `scope: shared`.**
- What agents may do can be chosen before the first connection, where the setup steps ask for it: on the page, with
  `kelso permissions set` and through the API. Connections added later follow it.
- **Look at your policies:** a rule for an operation now also applies to the operations that cover it, as the design
  says. The same holds for data rules and for the settings of single actions. An action you set by name, by its own
  setting or an allow rule with its exact id, keeps that against the mere category of an operation it covers, as with
  Slack's direct messages: allowed by name, they don't ask because new messages do. On a personal connection that an
  admin limits in the permission settings, the owner's own rule doesn't do that. The permission shortcuts decide as
  before. `decided_as` in a decision, an approval, an explanation and the audit log names the operation whose rule
  decided ([Covered ops](docs/design/07-policy-model.md#covered-ops)).
- A change to an item follows the rules for the change, not those for reading the item. This is new for issues in
  Linear, messages, drafts and events in Google, messages and drafts in other mail, and merging a pull request in
  GitHub: with settings of your own where reading asks and writing is allowed, such a change doesn't ask. A rule that
  forbids reading the item still refuses a change that has to read it first, but to forbid a change, forbid the change
  itself. Forwarding a message, sending a draft and setting the attendees of an event pass the text on, so they still
  follow the rules for reading it.
- More operations say what they cover, in every connector. A rule or a single action's setting on the plain operation now
  also applies to them:
  - in Google, mail, Mattermost and Telegram, those that send cover the plain way of sending or posting, and
    `notion.file.upload` covers adding a block;
  - lists, searches and threads that show what the plain read of an item shows, its title and text, cover that read. So
    do the notifications in GitHub and Linear and the to-do list in GitLab, which show the titles of issues, pull
    requests and merge requests.
- A change that answers with the item it changed, such as closing an issue, keeps the item's text to itself when your
  rules don't allow reading it. So do its other labels and flags, the status it had before, and the name of the chat a
  message went to. The answer still has the id, the state and, where it holds no title, the link. Each field left out has
  a marker in its place, also where a list was, and the answer names the rule. This holds in GitHub, GitLab, Linear, Jira,
  Confluence, Notion, Mattermost, Telegram, Gmail, Google Calendar and mail. Of a raw request that changes something, and of such a call of a remote
  server's tool, the answer then has only the outcome ([Covered ops](docs/design/07-policy-model.md#covered-ops)).
  The same holds for a few raw requests, some of them reads, whose answer from GitLab, Jira, Slack or Telegram shows an
  item that kelso's own operation leaves out.
- Setting an action to "Ask me" needs a confirmation when it takes the place of a category that is forbidden for what the
  action covers, or of a forbidden "Send as you".
- A field update counts as the action it performs: a rule on closing, reopening, labelling or assigning an issue now
  also applies to `github.issue.update`, `gitlab.issue.update`, `linear.issue.update` and `atlassian.jira.issue.update`
  when the call sets that field. A rule on posting, commenting or reviewing now also applies to an upload in Slack,
  Linear or GitLab that posts a comment, and to `github.pull.approve` with a text. Other calls of these operations are
  decided as before ([Covered ops](docs/design/07-policy-model.md#covered-ops)).
- Approvals in the web admin or the CLI, confirmed with a passkey or a fresh sign-in at the workspace's identity
  provider; approving in bulk; notifications through Telegram, ntfy or a signed webhook.
- Content filters that remove secrets, one-time codes and sign-in links, and hold back sign-in mail; data rules for
  what else to mask; release of a withheld value as an approval.
- A read that waits for an approval works once it is approved. Before, one that needs several requests, such as a mail
  search, failed at the second, and some reads, such as `google.message.get`, were refused instead of waiting.
- Taint: after reading untrusted content, an agent's outward writes can be held for approval.
- One touch approves at most 20 requests. The page offered 100 before, but couldn't confirm more than 20; an API
  client of your own could approve up to 66 with one touch, and now has to ask in parts. Each decision's entry in the
  audit log now always holds its evidence whole; a request too large for that can't be approved, only denied, and says
  so before you sign. An app that decides for its user rejects such a request without `st_hash`, which a reject no
  longer needs. Before, one touch over about 14 or more requests, or over fewer large ones, left entries without
  the evidence. They stay as they are, and `kelso audit verify-approval` can't prove those decisions. An entry can now
  have 192 KiB, and names a decision's statement only inside its evidence.
- An entry of the audit log has two parts: what happened, and in `content` everything that describes it, such as summaries,
  hosts and evidence. This prepares deleting the second without the first; nothing deletes it alone yet. Exports,
  `/v1/audit/entries` and the admin page show both. Entries from before stay as they are. An older `kelso` can't verify new
  entries, so update the CLI together with the gateway.
- A broker's receipt holds no plain hashes of a request and its answer any more, nor the account's id or the hosts of a file:
  one salted commitment stands for them, and the gateway keeps what it stands for in the entry's `content`. The receipt also
  names for whom the call ran, and `kelso audit reconcile` reports an entry that says something else (`consumer_mismatch`).
  There is nothing to set: brokers begin once both sides are updated. A broker's log alone no longer shows which account was
  used or where a file came from. An older `kelso` skips the new receipts with an alert.
- A hash-chained audit log with signed checkpoints, which the CLI and the web admin verify, and signed receipts from
  each broker. The content of entries is removed after 400 days; what the log proves stays.
  **This starts with the update:** content that is older then is dropped within the first day and never comes back. To keep
  it, start the gateway with `--audit-retention keep` (`KELSO_AUDIT_RETENTION=keep`) or with a number of days, at least 35.
  Or export the log first, with `kelso-gateway admin audit-export`.
  The update also adds an index to the log. Until it is built, which took under a second for a million entries on a fast
  disk, nothing can be written to the log, and calls wait. With a large log or a slow disk, update at a quiet time.
- **A login without `ops:write` only reads, through the raw doors too.** A raw HTTP or GraphQL request that kelso doesn't
  recognise as a read now needs `ops:write` beside `http:raw` or `graphql:raw`, whatever the policy and the connection
  allow; the answer is `insufficient_scope` and starts with `ops:write`. A login that has only the raw scope keeps
  reading; to change things it has to be made again with `ops:write`. A request of such a login that is still waiting
  for approval ends as failed and says why.

- A policy holds connections by id. You go on writing names (`github-org`, or `github@github-org` where two services share
  a label); saving replaces them by ids, and the same file saved again changes nothing. `kelso policy show --names` gives the
  source back with names. A name that leads to no connection is refused: create the connection first, or propose a change
  set that creates it and sets its rules.
- Renaming a connection, or giving its old name to another one, never changes who may do what. An answer is filtered by the
  rules of its connection also when that is renamed meanwhile. A rename makes no new policy version.
- A change takes ids only: every API request that changes a connection or a broker group, and `broker_group` or `group` in the
  body of one, refuses a name with `invalid_input`. So does a change set, for a proposed watch too. A set that still holds a
  name when kelso is updated is refused as a whole, before it uses your confirmation; propose it again. The `kelso` commands
  still take names, look them up and send the id; `kelso connections create --group` takes a group's name too. Reading and
  calling go on with names. Update the CLI together with the gateway.
- In a policy condition `connection.label` is gone; use `connection.id`.
- A policy rule, a data rule and a condition can name whose the caller is with `principal.of`: `person`, or `workspace` for an
  agent that belongs to the workspace and has no person behind it. It has no role: a rule about roles that refuses or asks holds
  for it, and one that allows doesn't. Add `of: person` to a rule that is meant for people
  ([An agent of the workspace has no role](docs/design/07-policy-model.md#no-role)). `kelso policy explain --as-workspace-agent`
  explains a call as such an agent's.

### People and apps

- An agent can belong to the workspace instead of a person, for automation that has to go on when people leave. An owner or
  admin makes it, on the Team page or with `kelso team agent add`, and chooses its shared connections, or all of them. Its
  requests go to whoever the rule names, and news of its access to the owners and admins. It can have watches and
  subscriptions of its own. Giving it more takes a passkey; taking connections away and ending it don't. If its access ends because
  nothing used it, a new key brings it back. A connection's member list can name it (`agents`, `kelso connections members
  --agents`). **Update all gateways of an installation together** before you make one: an older gateway doesn't know such an
  agent.
- A person can hand an agent of theirs over to the workspace, so that it goes on when they leave: on the Devices page or with
  `kelso agent offer` they choose the shared connections it keeps, and an owner or admin accepts on the Team page or with `kelso
  team agent accept`. Nobody can do it in the person's place. The agent's old key and logins end at that moment, and a code gives its
  machine a new key. Its personal connections, files and drafts stay with the person; what it keeps on its machine goes with it.
  Without that, an agent still ends with its person, and the removal now says so with the agents' names. In the API: `offer` under
  `/v1/agents/{agent}`, `/v1/admin/agent-offers`, and `/v1/admin/agents/{agent}/responsible`, which names another person to ask
  about an agent of the workspace.
- Whoever becomes the person to ask about an agent of the workspace, and everybody who was replaced, now reads it: on Home, with the next `kelso`
  command, and as `asked_about` in `/v1/me`. Devices lists the agents that name you. `kelso team agent list` shows that person's
  name and whether they are still here, `kelso team agent responsible` takes a name too, and disabling or removing a member names these
  agents first. The agents go on. Pages and commands that make an agent of your own say where to make one that outlasts a person, and
  [An agent of the workspace](docs/setup/workspace-agents.md) is a short guide.
- Workspaces with several people, roles, shared and personal connections, invitations, and sign-in with passkeys or
  the workspace's own OpenID Connect provider.
- A new member's Home points to Connect and Team until they connect a CLI or agent. Approval lists say View request when the person cannot decide it;
  held CLI calls say an eligible person decides. The Approver role and permission settings explain that a policy rule
  must name approvers, while the person in the settings is the owner. Device requests describe an address as what
  reached the gateway, which may be a container or proxy, rather than identifying a computer or person.
- The two-person rule, under which a change that gives more power waits for a second owner or admin, holds only where
  somebody turned it on. It used to start with the second owner or admin; now the Team page asks. A workspace where it
  held before keeps it: after the update, a workspace that already has two owners or admins shows the rule as turned on,
  though nobody chose it, and the audit log has no entry about that.
- While the two-person rule holds, it covers every role but `member`. An admin who gives themselves `approver` or `auditor`, or
  gives it to anybody else, waits for a second owner or admin, and so does letting a disabled one back in. New users join as
  `member` only. With the rule off nothing changes.
- Raising an approval limit while the two-person rule holds waits for a second owner or admin. It failed with an internal
  error before, so it couldn't be raised at all.
- Before a member is removed or disabled, the Team page and the CLI (`kelso team leaving`, and before the confirmation of
  `kelso team remove` and `kelso team disable`) name the shared connections that may use that person's account and go on, and the
  agents, apps, watches, drafts, requests and invites that stop. kelso doesn't switch such a connection off. For a connection
  signed in before this version it says that it doesn't know who did, until somebody signs in again. In the API:
  `GET /v1/admin/users/{user}/leaving`.
- The waiting requests of somebody who is removed or leaves, and of their agents and apps, are cancelled at once. They stayed in
  the inbox for up to a day before, and one that was approved then failed.
- Whoever asked for a change that waits for somebody else can take it back on the approval's page. Until now only the CLI
  (`kelso approvals cancel`) and the API could.
- Loosening the permission settings is no longer refused because of somebody's personal connection. The connections of
  others keep the settings they had, by name in the answer (`keeps_settings`), and tightening holds for them as before.
  Their owner can let them follow the workspace again on the connection's page or with `kelso connections policy follow`.
  For your own personal connections one touch is enough, also over a change set or a setup mode that lists them.
- What else a policy version loosens for the whole workspace (rules with conditions, content rules, files, the mode) now
  loosens for the personal connections of others too, and their owners get a notice that names it. Trusting more authors,
  switching off taint, and request patterns or pinned tools on somebody else's personal connection stay refused.
- `trust.connectors.<service>.shared` trusts authors on the shared connections of a service only. When a version is refused
  for trusting them on somebody's personal connection too, the page and `kelso policy apply --trust-shared` take that form
  in one step.
- Registered apps that act for a person after consent. A person can let an app use the connections they add later, add
  a connection from a link in the app, and let the app sign approvals for them.
- **Changed:** of its user's agents, an app sees and removes only those it made itself (`GET` and `DELETE /v1/agents`). An
  agent from before this version counts as made by no app: its person removes it on the Devices page. That page and
  `GET /v1/me/devices` (`app_name`) say which app made an agent, and the audit log names the app where it made or removed
  one, or closed its own access or session. `GET /v1/me/passkeys` answers only the person, on the web or from a device, and
  refuses an app or an agent with `insufficient_scope`.
- An app starts no work session of its own, and its token stays in the session of its sign-in. An agent it starts gets a
  child session (`kelso_session=child`, or none given) with at least the app's taint.
- A client that has proven who it is gets `user_disabled` for a disabled user's token, not the answer of a revoked one:
  at the token endpoint beside the standard `unauthorized_client`, and on requests as a 403. The token works again once
  the user is enabled.
- Each app's watches poll by themselves: an app no longer shares a poll with another app or with the person's own programs,
  so several apps that watch the same thing take more of the connection's poll budget. After the update a connection can be
  over its limits: its watches go on, but a new one may be refused. **Update the brokers first.** An app that shared a poll
  starts afresh, and gets no events before its broker is updated. The watch says so: `source_reason` is `broker_outdated`.
- A broker that has stored such a watch of an app doesn't start any more with an older release. Going back needs the newer
  release again ([16](docs/design/16-operations.md)).
- Entries of calls in the audit log say for whom the call was: `consumer`.
- A watch follows what its sign-in may do now: narrowed rights, an owner who sets their connection to "never", and a changed
  way of confirming pause it within about 15 seconds, not only a changed policy. When its sign-in ends, another one of the
  same person and client that reads the subscription takes the watch over instead of leaving it paused.
  Closing the work session of an agent stops its watches too. Events that wait while the policy pauses a watch are kept, and
  come when it goes on.
- Entries of calls, refusals and approvals in the audit log name the access they were made with (`access`), and the entry of a
  new agent says whose it is (`owner`) and who made it (`by`).
- A watch lives as long as its subscription: deleting a subscription, revoking or disabling an app and removing a user
  delete the watches too, so none stays behind and counts against the limits.
- A sign-in, a connected app and an agent's own login end after 30 days without use, and no longer after 30 days without a
  renewal. What only renews its tokens ends too; what is used, if only for `/mcp`, goes on, and its first refresh token with
  it. Requests then answer 401 with the new codes `authorization_inactive` or, at a chosen end,
  `authorization_expired`, and the token endpoint names them beside `invalid_grant`: only signing in or connecting again
  helps. `GET /v1/me` and the token answer have the date in `authorization_expires_at`. In the first 7 days after the update
  nothing ends for lack of use.
- An empty workspace with a broker leads from Home through its first account to pairing an agent. The permission
  choice is on the connection form, with separate confirmations only for changes; a working account shows the pairing
  and client commands with the agent's own config directory. Personal CLI sign-in remains optional.

- An agent can pair from its own machine with `kelso agent pair`, without a personal CLI sign-in. Its default follows
  all of its person's own accounts, including later ones; workspace and other people's accounts need an explicit
  choice. The browser confirms its name, machine, key and reach with a passkey, and the CLI offers the shown setup
  commands for installed Claude Code and codex clients. Existing login directories are never silently replaced.

- An agent with a login from the web admin no longer loses it when the answer to a renewal is lost and it asks again within
  30 seconds.
- Time in which kelso itself was off for more than a day doesn't count as time without use. An end that was chosen isn't moved.
- Whoever runs kelso can change when an access ends by itself: `KELSO_ACCESS_IDLE_DEFAULT` (30 days without use; `never` for no
  end), `KELSO_ACCESS_IDLE_MAX` and `KELSO_ACCESS_AGE_MAX`. A longer time holds when the gateway starts. A shorter one waits for
  `kelso-gateway admin access-limits apply`, which says how many accesses it would end, and asks.
- **A workspace can set shorter times for the access of agents, apps and devices:** the longest time without use, and
  the longest time in all, also for accesses that somebody keeps until they end them. Nothing is set at first. An
  access that a new limit would end within 7 days goes on for those days, or until the end it had, and its person is
  told. A longer time takes the admin's passkey, waits for a second owner or admin where the two-person rule is on, and
  brings nothing back that has ended. The permissions page says whom a shorter time reaches before you save it, and so does the API (`/v1/admin/settings/access-limits`). `limited_by`
  says of each access whether its person, whoever runs kelso or the workspace set its end, and `idle_limit_s` how long
  it lasts without use.
- **A token or an agent's login that is limited to connections keeps their ids.** You still write names or ids; what the API
  returns are ids (`connections` of an agent's login and of a signed-in device, with the names of now in
  `connection_labels`). So the login goes on after a rename. A name that no connection you can use has is refused, where it
  was kept before and did nothing. The update turns the names in existing logins into ids and drops those that match no
  connection; it prints how many, and of which logins. One that loses all of them reaches nothing, and Devices says so:
  authorize it again.
- **A login can be limited to reading on one connection and do more on another.** `may`, beside `connections`, names what may be
  done there: `{"connections":["slack-a","slack-b"],"may":{"slack-a":["read"]}}`, in `kelso_constraints` and in
  `POST /v1/agents/{agent}/login`. The values are `read`, `write`, `outward` and `high_risk`. Without `read` the login changes things
  there and gets only the outcome of each; a few changes still need `read` and say so. It holds whatever the policy allows, for operations, raw requests and a service's own tools, and `GET /v1/me/devices` shows it. On
  "Connect a CLI or agent" it is chosen beside each connection, and `kelso agent token --connections slack-a:read,slack-b` gives
  it in the CLI, also beside `--bundle` and with `--lent`. Devices and `kelso devices list` name it with the connection. A login
  without `may` works as before.
- **An agent that may only read, on every connection:** "only read" on "Connect a CLI or agent", and `--read-only` at
  `kelso agent token`. It takes the right `ops:write` away, so it also holds on connections you add later.
- **What an agent may do can be changed while it works:** "Change" beside its connections on Devices, `kelso agent limits`, and
  `GET` and `PUT /v1/agents/{agent}/limits`. It keeps its key and login. Taking something away holds at once; anything more takes
  your passkey and can take up to 10 minutes. What the agent lent to others loses with it, and gets back no more than it was lent.
  From a login that follows access bundles you can take connections this way, for good, and it goes on following; more comes from
  the bundle or a new login. `kelso agent limits <agent> --add slack:read --remove github` changes single connections and leaves
  the rest.
- A login whose stored limits a gateway can't read, for example after going back to an older version, is refused. The Devices page,
  `kelso devices list` and the API (`limits_unreadable`) say so, and don't show it as a login without a limit.
- The CLI and the Go SDK keep an agent's login for `/mcp` when the gateway refuses it for a while, for example while it is
  being updated. Before, the agent needed a new login.
- **Access bundles:** save the connections you often give together under a name, on the Devices page or with `kelso bundle`, and
  choose them at once when you give an agent a login (`kelso agent token --bundle work`). The agent gets the connections the
  bundle holds then; a later change of the bundle reaches no agent.
- **A login can also follow access bundles** (*Follows its bundle* on the page, `kelso agent token --bundle work
  --follow`, `follow` in the API): what you add to such a bundle later reaches every login that follows it at once, with
  the rights each has, and what you take out is gone at once, unless the login also has it from elsewhere. Adding asks for
  your passkey and names the logins. Until you choose it, a login keeps getting a copy.
- Every login says what it reaches (`reach` in the API): `fixed`, the connections named, or `all`, also those you add later. A
  login from before the update gets the word for what it already has.
- An app's consent page offers only connections the person can use: a shared one with members is left out for everybody
  else.
- **A shared connection with members is hidden from everybody else**, their agents and apps too: it isn't listed, and by
  its id or name it answers `not_found`. Until now its name was shown, and only using it was refused. Owners and admins still
  see every connection and auditors every shared one; those they can't use are marked (`no_access` in the API). Their
  agents and apps find only what the person may use, except an agent that may propose changes. Somebody who is only an
  auditor can now list connections (`audit:read`).
- A person can keep a sign-in, a connected app or an agent that would end for lack of use: `kelso devices keep`, once or with
  `--until-ended`, for example for an agent that works rarely, or the same on the Devices and Apps pages. The lists of devices and
  connected apps say in `access` when each ends. Whoever keeps an agent or an app until they
  end it keeps all its logins, also one made later, unless an end is chosen for that. Each `kelso login` makes a new device,
  which has to be kept again. An agent login from the web admin's API needs no chosen end any more: `ttl` is optional, `expires_at` is absent
  without one, and `until_ended` says whether it is kept.
- An agent whose key may have been copied, or whose machine is gone, can get a new key and stay the same agent: *New key* on the
  Devices page, with your confirmation, stops everything of the old key at once and gives you a code; `kelso agent key` enters it on
  the agent's machine within 10 minutes. Limits, end, last use and what the agent has read stay. Its watches pause with the new
  `paused_reason` `reset`, until you let each go on or delete it on the Watches page. In the API: `POST /v1/agents/{agent}/reset`
  and `POST /v1/agents/{agent}/key`, `awaits_key` in the list of devices, and a person's web session may resume such a watch.
- Connect and `kelso agent token` give Claude Code and codex commands with the agent's own login directory.
- When an agent name is already taken, `kelso agent token` points to `kelso agent list` and `kelso agent remove <id>`
  for an interrupted attempt, or choosing another name. It never removes an agent on its own.
- `kelso agent token` now gives an agent a login of its own, as the web admin does. You confirm it once in a browser, on any
  device, and it goes on when your own sign-in ends: until you end it, or until the agent hasn't worked for 30 days or the time
  that whoever runs kelso has set. `--until-ended` keeps it also then, and `--ttl` (1m to 720h) ends it at a time you choose. The
  confirmation names the agent, the machine, what it may do, the connections and the end. **This breaks scripts that nobody watches:** they need
  the new `--lent`, which lends the agent a part of your own sign-in without a confirmation, as before (8 hours by default, at most
  168h). Without it the command waits for the confirmation, for 10 minutes (5 at an identity provider), and fails if nobody gives
  it. In the output, `expires_at` is there
  only with a chosen end, `lent` says which of the two it is, and `connections` and `ops` take the place of `constraints` for a login
  of its own. Agents set up before go on as they are.
- `kelso profile init` gives a child profile a login of its own too. You confirm it once in a browser, and the child then goes on
  without you and without its parent's sign-in, where it needed `kelso session new` at least every 7 days. **This breaks scripts:**
  `--lent` makes a child as before. When you change the child's `connections` or `ops` in `config.toml`, run the command again;
  until then kelso refuses the child. `kelso init` asks for such a login as well and no longer asks for a token lifetime;
  `--child-ttl` lends. In the output of both, `lent` or an absent `ttl` say which it is. A child without a `ttl` in `config.toml`
  that never had a login isn't lent one at its first use on a terminal any more. Children that exist go on as they are.
- `kelso agent list` and `kelso agent remove` also cover your agents with a login of their own, whichever way they were made.
- A person can take the end that they chose off an agent's login, on the Devices page or with `kelso devices keep agt_…
  --without-end`; both take a confirmation. The agent needs no new login for it, and the longest times that whoever runs kelso
  sets still hold. `access.chosen` in the list of devices says which agent has such an end.
- A person is told before one of their accesses ends, at most 7 days ahead: on the home page, and by the CLI on a terminal, at
  most once a day for each: the nearest three, and how many more. `GET /v1/me` has the list (`ending_soon`) for the person, never for an agent or an app. An end
  chosen for less than a day gives no notice.
- Whoever set up notifications (Telegram, ntfy or a webhook) hears there too that accesses end soon: how many, when the first
  does and a link; the names only at the `names` level. A webhook gets the new type `kelso.accesses.ending`,
  which may come twice with the same `webhook-id`.
- What ended by itself is named with the reason and the way to give it again: on the home page until dismissed, and once by the
  CLI (`ended` in `GET /v1/me`, for the person only). Accesses that ended before the update aren't named.
- An agent hears once a day that its own access ends soon at a chosen or a longest time, to pass it on: in an answer of `/mcp`
  (`notice`) and from the CLI. `GET /v1/me` tells an app or an agent when its access ends (`access`) and where the person can
  keep it (`access_page`).
- `GET /v1/me` no longer tells an app the roles of its user, nor how they confirm: `roles` is empty, and
  `confirmation_method`, `confirmation_method_changed_at` and `passkey_needed` are absent.
- When an app's work session ends, after a day without use or after 7 days, the next
  renewal starts another one with the same taint. The same holds for an agent with a login from the web admin (`kelso agent
  import`), which now works on until it ends as the others do or at the end chosen for it. A login that had stopped earlier than that, because its
  session had run out, works again at its next renewal: remove the agent if you don't want that. A session that was closed
  stays closed, and such a login shows as stopped in the list of devices (`stopped`), until you remove it. Other agents keep the limits, and for them the token endpoint now answers `invalid_grant` (`code: session_ended`) instead of renewing tokens that no request
  accepts.
  [13](docs/design/13-public-api-and-integrations.md#when-an-apps-access-ends) says what an app does at each answer.
- An approval no longer fails because the work session of its app or agent went on in the next one: it runs in the session of
  now, decided by the policy and the taint of now, and starts the next session itself if nobody has renewed since. The same request
  joins the approval that waits, and the pages of an approved long read go on. A session that somebody closed still ends its
  approvals, and so do a lent agent's session and one in a managed workspace. An approval to release a withheld item, or for
  another of kelso's own operations, stays with its session and fails with `session_went_on`.
- Removing a member (`DELETE /v1/admin/users/{user}`) and leaving a workspace answer 200 with a body, no longer 204: it
  says what became of the drafts of their personal connections. A connection's page, and the answers to disabling and
  removing it, have `drafts` too.
- `Idempotency-Key` on writes, watches and subscriptions, with a lookup of what became of a request.
- The error of a refused call says in `reached_service` whether the call may have reached the service: `no` when it
  certainly didn't, as after a refused token, body or choice of account, else `unknown`. The lookup of an
  `Idempotency-Key` says the same for a client that lost the answer; a call with a key that was refused before kelso
  looked at the key doesn't say it, nor does a call refused for its DPoP proof.
- A refusal says in `decided_by` which place decided (the workspace's policy, the broker's ceiling, the token's own limits, the
  gateway's configuration, a protection, a fixed rule or the service) and who can change it. The texts for agents and in the
  CLI say the same. The web admin says it of a refused call in the audit log and of an approved call that was refused, with
  a link to the page where the limit is if the reader may open it; the audit entry has the place as `refusal.layer`.
- A CLI for people and agents, with profiles, a folder map and `kelso init`, and an MCP server that can serve several
  profiles. `kelso init` and `kelso folder add` say what agents in the folder get. When a child profile is removed, its
  folder uses no wider profile in its place until you confirm it with `kelso folder confirm`.
- `kelso account default` keeps the connection's id, so the default stays with it when it is renamed or its name passes to
  another connection. A connection's name written by hand in `config.toml`, as a default or in a focus, is refused with the id
  to write; aliases, `me` and `bot` stay as they are.
- A public REST API and a Go SDK.
- The README distinguishes registered apps that work with existing kelso accounts from managed customer-account
  connections. The sample guide names the source SDK, TypeScript runner, store and HTTPS
  return handler it needs; design 37 labels its implemented parts accurately.
- The contract of managed workspaces, for a product that runs a workspace for each of its customers, is in the OpenAPI
  document. A gateway serves an app's own token and its keys, and creating, reading, listing, suspending, deleting and
  restoring its workspaces, setting their policy, adding and removing their users, and asking what became of a request.
  A fake gateway and a suite (`conformance/managed`) let a product be built and tested against it already. `kelso-gateway admin managing-apps` keeps
  the apps that may run such workspaces, with their keys and what they are allowed. The gateway already checks an app's
  stop and keys at every request of a workspace it runs. With `kelso-gateway admin managed-workspaces` the operator lists,
  suspends, resumes, deletes and restores these workspaces, and sets how many users one may hold (`limit`). A deleted one goes
  for good after its grace period: kelso orders removal of its pool credentials and browser profiles, then removes its rows, and
  its audit log later. The record distinguishes confirmed destruction from copies nobody confirmed. kelso doesn't end the access
  at the services, which people do there. Each gets its store
  from the broker pool that was paired first, and is `active` once it has it. It can't be used yet: no account can be
  connected there. An app can already list and disconnect its users' accounts: the pool then destroys the credential, after the
  scheduled drafts that need it. What can't be deleted there stays named. `kelso-gateway serve --backup-days` tells apps how long your backups may still hold one.
  It now covers backups of the database too: if you set it for the stores alone, state the longest of them.
  Of a deleted workspace an app reads whether its credentials are confirmed to be destroyed, and when which scheduled items may still go out.
- The host of a broker pool enters OAuth apps with `kelso-broker pool oauth-app`: its own, for the managing apps that it allows, or one
  that belongs to a single managing app. Workspaces that these manage sign in with them. The secret stays in the pool. When such a sign-in
  fails because of the app, people are told that it is for the host (`host_oauth_app`), not to enter one:
  after the sign-in, on the connection's page, in the health report and by a refused call. The host's log says what is wrong with which app.

- `kelso-fake-managed --help` lists its commands. Both commands' help exits successfully too; unknown commands
  and invalid flags remain errors.

### Operating it

- The deployment guide leads with the installation modes, first run and CA trust. Identity providers, upgrades and
  release files and tests have their own guides; existing section links still reach the matching guide.

- `kelso browser setup` and `kelso browser remove` manage a browser worker on Linux with Docker 28 or later. Setup
  builds its images from a checkout, checks its gateway registration and keeps its limits when run again. Remove keeps
  its profiles unless deletion is requested; the terminal's default for deletion is no. Both commands check each state
  and sockets volume's worker label. Setup records unfinished setup context, names a replacement before confirmation,
  and waits for the gateway to accept a connection from this start. `--enrol-again` renews an active worker's enrolment
  with its key, memory and profiles kept. Profile creation on the worker is not available through kelso yet.
- When the gateway signs no more checkpoints of an audit log, for example after a restore of the database alone,
  `kelso-gateway admin audit-pin` says why. With `--adopt --by NAME` you take the log as it is for the true one: kelso
  verifies it by itself first, and writes your decision into it.
- A sign-in that fails because the broker can't reach the service says so (`endpoint_unreachable`): which server, how the
  connection failed, and that it is the network of the broker's host. The broker logs the same line. Before, it was
  `upstream_error` and a text about the OAuth app's settings.
- A connection that was opened for changes on the broker's host before it had an account can't take its first one in the
  browser. The refusal (`widening_requires_local`) now names the command that connects it on that host, and the guides say
  the order: connect the account first.
- A connection waiting to be adopted needs attention on Home and Health. It does not complete the first run's
  connection, credential or permission-choice steps; Home links to its review before agents can use it.
- Stop all gateways, and let their running calls end, before the migrations of this release run. An older gateway doesn't
  know how the new one records calls, and the migrations remove columns that it reads, so this one upgrade can't be a
  rolling one, and an older gateway can't go back onto the database: make a backup first. The installer stops the gateway
  of its host before the migrations by itself with systemd and Compose. For `--systemd none`, several gateways and going back, see
  [the steps](deploy/upgrades.md#the-release-that-records-calls).
- Upgrade all gateways before the first broker this time. Once a Notion or Google connection has its new account id, an
  older gateway takes kelso's own writes at Notion for somebody else's, and compares the rules for a Google account with
  the id instead of the address. Don't go back to an older broker after that: it would refuse every check and sign-in of
  the connection (`account_mismatch`), though calls go on.
- CLI help starts with where to get the first login line, before the command list; a first login missing its address
  points there too. `kelso call --help` explains the markers around returned service text.
- The README starts with running kelso, connecting one account and connecting an agent. Docker Compose and binary
  source installs each have their own block, and the Compose block includes the local registry. Service setup guides
  and the test-only development stack are linked from the first-run path.
- The installer approves the broker it started on the same host, once the owner has enrolled. There is no code to type
  for it any more; a broker on another host is still approved in the admin page with the code its join printed.
- Let logins follow access bundles only once every gateway is new. An older gateway adds a connection to a bundle without
  asking for a passkey, and the new ones then give it to the logins that follow.
- File links are bound to the access that made them. That holds for all links ten minutes after the last older gateway
  stopped.
- An approval says by name who asks: the device or agent, the person and the app, with their ids beneath. `kelso approvals
  list` and `show` quote each name with its kind outside the quotes and keep each ID separately, also with `--plain`.
  Agents and apps don't get the names.
- Approval lists at a terminal leave out columns that are empty in every row. `--plain` keeps its fixed columns.
- A plain local passkey install asks no configuration questions. Its new broker verifies the owner's exact connection
  record before it can be used; choose its access on the first connection page. Existing installs keep their limits.
  Local CA trust has a command preview and one explicit consent, with manual commands when declined or unattended.
  `--trust-ca` supplies consent in advance; `--untrust-ca` previews removal of only this install's recorded additions.
  The recovery-key reminder starts after a connection works and can be put away; Account always offers the key.
- With `--interactive`, an address for other computers or sign-in without passkey confirmations, the installer asks
  whether connections added in the browser may also change things. Yes lets new connections write,
  upload files, send requests kelso doesn't recognise and use the services' own tools, within your permission settings.
  No, no answer and an unattended install in those modes keep them read-only. `kelso-broker join --allow-changes` is the same
  choice for a broker on another host. Connections that exist stay as they are.
- The pages give a host's commands in the form that works there: with Docker Compose, the scripts in the install folder. The
  CLI's sign-in line on the Connect page has `--tls-binding-only` where the gateway's certificate is from a private CA.
  Invites and the page for a new member warn while kelso runs at an address that only its own computer reaches.
- With `--interactive` the installer asks who will open kelso: only this computer, or others too, and then under which address.
  `--origin` answers it. It no longer asks about a first connection: add it in the browser. Every run, an upgrade too,
  ends with the address to open and the CLI's sign-in line. The address is kept for good; a different `--origin` is
  refused before files are written. A resumed setup repeats CA trust instructions while the owner has no way in.
- With Docker Compose the install folder now has `kelso-gateway` and `kelso-broker`, scripts that run the commands the
  pages name in the containers.
- A connection added in the admin, except a read-only one, now asks its broker for raw requests, the service's own tools
  and uploads too. It gets them only where the broker's host has allowed that for new connections, and its page says in
  one line what is closed, with the command for it once an account is connected. Nothing is asked for that the service doesn't have.
- `kelso-broker ceiling apply --connection … --allow-changes` opens one connection for changes, uploads, requests kelso
  doesn't recognise and the service's own tools. Its other limits stay. The admin page shows this command now; the one
  it showed before waited for JSON. Update the broker before you use it.
- A broker comes back by itself after it was switched off for more than a day, alone or with the whole installation, with
  its connections and credentials. Before, its certificate had expired and nothing brought it back: neither a restart nor
  a new join token, and revoking it lost its credentials. If you have such a broker, don't revoke it: update the gateway and
  the broker and start both. `kelso-broker join --rejoin` with a new join token works for an active broker again too.
- A broker that was away alone for more than five weeks goes on by itself too, though the gateway's grant key changed
  meanwhile. Update the gateway and the broker; changes made before the update aren't covered. So does one that was started
  with a clock that was ahead, once the clock is right.
- `kelso-gateway keys rotate-signing` works for the grant key also while the gateway is stopped, for however long: brokers
  follow by themselves. It refuses to replace a grant key that was made with a clock that was ahead and hasn't begun, unless
  you add `--revoke-previous`. A broker whose clock is up to 5 minutes behind can
  connect; its calls still need a clock within 30 seconds.
- `kelso-broker join --rejoin` refuses while the broker runs, before it uses up the join token: stop the broker first.
  Afterwards `kelso connections credential` asks for the new code that the join printed, or takes it from `--sas`; before,
  it refused the broker for good.
- A token or an OAuth app's secret that somebody enters in the web admin or with `kelso connections credential` can be stored
  for ten minutes at most, and no longer once something else changed at the connection. If it took longer, you confirm once
  more and don't type it again. If the broker isn't connected, the page and the command say so before you type. Update the
  gateway, the broker and the CLI together: other versions can't store a credential with each other. For clients that seal by
  themselves: the seal target has a `number` and takes a `slot`, storing needs that `number`, both are only for who may change
  the connection, and `entry_ended` says that nothing was stored.
- As a broker now comes back by itself, a copy of a broker's folder, on a lost disk or in an old backup, can connect until you revoke the
  broker. Before, it was no use to anybody after a day. The audit log shows a renewal after expiry as
  `broker.renewed_after_expiry`. What else expires during a long pause is in
  [16 Operations](docs/design/16-operations.md#after-a-long-pause).
- Install with Docker Compose or as binaries with systemd; limits, retention, request and response sizes are settings.
- An account that belongs to no workspace any more and that nobody can sign in to is removed after 30 days in which the gateway
  ran. `kelso-gateway admin unreachable-accounts` lists the candidates, and the earliest time for each. A member's account always stays, also when the workspace's
  sign-in provider is down or was removed.
- A Postgres on another host must present a verified certificate (`sslmode=verify-full`), unless
  `KELSO_DATABASE_ALLOW_UNVERIFIED_TLS=true` says the network is private.
- The installer never installs a downloaded release unverified: `--insecure-skip-verify` takes only a `file://` release.
- Support for a proxy that passes the client's address with the PROXY protocol.
- Reproducible builds, signed releases, and rotation of the signing, encryption and MAC keys.
- A command that died while it changed the gateway's keyring could leave a file `keyring.json.<12 hex digits>.tmp` with
  every key of that time in the state directory, also after a key was retired. `kelso-gateway keys prune-root` now
  removes such files, also when it has nothing to retire, and fails if it can't. On an existing installation run it
  once, with the gateway stopped. Give it `--backup-retention` with how long you really keep database backups, such as
  `30d`: with `0` it may retire root key versions that a kept backup still needs. If there was such a file, copies of
  the state directory may hold it too: delete the ones you no longer need.
