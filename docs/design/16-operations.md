# 16. Operations

This section describes the operations design and says what is not built yet. Every command it names exists in
this build: a test (`gateway/internal/system/opsdoc_test.go`) runs `--help` on each, with the flags given here.
Tools that are designed but not built are described without a command name and marked with the release that
brings them ([roadmap](../roadmap.md)).

## Artefacts

| Artefact | Contents | In R2 |
|---|---|---|
| `kelso-gateway` | static Go binary (`CGO_ENABLED=0`), linux/darwin, amd64/arm64, with the web admin embedded | built |
| `kelso-broker` | static Go binary; also windows/amd64 (personal brokers on Windows laptops) | built for linux/darwin; windows later |
| `kelso` | CLI and MCP shim (`kelso mcp`); later also via Homebrew and `go install` | built |
| Container images | distroless/static base, one per binary, by digest | gateway and broker |
| `deploy/compose` | compose file: gateway, broker, Postgres | built |
| Release metadata | the release manifest `kelso-release.txt` with every digest, checksums; Sigstore bundles, SLSA provenance, SBOMs ([17](17-engineering-standards.md#release)) | manifest, checksums, SBOMs and the unsigned provenance statement; the Sigstore bundle, the maintainer's SSH signature and the signed provenance ([signing.md](../../scripts/release/signing.md)) |
| Screening service | static binary with the deterministic stages; in compose next to the gateway | R2b (R2 runs the `screen` library in the gateway) |
| Reference model backend | container image with ONNX Runtime and a pinned model, speaking the model backend protocol | R2b |
| Witness | static binary that cosigns checkpoints | R3 |

## Install

### One-line installer (self-hosted, P1)

```sh
curl -fsSL https://<install-url>/install.sh | sh -s -- --mode compose
```

The script is short and readable, and is published with its own signature. It:

1. Detects OS and architecture. Downloads the release manifest and verifies both of its signatures
   ([ADR-0029](../adr/0029-release-signatures.md)): the Sigstore bundle against the project's release identity
   (certificate identity = the release workflow at the release's tag and commit, issuer = the CI OIDC issuer), with
   the `kelso-verify` build whose digest the installer pins, and the SSH signature by a maintainer key the installer
   carries, with `ssh-keygen`, the key's window checked at the bundle's verified timestamp. It **refuses to
   continue** if either fails or can't be checked. `--insecure-skip-verify` skips the check only for a release on this
   machine (`--release-url file://…`), never for a download ([signing.md](../../scripts/release/signing.md)).
2. Installs binaries or writes the compose file with digest-pinned images.
3. Runs `kelso-gateway init --json`: creates the keyring (0600) with the identity and root keys, generates workspace
   keys (stored in the database, wrapped by the root key:
   [ADR-0046](../adr/0046-root-key-and-workspace-keys-in-the-database.md)), runs migrations, makes the one-time
   enrol code and mints the first join token for the `default` broker group (1 hour). It makes **no recovery key**:
   install output ends up in logs, so the key is handed over in the web admin instead (step 5).
4. Runs `kelso-broker join` against the local gateway with a join token minted by `init` (handed over as a file,
   never on a command line; `kelso-gateway admin join-token` mints another on the host). The broker registers
   (`--register-only`) and gives the installer its id and short authentication string (SAS). Once the owner has a way
   in (a passkey, or a link at the identity provider), the installer approves this broker with
   `kelso-gateway admin approve-broker`, and the join completes. It waits for the owner because the broker pins the
   owners' passkeys when it joins ([26](26-owner-confirmed-connections.md#3-pinned-approvers)). Nobody types a code:
   the installer started this broker and has its SAS first hand, and host access is the root of trust already. Every
   other broker is approved in the admin page.

   A plain local passkey installation asks no configuration questions: it keeps loopback and uses a creation cap
   that permits the connection form's access choices. Before starting that new broker it selects `confirmed` mode,
   so the broker verifies the owner's exact connection record, including its limit. A pending marker survives an
   interrupted join; the next run completes that mode before starting the broker. Existing brokers keep their caps
   and modes. `--interactive` asks the address and host-limit questions; an explicit address for other computers
   also asks the host-limit question. Without passkey confirmations the existing host-choice path remains.
   An empty host-limit answer keeps it read-only. `--origin` is chosen at installation and cannot move an existing
   installation; passkeys belong to that address.

   Local CA trust is a separate consent: preview the exact commands, then one yes at a terminal. `--no-prompts`
   and no terminal print manual commands and change no trust; `--trust-ca` supplies consent in advance. System tools
   ask for any administrator password themselves. Linux can install NSS tools with apt or dnf as part of the
   previewed commands. Existing databases and pre-existing certificates are preserved. Receipts identify only the
   attempted trust additions; a failed refresh stays retryable and removable. NSS is read and changed as its user,
   including under sudo, and the macOS keychain trust is restricted to TLS. The root fingerprint and all mutation
   commands are shown before consent; a store change needing commands absent from that preview requires another
   review. One private certificate copy supplies all reviewed imports and receipts. It stays for manual commands
   when assistance is declined or incomplete, and is removed after completed assistance. Each CA's subject ends in
   random digits; certificates are found by their fingerprint, since certutil answers a nickname with every certificate
   of its subject and two older installations share one. `--untrust-ca` previews removal of those additions and asks
   once, without downloading a release or removing application state.
5. Prints the URL to finish setup in the browser: enrol a passkey. **Account, Recovery key** is available immediately;
   Home and the inbox offer an owner-dismissible reminder after a connection works. The page generates the recovery key (X25519) in the browser with WebCrypto, shows it
   once with Copy and Download (a file that says what the key is and how to restore with it), and only after "I
   saved it" and a passkey step-up sends its public half (`PUT /v1/admin/recovery-key`, once, owner only, audited
   `recovery_key.set`). Only that public half stays on the host (`recovery.pub`); nobody can show the key again
   ([ADR-0045](../adr/0045-recovery-key-handover-in-the-web-admin.md)). Without WebCrypto X25519 (before Chrome 133,
   Firefox 130, Safari 17), `kelso-gateway recovery-key new` on the host prints it alone, and only to a terminal.
6. Prints at every run, an upgrade too, the CLI's sign-in line and what else is for later, and ends with the address to
   open and, for a new installation, the browser page for the first connection. Connections on this host without an
   account, which an interrupted run can leave, are named with how to go on. With compose it also names two scripts in
   the install folder, `kelso-gateway` and `kelso-broker`, that run
   the commands of these names in the containers. A connection whose credential never passes through a page is made with
   the broker's own commands (`kelso-broker connection add`, `credential set`, `oauth start`, `ceiling apply`) and adopted
   in the browser ([06](06-broker-protocol-and-grants.md#local-connections-and-the-gateway)).

**One folder, one installation.** With compose, `.env` holds the project's name (`COMPOSE_PROJECT_NAME`, `kelso` unless
the first run had another), so every `docker compose` command in the folder means this installation; a later run keeps
it. Two installations with one name would share their data. So before it writes anything the installer asks Docker: a new
installation is refused where containers or volumes of the name exist, an installed one where the containers belong to
another folder that is still there. A moved folder goes on with a warning. An installation from before `.env` held the
name has it in its host scripts, its broker's network or on its containers; where none tells, the installer asks for
`COMPOSE_PROJECT_NAME`. The installer refuses a folder that is a repository, since removing kelso would then remove that too. An
installation that is already in one is updated, with a warning. A folder inside a repository is accepted: removing it
harms nothing, and a home folder may be one. So that the repository doesn't take the folder's keys, the installer puts a
`.gitignore` for everything into it, unless there is one.

**The port.** Before it writes anything the installer looks whether a program answers where the gateway would listen. A
new installation is refused then, with a free address named. One that is there already goes on if its own gateway runs,
and is otherwise told to free the port. Its address never changes: the identity schema's instance record, the passkeys,
the gateway identity's binding, the issuer in every token and the broker's join all name it. For an
installation that holds nothing yet the installer prints how to remove it and start again. It does so only if all
containers of its Compose project are from its folder and the installation's database has no passkey, no link at an
identity provider, no broker and no pool but ones that wait for approval. The installer's own notes don't count: they
know nothing of a broker joined by hand or on another computer. If the database can't be asked, the installer says so,
what a removal would lose, and how to start the database to look. It names the whole folder for removal only if nothing
but its own files is in it, and these files one by one otherwise, since `--dir` may be a folder from before.

**Services added to the project.** Somebody may run services of their own in the installation's Compose project, such as a
[broker pool](../setup/product.md#5-put-a-broker-pool-beside-the-gateway). The installer makes only its own containers
anew. One that shares the network of a container that is gone, as a pool from before the broker had a network of its own,
can't start again; the installer's end names it, with the command that makes it anew from the files that Compose noted
on it. It doesn't run that command.

**The broker's way to the gateway.** With compose the broker's container is on the `edge` network alone, away from
Postgres, whatever the origin. An origin that leads to loopback (`https://localhost:8443`, the default) would lead to the
broker's own container, so `compose.yaml` sets `KELSO_BROKER_GATEWAY_HOST=gateway`: for such an address, and only for
it, the broker dials that host on the origin's port. It looks the name up for every connection, so it finds a restarted
or recreated gateway again by itself, also after a restart of the computer. This changes the route alone: the
certificate, the pinned identity and the origin are checked as before. The containers don't share a network namespace: a
container keeps the one it started with, so the broker would lose the gateway at each restart of it, and Docker doesn't
start a container again whose start failed because the other one wasn't running yet.

**Output.** The installer and the host commands (`kelso-gateway init`, `admin enrol-code`, `admin join-token`,
`recovery-key`, the CLI's device sign-in) print for people in titled sections, and each value to copy (a URL, an enrol
code, a command) alone on its own indented line, highlighted only on a terminal (`NO_COLOR` and `TERM=dumb` turn
colour off; a file or pipe never gets escape codes). The installer reads `init --json` and `admin join-token --json`,
never the human text. Go commands share `pkg/termout` (on `golang.org/x/term`, which the repository already uses, for
terminal detection); the installer, a POSIX `sh` script, has the same three helpers. Agent-facing JSON is unchanged
([24 Output](24-agent-interface.md#output)).

Single-binary mode (`install.sh --mode binary`) installs systemd units (user or system) and needs an existing
Postgres URL. A SQLite single-binary mode comes later ([11](11-data-model-and-keys.md#sqlite-later)).
[deploy/README.md](../../deploy/README.md) describes both modes as built, and how to install a local build
(`make local-release`) before a release is published.

### TLS and exposure

- The gateway can terminate TLS itself with provided certificates (`kelso-gateway serve --tls-cert … --tls-key …`;
  an ACME client renews them; built-in ACME is not built), or sit behind a reverse proxy that forwards to it. The
  broker tunnel needs end-to-end TLS to the gateway (the broker pins it), so if a proxy terminates TLS for the API,
  the tunnel listener must be passed through (SNI routing) or exposed separately
  (`kelso-gateway serve --tunnel-listen … --tunnel-origin …`), and `kelso-gateway tls bind --cert …` records the
  proxy's keys. The [gateway README](../../gateway/cmd/kelso-gateway/README.md#tls-and-exposure) has the three
  setups.
- Personal installs reachable only on a private network (VPN, tailnet) are supported. Passkeys need a stable
  origin; the installer asks for it at a terminal (or takes `install.sh --origin`) and binds the passkeys to it.

### A broker on another host

Create a broker group in the web admin, copy the join token and run `kelso-broker join` on the target host. The broker
dials out, so that host needs no inbound port. This is the same whether you run the gateway yourself or someone else
does (P3, [03](03-deployment-and-topology.md#placements)).

## Configuration

- Process-level settings (listeners, database, key backend, limits) are flags with environment overrides
  (`KELSO_*`); the [gateway README](../../gateway/cmd/kelso-gateway/README.md#environment) lists them. Secrets never
  come from flags. A binary install keeps them in `etc/gateway/gateway.env` and `etc/broker/broker.env`, which
  `kelso-gateway` and `kelso-broker` read on their own (deploy README, "Host commands without sourcing").
- A secret setting given through the environment can instead be a file: `KELSO_DATABASE_URL_FILE` names a file
  holding `KELSO_DATABASE_URL` (one line), and likewise `KELSO_MIGRATE_DATABASE_URL_FILE`, `KELSO_RECOVERY_KEY_FILE`
  (which also takes the web admin's recovery key download as it is) and the broker's `KELSO_JOIN_TOKEN_FILE`.
  Setting both forms is an error. Compose mounts these as secrets, so no secret is in a container's environment.
- **The database connection is verified.** A Postgres on another host needs `sslmode=verify-full` in its URL; the
  gateway refuses `disable`, `allow`, `prefer` (the driver's default), `require` and `verify-ca`, which let whoever is
  on the path read or change what it stores. A Unix socket and loopback need no TLS. `KELSO_DATABASE_ALLOW_UNVERIFIED_TLS=true`
  turns the check off for a network nobody else can reach, as Compose's internal one.
- **A lost machine must not hold rows for long.** If a gateway's machine loses power or its network in the middle of a
  transaction, the database keeps the transaction and its row locks until it notices. The gateway asks for
  `idle_in_transaction_session_timeout=60s` on its connections, which ends it after a minute; the same parameter in the
  database URL overrides that. A connection without a transaction stays until TCP keepalive gives up, about two hours with
  the usual system defaults, and takes one of `max_connections`. With the database on another machine, set on the server for
  example `tcp_keepalives_idle = 60`, `tcp_keepalives_interval = 10` and `tcp_keepalives_count = 6`.
- Later: one YAML file per binary under the same environment overrides, with secrets as references only
  (`file:`, `env:`, `keyring:`), and a check that validates the file and reports effective values with their
  sources.
- Runtime configuration (policies, connections, members) lives in the database and is changed through the API.
- **Workspaces** ([29](29-workspaces-and-teams.md#the-identity-schema)): accounts live in a separate `identity`
  schema reached by its own role the install's `<schema>_identity` with its own login, `KELSO_IDENTITY_DATABASE_URL`
  (and `_FILE`). The installer creates the role and its secret like `kelso_app`'s; neither login may be a member of
  the other's role, and the gateway refuses to start if one is.

## Upgrades

The release adding service-question approvals requires stopping every gateway sharing the database before migrating
and starting only the new version afterwards ([operator steps](../../deploy/upgrades.md#re-runs-upgrades-and-downgrades)).

- **Versioning:** SemVer per release. Gateway, broker and screening service release together but are compatible
  across one minor version in each direction (N-1 ↔ N), so rolling upgrades and brokers on laptops upgraded later
  both work ([17](17-engineering-standards.md#versioning)). The exceptions are upgrades introducing service-question
  approvals and the record of a call with the end of an unused access, below.
- **Database migrations:** forward-only, expand/contract. Release N adds new columns or tables and writes both
  forms. Release N+1 drops the old ones. Migrations run as `kelso_owner` in one transaction under an advisory lock
  on the database, so two gateways never migrate it at once. `kelso_owner` is not a superuser and has no BYPASSRLS,
  so forced row-level security holds it to the workspace policy, and no workspace is set while migrating: a
  migration that changes rows lifts `FORCE` on its tables for its own transaction and sets it again, and the
  tests migrate as such an owner. `0001_init.sql` is the baseline, the whole schema of a fresh database; every change
  after it is a new file. `kelso-gateway init` runs them when `KELSO_MIGRATE_DATABASE_URL` names the owner's URL; it is
  idempotent, and a re-run of `install.sh` on an installed host stops the gateway, runs it and starts the services again.
- **Upgrade order:** brokers first, then the gateway side: database migrations → gateways (rolling, once more than
  one instance is supported) → screening. A new broker works with the gateway one release behind, and brokers carry
  their own manifests ([06](06-broker-protocol-and-grants.md)). A release that needs another order says so in the
  [changelog](../../CHANGELOG.md) (e.g. gateways first when a write's lookups move to declared reads).
  A broker set back to a release before it reports consents can't tell the gateway that somebody [agreed
  again](40-oauth-app-use.md#where-it-is-decided) after a withdrawal: update the broker, and the gateway permits it.
  The broker on the gateway's own host is upgraded together with the gateway, by the installer's re-run. Later,
  the gateway reports brokers outside the window as outdated and refuses tunnels from brokers two minors behind; R2
  doesn't check broker versions.
- **No rolling upgrade to the release that brings the [record of a call](12-audit-log.md#before-a-call) and the [end of an
  unused access](05-identity-and-tokens.md#the-clock),** nor back over it. An older gateway doesn't know the records: it
  neither ends them nor keeps the `Idempotency-Key` of a recorded call, so a retry could repeat a write. And the migrations
  remove the stored ends of token families and refresh tokens, which it reads at every request with a token. Before the
  first release kelso keeps no old columns for it. One stop covers both:
  - *Upgrade:* stop every older gateway and let its running calls end, then run the migrations, then start the first new one.
  - *Before the first [new key for an agent](05-identity-and-tokens.md#resetting-an-agents-credentials):* no older gateway may run
    any more. It knows nothing of a reset, and could still make a login for the old key.
  - *Going back:* an older gateway can't run on this schema. Restore a [backup](#backup-and-restore) from before the upgrade.

  `install.sh` stops the gateway of its own host before it runs the migrations of another release. With `--systemd none` it
  asks for that, waits until the gateway doesn't answer any more, and then for the calls that still run in it. If the
  upgrade fails after that, it says that the gateway is stopped and how to go on. It doesn't know gateways on other hosts
  ([steps](../../deploy/upgrades.md#the-release-that-records-calls)).
- **The release that stores [connections by id](07-policy-model.md#connections-by-id) in the policy.** The migration
  converts the active policy, the personal entries and nothing else, in its own transaction: a new version by the
  gateway, with the audit entry `policy.converted`. Older versions stay as they were; they can be read, and not
  activated again. What has no exact conversion (a name that leads to no connection or to several, a condition that uses
  `connection.label` in a way that has no equal by id) stops it before anything changes, and names every such place in
  every workspace at once, with what to write instead. `kelso-gateway init --check` of the new release says the same on the
  running installation, and changes nothing; `install.sh` runs it before it stops the old gateway.
- **Rollback:** binaries can roll back one minor within the expand phase, except over the release above. Data-format
  changes that can't be rolled back (e.g. a re-seal) are announced in release notes, with a backup first ([Backup and
  restore](#backup-and-restore)). **A broker** that goes back to a release from before it recorded [whose app made a
  credential](40-oauth-app-use.md#the-app-on-a-credential) and which kind of sign-in it is can't use the credentials that
  were signed in or renewed with that record: it refuses them as unreadable and sends nothing. Return to the newer
  release, which reads them again, or delete each one there (`kelso-broker credential delete`) and then sign in again:
  the older release doesn't replace what it can't read. Pasted tokens and OAuth app secrets aren't affected. A broker
  that has stored [an app's own source](23-events-and-watches.md#source-records) doesn't start with a release that
  doesn't know such sources: it takes the record for a damaged one. Return to the newer release. `install.sh` refuses a
  release older than the installed one unless `--allow-downgrade` is given.
- **[Products on a host that serves several](40-oauth-app-use.md#the-hosts-list):** `kelso-broker host-list apply` says
  which apps belong to which product, and which uses are open to the organisations' own apps, on each broker of the host,
  and `kelso-broker pool host-list apply` for all stores of a pool. A product's `id` never changes, its `name` may.
  `"hosted": true` in it says that the broker [serves other people's
  workspaces](40-oauth-app-use.md#standalone-or-hosted). A list without it makes the broker standalone, and the
  command says so.
- **Pool server admission:** `kelso-broker pool sign-in-servers show` explains what is open for mail,
  Mattermost and self-run GitLab; `show --json` prints the policy for `apply [--file FILE]` (stdin by default).
  For example, `{"sign_in_servers":[{"service":"mail","mode":"public","servers":["imap://mail.internal.example:993"]}]}`
  opens mail to public servers and this additional trusted origin, including its private addresses; `list` admits
  only the listed origins. Leaving a service out closes it. This is one policy for every managed product in the pool.
  When a person's or a product's attempt says `destination_not_admitted`, run `kelso-broker pool sign-in-servers show`
  in the pool's folder to see whether the service is closed or the server is absent from its list.
  `endpoint_unreachable` can also mean that the name leads to a private address that isn't listed; the attempt doesn't
  say so, because a product's customer may have typed the name. A listed private
  exception is exact in protocol, host and port; forbidden address ranges and the connector's TLS/fence checks stay.
  Admission alone does not enable a sign-in method that the broker has not implemented.
- **[For whom people agreed to a credential's use](40-oauth-app-use.md#what-an-entry-cant-do):** `kelso-broker consent
  list` shows it, `consent withdraw` ends it for one product or for the workspace. The service isn't told. A broker
  restored from a copy made before a withdrawal doesn't know of it: run the command that the withdrawal printed again.
- **Origin and RP ID** are recorded once per install ([29](29-workspaces-and-teams.md#the-instance-record)); the
  gateway refuses to start if its configuration differs from the record.
- **Auto-update** is not built in. Package managers or orchestration do it; later the broker reports available
  versions.

## Backup and restore

**After a restore, look through the devices, agents and apps, and sign out or revoke again what was withdrawn since the
backup.** The restored database has forgotten it, and the time since the backup [doesn't count as time without
use](05-identity-and-tokens.md#the-clock).

For an installation only you use: a backup can bring back access removed since it was made; review and repeat those
removals, and never treat missing data as proof of deletion. No extra restore command is required.

**For gateways serving outside products, finish recovery before any gateway serves anyone.** After restoring either
database side (or both):

1. Check that the command host and all gateway clocks are correct and synchronized. Keep every gateway process stopped,
   on every host; stop its broker pools too. Restore the database and keys as below,
   and apply the current migrations with `kelso-gateway init` before starting a service.
2. With the installation's environment, both runtime logins (`KELSO_DATABASE_URL` and `KELSO_IDENTITY_DATABASE_URL`,
   or their `_FILE` settings), and schema-owner credentials (`KELSO_MIGRATE_DATABASE_URL` or its `_FILE`), run
   `kelso-gateway admin restored`. It resets only managed authority and stops every managing app. Both histories and
   the reset commit together. First it ends open connect sessions and commits their broker cleanup orders, without
   contacting a broker, then performs that reset. It prints how many sessions this run ended. If it fails or is interrupted
   between the two steps, keep services stopped and run it again: the ended sessions and cleanup remain, the unfinished
   reset is retried, and already ended sessions are not counted or changed again.
   For system packages, with the installed environment and the state directory selected:

   ```sh
   sudo env KELSO_DATABASE_URL_FILE=/path/to/database_url \
     KELSO_IDENTITY_DATABASE_URL_FILE=/path/to/identity_database_url \
     KELSO_MIGRATE_DATABASE_URL_FILE=/path/to/migrate_database_url kelso-gateway admin restored
   ```

   For Compose, from the installation directory, keep Postgres running and use the gateway service's existing state
   volume and its runtime secrets, with the migration secret mounted for this one command:

   ```sh
   docker compose stop gateway broker
   docker compose run --rm --no-deps -T \
     -v ./secrets/migrate_database_url:/run/secrets/migrate_database_url:ro \
     -e KELSO_MIGRATE_DATABASE_URL_FILE=/run/secrets/migrate_database_url \
     gateway admin restored
   ```

   The one-shot service inherits the same `gateway:/home/nonroot` state volume and environment as the stopped gateway.
   The command prints the cutoff that counts. If either database side records a later cutoff than this host's clock, it
   changes nothing and prints both times: correct the clock or wait until that time. Only if the recorded time
   was itself wrong, use `admin restored --earlier-time-was-wrong`; lowering the cutoff gives up permanent refusal of
   signatures between those times, which may work again after apps are started.
3. Review each app with `kelso-gateway admin managing-apps show --app APP`: its keys, ceiling and stops may have returned
   from the backup too. Retire keys that should no longer work, correct the ceiling, and leave unwanted apps stopped.
4. Start the gateway and pools, then deliberately start each reviewed app with
   `kelso-gateway admin managing-apps start --app APP`. The product must reconcile its own users, workspaces and durable
   removal orders under the new history before it resumes customer work; see the
   [product guide](../../conformance/managed/README.md#after-a-gateway-or-product-restore).

An isolated pool-store restore uses the existing held-store catch-up; it does not need this database command.
Never open a copy of a broker pool's store with the live key backend just to look at it: using the copy can replace keys
and make the original unreadable. The broker notices a copy only when the same process has the original open.

**Never put a newer file back after an older one was in use.** The older file goes on by itself, and at its next key change
(a credential is destroyed, deleted or replaced by a new sign-in, or catching up brings an order) the newer file is lost
for good. So decide which file to keep before the pool starts, and keep the pool stopped until then.

For a [broker pool](37-managed-workspaces.md#broker-pool), which has the stores of managed workspaces:

- **If its disk is lost, so are the credentials.** The people concerned connect their accounts again, in stores made anew
  on the operator's order. The gateway keeps which sign-ins were destroyed, so no number comes back.
- **A warning that a pool has not confirmed that it destroyed credentials** names the workspace and how many. The orders are an hour
  old or more, and the credentials may still be readable in the pool. Look at `kelso-broker pool status` on its host.
- **A store that its pool doesn't have.** The gateway ordered it removed, and the pool has no record of it: its files are older than the
  store, or were replaced. `kelso-gateway admin broker-pools stores` shows it. Look first for a newer copy of the pool's files.
  If there is none, `kelso-gateway admin broker-pools settle --workspace ID --yes` takes this one store for gone. The pool and its
  other stores go on.
- **To change the secret of an OAuth app** that people sign in with, make a second one at the service and give it to
  `kelso-broker pool oauth-app set CONNECTOR --client-id ID`, on standard input. All stores use it at once and try the old one when
  the service refuses the new one. When sign-ins and renewals work, end the old one at the service and run
  `pool oauth-app forget-previous`. `pool oauth-app list` shows which apps still have an old one.
- **App rate limits are shared inside one pool process**, by app, service workspace and method group, including a
  service's `429` wait. Two pools using the same app count independently; divide its service allowance between them.
  A process restart resets the in-memory count, as on a single broker. Socket Mode content isn't available in pools
  yet: use polling watches, with the gaps their coverage names; stream-only watches remain unavailable.
- **After an older `pool.db` was brought back, go through the OAuth apps.** The old file has forgotten what changed since, and
  the keys of secrets that were replaced or removed since are gone for good. Compare `kelso-broker pool oauth-app list` with
  what should be there. Where it names a `problem`, the secret can't be opened: enter it with `set`. Enter the apps that are
  missing. Then repeat each `refuse` and each `remove` made since the backup, because until then the old permissions hold.
  The pool's log names an app that a workspace needed and didn't get.
- **An older `pool.db` also brings back each managing app's creation cap.** Look at `kelso-broker pool status`, and close again what
  was closed since the backup: `pool managing-app allow APP --allow-changes=false`
  ([37](37-managed-workspaces.md#the-creation-cap-of-an-app)).
- **An older store brings back the creation cap that the host had set for it alone,** also a wide one that was closed since, whatever the
  app's is now. `pool managing-app allow APP` with the flag that holds already (`--allow-changes` or `--allow-changes=false`) names the
  stores that have their own. Look at each with `settings show` in its folder, and apply the right one, or `settings apply --follow-app`.
- **Never run a copy of the whole pool.** It has the same identity. The gateway then admits only the one that connected
  last, ends the tunnels of the other within minutes, and counts nothing that the other says it destroyed. But the copy has the credentials too and can use them at the services. Revoke
  the pool then (`kelso-gateway admin broker-pools revoke`), and have the accounts connected again.

Also planned: after a restore, the [marks of ended authorizations](40-oauth-app-use.md#when-an-authorization-ends) are
applied before anything runs.

The design:

| What | How | Notes |
|---|---|---|
| Postgres | a logical dump or the operator's PITR | ciphertext only for secrets, and the workspace keys wrapped by the root key |
| Gateway key backend | `kelso-gateway keys export --to-recovery-key` | the keyring (identity and root keys) sealed to the recovery key (an X25519 key, HPKE as in `pkg/hpke`); `kelso-gateway keys restore` opens it into an empty state directory; store separately |
| Broker store | an export sealed to a recovery key (later) | per broker host; or re-connect credentials instead |
| Audit integrity | checkpoints + witness cosignatures (R3) | a restored database must verify against the last cosigned checkpoint; if it doesn't (restore from an older backup), the gateway starts in **read-only audit-gap mode** until an admin acknowledges the gap with step-up, which is logged (later, after the witnesses) |

**A broker's store from a backup** is older than what the gateway knows. When the broker connects, the gateway by itself has
it disable again every connection that was disabled or removed since the backup
([06](06-broker-protocol-and-grants.md#change-proposals)). If you enable a connection in the restored store before the
broker has connected, it stays disabled: enable it once more when its page no longer says that the broker hasn't disabled
it. Connect a restored broker before you change anything in its store: after many changes and a restart without a
connection, the gateway can't tell that the store was restored.

Later, a single gateway backup command produces the dump and the sealed keyring together; restore drills (R3) are
part of the release checklist for the compose stack: a test restores a backup into a fresh stack and runs the
conformance suite. Until then no backup or restore runs in the tests, and **the commands below have not been run
by any test**: rehearse a restore on a spare host before you rely on one.

### Backups in R2

A gateway is its database, its keyring and the rest of its state directory. They are backed up apart, because the
database and the state directory hold only ciphertext and public values, and the keyring opens them.

1. **The database.** Dump it as a superuser, since row-level security is forced on every table (pg_dump refuses to
   dump rows it can't see):
   - compose, in the install directory (`~/kelso` by default): `docker compose exec -T postgres pg_dump -U postgres -Fc
     kelso > kelso.dump`;
   - binary install: `pg_dump -Fc` with a superuser of your Postgres, or its own PITR. As root through the
     `postgres` user, let root's shell write the file: `runuser -u postgres -- pg_dump -Fc -d kelso > kelso.dump`.

   Stop every gateway process first, on every host, and start none before the restore is done: work still in flight in one
   would write what it learned after the backup into the restored database, whose counters stand at the backup's again.
   Restore into an empty database whose roles exist (`kelso_owner`, `kelso_app`, `kelso_audit_ro`, created as
   `deploy/compose/initdb/10-kelso-roles.sh` does), before the gateway first starts on it:
   - compose: start only Postgres on a new volume (`docker compose up -d postgres`; its init script creates the
     roles and the empty database), then `docker compose exec -T postgres pg_restore -U postgres -d kelso --exit-on-error
     < kelso.dump` (pg_restore reads the dump from standard input; the file is on the host, not in the container);
   - binary install: `pg_restore -U <superuser> -d kelso --exit-on-error < kelso.dump`, the dump on standard input:
     run through the `postgres` user (`runuser -u postgres -- pg_restore …`), pg_restore can't open a file in root's
     directories, but root's shell can.
2. **The keyring**, sealed to the recovery key the owner saved from the web admin (or `recovery-key new` printed):
   `kelso-gateway keys export --to-recovery-key --out FILE`. The file opens only with the recovery key; keep the
   recovery key offline and apart from both the export and the dumps. In compose, write it into the gateway's volume
   (the image's entrypoint is the gateway binary) and copy it out: `docker compose run --rm gateway keys export --to-recovery-key --out
   /home/nonroot/keyring-DATE.json`, then `docker compose cp gateway:/home/nonroot/keyring-DATE.json .`; an export
   is never overwritten, so give each one its own name.

   **An export goes stale.** Workspace keys live in the database, wrapped by the keyring's root key
   ([ADR-0046](../adr/0046-root-key-and-workspace-keys-in-the-database.md)), so a dump carries them; the keyring
   changes only with `kelso-gateway keys rotate-root` (a new root version, the stored keys rewrapped under it; run it
   with the gateway stopped, since a running gateway reads the keyring only at start) and
   `kelso-gateway identity rotate`. A database dumped after either holds keys an older export can't open, and they
   are lost for good on restore. So export the keyring again after every `keys rotate-root` and `identity rotate`,
   and with every dump (exports are small). On restore, use an export never older than the dump: the newest, unless
   `kelso-gateway keys prune-root` retired a root version since the dump; then the export made with the dump (see
   [Rotating and pruning the root key](#rotating-and-pruning-the-root-key)).

   Restore it into a state directory without a keyring, before the gateway first starts:
   - binary install: `kelso-gateway keys restore --from FILE`, with the recovery key on standard input or in the
     file `KELSO_RECOVERY_KEY_FILE` names (the file the web admin downloaded works as it is: the key is its one line
     that isn't a `#` comment). The restored state directory gets `recovery.pub` back from that key, and
     `kelso-gateway recovery-key show` then prints the fingerprint the saved key's file names;
   - compose: read the recovery key into the shell's environment without echo (`read -rs KELSO_RECOVERY_KEY`, then
     `export KELSO_RECOVERY_KEY`), then `docker compose run --rm -T -e KELSO_RECOVERY_KEY gateway keys restore --from
     /dev/stdin < keyring-DATE.json` (`-e` with a name only passes the value from the environment, never on a
     command line), and `unset KELSO_RECOVERY_KEY`.
3. **The rest of the state directory** (`KELSO_STATE_DIR`; compose: the `gateway` volume, mounted at
   `/home/nonroot`): `gateway.json` (workspace and origin), `identity-chain.json`, `tls-keys.json`, `recovery.pub`,
   `keyring-exported.json` and `audit-pins/` (the audit log's anchor, sealed under the workspace's data key). Copy it **without** `keyring.json`:
   unless [a KMS key seals it](../setup/aws-kms.md), that file holds the keys in the clear, and a copy of it next to the dump
   defeats step 2. Sealed, a copy is no substitute for the export: it opens only with the KMS key. Copy the rest with every dump:
   `identity rotate` changes `identity-chain.json`, and the pins move with every checkpoint. After `keys restore`,
   copy these files back next to the restored keyring, owned by the gateway's user (compose: uid 65532; the image
   has no shell, so use any image with `tar`, e.g. the pinned Postgres image, with the `gateway` volume mounted, and
   `tar --numeric-owner` to keep the owner).
4. **The broker's state directory** (`KELSO_BROKER_HOME`; compose: the `broker` volume; binary install:
   `$DIR/broker`). It holds the broker's identity and keyring next to its encrypted store, so a copy opens every
   credential on it and connects as that broker, unless [a KMS key seals the keyring](../setup/aws-kms.md#a-broker-or-a-broker-pool): copy it only while the broker is stopped, encrypt the copy, and keep it as you keep the
   credentials themselves. A copy restores the broker as it was: a credential set or a connection changed since must
   be set again. Without a copy, join a new broker (`kelso-gateway admin join-token`, `kelso-broker join`) and set
   the credentials again (`kelso-broker credential set`).
5. **The install's own files.** Compose: `compose.yaml`, `.env`, `gateway.env`, `broker.env`, `secrets/` (the database passwords, the gateway's
   URL and TLS key) and `ca/` in the install directory; binary install: `etc/gateway/` and `etc/broker/` under
   `$DIR`. They hold secrets: keep them as you keep the broker's copy. A re-run of `install.sh` recreates what's
   missing except the database passwords and the TLS key you gave it.

### Rotating and pruning the root key

The root key wraps every workspace's stored keys
([ADR-0046](../adr/0046-root-key-and-workspace-keys-in-the-database.md)). Both commands change the keyring, so run
them with the gateway stopped (it reads the keyring only at start), then start it, and make a new export. They take
the keyring's writer lock (`keyring.json.lock` in the state directory), as `init`, `identity rotate` and
`keys restore` do: a second command that changes the keyring waits for the first instead of writing a copy without
its change.

- `kelso-gateway keys rotate-root` makes a new root version, then rewraps the stored keys of **every** workspace in
  the database under it (each key unwrapped with the version that wrapped it and wrapped again; the secrets, and so
  every DEK, token, grant and checkpoint, are unchanged). The rotation is written before any key moves and each key
  moves by a compare-and-set, so an interrupted run loses nothing: `keys rotate-root --rewrap-only` finishes it. A
  workspace whose keys fail to rewrap is named and skipped; the run fails, and `--rewrap-only` finishes it once the
  cause is fixed. The run ends by checking that no stored key is left under an older version.
- `kelso-gateway keys prune-root --backup-retention 30d` retires old root versions from the keyring. It keeps the
  current version, every version a stored key of any workspace is still wrapped under (disabled ones too; destroyed
  ones hold nothing), and every older version for the retention after the last `keys rotate-root` confirmed that
  every stored key had moved off it (its final check, recorded in `root-rewrapped.json` in the state directory),
  since a dump taken before then may hold keys wrapped under it. Without that record (a keyring restored into a new
  state directory), old versions are kept until `keys rotate-root --rewrap-only` makes one. The retention is
  required: how long dumps are kept, `0` if none are. `--dry-run` says what it would retire and changes nothing. The
  command also removes the files (`keyring.json.<12 hex digits>.tmp`) that a change of the keyring leaves when it dies
  half-way, because they hold the old versions too; if one can't be removed, nothing is retired and it says so.

**The trade-off.** A retired version is gone from the keyring and from every export made after the prune. A dump
taken while keys were wrapped under it then restores only with an export made before the prune: keep each export as
long as the dumps taken with it. That is also what makes crypto-shredding reach old dumps: once the version is
retired **and** the exports that hold it are deleted, a shredded workspace's keys in those dumps open with nothing.
Until then they stay readable to whoever holds such a dump and such an export. The routine: rotate, wait out the
retention, prune, export, and delete the exports older than the oldest dump you keep. The retention counts from the
end of the rewrap: a rotation finished later with `--rewrap-only` starts it then.

Across workspaces the commands read only which root version wraps how many keys of each workspace, through one
database function (`kelso_root_key_usage`) that runs as the schema's owner; `kelso_app` still sees
one workspace at a time everywhere else.

Restore the database and the audit pins from the same point in time. The pins hold the last checkpoint the gateway
signed: a database older than its pins makes the audit log report a rollback (`audit: ALARM` in the gateway's log) and
sign no checkpoint until an operator takes the restored log for the true one (`kelso-gateway admin audit-pin --adopt
--by NAME`, [12](12-audit-log.md#when-the-gateway-cant-sign)). A CLI that verified a later checkpoint reports the same
rollback in `kelso audit verify`; after a deliberate restore, `kelso audit reset` forgets that checkpoint. The
read-only audit-gap mode and its acknowledgement come in R3.

## Observability

- **Logs:** structured JSON (`log/slog`) on standard error of `kelso-gateway serve`. No content, no argument values,
  no secrets: method, route template, status, ids, durations. A log-scrubbing test plants canaries through every
  route and checks every log line.
- **Broker logs:** `kelso-broker run` logs text (`log/slog`, key=value) on standard error, at the level
  `KELSO_BROKER_LOG_LEVEL` sets: `debug`, `info` (the default), `warn` or `error`. Each watch poll writes one
  `watch: poll` line with `source`, `connection`, `kind`, `outcome` (`batch`, `empty`, `failed`, `refused`),
  `requests`, `items` (new item versions found; the gateway turns them into events), `pages`, `gap`, `status`,
  `code` (a refusal), `duration_ms`, `interval_s`, `next_due`, `failures` (consecutive, while backing off) and the
  source's `state` and `reason` (`backoff`, `retry_after`, `poll_budget`, `unauthorized`, …). A poll that emitted a
  batch or didn't work logs at info; an empty poll, most of them, at debug. A source leaving and regaining `ok` logs
  `watch: source …` at warn and `watch: source ok` at info. The lines carry ids, counts, statuses and times only: no
  credential, URL, watch argument or payload. `kelso-broker sources` shows the same per source from the running
  broker (state, interval, next poll, last poll), as JSON.
- **Broker state file:** one process at a time has it open: the running broker, or a local command when none runs. A
  broker or command that finds it open logs one warning and waits until it is free, without a time limit; a stop signal
  ends the wait. It doesn't wait behind a running broker: a command is answered by that broker over its control
  socket, and a second `kelso-broker run` or a join fails. `kelso-broker status` never opens the file: without a
  running broker it prints the broker's id, gateway and SAS with `"running": false`, and exits 0. The running broker
  adds its release (`version`). To wait for a broker to be up, check for `"running": true`; after an upgrade check
  `version` too, as the installer does: a broker that wasn't restarted answers with its old release.
- **Broker response size:** a call's answer is at most the gateway's response size (`KELSO_MAX_RESPONSE_MIB`).
  `KELSO_BROKER_MAX_RESPONSE_MIB` (or `kelso-broker run --max-response-mib`, 1 to 1024; unset by default) caps it on
  the broker too: the smaller applies, and `kelso-broker run` logs the ceiling at start and at each connection
  where it is below the gateway's.
- **Broker request sizes:** the request body and headers a call may send are the gateway's settings
  (`KELSO_MAX_BROKER_REQUEST_MIB`, `KELSO_MAX_HEADER_KIB`); the broker is told both and refuses more.
  `KELSO_BROKER_MAX_REQUEST_MIB` (or `kelso-broker run --max-request-mib`, 1 to 64; unset by default) caps the body on
  the broker too: the smaller applies. Each of the calls in flight (`max_inflight`, default 32) holds its body, so
  set it where the broker's memory is small or the gateway is not trusted with it. Whatever the size, the bodies still
  arriving take at most 64 MiB together: a call over that is refused as busy, to be sent again.
- **Mail servers' answers:** three settings of the broker bound what a mail server can make it hold, bodies aside:
  `KELSO_BROKER_MAIL_MAX_ANSWER_MIB` (8), `KELSO_BROKER_MAIL_MAX_NESTING` (100 levels of message parts) and
  `KELSO_BROKER_MAIL_MAX_REPLY_KIB` (64, for a submission server's reply), or the `kelso-broker run` flags of the same
  names ([32](32-mail.md#response-size)). Raise the first where a search of a very large folder fails with
  `response_too_large`.
- **Metrics** (later): OpenTelemetry metrics, exported via OTLP or a Prometheus endpoint on localhost: request rates
  and latencies per route/op/connection, decisions by outcome, approvals by state and age, broker tunnels and
  in-flight counts, grant refusals by code, screening latency and cache hit rate, rate-limit rejections, audit
  append latency and checkpoint lag, witness cosignature lag.
- **Traces** (later): OpenTelemetry traces across gateway → screening → broker (trace context in tunnel metadata).
  Span attributes follow the same no-content rule.
- **Health:** two unauthenticated endpoints outside `/v1`, for load balancers and orchestrators. Each answers a
  status only (`{"status":"ok"}`, and for `/readyz` the check names with `ok` or `failing`), never a reason, a value
  or workspace data:
  - `/healthz`: the process is up (200);
  - `/readyz`: the gateway can serve (200, else 503): `database` (Postgres answers within the deadline), `keys` (the
    key backend answers with a current key of every purpose the workspace uses and of the gateway identity; the
    local keyring answers from memory, so after start this fails only for disabled or missing keys) and `sequencer`
    (no audit entry has waited more than 30 s for the audit sequencer, which takes about 5 s at most), and `audit_outbox`,
    which is advisory: it shows `failing` while an identity-side audit entry for the workspace is stuck (below,
    Audit outbox) but leaves the gateway ready, since a stuck entry keeps a few people out, not everyone.
    `audit_losses` is advisory too: it shows `failing` from the moment an audit entry could not be written until the
    log says so itself ([12](12-audit-log.md#entries-that-could-not-be-written)); how many is in the gateway's log.
    `background_work` is advisory as well: it shows `failing` while a job has failed three times in a row or more, or doesn't stop
    ([Background work](#background-work)). The checks
    run together under a 2 s deadline, and one evaluation answers every probe for a second, so probes can't load the
    database. The database check takes a connection from the gateway's pool: a pool that stays saturated for the
    whole deadline fails readiness, so give probes a failure threshold that tolerates a busy minute rather than one
    missed probe. Why a check fails goes to the gateway's log, once per change (`not ready`, `ready again`). The
    screening service joins the checks when it is its own process (R2b).

  **Brokers are not a readiness check**, on purpose: brokers dial the gateway through the same
  load balancer or proxy that consults `/readyz`, so a gateway that waited for a broker would never become ready to
  receive one, and a missing broker fails only the connections it holds, whose calls answer
  `broker_unavailable` (503). Brokers report health over the tunnel; `kelso brokers list` and the
  admin's broker page show each broker's status, and `kelso connections list` and `kelso connections check` each
  connection's. A broker the gateway refuses (too old, no longer active, no room for its session) is also
  not connected: the gateway logs `broker refused` with the broker's name and the reason, once per reason until the
  broker is accepted again, and the admin's pages, `kelso connections status <label>` and the API show the reason beside
  "offline". Each gateway process knows only its own refusals, and forgets them when it restarts. Alerts (below) cover a
  broker group that is offline.
- **Versions:** `kelso-gateway version` prints the gateway's release; `kelso-broker version` prints the broker's
  release, the source commit it was built from and the protocols it speaks to a gateway
  (`protocol tunnel 1, watch 1, file N`: the tunnel's major version and the watch and file protocols it announces in
  its Hello). Neither needs the state directory or a running service, so a binary can be checked before it is
  installed. From an owner's CLI, `kelso brokers list` shows each connected broker's release (VERSION).
- **Alerts** (R3, shipped as Prometheus rules): broker group offline, credential failing or expiring, approval
  backlog age, checkpoint not cosigned for > 1 h, audit verify failure, key backend errors.

## Rate limits and budgets

| Layer | Key | Default | Notes |
|---|---|---|---|
| Unauthenticated | client address ([behind a proxy](03-deployment-and-topology.md#client-addresses-behind-a-proxy)) | 20 auth failures/min → 429 for the minute; valid tokens still pass | log rows capped at 60/min, the rest counted |
| Body size | caller | 64 KiB before authentication, 2 MiB after | [Request limits](#request-limits) |
| Device sign-ins | DPoP key (client address without one) | 3 open, 5 a minute; 200 open in the workspace | at the workspace's limit a new one replaces the oldest undecided one of the busiest client network ([05](05-identity-and-tokens.md#authorization-server)) |
| Principal | token family | 20 req/s burst 50 | per level; `top` lower |
| Connection | (connection, rate group) | from the connector manifest | debt-based token bucket; **interactive vs background priority**: background (monitor, bots) gets ≤ 50 % of refill and queues behind interactive; resumes 10 s after a service 429 cool-down ends; a request of an approved run is held for its token (up to 20 s, within its deadline) and takes it ahead of time, so what comes after waits behind it ([06 Held requests](06-broker-protocol-and-grants.md#held-requests)); other calls are refused with the wait |
| Service feedback | connection | — | a service 429 sets a cool-down for the group; `Retry-After` honoured |
| Workspace | workspace | unlimited | a limit set per workspace protects a shared gateway |
| Broker | broker | ceiling `rate` and `concurrency` | protects small hosts |
| Approvals | principal (requester leaf) | 20 pending, the workspace setting `pending_approvals_per_principal` ([08](08-approvals.md#state-machine) rule 4) | `too_many_pending`, naming the setting |
| Screening | workspace | CPU-seconds per minute | overflow → `unscreened` (tainted), never blocking reads |

Responses carry `RateLimit-Policy` and `RateLimit` headers (IETF HTTPAPI draft) and `retry_after` in errors.
Limits are enforced per gateway instance with connection affinity (requests for one connection prefer the instance
holding its broker tunnel).

### Request limits

What a request may cost the gateway before and after it knows who sends it. Each limit is one `serve` setting
([gateway README](../../gateway/cmd/kelso-gateway/README.md#environment)), the same on every surface (the API, the web
admin, the MCP endpoint, the tunnel). They hold for every request a listener takes, also one that no route serves.

| Limit | Setting | Default |
|---|---|---|
| a body before its caller is authenticated | `KELSO_MAX_PUBLIC_REQUEST_KIB` | 64 KiB |
| a body of an authenticated caller | `KELSO_MAX_REQUEST_MIB` | 2 MiB |
| the time a body may take to arrive | `KELSO_REQUEST_BODY_TIMEOUT` | 30 s |
| bodies of unauthenticated callers arriving at once | `KELSO_MAX_PENDING_REQUESTS` | 1024 |
| request headers, to the gateway and to a service | `KELSO_MAX_HEADER_KIB` | 64 KiB |
| a body a call sends to a service | `KELSO_MAX_BROKER_REQUEST_MIB` | 10 MiB |

- A longer body than the first limit is read on only after the caller's credential verified; the part before counts
  against the second. The MCP endpoint authenticates before it reads any body.
- The time covers the whole body, so sending a byte now and then doesn't extend it. It ends when the body has arrived: a
  long poll or a stream of events isn't cut by it.
- At the limit of bodies arriving at once, the oldest one of the busiest client network is cut (`rate_limited`) and the
  new one is taken, so slow senders make room for others and can't keep them out. The busiest network is the /24 (IPv6:
  /48) with the most, and inside it the address (IPv6: the /56, then the /64) with the most: a flood displaces itself,
  also one from the many networks of one IPv6 customer. A flood with an entry or two in each of many /24s or /48s isn't
  told from real clients, and needs no more than one provider's address range. It displaces others: first those of a
  network with several entries, such as an office, then the oldest. The same holds for device sign-ins. What is lost is
  a request or a sign-in still waiting for its decision, never a session or an approved sign-in.
- **Connections** have no limit of their own. A connection ends when its headers (10 s), a body or the next request (2 min)
  don't arrive in time, but a client can open many. Limit connections per address, and in all, in the proxy or firewall in
  front of a gateway that is open to the internet.
- **A client that doesn't take its response** loses it: a piece of 16 KiB that does not complete in 60 s ends the
  response, over HTTP/1.1 with its connection. Until then the response is held in memory, and that counts against the client's
  workspace ([below](#fair-parts-of-several-workspaces)). The limit is on progress and not on the whole response, so long
  polls, streams of events and large files on slow lines go on. Behind a proxy that takes whole responses it is the proxy's
  progress that counts. It is that long because a
  client that was cut off for half a minute may need as long again before TCP's next try, and a broker gives up a download
  nobody takes after the same time. An event stream has a shorter limit of its own. A client that comes back after each
  cut can still keep its workspace's part in use.
- A staged file streams to its broker with limits of its own ([25](25-files.md)), and a broker's session is one
  stream that stays open: these limits end for it once the broker's certificate is verified and the broker is active.

### Broker handshakes

A client certificate is checked in the TLS handshake, before anybody is authenticated, and a broker that joins has only
its join token. Finding the workspace of either takes a read of the database ([29](29-workspaces-and-teams.md)). These
limits are fixed; together they stay below the smallest default connection pool (4), which all workspaces share.

| Limit | Value |
|---|---|
| reads of a CA at once for brokers of a known CA, and for the sessions' own checks (which then read the broker's record, outside this limit) | 2; the others wait, each CA once however many of its brokers ask |
| reads at once for a certificate of an unknown CA, or a join token | 1 |
| such reads that wait | 64; the client networks (an IPv4 address, an IPv6 /64) take turns, and when it is full the network with the most makes room |
| how long a handshake or a joining broker waits | 5 s, then it is refused. A connecting broker tries again by itself; `kelso-broker join` ends and has to be run again |

- A CA is known once it was read. The gateway reads them all when it starts, for 30 s at most, and makes most new
  ones itself. So many brokers behind one address, or all of them after a restart, share a few reads, and strangers don't
  delay their handshakes.
- A flood from many networks can keep out a broker that joins, and one whose CA the gateway doesn't know: because another
  process made it since the start, or because it couldn't be read then.
- The turns need the client's own address. Behind a TCP proxy that sends no PROXY header
  ([03](03-deployment-and-topology.md)), or behind one NAT, all clients are one network, and one machine is enough for
  such a flood.

### After a long pause

Kelso may be switched off for as long as you like, the whole installation or a broker on another host alone. What
expires meanwhile, and what brings it back:

| What | Lives for | Afterwards |
|---|---|---|
| The certificate of a broker, of a [broker pool](37-managed-workspaces.md#pool-and-gateway) and of its stores | 24 hours | [renews itself](06-broker-protocol-and-grants.md#registration) when the broker is back |
| The grant key, with which the gateway signs what a broker may do | 30 days, then 7 more beside its successor | changes on time, or at the start after a pause, and [the broker follows every change](06-broker-protocol-and-grants.md#gateway-keys) by itself, also when it was away alone. Only if a key was revoked meanwhile, or changed under a gateway from before this rule, does it connect but refuse every call (`unknown_kid`). Then stop the broker and run a new join command from the admin on its host with `--rejoin` added: it keeps its connections and credentials. Don't revoke it. For the stores of a pool, run `kelso-broker pool repin --grant-keys` on the pool's host instead |
| The gateway's identity binding | 7 days | signed again before the gateway serves |
| The gateway's own TLS certificate | your certificate's life; 397 days for one the installer made | nothing renews it while kelso is off. Renew yours, or run the installer again ([deploy/README.md](../../deploy/README.md)). A broker that joined with `--binding-only` connects also with an expired one, browsers don't |
| The workspace's broker CA | 10 years | every broker joins again, stopped; no command replaces the CA yet |
| Accesses to kelso: sign-ins in the browser and the CLI, connected apps, agents' own logins | hours to [30 days without use](../adr/0066-every-access-has-a-life-of-its-own.md), if nothing else was chosen | the time in which kelso was off [doesn't count as time without use](05-identity-and-tokens.md#the-clock), if it was more than a day. After an end that was chosen, or the greatest age: sign in or connect again; passkeys don't expire |
| Open approvals, proposed change sets, invitations and join tokens | minutes to 7 days | make them again |
| Watches | a day without their broker | the gateway sets them up again when the broker is back |
| A sign-in at a service | as the service says; some end one that isn't used for months | the connection asks for a new sign-in |

A computer may start with a wrong clock after a long pause. Brokers find their way back by themselves once the clock is
right, whether it was behind or ahead, and nothing has to be restarted: a certificate that begins later is renewed as an
expired one is, the gateway signs with the grant key before until one that begins later has begun, and it signs its identity
binding again. A workspace made while the clock was ahead has no
key before, and neither has one whose gateway ran like that for more than a week: its brokers work from that date on.
`keys rotate-signing` says so too if it finds a grant key that begins later. Check first that this machine's clock isn't behind.
If it is right, wait until the date. Only if that is too long, run
`kelso-gateway keys rotate-signing --purpose grant-sign --revoke-previous`; then every broker joins again, stopped, with `--rejoin`.

### Fair parts of several workspaces

Workspaces on one gateway share its database connections, its broker sessions, and the memory for responses and files. A
workspace alone may use all of them, up to the sizes below. Only when something is used up does each workspace get a part. None of
this is a setting: the sizes follow from the database's connection pool and `--max-response-mib`.

| Shared | Size | When it is used up |
|---|---|---|
| connections of each database pool | the pool's | the next free one goes to the waiting workspace that holds the fewest, and among equals they take turns; this covers every transaction in a workspace, those for broker frames as well |
| broker sessions of a gateway process | 2048 | a new session takes the place of one of the workspace with the most, the one with the least in flight; a workspace that has as many as any other is refused, and its broker tries again |
| file contents the gateway holds: a file's first 2 MiB while it is screened and sent (twice for text), inline text (three times, six over MCP), files read over MCP (six times), uploads being staged | 64 MiB | a workspace that would be over its equal part is refused: `rate_limited`, and its client tries again. One that holds nothing always gets one file through |
| responses on their way through the gateway | 16 times the response size, at least 320 MiB (the default); an answer counts three times, over MCP six times; a streamed file counts 1.25 MiB | a workspace that has its equal part gets no new call through: `rate_limited`, before anything is sent |
| results of approved calls, kept up to 15 minutes for whoever asked | 64 MiB, and 10000 results | the oldest results of a workspace over its part are dropped, but not its latest, except when all 10000 places are taken by as many workspaces: then one of them loses its only one. Who asked then learns that the call ran, not what it returned |
| such results being read, each counted three times, over MCP six times | 64 MiB | a workspace over its part can't read another one until a reader is done: `rate_limited`, which says that the call ran and only the wait is to be repeated |

- The size of an answer is known only after the call ran. So calls that were already sent may take the memory to twice
  that size. Beyond it, an answer over its workspace's part is given up alone: its caller gets `unknown_outcome` with the
  refusal `response_too_large`, for a read as well, and a write is settled when its receipt is reconciled.
- **A call counts 64 KiB before it is sent,** three or six times like any answer, and then what its answer has. So answers
  up to that size are never given up, and still can't pile up past the memory. By default about 1700 calls over the API or
  850 over MCP can wait for their answers at once. One broker gets at most as many calls and downloads at a time as it says
  (`max_inflight`, 32 by default), and never more than 1024: also if it says more, or nothing.
- **What a gateway can take at most** for responses being received: with one workspace twice the size above, 640 MiB by
  default. With several it is more, since each may fill its own part beside what the others already hold: the second up
  to a half of that, the third a third, and so on. By default that is 960 MiB with two workspaces, about 1.3 GiB with four
  and 1.7 GiB with eight. Beyond it only the first answer of a workspace gets in that holds nothing else, however large.
  Over one broker session answers of at most twice the response size (40 MiB by default) are arriving at once. The memory
  for files and the two for results of approved calls come on top, by the same rule for several workspaces: 64 MiB each
  with one, 96 MiB with two, and one file or result of each workspace beyond that where it is larger than its part. On a
  host with little memory, lower the brokers' `max_inflight` and the response size; a response size below the default
  doesn't lower the ceiling.
- **An example:** the basic budget of a gateway with the defaults is 320 MiB for responses and three times 64 MiB, together
  512 MiB. That is where it begins to refuse, not the ceiling: with two workspaces, large answers of calls already sent can
  bring what is counted to about 1.2 GiB (960 MiB and three times 96 MiB). Nor is it the size of the process: garbage that
  isn't collected yet can take as much again. So a machine with 4 GiB should have about 2.5 GiB free for such a gateway,
  beside the database and everything else that runs there, and about 1.7 GiB with one workspace.
- **An agent that is told to wait** (`rate_limited` with `retry_after`) should repeat its calls one after the other, not
  all at once: together they would use up the workspace's part again.
- **What an answer counts:** more than its size, because copies are made of it: the screened one, and those in the
  response as it is written. Over MCP a result is in the response twice, as text and as structured content. Three and six
  times its size are what was measured when the first byte is written (2.3 and 5.6 times), rounded up; 5.1 times for a
  file read over MCP. While a response is put together it can need up to about twice that for a moment, which is not
  counted.
- **How long a response counts:** an answer until the request it was for has been answered, so also while it is screened
  and while a slow client takes it, until the client is given up ([above](#request-limits)). Several answers for one
  request count together until then. Work that belongs to no request, such as a poll of a watch, counts once and until its
  answer arrived. A streamed file counts until its last byte was passed on or it is closed, though the broker may be done
  with it long before.
- A session that gives up its place ends as one does in a restart: its broker connects again, and is refused while its
  workspace has its part.
- A part is a workspace's, not an owner's: whoever has many workspaces has many parts.
- The identity side has a pool of its own, with the same turns. Work for a workspace waits in that workspace's line. What
  runs before a workspace is known can't: the lookup of a credential's workspace waits in a line for that kind of
  credential, the lookup of a web session in one of its own, and a sign-in in one for everything else. So the refreshes
  and the web sessions of a busy workspace hold up neither a sign-in nor the use of a code. They can hold up the same
  lookups of another workspace, each of which is the read of one row. So can a stranger who has no workspace, with
  made-up refresh tokens or cookies, because the lookup is what tells whether they are real; one that hasn't even the
  form of a real one is refused before it.
- Not shared out: processor time, connections of clients, and request bodies (a limit of their own, above).

## Refresh retries

The refresh grace ([05](05-identity-and-tokens.md); `tokens.Config.RefreshGrace`, 30 s) lets a client that lost a
refresh response retry the token it just rotated, with the same client and DPoP key, and get the same pair. The
answer is kept only in the memory of the instance that rotated the token:

- **Several instances.** A retry that reaches another instance (no sticky routing for the token endpoint, or the
  first instance restarted) finds no answer there and is treated as reuse: the family is revoked and the client
  signs in again, as without the grace. Route `/oauth2/token` with affinity per client where retries matter, or
  accept the occasional sign-in.
- **Apps.** An app authenticates at the token endpoint with a client assertion (`private_key_jwt`) whose `jti` is
  spent by the first request. Its retry must carry a fresh assertion; one that resends the old assertion is
  refused as `invalid_client` before the grace is consulted, and the family stays alive.
- A retry after the client already redeemed the successor, after the window, or with another key or client is
  reuse and revokes the family.

### Rotating signing keys

The gateway rotates the workspace's signing keys on their schedule (token keys every 90 days, grant keys every 30, log
keys yearly) and disables rotated-out keys when their overlap ends, both in its [background work](#background-work), and audits each
rotation (`key.rotated`). `kelso-gateway keys rotate-signing --purpose token-sign|grant-sign|log-sign|all` rotates
on demand while the gateway runs; `--overlap 2h` lengthens the time the previous key keeps verifying (never below the
life of what it signs), and `--revoke-previous` cuts it to nothing after a compromise
([runbook](../security/host-compromise.md), [ADR-0047](../adr/0047-signing-keys-behind-a-signer.md)). The gateway
identity key rotates only with `kelso-gateway identity rotate`.

### Background work

Service-question recovery joins the existing interrupted-execution search. A live lease protects an executing journal;
a dead executor may only retrieve an uncertain held response's retained result, never send that response again.
Unanswered expired questions are ended without dispatch. The approval sweep removes sealed question, answer and result
rows in foreign-key order when `service_question_calls.drop_at` is due. The default 24-hour post-termination retention
is set by `--service-question-retention` (`KELSO_SERVICE_QUESTION_RETENTION`); see
[08](08-approvals.md#the-services-own-question). Workspace removal includes all three tables.

One runner in the gateway does the work that no request waits for, for every workspace of the install: the audit log
(numbers, checkpoints, lost entries, [retention](12-audit-log.md#retention-pruning-and-erasure)), watches and their sources, notifications, kept items, connection states, the care
of keys, the index of memberships, the end of access to a browser whose lease ran out, and the removal of whatever has
ended.

- **Which workspaces:** those in `workspace_directory` ([29](29-workspaces-and-teams.md#the-identity-schema)), read again
  every minute and when this gateway makes a workspace. A row whose workspace doesn't exist gets no work, and goes after
  a day.
- **When:** a job runs for a workspace soon after something happened there (an audit entry, an event put into a queue, a
  broker that connected or went), when something is due, and otherwise about once an hour. What is due is the earliest
  end the job looks after, such as an approval's, a kept file's or a source's next renewal, and is asked with one query
  after each round. An idle workspace therefore costs little. A gateway that starts spreads the first rounds
  over at most a minute; with very many workspaces they take longer ([measured](#background-work-with-many-workspaces)).
- **Being late only delays tidying.** Everything that ends (a token, an approval, a file, a dead letter) is refused or
  left out from its end on by whoever is asked for it, whether or not a job has removed it yet.
- **What happened goes first.** A workspace where something happened doesn't wait behind those that only have their first or hourly
  round to come, as all do when a gateway starts: with very many of them, a watch whose access was taken away would otherwise
  be paused minutes late. While both kinds wait they take turns, so constant work leaves every second round to the others.
  The same holds for a workspace that a starting gateway hasn't come to in the directory yet: it is looked at next.
- **Failures stay where they are.** A job that fails or panics in one workspace, or is stopped because it took too long,
  is tried again there after a pause that grows with each failure, and the others go on. A job that doesn't stop when it
  is told to can't be ended from outside: it gives up its place, so that other workspaces are served, but its own
  workspace gets no other round of it until it returns or the gateway is restarted. It is logged as
  `background work doesn't stop` and counts as failing. Each failure is logged as `background work failed` with the
  job, the workspace and the number of failures in a row, and its end as `background work runs again`.
- **A managed workspace** ([37](37-managed-workspaces.md#the-ceiling-and-the-stop)) is stopped, suspended or given another
  ceiling outside itself, by the host or the product. Each gateway asks every 15 s, with one query for all of them, which
  were changed so, and takes that as something that happened there.
- **Several gateways on one database** each run the jobs. A job takes a lock of the database for what it changes, so
  nothing is done twice; for the audit log that is the lock on the log's head row. Most jobs change a row only from the
  state they read, a notification takes a lease of its user, a kept item is claimed before it is renewed, and a source is
  settled only as it was read: two gateways may tell its broker the same thing, which changes nothing the second time.
- **When one of them ends,** the others find what it left. Each looks into all workspaces at once for audit entries
  without a number every 5 s, and every 15 s for notifications that are due (an approval nobody was told of, new
  settings, a reminder), for interrupted calls and approvals, and for an order to delete or restore a workspace. A lost notification
  is therefore sent within about 15 s, plus the time notifications always wait for more requests. The searches for entries,
  notifications, calls and approvals take one step for each workspace, and keep these times
  [with 10,000 workspaces](#background-work-with-many-workspaces). Other work it left is noticed through its audit entry, or
  waits for its due time or the hourly round.
- **A call and an approval belong to the gateway that runs them.** Each running process has a random id and a lease of
  30 s in `gateway_leases`, by the database's clock, which it renews every 10 s and gives up when it stops. Executing an
  approval renews the lease first and writes the id into the approval, but only if the lease still lives at that very
  moment. The [record of a call](12-audit-log.md#before-a-call) holds the same id and is written under the same condition.
  A gateway without a lease therefore runs no call and executes no approval until it has one again; the approval stays
  approved. What belongs to a gateway that holds no lease any more is ended: a recorded call gets its entry with outcome
  `unknown`, together with its approval. An executing approval without such a record, or one that names no gateway (from a
  release before this), becomes `unknown` by itself. That takes about 45 s after a crash; until then the approval shows
  as `executing`. If that gateway was only cut off from the database, it can sign no further grant for the call and its
  result is refused. Stop every gateway of a release without leases before one with them starts, or its running
  executions are ended.
- **One that can't be ended doesn't hold up the others.** Whatever another transaction holds is passed over until a later
  round. Each has 5 s, a round spends about 20 s on calls, and the next one goes on where it ended.
- **Without a database that can be written, no call with such a record reaches a service,** a read neither: for example
  while its disk is full.
- **A workspace that is being deleted** gets no more work once both its sides are sealed
  ([11](11-data-model-and-keys.md#deletion-and-crypto-shredding)). What a job still tries there until this gateway has seen it is
  refused by the database, and isn't a failure. The deletions themselves are one job, in the home workspace. One that can't go
  on is logged as `background work failed` with the workspace, and doesn't hold up the others. If a recorded call holds it
  back, the message names the oldest one and the gateway that runs it. A call whose gateway is gone is ended by another one;
  one that hangs in a gateway that lives on ends when that gateway is restarted.
- **Accounts nobody can reach** are removed by a job of the home workspace after 30 days in which a gateway ran
  ([29](29-workspaces-and-teams.md#accounts-nobody-can-reach)). `kelso-gateway admin unreachable-accounts` lists the candidates, and the earliest time for each.
  One that can't be removed is tried again after growing pauses, up to an hour, and doesn't hold up the others.
- **A managed workspace whose creation or change of policy broke off** is finished by a job of the home workspace, 30 s after
  the request at the earliest. One that keeps failing is tried again after growing pauses, up to an hour, and doesn't hold up
  the others ([37](37-managed-workspaces.md#policy-within-the-ceiling)).
- **A workspace that may not be used** is still tidied up, but nothing is renewed, resumed or sent for it
  ([37](37-managed-workspaces.md#background-work-while-suspended)).

**The check for deleted workspaces** ([11](11-data-model-and-keys.md#deletion-and-crypto-shredding)) runs in the database
before every write of every workspace, once in each transaction. Measured on Postgres 17 with durable commits on a local disk,
with and without it in turns:

| What | One at a time | 32 at once |
|---|---|---|
| a call through the pipeline with its record ([12](12-audit-log.md#before-a-call)), with a broker and a service that answer at once | 4.0 ms, and 0.3 ms more (+7 %, 0 to +10 %) | 7 to 15 % more |
| a batch of 5 events at the intake | no difference found (±7 %) | +4 % (−5 to +10 %) |
| pruning 5,000 entries of an audit log | no difference found | – |

A real call also waits for its broker and its service, so its share is much smaller; that has not been measured.

**Several gateways need synchronised clocks** (NTP or the like). What ends (a session, an approval, a token, a kept file)
is compared with the clock of the gateway that is asked. If the clocks differ, a gateway whose clock is behind still
accepts what another already refuses, one whose clock is ahead refuses or removes it too early, and proofs a client has
just signed can be refused as too old or too new. Only a few comparisons use the database's clock instead, such as which
run of a broker is the current one.

#### Background work with many workspaces

Measured on Postgres 17 with 3 processors, for quiet workspaces. Each had an owner, a device, a connection, notification settings,
50 audit entries and 20 closed approvals. `TestMeasureBackgroundWork` in `gateway/cmd/kelso-gateway` repeats it when it is asked to.

**The searches are fine up to 10,000 workspaces.** The median time of one search, by itself and with three gateways searching at the
same moment:

| Search | Every | 1,000 workspaces: one gateway / three | 10,000 workspaces: one gateway / three |
|---|---|---|---|
| audit entries without a number | 5 s | 0.07 s / 0.07 s | 0.63 s / 0.65 s |
| notifications that are due | 15 s | 0.05 s / 0.05 s | 0.49 s / 0.54 s |
| interrupted calls and approvals | 15 s | 0.02 s / 0.03 s | 0.22 s / 0.25 s |

The time grows with the number of workspaces. 100 busy ones among them add less than 0.1 s. At 10,000 workspaces each gateway's searches
keep about 16 % of one processor of the database busy, so three gateways about half of one. The other searches are one query each and took at most
0.05 s.

**A start takes minutes with 10,000 workspaces.** The time until every job has had its first round in every workspace, and the
database's processor time for it:

| | 1,000 workspaces | 10,000 workspaces |
|---|---|---|
| one gateway starts | 1 min, 42 s | 5 min, 7 min |
| three start together | 1.5 min, 2.5 min | more than 12 min, more than 19 min |

With that many workspaces, start several gateways one after another, each when the one before has done its first rounds. The hourly rounds
cost about the same once more, spread over the hour: by calculation about 12 % of one processor for each gateway at 10,000 workspaces.

These are single runs on a machine that had other work too, without durable commits and without a network between the gateway and the database: the
order of magnitude holds, the exact times don't. Workspaces with long histories, or with watches, were not measured.

### Audit outbox

Changes on the identity side (a passkey registered, a recovery, a sign-in or sign-out, a passkey removed) reach the
workspace logs through the audit outbox: the change writes its entries in its own transaction, and the gateway
appends them right after the commit, then again every 30 s until each is in its workspace's log. A pass keeps a
workspace's entries in order and stops at its first failure, except `passkey.registered`, which goes past it; the
delivery right after a commit doesn't wait for older stuck entries either, so an entry can land after later ones.

While a passkey's `passkey.registered` for a workspace waits, the passkey can't be used there: sign-in and step-up
answer `transient` ("can't be used here until the workspace's audit log records it"), not counted as failed
attempts. Normally that lasts until the next pass. An entry older than five minutes whose delivery has failed at
least once is **stuck** (an age, not a count: every gateway's pass, the delivery after a commit and `--deliver` each
count an attempt): the gateway logs `audit outbox: entry stuck` at error level with the entry's id, workspace, event
and error (again every five minutes), and `/readyz` shows `audit_outbox` failing.

Remedy, on the gateway host:

1. `kelso-gateway admin audit-outbox` lists the pending entries, oldest first (the first 500, and how many more
   wait), with their attempts and last error (`--json` for scripts).
2. Fix the cause the error names (the workspace database, a full disk), then
   `kelso-gateway admin audit-outbox --deliver` delivers them now; the running gateway also retries every 30 s.
3. An entry that can never be delivered (a bug, a workspace that is gone) is removed with
   `kelso-gateway admin audit-outbox --drop ID` (asks; `--yes` for scripts). The drop is audited as
   `audit_outbox.dropped` in the gateway's workspace log, with who dropped it (`by`: the host and its OS user) and
   what was dropped: the stored entry, its SHA-256 (kept if the log shortens a long entry) and its user, passkey and
   session; the workspace's later entries then go through. Remove outbox rows only with this command: a login of the
   identity role could delete them directly, unaudited, as host access can do anything. Don't drop a stuck
   `passkey.registered`: its passkey would then be usable without its registration in the log, and approvals it
   decides couldn't be verified offline. Remove that passkey instead (its owner signs in with another passkey, or an
   enrol code recovers the account), then drop the entry.

## Security operations

- `SECURITY.md` with a reporting address, PGP key and `security.txt`. 90-day disclosure by default. R2's
  `SECURITY.md` points to the repository's private reporting; the address, key and `security.txt` come with the
  first release.
- Numbered public security bulletins, from the first release.
- Key compromise runbooks: grant key, token key, audit key, broker, workspace KEK. Each lists the commands, the
  order and what to check afterwards (with the external audit, R3). The first is
  [Runbook: gateway host compromised](../security/host-compromise.md), which covers every key on the host. The
  pieces: `kelso-gateway keys rotate-root` for the root key, `kelso-gateway identity rotate` for the identity key,
  `kelso-gateway keys rotate-signing --purpose all --revoke-previous` for the token, grant and log keys
  ([ADR-0047](../adr/0047-signing-keys-behind-a-signer.md)), `kelso brokers list` and the admin's revoke for a
  broker, `kelso-gateway keys rotate-mac` and `keys rotate-workspace` for the MAC and data keys, with
  `keys rewrap status` for the re-wrap job ([ADR-0053](../adr/0053-mac-and-data-key-rotation.md)), and
  `kelso-broker trust revoke-key` then `kelso-broker join --rejoin` on a broker.
- A host check (R3) for file permissions, TLS, key backend reachability, RLS enabled and forced on every table, the
  app role not owning tables, clock skew, audit verify, witness freshness and broker versions. Until then
  `/readyz` covers the database, the keys and the sequencer, `kelso audit verify` the log, and `store.Open` refuses
  to start with a role that row-level security doesn't bind.
