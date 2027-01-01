# Re-running the installer and changing versions

[Install and first run](README.md) · [Release files](development.md#release-manifest)

## Re-runs, upgrades and downgrades

For the release that adds service-question approvals, stop every gateway sharing the database before applying
migrations, then start only gateways of the new version; mixed gateway builds are not supported.

`$DIR/installed` records the installed version, the gateway identity, the TLS setup and whether the broker joined.
Running the installer again upgrades: it installs the new release (binaries are renamed into place atomically),
runs `init` (the identity is kept; new migrations run), keeps the secrets and the broker's enrolment, and restarts
the services. It also keeps:

- **the origin**: without `--origin`, the one the install serves (`KELSO_ORIGIN` in `etc/gateway/gateway.env`, or in
  compose's `.env`), not the default `https://localhost:8443`. Another `--origin` is refused before files are written.
  Today a different address needs a fresh installation;
- **the listen address** (`--listen`, above) and **the certificate** it made or was given (until it nears expiry, see
  Renewal);
- **every line you added to `gateway.env` and `broker.env`**, such as `KELSO_ADMIN_SESSION_MAX`, `KELSO_ACCESS_IDLE_DEFAULT` or
  `KELSO_BROKER_LOG_LEVEL`, and comments: the installer rewrites only its own keys (`KELSO_STATE_DIR`,
  `KELSO_ORIGIN`, `KELSO_LISTEN`, `KELSO_TLS_CERT`, `KELSO_TLS_KEY`, `KELSO_DATABASE_URL_FILE`,
  `KELSO_IDENTITY_DATABASE_URL_FILE`, `KELSO_CLI_DOWNLOADS`, `KELSO_UPSTREAM_CA_FILE`; the broker's
  `KELSO_BROKER_HOME`) and keeps the rest in its order, before its own lines. A `KELSO_UPSTREAM_CLIENT_SECRET` or
  `KELSO_UPSTREAM_CLIENT_SECRET_FILE` line is dropped too: the client secret is stored sealed in the database.
  A line that sets one of the installer's keys in another spelling (leading blanks, blanks before `=`, `export `) is
  dropped too: systemd, `sh` and the host commands read those, and it would override the installer's value. A
  `KELSO_DATABASE_URL` or `KELSO_IDENTITY_DATABASE_URL` line is dropped: the URLs are in `etc/gateway/database_url`
  and `etc/gateway/identity_database_url`, and the gateway refuses both forms.

The migrations run before the gateway restarts, and one that adds an index to a large table stops writes to that table
until it is built. The update that brings `--audit-retention` does so for the audit log, and calls wait meanwhile: a million
entries took 0.7 s with the table in memory; a slow disk takes longer, because the whole table is read. Update at a quiet
time when the log is large.

A release older than the installed one is refused unless `--allow-downgrade` is given: a validly signed old release
can still undo security fixes.

### The release that records calls

From this release on, the gateway records each call in the database before it reaches a service (the table
`call_starts`), and an access that nobody uses ends. An older gateway doesn't know these records, and its database columns
are gone after the migrations. So an older and a newer one must never run at the same time, not even for a moment, and no
older one while the migrations run ([why](../docs/design/16-operations.md#upgrades)).

**Upgrading.** Make a backup first: it is the only way back. With systemd or Compose, run the installer as always: it stops
the old gateway before the migrations, and starts the new one after them. Do it yourself in three cases:

- with `--systemd none`, stop the old gateway when the installer asks; it waits for that, and for the calls that still run;
- if other gateways use the same database, stop all of them before you run the installer on the first host;
- if you run the migrations yourself (`kelso-gateway init`), stop every gateway before that.

Before it stops the old gateway, the installer checks that the new release can convert the policies. If it can't, it names
every place to change and stops there; nothing was migrated, and the old gateway runs on. Change the policy in it, then run the
installer again. If you run the migrations yourself, `kelso-gateway init --check` of the new release is the same check.

If the upgrade fails after the stop, the installer says that the gateway is stopped. Remove the cause and run it again; don't
start the gateway by hand before that. If nothing was migrated yet, the installer of the release you had brings it back too.

**Going back to a release before it.** An older gateway can't run on this database any more. Stop every gateway, restore the
backup from before the upgrade, and run the older release's installer with `--allow-downgrade`. What happened since, such as
sign-ins, approvals and audit entries, is lost with that.

A release from before audit entries had two parts shows and exports only the first part of the entries written since, without
summaries and evidence, and `kelso audit verify` may then report the log.

### The release that records whose app signed in

From this release on, the broker records with a credential which OAuth app made it and for whom the person agreed. An
older broker can't read such a credential: it refuses to use it and sends nothing.

**Going back to a release before it.** The connections that signed in or renewed since have to sign in again there, or
you return to the newer release, which reads them again. Pasted tokens and the secrets of OAuth apps aren't affected.

Builds from source (`make dist`) are versioned `v0.0.0-dev.<UTC commit time>.g<commit>` (`.dirty` with uncommitted
changes), so a later commit's build is an upgrade. Builds from before that format, `v0.0.0-dev.<commit>`, sort below
every one of them.

