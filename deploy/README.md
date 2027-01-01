# deploy

Self-hosted install ([16 Operations, Install](../docs/design/16-operations.md#install)). For an ordered checklist of
a binary-mode install on a tailnet, see [FRESH-INSTALL.md](FRESH-INSTALL.md).

| File | What |
|---|---|
| `install.sh` | the one-line installer: `curl -fsSL https://<install-url>/install.sh \| sh -s -- --mode compose` |
| `compose/compose.yaml` | gateway, broker and Postgres; the kelso images come from `.env`, pinned by digest |
| `compose/initdb/10-kelso-roles.sh` | creates `kelso_owner` (owns the database, runs migrations), `kelso_app` (the gateway), `kelso_audit_ro` and `public_identity` (the gateway's identity pool: accounts, passkeys, web sessions) |
| `Dockerfile` | one image per binary on `distroless/static:nonroot`, pinned by digest |

Release builds run `make webadmin` before `go build`: `kelso-gateway` embeds the web admin, and a binary built
without it serves the API but answers 404 for the admin pages the installer sends the owner to. Image binaries are
static (`CGO_ENABLED=0`).

## Release manifest

The installer reads `kelso-release.txt` from the release URL and verifies its two signatures
([ADR-0029](../docs/adr/0029-release-signatures.md), [signing.md](../scripts/release/signing.md)):
`kelso-release.txt.sigstore.json` with the `kelso-verify` build whose SHA-256 the installer pins (fetched from
`KELSO_VERIFY_FROM`'s release, or `--verifier-url`), against the release workflow's identity, the transparency log
and an RFC 3161 timestamp, and `kelso-release.txt.sig` with `ssh-keygen -Y verify` against the maintainer keys it
carries (`--allowed-signers FILE` replaces them, `--signer-fingerprint SHA256:…` accepts only one), at the bundle's
verified time. First it checks that `ssh-keygen` honours validity windows. When anything doesn't verify it stops,
and no option lets it install a download unverified (`--insecure-skip-verify` is only for a release on this machine,
`--release-url file://…`); `--verify-only` verifies every file for the platform
and stops. A release older than the installed one is refused; for a fresh install, which has none,
`--min-version vX.Y.Z` refuses an older release a mirror might serve as the latest. It runs the pinned
`kelso-verify` from its temporary directory, so on a host whose `/tmp` is mounted noexec set `TMPDIR` to another
directory (it says so). Until the first published release pins the keys, the verifier and the Sigstore root, only a
dry-run release's pinned installer verifies (`make release-dry`). The manifest is line based, so a POSIX shell reads
it without extra tools:

```
kelso-release 1
version v1.2.3
file <name> <os|any> <arch|any> <sha256 hex> <path relative to the release URL>
image <name> <registry/repository@sha256:<digest>>
```

`file` lines name `kelso-gateway`, `kelso-broker` and `kelso` per platform, and `compose.yaml` and
`10-kelso-roles.sh` (`any any`). Every downloaded file is checked against its SHA-256 before use; a path that is
absolute, a URL or climbs with `..` is refused. `image` lines name `kelso-gateway` and `kelso-broker`; a reference
that isn't pinned by digest is refused. The latest release is at `<base>/latest`, a given one (`--version v1.2.3`)
at `<base>/v1.2.3`, and its manifest must name that version.

## Modes

- `--mode compose` (default) writes `~/kelso` (`compose.yaml`, `.env` 0600 with the image digests, `secrets/` 0700
  with the database passwords, the `kelso_app` and `public_identity` URLs and the TLS files), runs
  `kelso-gateway init` (migrations as `kelso_owner`, whose URL is a file mounted for that run only), starts the
  gateway, and joins the broker. Every container runs as a non-root user on a
  read-only root file system, with no capabilities and no privilege escalation. The files in `secrets/` are 0644
  because the containers read their bind-mounted secrets as their own users; the 0700 directory keeps other users
  out. The broker's container is on the `edge` network alone and can't reach Postgres, which is on the internal `db`
  network; it reaches the gateway by its origin, as any broker does. With a loopback origin or `--listen` address
  (`https://localhost:8443` is the default) nothing but the gateway's own network namespace reaches it, so there the
  broker shares that namespace, and with it the `db` network; it holds no database password. `KELSO_BROKER_NETWORK` in
  `.env` says which one it is.
  Settings of your own (limits, timeouts, retention: the
  [gateway's variables](../gateway/cmd/kelso-gateway/README.md#environment) and the broker's `KELSO_BROKER_*`) go into
  `gateway.env` and `broker.env` there, a `NAME=value` a line. The installer makes both files once and never rewrites
  them, while `compose.yaml` and `.env` are its own and are rewritten by every run; what `compose.yaml` sets itself wins.
  Run the installer again, or `docker compose up -d` in the directory, to apply a change. The broker's container has
  512 MiB of memory: with a gateway that sends large requests, `KELSO_BROKER_MAX_REQUEST_MIB` keeps it within that.
- `--mode binary` installs the binaries, writes `etc/gateway/` and `etc/broker/` (env files 0600) and systemd units
  (`--systemd system|user|none`), and needs an existing Postgres. The database URLs come from the environment or a
  prompt, never the command line (`ps` shows it): `KELSO_DATABASE_URL` (the `kelso_app` role),
  `KELSO_IDENTITY_DATABASE_URL` (a login of the install's identity role, `public_identity` for the default schema)
  and, to run the migrations, `KELSO_MIGRATE_DATABASE_URL` (the schema owner; set it empty when they were run
  already). A Postgres on another host needs `sslmode=verify-full` in each URL, and `sslrootcert=/path/ca.pem` (a file
  the gateway's user can read) for a private CA; the gateway refuses to connect unverified. Where nobody else can reach
  the network between them, `KELSO_DATABASE_ALLOW_UNVERIFIED_TLS=true` in the installer's environment accepts it, and a
  re-run keeps that. On such a Postgres also set the TCP keepalive
  ([Operations](../docs/design/16-operations.md#configuration), "A lost machine"). Create the roles as `compose/initdb/10-kelso-roles.sh` does. The installer writes the `kelso_app` URL to
  `etc/gateway/database_url` and the identity URL to `etc/gateway/identity_database_url` (0640, readable by the
  gateway's user), and `gateway.env` names them with `KELSO_DATABASE_URL_FILE` and
  `KELSO_IDENTITY_DATABASE_URL_FILE`, so the running gateway's environment holds no password.

- **Host checks.** In binary mode the installer stops before installing when this host can't resolve the origin's
  host name (the broker here dials it at join and on every reconnect; a tailnet name needs MagicDNS on this host
  too), and prints the `/etc/hosts` line that points it at the address the gateway listens on. It asks the release's
  own broker (`kelso-broker resolve HOST`), so the answer is the broker's resolver's, not the system's; where that
  binary can't run (`/tmp` mounted `noexec`), the system's resolver (`getent hosts`) answers. It appends
  `/usr/local/sbin:/usr/sbin:/sbin` to `PATH` (a root shell from `systemd-run` or cron may lack them, and `useradd`
  lives there). Its output holds the enrol code (never the recovery key, which the owner saves in the web admin): on
  Linux a file it is redirected to (`>install.log`, systemd-run's `StandardOutput=file:`) is made 0600 first when
  this user owns it; a file written through a pipe (`| tee install.log`) is out of its reach, so create that one
  0600 yourself.

- **Host commands without sourcing.** In binary mode the installer links `etc/gateway/gateway.env` and
  `etc/broker/broker.env` into `/etc/kelso` (as root) or `~/.config/kelso-host` (`KELSO_HOST_ENV_DIR` overrides
  both). When neither a `--state-dir` flag nor `KELSO_STATE_DIR` / `KELSO_BROKER_HOME` names the state,
  `kelso-gateway` and `kelso-broker` read their file from there, so `kelso-gateway admin enrol-code` and the
  `kelso-broker credential set …` commands the admin shows work as they are. On a root install run them as root
  (`sudo /usr/local/bin/kelso-gateway admin enrol-code`) or as the service's user: the env files are
  `root:<service user> 0640`, and `kelso-gateway` and `kelso-broker` run as root read their env file, then become
  the owner of the service's state (the gateway's keyring, and the broker's control socket and store, accept only
  that user), with that user's groups, and say so on stderr. Files you name (`tls bind --cert`, `keys export --out`,
  `keys restore --from`, `KELSO_RECOVERY_KEY_FILE`) are opened as you first, so a certificate under certbot's
  root-only `live/` or a path in `/root` works. Another user who doesn't own the state is told whose it is and to
  use `sudo` (or `sudo -u
  <service user>`). Other users on the host get a note that the install is not theirs, not an error. The files are
  used only if they, their directory and the link targets belong to this user or root and no one else can write
  them. Variables already set win.
- **Where the gateway listens.** By default the gateway listens on loopback for a `localhost` origin and on every
  interface otherwise (compose: the port is published on `127.0.0.1` or `0.0.0.0`). `--listen ADDR:PORT` binds it
  to one address instead, e.g. a tailnet address (`--listen 100.64.0.7:8443`); in compose mode ADDR is an IP
  address and PORT the origin's port. The installer's readiness check connects to that address with the origin's
  name, so a bind to a non-loopback address works too. A re-run without `--listen` keeps the address the installed
  gateway listens on (`KELSO_LISTEN` in `etc/gateway/gateway.env`, or `KELSO_BIND` in compose's `.env`).

- **Web admin sessions.** A sign-in to the web admin ends after 2 hours without activity and after 12 hours at
  most, and survives reloads (the page keeps its non-extractable session key in the browser). To change that, add
  `KELSO_WEB_SESSION_IDLE='4h'` (1m to 8h) and `KELSO_WEB_SESSION_LIFETIME='24h'` (at most 72h) to
  `etc/gateway/gateway.env` (compose: `gateway.env`) and restart the gateway; a re-run of the installer
  keeps them, as every line you add to the env files (see Re-runs).

- **Admin sessions of the CLI.** `kelso login --admin` signs in for 15 minutes unless the user chooses longer on
  the consent page (or asks with `--ttl`), up to 8 hours. To change the cap, add `KELSO_ADMIN_SESSION_MAX='1h'`
  (15m to 24h) to `etc/gateway/gateway.env` (compose: `gateway.env`) and restart the gateway. A lower
  cap applies to sessions started after the restart; sessions already issued keep their end (revoke them on the
  Devices page to end them now).

- **When an access ends by itself.** A sign-in, a connected app or an agent's own login ends after 30 days without use.
  Change it in the same file, in days (`90d`) or as a duration (`36h`), a day at least, and restart the gateway:
  - `KELSO_ACCESS_IDLE_DEFAULT='90d'`, or `'never'`: without use, unless its person chose to keep it;
  - `KELSO_ACCESS_IDLE_MAX='180d'`: without use, whatever its person chose. Not set: no such limit;
  - `KELSO_ACCESS_AGE_MAX='365d'`: after it was given, used or not. Not set: no such limit.

  A longer time holds from the restart on. A shorter one waits, because an access that has ended doesn't come back:
  `kelso-gateway admin access-limits show` says how many it would end, and `… apply` makes it hold after a question.
  Until then the old one holds, and the log says so at each start. In a new installation what is set holds at once.

- **CLI downloads.** In binary mode the installer also copies the `kelso` CLI of every platform in the release,
  checked against the signed manifest, to `downloads/` and points the gateway at it (`KELSO_CLI_DOWNLOADS`). The web
  admin's "Connect a CLI or agent" page offers them with their SHA-256 checksums, and the gateway serves them at
  `/downloads/cli/<os>_<arch>/kelso` without authentication (they are the public release files), with the release's
  licences and third-party notices under `/downloads/cli/licenses/`. A platform whose
  build is missing from the release directory (you copied only this host's platform) is skipped with a warning and
  not offered; a build that is there but doesn't match the manifest stops the install. Compose mode serves none; set
  `KELSO_CLI_DOWNLOADS` to a directory with the same layout to add them.

### Why two users in binary mode

The broker holds the credentials so that a compromised gateway can't reach them (06 Brokers). Run as one OS user,
any code execution in the gateway could read the broker's identity and sealing keys and its store, and the
boundary is gone. So, as root, the installer creates the system users `kelso-gateway` and `kelso-broker`; each
owns only its state directory (0700) and reads only its own configuration (`etc/gateway`, `etc/broker`, group
readable by its user). The system units run each service as its user with every capability dropped (the gateway
keeps `CAP_NET_BIND_SERVICE` for a port below 1024), the other service's directories inaccessible, the rest of the
file system read-only, `ProtectHome`, `RestrictAddressFamilies` and `SystemCallFilter=@system-service`. The
installer runs `init`, `join` and the broker's commands as those users too.

Without root (`--systemd user` or `none`) both services run as the installing user and nothing separates them;
the installer prints a warning. Use it to try kelso, not on a host that holds real credentials.

## Sign-in and confirmations

By default people sign in to the web admin with a passkey and confirm step-ups and approvals with it. With
`--sign-in upstream` they sign in at your OpenID provider instead
([ADR-0026](../docs/adr/0026-one-generic-upstream-oidc.md)), and step-ups and approvals can be confirmed by a fresh
sign-in there ([ADR-0027](../docs/adr/0027-confirmations-without-passkeys.md)): with `--confirm upstream` for
everyone, with no passkey, or with `--confirm per_person` (the default) at the provider for anyone without a
passkey, each confirmation there carrying what it must prove (`--upstream-amr-any`, `--upstream-acr-any`), and with
a passkey for anyone who has one:

```sh
sh install.sh --mode binary --origin https://kelso.example.org \
  --sign-in upstream --upstream-issuer https://id.example.org/realms/main \
  --upstream-client-id kelso --upstream-client-secret-file /root/kelso-oidc-secret \
  --confirm upstream --floor-passkey on --upstream-amr-any mfa,hwk
```

1. **Before you run it**, create the client at the provider (confidential, authorization code with PKCE,
   `client_secret_basic`) and put its secret in a file only root reads. The secret reaches the gateway through
   `KELSO_UPSTREAM_CLIENT_SECRET_FILE` for that one command and is then stored sealed in the database; the file the
   installer copies it to is removed, and it is never on a command line or in an env file. Your own file is yours to
   delete once the provider is added (the installer reminds you). Without `--upstream-client-secret-file` the
   installer asks for it (not echoed), after you confirm the provider's hosts.
2. **The installer previews the provider** (`kelso-gateway admin upstream test --issuer`, which stores nothing) once
   the database is set up and before the gateway starts, and adds it (`kelso-gateway admin upstream set`) only once
   you confirm its hosts (4). It fetches the discovery document, and on adding it the keys, so the provider must be
   reachable from this host: one behind a private CA needs `--upstream-ca-file` (kept as
   `etc/gateway/upstream_ca.pem`, or compose's `secrets/upstream_ca.pem`, and named by `KELSO_UPSTREAM_CA_FILE`,
   which `serve` reads too), and one on a private or loopback address `--upstream-allow-private-network`.
3. **It prints what to register at the provider**: the redirect URI `<origin>/auth/upstream/callback` (sign-in,
   linking and confirmations) and the post-logout redirect URI `<origin>/`. Connections that sign in with OAuth
   keep registering `<origin>/oauth/callback` at their own services.
4. **It shows the hosts** the discovery document names (the issuer's, and every endpoint's) and asks you to confirm
   them: kelso talks to no other host for the provider, and a later discovery document that names another host is
   refused until an admin accepts it. Answer `no` and it stops before the provider is stored or the gateway starts:
   nothing changes, and on a running install the provider stays as it was. Answer `yes` and the provider is stored
   pinned to those hosts (`--accept-hosts`); a discovery document that changed in between is refused. When a stored
   provider has moved its endpoints, running the installer again with the same options shows the new hosts, and
   `yes` accepts them.
5. **Confirmations.** `--confirm upstream` or `--confirm per_person` (asked for when `--sign-in upstream` is given
   without `--confirm`; `per_person` is the answer's default) runs `kelso-gateway admin confirmations set`, which
   prints what it means: anyone who can complete a fresh sign-in at the provider as a user can approve as that user.
   Under `per_person` a passkey is always taken from anyone who has one and is their default; people without one
   confirm at the provider, and each such confirmation must itself carry the `amr` or `acr` asked for (an earlier
   sign-in never decides it). Those whose provider sign-in can't (see "A provider that brokers another") add a
   passkey with an enrol code; a sign-in alone never adds one. Without `--upstream-amr-any` or `--upstream-acr-any`,
   `per_person` is the same as passkeys. Adding a provider under `per_person` or `upstream` turns the permission
   settings' `top_direct` relaxations off (floor ops ask again); `admin upstream set` says so. `--floor-passkey on`
   keeps a passkey on floor actions as well (recommended wherever the people who approve them have passkeys); `off`
   lets the provider's sign-in alone confirm them. `--upstream-amr-any` names the `amr` values a confirmation must
   carry (such as `mfa` or `hwk`), so a password alone doesn't confirm; `--upstream-acr-any` does the same for
   `acr`. Both are asked for when not given.
6. **The owner's first sign-in.** The enrol page (`<origin>/enrol`) takes the enrol code and continues at the
   provider: the owner's identity there is linked and signed in, with no passkey. With `--confirm passkey`, under
   `per_person` when the provider can't take confirmations (no `amr_any`/`acr_any`), or with the floor passkey on,
   the owner adds a passkey afterwards (the web admin asks; Account, Passkeys): with a step-up at the provider where
   that confirms, else with an enrol code (`kelso-gateway admin enrol-code`).
7. **Your team.** `--invite member` (repeatable; `approver`, `auditor`, `admin`) prints
   `kelso team invite --role member` to run once the CLI is signed in: an invite is created by a signed-in owner or
   admin with a step-up, and its link is shown once, for you to pass on (kelso sends no mail). The host has no
   command that invites. An admin manages the workspace but doesn't decide approvals: give an admin who should
   approve the `approver` role as well (`kelso team role add <user> approver`) once they have joined.

### Provider settings worth knowing

These are settings of `kelso-gateway admin upstream set` (and Settings, Identity in the web admin); the installer
leaves them at their defaults.

- **People who leave.** Without `offline_access` kelso can't ask the provider whether a person is still there, so a
  person deactivated at the provider keeps their kelso session until it ends. For a team, turn on `--offline-access`
  with a `--recheck-interval-seconds` (for example `900`): the gateway refreshes each link's token at that interval,
  and the provider's refusal (any OAuth error but a client or transient one) ends the link's sessions at once. To
  end them the moment the provider deactivates someone, let it send **deprovisioning events** (below); to offboard
  someone by hand, `kelso-gateway admin upstream offboard --sub SUBJECT` (or `--user usr_…`) ends their sessions,
  CLI and agent tokens and makes their link need a fresh sign-in.
- **Deprovisioning events**
  ([ADR-0027 §8](../docs/adr/0027-confirmations-without-passkeys.md#8-deprovisioning-events)). The provider posts a
  signed event to `<origin>/auth/upstream/events/<idp id>` (`kelso-gateway admin upstream show` prints the URL once
  events are on) and kelso ends what that person's link admitted, at once; a retry of the same event changes
  nothing. The event is JSON signed with a shared secret in a `*-Signature` header
  (`t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">`), or, with `--events-jwt`, a Security Event Token (RFC 8417)
  signed by the provider's own keys; `--events-subject` is the JSON pointer to the person's subject in it (default
  `/sub`), and `--events-type` the one to a JSON event's type, which the audit records (default `/type`). Give the
  secret as `KELSO_UPSTREAM_EVENTS_SECRET` or its `_FILE`, never as an argument (`--events-secret-clear` removes
  it); it is stored sealed. Use the key the provider generates, or at least 32 random characters
  (`openssl rand -hex 32`); kelso refuses one under 16. The endpoint takes requests from anyone and authenticates
  each before it does any work, with no fixed rate limit of its own: keep a per-client rate limit on `/auth/` at
  your reverse proxy (as for the other endpoints that take requests before sign-in). Any provider that can post such
  an event works; as an example, with Zitadel (Actions v2):
  1. In the Zitadel console (Actions) or its API, create a **target** of type REST Webhook (or REST Async) with the
     events URL as its endpoint and the payload type **JSON**. Zitadel shows the target's **signing key**: that is
     the secret.
  2. Create an **execution** for each of the events `user.deactivated`, `user.removed` and `user.locked` (condition
     "event", by name) that calls the target. Every event that reaches kelso deprovisions its subject, so send no
     others (not a whole event group).
  3. On the gateway host: `KELSO_UPSTREAM_EVENTS_SECRET_FILE=/root/zitadel-signing-key kelso-gateway admin upstream
     set --events-subject /aggregateID --events-type /event_type` (Zitadel names the user at `aggregateID`, which is
     the `sub` of its ID tokens, and the event at `event_type`), or set the same in Settings, Identity,
     Deprovisioning events.
  4. Deactivate a test user in Zitadel: their kelso sessions end, and the audit log has an `upstream.deprovisioned`
     entry with `via: event`.

  The events must reach the gateway's origin, and arrive within 5 minutes of their signature (keep the clocks in
  sync). Use Zitadel's JSON payload type: its JWT payload type is not a Security Event Token, and kelso refuses it.
  `--events-jwt` is for providers that send Security Event Tokens (the Shared Signals Framework's CAEP and RISC
  events): `typ` `secevent+jwt`, `iss` the provider's issuer, `aud` the events URL (configure the stream's audience
  so), `iat` and an `events` claim, whose types the audit records; their subject identifier is usually at
  `/sub_id/sub`. Any other token the provider signs (an ID or logout token) is refused.
- **Shared machines.** A sign-in at a provider that keeps its own session may need no password. Where people share a
  browser, set `--signin-prompt-login` so every kelso sign-in asks the provider to sign in again, and keep the
  provider's own session and check lifetimes short (for example the login policy's check lifetimes in Zitadel, or
  the SSO session settings in Keycloak).
- **Sign-in strength.** `--amr-any` and `--acr-any` hold confirmations only. How strong a sign-in is (a second
  factor, a security key) is the provider's login policy: set it there.
- **Extra scopes.** `--extra-scopes` adds scopes to `openid` on sign-in, linking and confirmations, for a provider
  that needs one to scope a sign-in, such as Zitadel's `urn:zitadel:iam:org:id:<org id>` to sign people in only
  from your organization. A change to them is held like the issuer.
- **Client authentication.** `client_secret_basic` is the plain choice; Keycloak, Auth0 and Zitadel all support it. With
  `private_key_jwt` kelso makes a key of a type the provider lists in
  `token_endpoint_auth_signing_alg_values_supported` and prints its public JWK to register; or import one the
  provider made (`KELSO_UPSTREAM_CLIENT_KEY_FILE`, a PEM, with `--client-key-id` for its key id).
- **A provider that brokers another.** Keycloak, Auth0, Zitadel and similar providers can sign people in through a
  customer's own identity provider. They don't forward `prompt=login` or `max_age` to it, nor its `amr`: a fresh
  confirmation then proves a fresh sign-in at the broker, not at the customer's provider. Under `per_person` such
  people's confirmations carry no `amr` the confirmation asks for and are refused, so they confirm with a passkey
  (added with an enrol code), while people who sign in at the provider itself with a strong method confirm there;
  `--confirm passkey` keeps everyone on passkeys.
- **Who can sign in at the provider.** Turn off self-registration for the people kelso admits, and let only people
  assigned to kelso's application sign in, where the provider offers that. In Zitadel, for example, self-registration is
  on by default in the login policy: turn off `allowRegister` for the organizations kelso's people sign in from, and
  turn on the project's check that a person is granted the project (or authorized for it).

A re-run changes the provider or the confirmation settings only when these options are given; without them it
keeps what the install has. Changes later go through the web admin (Settings, Identity) or, as the host, through
`kelso-gateway admin upstream set` and `kelso-gateway admin confirmations set`, which is also the way back to
passkeys when the provider is down.

## Re-runs, upgrades and downgrades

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

## Trusting the local CA

Without `--tls-cert`/`--tls-key` the installer makes a small local certificate authority and a certificate for the
origin's host signed by it:

- the CA: `$DIR/ca/kelso-ca.pem` (10 years). It can sign only server certificates (extended key usage
  `serverAuth`, which Windows, macOS, NSS and Chrome apply to every certificate under it, so no code-signing or
  e-mail certificate), and only for these names (critical name constraints):
  - origin host a DNS name, e.g. `kelso.lan`: that name and every name under it (`a.kelso.lan`, `x.y.kelso.lan`), as
    RFC 5280 defines a DNS constraint, and no IP address. For an origin on a bare domain such as `example.com` that
    is every `*.example.com`: use a host name of its own, or a certificate you manage;
  - origin host an IP address: that address alone, and no DNS name;
- the gateway's certificate: `$DIR/secrets/tls_cert.pem` in compose mode (default `~/kelso`),
  `$DIR/etc/gateway/tls_cert.pem` in binary mode (default `/var/lib/kelso` as root, `~/.local/share/kelso`
  otherwise), 397 days.

Where its key, `kelso-ca.key`, lives depends on who could read it:

- as root (binary mode with system users) and in compose mode, it stays in `$DIR/ca` (0700, the key 0600), owned by
  the installing user (root in binary mode). No service runs as that user or mounts the directory;
- in binary mode without root, the gateway runs as the installing user and could read the key, so the installer
  deletes it right after signing the gateway's certificate. A renewal then makes a new CA, which you trust again.

Brokers don't need either trusted: they authenticate the gateway by its identity. Browsers do: they refuse passkeys
on a page with a certificate error. Trust the CA (`kelso-ca.pem`, not `tls_cert.pem`) on every machine whose browser
opens the admin, before you enrol. Browsers accept a CA certificate as an authority; Firefox and Chrome on Linux
(NSS) refuse to import a plain server certificate there.

- **macOS (Safari, Chrome, Edge):** `sudo security add-trusted-cert -d -r trustRoot -p ssl -k
  /Library/Keychains/System.keychain kelso-ca.pem` (`-p ssl`: trusted for TLS only), or open it in Keychain Access
  and set "When using this certificate" to "Always Trust".
- **Linux:** Chrome and Chromium read the NSS database in your home directory: `certutil -d sql:$HOME/.pki/nssdb -A -t
  "C,," -n "kelso local CA" -i kelso-ca.pem` (`certutil` is in `libnss3-tools` or `nss-tools`), or Settings, Privacy
  and security, Security, Manage certificates, Authorities, Import, "Trust this certificate for identifying
  websites". The system store (`sudo cp kelso-ca.pem /usr/local/share/ca-certificates/kelso-ca.crt && sudo
  update-ca-certificates`; Fedora: `/etc/pki/ca-trust/source/anchors/` and `sudo update-ca-trust`) covers curl and
  most other programs, not those browsers.
- **Firefox (every OS):** Settings, Privacy & Security, Certificates, View Certificates, Authorities, Import, and
  tick "Trust this CA to identify websites".
- **Windows (Edge, Chrome):** `certutil -addstore -f Root kelso-ca.pem` in an administrator prompt, or double-click
  the file and install it into "Trusted Root Certification Authorities".

Compare the fingerprint your browser shows with `openssl x509 -noout -fingerprint -sha256 -in kelso-ca.pem` on the
host before you trust a copy you didn't take from the host yourself.

The installer's tests check the CA's structure (CA, path length 0, certificate signing, `serverAuth` only, the name
constraints, the key's mode, or that it is gone without root) and that the certificate verifies under it with
OpenSSL's and Go's verifiers, and that a code-signing, S/MIME or other-name certificate signed with its key doesn't.
The import steps above aren't run by the tests; NSS's `certutil` isn't part of the test environment.

**Renewal.** Running the installer again keeps the certificate until it has less than 30 days left, then signs a new
one with the same CA and restarts the gateway: nothing has to be trusted again, and brokers need nothing (the
gateway signs a binding for its new TLS key). The CA is replaced when it has less than a year left, the origin's
host changed, or its key was deleted (binary mode without root); trust the new CA before you open the admin again.
Nothing renews between runs, so put a re-run in your calendar, or use a certificate you manage
(`--tls-cert`/`--tls-key`, re-run after renewing it), for example from your own CA, `mkcert`, or `tailscale cert` on
a tailnet ([gateway README](../gateway/cmd/kelso-gateway/README.md#tailnet-tailscale-serve)).

An install from before the local CA has a plain self-signed certificate. The next renewal replaces it with one from a
local CA; to switch now, remove `tls_cert.pem` and run the installer again.

## Building a release from source

No kelso release is published yet. The installer's default release URL, `$KELSO_RELEASE_BASE/latest` with the base
`https://get.viakelso.com/releases`, is a placeholder for the release workflow and serves nothing. `make dist` (in
the repository root) writes a local, unsigned release to `dist/release`: the manifest, static binaries for linux and
darwin with the web admin embedded, the compose files and `SHA256SUMS`. Install it with
`--release-url file://$PWD/dist/release --insecure-skip-verify`. For compose mode the images must be in a registry
you run: `KELSO_DIST_REGISTRY=localhost:5000 make dist` builds and pushes them and pins them by digest in the
manifest (`scripts/dist.sh` lists the variables). The installer also reads the release URL from `KELSO_RELEASE_URL`,
and a mirror can set `KELSO_RELEASE_BASE` (with `--version`, the release is `<base>/<version>`).

## Prompts

`kelso-gateway init` mints the first broker join token on the host (16 Install, step 4); the installer reads it, and
the enrol code, from `init --json`. It prints no recovery key: after enrolling, the owner makes and saves it in the
web admin (Account, Recovery key; [ADR-0045](../docs/adr/0045-recovery-key-handover-in-the-web-admin.md)), and
`kelso-gateway recovery-key new` does it on the host, printing the key only to a terminal. The installer joins the
broker with init's token (for a gateway set up before, with a new one from `kelso-gateway admin join-token`), after
checking that it names this gateway's identity and origin; the token reaches the broker as a file
(`KELSO_JOIN_TOKEN_FILE`, mounted for the join alone in compose), never a command line. Once the owner has enrolled, the
installer approves the broker it started, and no other, with the SAS that broker gave it (`kelso-gateway admin
approve-broker`). So the installer doesn't finish until the owner has enrolled: run it where it can wait (another
terminal, or `systemd-run --wait`), and read the enrol code from its output meanwhile. A broker on another host is
approved in the admin page (Brokers), by typing the SAS its join printed. A gateway certificate from the installer's local CA (made when `--tls-cert` is not given) is
trusted by the broker through the identity-signed TLS binding (`kelso-broker join --binding-only`); browsers need
the CA trusted before passkeys work ([Trusting the local CA](#trusting-the-local-ca)). With `--ca-file`, the broker
is joined with that CA (in compose, copied to `secrets/ca.pem` and mounted into the broker's container).

At a terminal a new install asks two things, both before it prints the enrol code.

**Who will open kelso?** Only this computer (the default: `https://localhost:8443`, listening on loopback), or others too.
For others it asks for the address they open it at, such as `https://kelso.example.org:8443`. Passkeys belong to that
address, which is kept for good. It must be a full DNS name: browsers give no passkeys to an IP address.
Others need kelso at an address of its own, chosen when it is installed. Today that needs a fresh installation.
`--origin` answers the question without asking. An install without a terminal isn't asked and serves only this computer
unless `--origin` is given.

**May connections added in the browser also change things?** Yes lets new connections write, upload files, send requests
kelso doesn't recognise and use the services' own tools; your permission settings still decide, but a gateway that is
broken into is no longer held to reading on them. Without a yes typed at the terminal, so also with
`--answers-from-stdin`, they are read-only. On another host, `kelso-broker join --allow-changes` is that yes. Later,
`kelso-broker settings apply` changes the limit for new connections, and `kelso-broker ceiling apply --connection con_…
--allow-changes` opens one connection; connect its account first.

Every run, an upgrade too, ends with the address to open and the CLI's sign-in line. The first connection is added in the
browser. If an earlier run left a connection on this host without an account, the installer names it and says how to go on.

With Docker Compose the programs are only in the containers. The installer writes two scripts for them into the install
folder, `~/kelso/kelso-gateway` and `~/kelso/kelso-broker`. Run these where a page or a message names `kelso-gateway` or
`kelso-broker`; they also read standard input from a pipe. A file named on the command line is looked for in the
container, so give its content on standard input where the command takes it there.

Prompts read the terminal, so `curl … | sh` works; `--answers-from-stdin` reads them from standard input instead,
which can't be combined with `curl … | sh` (there standard input is the script). The script is one function called
on its last line, so a download cut short runs nothing, and no command it runs reads the piped script.

`conformance/e2e` runs the installer against a test release: binary mode end to end as root (fake `id`, `runuser`,
`useradd` and `systemctl`; the real services from the units it writes), compose against a fake docker (files,
modes, piped and truncated scripts, re-runs, downgrades), refusals, and, with `KELSO_E2E_DOCKER=1`, compose for real
with Docker.

`make e2e-install` ([e2e-install/README.md](e2e-install/README.md)) installs `make dist`'s release for real: as root,
on fresh Ubuntu LTS and Debian stable containers with systemd as PID 1 and the distribution's Postgres, from a root
shell and under `systemd-run`, then the first run in a browser, every host command the hints name, a reboot, an
upgrade and a refused downgrade.
