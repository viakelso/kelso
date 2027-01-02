# Install and run kelso

No release is published yet. Use one complete source-build block in the [repository README](../README.md#run-it),
choosing Docker Compose or binaries with systemd. The installer uses the local release that block builds.

This guide covers the install folder, first questions, host commands and trusting the local CA. For an ordered
checklist of a binary installation on a tailnet, see [FRESH-INSTALL.md](FRESH-INSTALL.md).
The [operations design](../docs/design/16-operations.md#install) describes the deployment model.

## Modes

- `--mode compose` (default) writes `~/kelso`, or the folder given with `--dir`, which must not be a repository. A
  second installation on one computer needs a name of its own too, `COMPOSE_PROJECT_NAME=kelso-2 sh deploy/install.sh
  …`, for the first run alone, and a port of its own in `--origin`; the installer refuses a name that is in use. It
  writes `compose.yaml`, `.env` (0600, with the name and the image digests) and `secrets/` (0700, with the database
  passwords, the `kelso_app` and `public_identity` URLs and the TLS files), runs `kelso-gateway init` (migrations as
  `kelso_owner`, whose URL is a file mounted for that run only), starts the gateway, and joins the broker. Every
  container runs as a non-root user on a read-only root file system, with no capabilities and no privilege escalation.
  The files in `secrets/` are 0644 because the containers read their bind-mounted secrets as their own users; the 0700
  directory keeps other users out. The broker's container is on the `edge` network alone and can't reach Postgres,
  which is on the internal `db` network; it reaches the gateway by its origin, as any broker does. Where the origin
  leads to this host's loopback (`https://localhost:8443` is the default), the broker goes to the gateway's container
  instead, which `KELSO_BROKER_GATEWAY_HOST` in `compose.yaml` names; what it checks about the gateway is the same. After
  a restart of the gateway, of its container or of the computer the broker connects again by itself. An installation from
  before shared the gateway's network there and lost it at each restart: run the installer again, once. A broker pool that
  you put beside such an installation has to be made anew then; the installer names it and prints the command.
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

- **The CLI.** The installer puts this computer's `kelso` beside the rest and prints its path: `~/kelso/kelso` with
  compose, next to the other programs (`--prefix`) in binary mode. It also copies the CLI of every platform in the
  release, checked against the manifest, to `downloads/` and points the gateway at it (`KELSO_CLI_DOWNLOADS`). The web
  admin's "Connect a CLI or agent" page offers them with their SHA-256 checksums, and the gateway serves them at
  `/downloads/cli/<os>_<arch>/kelso` without authentication (they are the public release files), with the release's
  licences and third-party notices under `/downloads/cli/licenses/`. A platform whose build is missing from the
  release directory (you copied only this host's platform) is skipped with a warning and not offered (`make
  local-release` builds this computer's, and Linux's for its processor); a build that is there but doesn't match the
  manifest stops the install.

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

<a id="prompts"></a>

## First run

`kelso-gateway init` mints the first broker join token on the host (16 Install, step 4); the installer reads it, and
the enrol code, from `init --json`. It prints the code once the gateway answers at its address. It prints no recovery
key: after enrolling, the owner makes and saves it in the web admin (Account, Recovery key;
[ADR-0045](../docs/adr/0045-recovery-key-handover-in-the-web-admin.md)). Account always offers it; Home and the inbox
remind the owner after a connection works. Without it, a lost gateway host cannot be restored from backup. The
reminder stays until the key is saved or the owner puts it away in this browser. `kelso-gateway recovery-key new`
makes one on the host, printing the key only to a terminal. The installer joins the broker with init's token (for a
gateway set up before, with a new one from `kelso-gateway admin join-token`), after checking that it names this
gateway's identity and origin; the token reaches the broker as a file (`KELSO_JOIN_TOKEN_FILE`, mounted for the join
alone in compose), never a command line. Once the owner has enrolled, the installer approves the broker it started,
and no other, with the SAS that broker gave it (`kelso-gateway admin approve-broker`). So the installer doesn't finish
until the owner has enrolled: run it where it can wait (another terminal, or `systemd-run --wait`), and read the enrol
code from its output meanwhile. A broker on another host is approved in the admin page (Brokers), by typing the SAS
its join printed. A gateway certificate from the installer's local CA (made when `--tls-cert` is not given) is trusted
by the broker through the identity-signed TLS binding (`kelso-broker join --binding-only`); browsers need the CA
trusted before passkeys work ([Trusting the local CA](#trusting-the-local-ca)). With `--ca-file`, the broker is joined
with that CA (in compose, copied to `secrets/ca.pem` and mounted into the broker's container).

A plain install keeps `https://localhost:8443`, listening on loopback, and asks no configuration questions.
For passkey sign-in, its new local broker requires a passkey-confirmed connection record. Choose the connection's
access on its first page, with the account in view: Read only and Ask for changes are available there. Existing
brokers keep their limits and confirmation mode. The installer's end says what it chose. Later, the broker host's
operator can change new-connection limits with `kelso-broker settings apply`, a connection's limit with
`kelso-broker ceiling apply`, and the broker's confirmation mode with `kelso-broker manage set`.

Use `--interactive` for the configuration questions on a new install. **Who will open kelso?** Only this computer (the
default), or others too, then the full DNS address they open it at. Passkeys belong to that address, which is kept for
good. `--origin` supplies it directly. Others need an address of kelso's own, chosen at installation; today moving an
existing installation needs a fresh installation. If another program uses the port, the installer stops before it writes
anything and names an address with a free one. For an installation that was never finished the installer prints the
commands that remove it, so that you can take another address. It first asks the installation's database: if somebody
enrolled or a broker joined, on whatever computer, it prints none, and if the database doesn't answer, it says to look
first. Files in the folder that aren't the installer's stay. Invites remain available at localhost.

Interactive setup, an address for other computers, and sign-in without passkey confirmations keep the host's
question: **May connections added in the browser also change things?** Yes raises the broker's creation limit for
writes, uploads, direct requests and service tools; permission settings still decide. No or no answer keeps that
limit read-only. With `--no-prompts`, or without a terminal, only this question's read-only default applies to those
modes. On another host, `kelso-broker join --allow-changes` supplies the host's permission. The plain local passkey
installation instead has the broker verify the owner's exact record before allowing each connection.

The local CA has one separate consent: the installer shows the exact trust commands and asks once before running
them. `--no-prompts` asks nothing and changes no trust; no terminal does the same. `--trust-ca` supplies consent in
advance. `--no-prompts` cannot be combined with `--interactive` or `--trust-ca`.

Every run, an upgrade too, prints the CLI's sign-in line and what else is for later, and ends with the address to open,
a new installation also with the next step: **Connect an account for my agent**, on Home. If an earlier run left a
connection on this host without an account, the installer names it and says how to go on.

With Docker Compose the programs are only in the containers. The installer writes two scripts for them into the install
folder, `~/kelso/kelso-gateway` and `~/kelso/kelso-broker`. Run these where a page or a message names `kelso-gateway` or
`kelso-broker`; they also read standard input from a pipe. At a localhost address the pages' commands start with the
path of the CLI in that folder. The folder has a `.gitignore` that covers all of it, so a repository around it, such as
a home folder under git, doesn't take its keys. A file named on the command line is looked for in the container, so give
its content on standard input where the command takes it there.

Prompts read the terminal, so `curl … | sh` works; `--answers-from-stdin` reads them from standard input instead,
which can't be combined with `curl … | sh` (there standard input is the script). The script is one function called
on its last line, so a download cut short runs nothing, and no command it runs reads the piped script.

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
- **Linux:** Chrome and Chromium read the NSS database in your home directory. Install `certutil` from
  `libnss3-tools` or `nss-tools`, then initialize the database only if none of its current or legacy files exist:

  ```sh
  nss_db="$HOME/.pki/nssdb"
  if [ ! -e "$nss_db/cert9.db" ] && [ ! -e "$nss_db/key4.db" ] &&
     [ ! -e "$nss_db/cert8.db" ] && [ ! -e "$nss_db/key3.db" ]; then
    mkdir -p "$nss_db"
    certutil -N -d "sql:$nss_db" --empty-password
  fi
  certutil -d "sql:$nss_db" -A -t "C,," -n "kelso local CA" -i kelso-ca.pem
  ```

  Or use Settings, Privacy and security, Security, Manage certificates, Authorities, Import, "Trust this certificate
  for identifying websites". The system store (`sudo cp kelso-ca.pem /usr/local/share/ca-certificates/kelso-ca.crt && sudo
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
The installer tests exercise consent, preservation of existing databases and certificates, and retryable removal
with isolated command doubles. A local NSS check also exercises a real temporary database; the automated suite does
not change the machine's system trust store or macOS keychain.

**Assisted trust.** On macOS the commands add this CA to the system keychain for TLS only. On Linux they import into
the installing user's NSS database and the system store. If needed, the preview includes installing `libnss3-tools`
with apt or `nss-tools` with dnf. A database is initialized only when no current or legacy database files exist;
an existing or password-protected database is never reset. With sudo, NSS is read and changed as the invoking user.
Only system tools ask for administrator or database passwords. One private copy under `$DIR/ca/review.*/` supplies
all commands and receipts for a review. Completed assistance removes that copy; when assistance is declined or
incomplete it stays so the printed manual commands still work, even after the original CA is renewed. These copies
contain only public certificates and can be removed after the manual work is finished. Refuse the question to use
the printed commands manually. Firefox, other users and other computers may still need the manual import above.

**Removing assisted trust.** Before deleting the install folder, use the same installer, mode and folder, for example:

```sh
sh deploy/install.sh --untrust-ca --mode compose --dir "$HOME/kelso"
```

This downloads no release and removes no application data. It previews removal from all stores recorded by this
installation and asks once; `--no-prompts` or no terminal prints the commands without removing trust. Run it as the
same user who added NSS trust. Keep the folder until removal succeeds: `$DIR/ca/trusted/` holds public certificates
and receipts for attempted additions, including partially failed imports or store refreshes. Retry the command after
fixing a failure. Certificates that were already trusted before assistance are left alone; manually imported copies
need manual removal from their store or browser. Two installations on one computer have a CA each; the removal finds its
own by the fingerprint and leaves the other. Installed NSS tools are kept. Never remove the whole NSS database.

**Renewal.** Running the installer again keeps the certificate until it has less than 30 days left, then signs a new
one with the same CA and restarts the gateway: nothing has to be trusted again, and brokers need nothing (the
gateway signs a binding for its new TLS key). The CA is replaced when it has less than a year left, the origin's
host changed, or its key was deleted (binary mode without root); trust the new CA before you open the admin again.
Nothing renews between runs, so put a re-run in your calendar, or use a certificate you manage
(`--tls-cert`/`--tls-key`, re-run after renewing it), for example from your own CA, `mkcert`, or `tailscale cert` on
a tailnet ([gateway README](../gateway/cmd/kelso-gateway/README.md#tailnet-tailscale-serve)).

An install from before the local CA has a plain self-signed certificate. The next renewal replaces it with one from a
local CA; to switch now, remove `tls_cert.pem` and run the installer again.

## Removing an installation

What is lost for good: the connections with the credentials they hold, the permission settings, the audit log and the
gateway's identity. A new installation is another gateway, so CLIs and agents must sign in again. To be able to come
back, save a [backup](../docs/design/16-operations.md#backup-and-restore) and the recovery key first.

With Docker Compose, for the folder `~/kelso`, one step after the other:

1. Take back the trust in the local CA, while the folder still knows what was trusted. Run this in the repository:

   ```sh
   sh deploy/install.sh --untrust-ca --mode compose --dir "$HOME/kelso"
   ```

   Go on only if it says "Certificate trust removed." or that no certificate trust is recorded. A no to its question
   changes nothing and is no error.
2. Look up the name that Docker Compose knows this installation by:

   ```sh
   grep COMPOSE_PROJECT_NAME ~/kelso/.env
   ```

   If it prints nothing, an older installer made this installation: run the installer again first, which writes the name.
   Without it the next step removes the installation named `kelso`, which may be another one.

   Then see which folder Docker knows under that name:

   ```sh
   docker compose ls -a
   ```

   Go on only if the line with this name shows the `compose.yaml` of this folder and of no other. Two installations with
   one name share their data, and the next step would remove both. If you moved the folder, the line shows the place from
   before until the installer has run again with the new `--dir`; do that first. If no line has the name, the containers are gone already: go on only if no
   other installation of yours has this name in its `.env`.
3. Remove the containers, the networks and all of kelso's data, of the installation with that name and of no other:

   ```sh
   cd ~/kelso && env -u COMPOSE_PROJECT_NAME docker compose -f compose.yaml down -v
   ```
4. Delete the folder, with the keys, the database passwords, the local CA and the CLI. **Look into it first:** if you
   cloned the repository to `~/kelso`, this would delete your repository too. Then delete only `compose.yaml`, `.env`,
   `gateway.env`, `broker.env`, `installed`, `kelso`, `kelso-gateway`, `kelso-broker`, `ca`, `downloads`, `initdb` and
   `secrets` in it. Otherwise:

   ```sh
   cd ~ && rm -r ~/kelso
   ```

What stays, for you to remove where you want it gone:

- **Access at the services.** kelso's copies of tokens are gone, but a token stays valid where it was made: revoke it
  there.
- **Images.** `docker image ls` lists `kelso-gateway`, `kelso-broker` and `postgres`; `docker image rm` removes one.
  Another installation may use the same ones.
- **Sign-ins of CLIs and agents**, on each computer that has one: `~/.config/kelso` and the folder given to
  `kelso agent pair --out`, and the client's entry (`claude mcp remove --scope user kelso`, `codex mcp remove kelso`).
- **The passkey** for this address in your browser or password manager, and a CA certificate you imported by hand.
- **The repository** you built from, with `dist/`.
- **Browser workers.** `kelso browser remove`, on the computer that runs one, before you remove kelso.
- **Brokers on other computers.** They no longer reach a gateway; remove them there.

In binary mode run `--untrust-ca` with `--mode binary` and your `--dir`, then stop the services
(`systemctl disable --now kelso-gateway kelso-broker`, with `--user` for user services) and delete their two unit files,
the install folder, the three programs in the `--prefix` folder and the links in `/etc/kelso` or `~/.config/kelso-host`.
The database, its roles and the system users `kelso-gateway` and `kelso-broker` are yours to drop.

## More guides

<a id="sign-in-and-confirmations"></a>
<a id="provider-settings-worth-knowing"></a>
<a id="re-runs-upgrades-and-downgrades"></a>
<a id="the-release-that-records-calls"></a>
<a id="the-release-that-records-whose-app-signed-in"></a>
<a id="release-manifest"></a>
<a id="building-a-release-from-source"></a>

| When you need it | Guide |
|---|---|
| Sign people in through an OpenID Connect provider | [Sign-in and confirmations](identity-providers.md#sign-in-and-confirmations), including [provider settings](identity-providers.md#provider-settings-worth-knowing) |
| Run the installer again, upgrade or go back | [Re-runs, upgrades and downgrades](upgrades.md#re-runs-upgrades-and-downgrades) |
| Upgrade across the call-recording change | [Stopping old gateways and keeping a backup](upgrades.md#the-release-that-records-calls) |
| Go back across the credential-record change | [The app recorded with a credential](upgrades.md#the-release-that-records-whose-app-signed-in) |
| Read the release format or build a local release | [Release files and source builds](development.md#release-manifest) |
| Understand how the installer is tested | [Installer tests](development.md#installer-tests) |
