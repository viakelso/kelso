# Fresh install, step by step

An ordered checklist for an operator who installs a new, empty kelso on one Linux host: `install.sh --mode binary
--systemd system` as root, with the installer's defaults (`/var/lib/kelso`, `/usr/local/bin`, units `kelso-gateway`
and `kelso-broker`, host-command env links in `/etc/kelso`), an existing Postgres, and the gateway reachable over a
tailnet. [README.md](README.md) describes what the installer does; this page is the order to do it in. Change the
paths if `--dir` or `--prefix` is used. Steps 1 and 13 apply only when the install replaces an older one.

Placeholders: `kelso.example.ts.net` is the gateway's host name, `kelso-gw:NEW-IDENTITY` the gateway identity the
install prints, `con_…` and `app_…` ids the admin or a command prints.

## 0. Before you start

**Rules for every step.** Run as root on the gateway host, with `umask 077`. No secret goes to stdout, a log, a
command line or shell history: don't `cat` the database URL files, the env files, the keyrings or a TLS key, and
don't `set -x`. Not secret, may be shown: the gateway identity, the origin, a broker's SAS, the recovery key's
fingerprint, `SHA256SUMS`, certificates.

```sh
sudo -i
umask 077
set +o history 2>/dev/null || true      # bash: keep this session out of ~/.bash_history
```

1. **The release.** Copy the whole release directory (every platform: the installer offers each platform's `kelso`
   CLI on the admin's Connect page), e.g. to `/root/kelso-release`, and check it:
   `cd /root/kelso-release && sha256sum -c SHA256SUMS`. Compare `SHA256SUMS` with the published one over a second
   channel. An unsigned local build (`make dist`) needs `--release-url file://…` with `--insecure-skip-verify`.

2. **The origin** is `https://kelso.example.ts.net`, port 443. Passkeys are bound to its host name, and brokers,
   CLIs and client apps reach the gateway by it: pick it once.

3. **Pre-checks. Stop if one fails.**

   a. **Nothing on the host holds loopback or wildcard port 443.** The gateway listens on `127.0.0.1:443`. Only a
      listener on `127.0.0.1`, `0.0.0.0`, `[::]` or `*` port 443 blocks it; `tailscaled` holding 443 on the host's
      own tailnet addresses (a `tailscale serve` of another service) is fine, because the gateway's name forwards to
      loopback (step 3):

      ```sh
      if ss -Hltn 'sport = :443' | awk '{ print $4 }' | grep -Eq '^(127\.0\.0\.1|0\.0\.0\.0|\[::\]|\*):443$'; then
        echo "STOP: port 443 is taken on loopback or every address:"; ss -Hltnp 'sport = :443'
      else
        echo "ok: 127.0.0.1:443 is free"
      fi
      ```

   b. **The tailnet name is free.** If a machine already has the name, Tailscale names the new node `kelso-1` and
      every URL is wrong. Search the admin console's Machines page (it shows machines the ACL hides from this host),
      and here:

      ```sh
      getent hosts kelso.example.ts.net && echo "STOP: the name already resolves" || echo "ok: the name is free"
      grep -n 'kelso.example.ts.net' /etc/hosts && echo "STOP: remove that /etc/hosts line" || echo "ok: no hosts line"
      ```

   c. **Every machine that uses kelso resolves tailnet names.** `tailscale version` works on the host, and on the
      host and each client machine `tailscale dns status` shows MagicDNS enabled and in use (`getent hosts
      <some-peer>.example.ts.net` answers). MagicDNS can be off on one client (`--accept-dns=false`, or a resolver
      that overrides it): there, either turn it on or add an `/etc/hosts` line with the gateway node's tailnet
      address (`<100.x.y.z> kelso.example.ts.net`) once step 3 has made the node. The installer stops when the
      gateway host itself can't resolve the origin, and prints that line.

## 1. Back up the old install (replacing one only)

```sh
B=/root/kelso-old-backup-$(date -u +%Y%m%dT%H%M%SZ); mkdir -m 0700 "$B"; echo "$B"
```

1. **The database**, as the Postgres superuser (row-level security is forced on every table: a dump as
   `kelso_app` or `kelso_owner` misses rows). The `postgres` user can't read or write root's files, so the dump goes
   through standard output and comes back through standard input, opened by root's shell:

   ```sh
   runuser -u postgres -- pg_dump -Fc -d kelso >"$B/kelso.dump"
   runuser -u postgres -- pg_restore -l <"$B/kelso.dump" >/dev/null && echo "dump readable"
   ```

2. **The keyring, sealed** to the old install's recovery key: `kelso-gateway keys export --to-recovery-key --out
   "$B/keyring-old.json"`.
3. **Units and binaries**: copy `/etc/systemd/system/kelso-{gateway,broker}.service` and
   `/usr/local/bin/kelso{,-gateway,-broker}` into `$B`.
4. **Sign clients out now**, while the old gateway can still revoke their tokens: `kelso logout` on each client
   machine. Stop remote brokers (they would only retry).
5. **Stop and move aside**: `systemctl disable --now kelso-broker kelso-gateway`, then
   `mv /var/lib/kelso "$B/var-lib-kelso-old"` (the rollback copy; it holds unsealed keys, keep it root-only).

## 2. The database

Create the roles and an empty database as [`compose/initdb/10-kelso-roles.sh`](compose/initdb/10-kelso-roles.sh)
does, including the install's identity role, which the migrations need: it is named after the gateway's schema,
`public_identity` for the default schema `public` (another install on the same database, in schema `s`, has its own
`s_identity`, and neither reaches the other's identity schema). The gateway's second pool logs in as that role
(`KELSO_IDENTITY_DATABASE_URL`), so give it a login and a password of its own:
`ALTER ROLE public_identity LOGIN PASSWORD '<password>'`. When replacing an install, keep the roles (create
`public_identity` if it is missing) and recreate only the database (stop both services first: `DROP DATABASE` fails
while anything is connected):

```sh
runuser -u postgres -- psql -v ON_ERROR_STOP=1 -d postgres <<'SQL'
DROP DATABASE IF EXISTS kelso;
CREATE DATABASE kelso;
ALTER DATABASE kelso OWNER TO kelso_owner;
REVOKE ALL ON DATABASE kelso FROM PUBLIC;
GRANT CONNECT ON DATABASE kelso TO kelso_app, kelso_audit_ro, public_identity;
SQL
```

The installer reads the database URLs from a root-only env file, never the command line. Write it with an editor,
percent-encoding every password character other than letters, digits and `-._~`:

```sh
install -m 0600 /dev/null /root/kelso-db.env
vi /root/kelso-db.env
#   KELSO_DATABASE_URL=postgres://kelso_app:<password>@127.0.0.1:5432/kelso
#   KELSO_IDENTITY_DATABASE_URL=postgres://public_identity:<password>@127.0.0.1:5432/kelso
#   KELSO_MIGRATE_DATABASE_URL=postgres://kelso_owner:<password>@127.0.0.1:5432/kelso
sed -E 's#(://[^:/@]*):[^@]*@#\1:***@#' /root/kelso-db.env    # check it, passwords masked
```

## 3. The tailnet name and the certificate

The gateway terminates TLS itself (the gateway README's setup 1) with a certificate for its tailnet name from
`tailscale cert`, and the name's port 443 forwards raw TCP to `127.0.0.1:443` with `tailscale serve --tcp`: one
origin for the admin, the API, OAuth callbacks and the broker tunnel, no `tls bind`, no tunnel listener.

If the host's own tailnet name and its 443 are free, use them (`tailscale` below without `--socket`). If another
service already holds them, give kelso a tailnet node of its own: a second `tailscaled` in userspace mode, with its
own state and socket, which leaves the host's node as it is. In the tailnet's access controls, let the new node's
tag (e.g. `tag:kelso`) be owned by the admin and reachable on `tcp:443` from the machines that use kelso, including
the gateway host itself if a broker or client app runs there.

```sh
cat >/etc/systemd/system/tailscaled-kelso.service <<'EOF'
[Unit]
Description=Tailscale node for the kelso gateway (userspace)
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/sbin/tailscaled --tun=userspace-networking --port=0 \
  --state=/var/lib/tailscale-kelso/tailscaled.state --statedir=/var/lib/tailscale-kelso \
  --socket=/run/tailscale-kelso/tailscaled.sock
RuntimeDirectory=tailscale-kelso
StateDirectory=tailscale-kelso
StateDirectoryMode=0700
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
chmod 0644 /etc/systemd/system/tailscaled-kelso.service
systemctl daemon-reload && systemctl enable --now tailscaled-kelso
TS="tailscale --socket=/run/tailscale-kelso/tailscaled.sock"
$TS up --hostname=kelso --advertise-tags=tag:kelso --accept-dns=false   # prints a login URL to authorize the node
$TS status --self --peers=false                                         # must be kelso.example.ts.net; stop if not
```

The certificate, where the gateway reads it, with a renewal the gateway picks up by itself (it reloads its
certificate files; no restart):

```sh
install -d -m 0750 /etc/kelso-tls
cat >/usr/local/sbin/kelso-tls-renew <<'EOF'
#!/bin/sh
set -eu
umask 077
N=kelso.example.ts.net D=/etc/kelso-tls G=/var/lib/kelso/etc/gateway
tailscale --socket=/run/tailscale-kelso/tailscaled.sock cert --cert-file "$D/tls_cert.pem.new" --key-file "$D/tls_key.pem.new" "$N" >/dev/null
mv -f "$D/tls_cert.pem.new" "$D/tls_cert.pem"; mv -f "$D/tls_key.pem.new" "$D/tls_key.pem"
if [ -d "$G" ]; then
  install -o root -g kelso-gateway -m 0640 "$D/tls_cert.pem" "$G/tls_cert.pem"
  install -o root -g kelso-gateway -m 0640 "$D/tls_key.pem" "$G/tls_key.pem"
fi
EOF
chmod 0755 /usr/local/sbin/kelso-tls-renew && /usr/local/sbin/kelso-tls-renew
# run it weekly from a systemd timer or cron; tailscale cert renews only near expiry
$TS serve --bg --tcp=443 tcp://127.0.0.1:443
$TS serve status                                   # tcp 443 -> 127.0.0.1:443
```

Step 7 turns on the PROXY header, so the gateway sees each client's tailnet address instead of `127.0.0.1`.

A client app in a container can't use loopback (inside the container that is the container): it, and a broker on
this host, reach the gateway by its tailnet name like any other machine.

## 4. Run the installer

The installer runs without a terminal (`--answers-from-stdin` with empty input skips the first-connection prompt),
takes the database URLs from the env file and writes its output to a root-only file, which holds the enrol code.

**It doesn't finish on its own.** After it starts the gateway it registers the broker on this host and waits until the
owner has enrolled (step 5); then it approves that broker and starts it. So run it in one root terminal and do step 5
in a second one.

```sh
R=/root/kelso-release LOG=/root/kelso-install.log
install -m 0600 /dev/null "$LOG"
systemd-run --wait --collect --quiet \
  -p EnvironmentFile=/root/kelso-db.env -p UMask=0022 -E PATH=/usr/bin:/bin \
  -p StandardOutput=file:"$LOG" -p StandardError=inherit \
  /bin/sh "$R/install.sh" --answers-from-stdin --mode binary --systemd system \
    --release-url "file://$R" --insecure-skip-verify \
    --origin https://kelso.example.ts.net --listen 127.0.0.1:443 \
    --tls-cert /etc/kelso-tls/tls_cert.pem --tls-key /etc/kelso-tls/tls_key.pem
echo "installer exit: $?"
shred -u /root/kelso-db.env
```

Drop `--release-url` and `--insecure-skip-verify` for a signed published release. To sign in at your OpenID
provider instead of with passkeys, add `--sign-in upstream` with the provider's options and `--confirm`
([Sign-in and confirmations](identity-providers.md#sign-in-and-confirmations)). The installer then prints the redirect
URIs to register and asks whether the hosts the provider's discovery document names are the provider's, before it
stores the provider: with `--answers-from-stdin`, the input must hold that answer (`yes`). Once the provider is
added, delete your own copy of its client secret file (the installer reminds you). In step 5, the enrol page then continues at
the provider instead of registering a passkey. To read the log without the enrol
code (the value is the indented line after `Enrol code`; every other value, such as the `kelso login` command at the
end, stays visible):

```sh
awk '/^Enrol code/ { skip = 3; next } skip { skip--; next } 1' "$LOG" | tail -40
```

If the installer fails, the log says why (`install.sh: …`). Fix the cause, recreate the env file and the database
(step 2), `rm -rf /var/lib/kelso`, and run it again.

## 5. Enrol the owner (installer still waiting)

In the second terminal, move the enrol code into its own file without printing it. It is valid for 10 minutes; if
it expired, `kelso-gateway admin enrol-code --json` mints another (take `enrol_code` from it the same way).

```sh
awk '/^Enrol code/ { f = 1; next } f && NF { print $1; exit }' "$LOG" >/root/kelso-enrol-code
test -s /root/kelso-enrol-code && echo "enrol code saved"
```

On the owner's machine open `https://kelso.example.ts.net/enrol`, show the code only then (`less
/root/kelso-enrol-code`, then `shred -u /root/kelso-enrol-code`), type it in and register the passkey.

**Passkey dialogs.** Every action with a passkey takes two clicks: the page's button (Approve…, Adopt with passkey,
Allow with passkey…), then a dialog that names what you confirm, with **Confirm with passkey**; then the
authenticator asks. Expect both.

## 6. The broker, the recovery key

1. **The broker on this host** needs nothing: within seconds of the enrolment the installer approves it
   (`Approved broker brk_…` in `$LOG`), starts it and ends with a `Done` section that holds the `kelso login` command.
2. **The recovery key.** Home leads to Account, Recovery key: the page makes the key in the browser and shows it
   once (Copy, Download). Save it offline, not on the host, tick that you saved it and confirm with the passkey.
   `kelso-gateway recovery-key show` prints the fingerprint to compare.

## 7. Health checks and the first sealed backup

```sh
systemctl is-active kelso-gateway kelso-broker                     # active active
cat /var/lib/kelso/installed                                       # version, gateway kelso-gw:…, broker joined
curl -fsS https://kelso.example.ts.net/healthz; echo               # {"status":"ok"}
curl -fsS https://kelso.example.ts.net/readyz; echo                # 200
kelso-broker status                                                # "connected":true
journalctl -u kelso-gateway -u kelso-broker --since -15min --no-pager | grep -iE 'error|not ready' || echo "no errors"
install -d -m 0700 /root/kelso-backups
NOW=$(date -u +%Y%m%dT%H%M%SZ)
kelso-gateway keys export --to-recovery-key --out "/root/kelso-backups/keyring-$NOW.json"
```

**The client's address.** `tailscale serve --tcp` passes TLS through, so the gateway sees every connection come
from `127.0.0.1`: the device sign-in page would say "Asked from 127.0.0.1" for every `kelso login`, and one machine
running out of sign-in tries would lock out the others. Let tailscale put the client's tailnet address in front of
each connection and the gateway read it. The two go together, back to back, the gateway first: from then on the
gateway refuses a connection from `127.0.0.1` without a header, and until the second line tailscale sends none, so
sign-ins fail for those seconds (a header the gateway isn't told to read would break the handshake just the same):

```sh
echo "KELSO_PROXY_PROTOCOL_FROM='127.0.0.1/32'" >>/var/lib/kelso/etc/gateway/gateway.env   # kept by re-runs
systemctl restart kelso-gateway
$TS serve --bg --tcp=443 --proxy-protocol=2 tcp://127.0.0.1:443
$TS serve status                                   # tcp 443 -> 127.0.0.1:443, PROXY protocol v2
curl -fsS https://kelso.example.ts.net/healthz; echo               # {"status":"ok"}
```

The sign-in page then shows the asking machine's tailnet address (`100.x`), which `tailscale status` names. A
`tailscale serve` for the tunnel's port, if the install has one, needs `--proxy-protocol=2` too. Checking the gateway
on loopback directly now takes a header: `curl -k --haproxy-protocol https://127.0.0.1/healthz`.

Then sign in from the owner's machine with the line from the log's `Done` section, after comparing the identity:
`kelso login --gateway https://kelso.example.ts.net --gateway-identity kelso-gw:NEW-IDENTITY`, then
`kelso login --admin` and `kelso whoami`.

## 8. Remote brokers

On the gateway host, `kelso-gateway admin join-token --json >/root/join.json` (0600; the token is secret until
used). Copy only the token to the broker host as a 0600 file and join with the values the JSON names:

```sh
KELSO_JOIN_TOKEN_FILE=/root/kelso-join-token kelso-broker join --gateway https://kelso.example.ts.net \
  --gateway-identity kelso-gw:NEW-IDENTITY --trust-bundle-hash TRUST-BUNDLE-HASH
```

In the admin, Brokers: type the SAS it printed into the waiting broker's card and approve with the passkey. Start its
service, and shred both token files.

## 9. Connections

Create a connection in the admin, or on the broker host so its credential never passes through a page:
`kelso-broker connection add --connector <id> --label <label>`, then `kelso-broker credential set` (or `kelso-broker
oauth start`). OAuth apps of the services need `https://kelso.example.ts.net/oauth/callback` as a redirect URI.

**The ceiling.** Without `--ceiling`, `connection add` on the host gives a **read only** ceiling (`access: read`). So
does the admin, unless this host allowed changes for new connections (the installer's question, not asked with
`--answers-from-stdin`). The admin can only narrow a ceiling; widening is done on the broker host:

```sh
kelso-broker ceiling apply --connection con_… --allow-changes
```

Connect the account first. This opens the connection for changes, file uploads, requests kelso doesn't recognise and the service's own tools. Its
other limits stay, and your permission settings still decide each call. The admin shows this command, with the
connection's id, beside what is closed for it. For anything in between, change the JSON that `kelso-broker ceiling show
--connection con_…` prints and give it to `kelso-broker ceiling apply --connection con_…` on standard input.

**Adopt it in the admin.** A connection made on the broker host waits as pending: Connections, the connection, the
**Adopt** form: label, shared or personal, and the permission shortcut (preselected: Balanced, the default). Then
**Adopt with passkey** and **Confirm with passkey**. Its health shows unknown until you press **Check now** (or run
`kelso connections check`), which probes the account with the stored credential.

Then set the permissions (categories, risky actions, who confirms) and the watches.

## 10. Client apps

1. **Register the app** with the values the client app documents (name, exact redirect URI, its public JWKS, grants,
   scopes, automation):

   ```sh
   kelso-gateway admin apps add --name <name> --automation automated \
     --redirect-uri https://<client-app>/callback --jwks-file /root/app-jwks.json \
     --grant authorization_code --grant refresh_token --scope catalog:read --scope ops:read
   ```

   The output names the app id (`app_…`) to put into the client app's settings, with the origin and the gateway
   identity.
2. **Consent.** The owner opens the client app, which sends them to kelso's consent page: tick the scopes and the
   connections, **Allow with passkey**, then **Confirm with passkey**. If the client app needs its own passkey or
   account linked to kelso, run the client app's link step first.
3. **Changing access later.** For an app that is already connected, the client app's button reads "Change access"
   (not "Connect"). A re-consent revokes and resumes every watch of the app, so a burst of `watch.paused` and
   `watch.resumed` events follows; that is expected.
4. **Events.** An app that follows connection health subscribes to the system event type `connection.state.changed`;
   other spellings such as `connection.status_changed` are refused as an unknown type.
5. **Check it works.** A client app's smoke check can pass (it reaches the gateway, its token works) while its sync
   fails. Also check the client app's own sync status or log after a sync, `kelso connections status` for the
   connections it uses, and the admin's Audit page for its refused calls (`consent_required`, a policy deny, a
   ceiling refusal).

## 11. Client machines

On each machine that uses the CLI: install the `kelso` CLI (the admin's Connect page offers it), check name
resolution (step 0.3c), then `kelso login --gateway https://kelso.example.ts.net --gateway-identity
kelso-gw:NEW-IDENTITY`, a device code the owner approves in the admin with the passkey; `kelso whoami` checks it.

## 12. After acceptance

Shred the install log (`shred -u "$LOG"`): the enrol code in it is spent, but keep no copy. When replacing an
install, remove `$B/var-lib-kelso-old` once the new one is accepted: it holds the old unsealed keyring.

## 13. Rollback (replacing an install only)

```sh
systemctl disable --now kelso-broker kelso-gateway
mv /var/lib/kelso "$B/var-lib-kelso-failed"
mv "$B/var-lib-kelso-old" /var/lib/kelso && chmod 0755 /var/lib/kelso
# put back the units and binaries from $B, then: systemctl daemon-reload
runuser -u postgres -- psql -v ON_ERROR_STOP=1 -d postgres <<'SQL'
DROP DATABASE kelso;
CREATE DATABASE kelso;
ALTER DATABASE kelso OWNER TO kelso_owner;
REVOKE ALL ON DATABASE kelso FROM PUBLIC;
GRANT CONNECT ON DATABASE kelso TO kelso_app, kelso_audit_ro, public_identity;
SQL
runuser -u postgres -- pg_restore -d kelso --exit-on-error <"$B/kelso.dump"   # root's shell opens the dump
systemctl enable --now kelso-gateway kelso-broker
```

The dump and the state directory are from the same moment (step 1), so the audit pins match. Brokers, CLIs and
client apps go back to their old settings.
