# kelso-gateway

The gateway binary: setup, serving, and the host-side operator commands.

```
kelso-gateway init               create the keyring and the gateway identity, migrate, bootstrap the workspace
kelso-gateway serve              serve the web admin, the API and the broker tunnel
kelso-gateway tls bind           record the TLS keys a terminating proxy presents (--cert FILE, up to 8)
kelso-gateway identity rotate    rotate the gateway identity key (--yes)
kelso-gateway admin enrol-code   print a single-use enrol code for an account (--account; default the owner; --yes; --json)
kelso-gateway admin restored     finish an outside-product database restore offline; stop every gateway first
kelso-gateway admin join-token   print a single-use join token and command for the default broker group (--json)
kelso-gateway recovery-key show  print the recovery key's fingerprint, or that none is set (--json)
kelso-gateway recovery-key new   make the recovery key here and print it, only to a terminal (--replace)
kelso-gateway keys export        seal the keyring to the recovery key (--to-recovery-key --out FILE)
kelso-gateway keys restore       restore a keyring export into an empty state directory (--from FILE; --kms-key ARN)
kelso-gateway keys seal          seal the keyring file with an AWS KMS key (--kms-key ARN); keys unseal goes back
kelso-gateway keys rotate-root   rotate the root key and rewrap every workspace's stored keys (--rewrap-only)
kelso-gateway keys prune-root    retire old root key versions nothing needs (--backup-retention 30d; --dry-run)
kelso-gateway keys rotate-signing  rotate signing keys (--purpose token-sign|grant-sign|log-sign|all; --overlap 2h;
                                 --revoke-previous)
kelso-gateway keys rotate-mac    rotate the MAC keys (--purpose mac|event-cursor|all; --overlap 1d; --revoke-previous;
                                 --workspace W | --all)
kelso-gateway keys rotate-workspace  rotate the keys that wrap stored data keys (--purpose data|event-queue|file-handle|all;
                                 --workspace W | --all)
kelso-gateway keys rewrap status  the re-wrap jobs' progress (--workspace W | --all; --json)
kelso-gateway keys rewrap run     run the re-wrap jobs here to the end, resuming stuck ones (--workspace W | --all)
kelso-gateway version
```

`admin restored` uses the two runtime logins to end open connect sessions and commit cleanup before the owner resets
managed authority. It prints how many sessions this run ended; repeating leaves ended sessions and their cleanup unchanged.
It prints its effective cutoff and refuses to move either database side's cutoff backwards. Correct the
host's clock or wait until the recorded time. Only if that recorded time was wrong, use `--earlier-time-was-wrong`;
this permits previously refused signatures between those times to work after the apps start. Follow the offline
[operator recipe](../../../docs/design/16-operations.md#backup-and-restore), including the clock check.

## Environment

| Variable | Used by | Meaning |
| --- | --- | --- |
| `KELSO_STATE_DIR` | all | state directory, mode 0700 (default `/var/lib/kelso-gateway`) |
| `KELSO_DATABASE_URL` | init, serve, admin, every keys command but export and restore | Postgres URL of the `kelso_app` role |
| `KELSO_IDENTITY_DATABASE_URL` | init, serve, admin enrol-code, admin restored | Postgres URL of a login of the install's identity role (`<schema>_identity`): accounts, passkeys and web sessions live in the identity schema, which the app login can't read. serve refuses to start when the two URLs log in as the same role, when either login is a member of the other's role, or when its origin differs from the one init recorded |
| `KELSO_MIGRATE_DATABASE_URL` | init, admin restored | Postgres URL of the schema owner: optional for init to run migrations, required for the offline managed restore |
| `KELSO_DATABASE_ALLOW_UNVERIFIED_TLS` | init, serve, admin, keys | `true` accepts a database on another host without a verified certificate (default `false`; see below) |
| `KELSO_RECOVERY_KEY` | keys restore | the recovery key, or with `_FILE` the file the web admin downloads (otherwise read from stdin) |
| `KELSO_ORIGIN` | init | the public origin, `https://host[:port]` (or `--origin`) |
| `KELSO_LISTEN` | serve | listen address (default `:8443`) |
| `KELSO_TLS_CERT`, `KELSO_TLS_KEY` | serve | the gateway's TLS certificate chain and key (PEM) |
| `KELSO_COMPOSE` | serve | `true` when `kelso-gateway` and `kelso-broker` are only in containers on this host, as with the installer's Compose file: the web admin then names the scripts in the install folder (default `false`) |
| `KELSO_CLI` | serve | the absolute path of the `kelso` CLI on this host, which the web admin's commands then start with instead of a bare `kelso`. Used only when the gateway's address leads to this host alone (localhost), and only if it has nothing but letters, digits and `. _ - /` (default: none) |
| `KELSO_TUNNEL_LISTEN`, `KELSO_TUNNEL_ORIGIN` | serve | the broker tunnel on its own listener (see below) |
| `KELSO_TUNNEL_SEND_TIMEOUT` | serve | how long the gateway waits for a broker to take one tunnel message (up to 64 KiB of a body, or a call with its headers, which `KELSO_MAX_HEADER_KIB` bounds), a Go duration above 0 (default `30s`; or `--tunnel-send-timeout`). A broker that reads nothing for longer loses its session and connects again |
| `KELSO_CHECK_TIMEOUT` | serve | how long Check now waits for the broker's probe of a connection's credential before it reports the broker offline, a Go duration above 0 and at most `2m`, the longest a broker runs a request (a grant's largest `lim.tmo`) (default `25s`; or `--check-timeout`); a credential change waits the longer of it and 30 s, and its grant carries that wait as its `lim.tmo`. Keep it above twice a mail connection's `sign_in_timeout`, so a server the broker can't reach comes back as `endpoint_unreachable` ([32 Settings](../../../docs/design/32-mail.md#settings)) |
| `KELSO_TRUST_PERMISSION_TTL` | serve | how long the gateway keeps an author's push access to a repository, looked up when the active policy trusts collaborators (`trust: collaborators: true`), a Go duration above 0 (default `10m`; or `--trust-permission-ttl`). Kept per workspace, connection, asker (the principal that asked, or the watch source's root at intake), repository and author; a lookup that fails is not kept and leaves the author untrusted, and a permission removed on GitHub reaches screening within this long ([10 Source trust](../../../docs/design/10-content-pipeline.md#source-trust)) |
| `KELSO_RAW_OFF` | serve | connectors whose raw HTTP and GraphQL requests the gateway refuses on every connection, comma-separated, e.g. `slack` (default none; or `--raw-off`, repeatable). An id kelso doesn't know stops the start ([09 Switching raw requests off](../../../docs/design/09-connectors.md#switching-raw-requests-off)) |
| `KELSO_IDEMPOTENCY_RETENTION` | serve | how long the gateway keeps an `Idempotency-Key` with its request's outcome, counted from when that outcome is final (a key never expires while its call runs or is held), a Go duration of at least `10m` (default `168h`, 7 days; or `--idempotency-retention`): until then a retry with the key sends nothing again and `GET /v1/idempotency-key` answers for it. A change applies to outcomes final after it ([13 Looking up a key](../../../docs/design/13-public-api-and-integrations.md#looking-up-a-key)) |
| `KELSO_AUDIT_RETENTION` | serve | how many days the audit log keeps the content of its entries, at least 35, or `keep` for ever (default `400`; or `--audit-retention`). What is older is dropped once a day and never comes back; what the log proves stays. Set all gateways of an install alike: the shortest wins ([12 Retention](../../../docs/design/12-audit-log.md#retention-pruning-and-erasure)) |
| `KELSO_CHANGE_SET_APPLY_TIMEOUT` | serve | how long applying a confirmed change set may take, a Go duration above 0 (default `10m`; or `--change-set-apply-timeout`): no change of the set starts after it, and a set still applying after it (the gateway stopped mid-apply) is reported failed ([30 Agent-driven setup](../../../docs/design/30-agent-permissions.md#agent-driven-setup)) |
| `KELSO_CHANGE_SET_DIFF_TIMEOUT` | serve | how long working out one proposed change's diff may take, a Go duration above 0 (default `5s`; or `--change-set-diff-timeout`): past it the proposal is refused as `transient` (503, with `Retry-After`), to send again, so a proposer can't hold the gateway on one diff for as long as it keeps its connection open ([30 Agent-driven setup](../../../docs/design/30-agent-permissions.md#agent-driven-setup)) |
| `KELSO_MAX_RESPONSE_MIB` | serve | the largest response body a call returns, HTTP or MCP, in MiB (1 to 1024, default 20; or `--max-response-mib`). Brokers are told it and read no more from a service; a larger answer fails that call alone with `response_too_large`. The MCP endpoint names it on every response (`Kelso-Max-Response`) so `kelso mcp` reads by it, and the largest withheld value kept derives from it |
| `KELSO_MAX_REQUEST_MIB` | serve | the largest request body the API and the MCP endpoint take from an authenticated caller, in MiB (1 to 1024, default 2; or `--max-request-mib`). A staged file has limits of its own ([16 Request limits](../../../docs/design/16-operations.md#request-limits)) |
| `KELSO_MAX_PUBLIC_REQUEST_KIB` | serve | the largest request body read before its caller is authenticated, in KiB (at least 1, at most `KELSO_MAX_REQUEST_MIB`, default 64; or `--max-public-request-kib`): sign-in, OAuth, a provider's events. A longer body, on any route, is read on only once the credential it came with is verified |
| `KELSO_REQUEST_BODY_TIMEOUT` | serve | how long a request body may take to arrive, a Go duration above 0 (default `30s`; or `--request-body-timeout`); a slower one is cut |
| `KELSO_MAX_PENDING_REQUESTS` | serve | how many request bodies of callers not yet authenticated may be arriving at once (at least 1, default 1024; or `--max-pending-requests`); past it the oldest one of the busiest client network is cut ([16 Request limits](../../../docs/design/16-operations.md#request-limits)) |
| `KELSO_MAX_HEADER_KIB` | serve | the largest request headers, in KiB (4 to 1024, default 64; or `--max-header-kib`): of a request to the gateway, and of a call's request to a service. Brokers are told it |
| `KELSO_MAX_BROKER_REQUEST_MIB` | serve | the largest request body a call sends to a service through a broker, in MiB (1 to 64, default 10; or `--max-broker-request-mib`). Brokers are told it and refuse a larger one; an uploaded file streams and has limits of its own |
| `KELSO_MAX_DEVICE_REQUESTS` | serve | how many device sign-ins (`kelso login`) may be open at once in the workspace (at least 1, default 200; or `--max-device-requests`); past it a new one replaces the oldest undecided one of the busiest client network |

Each secret variable can instead name a file with the `_FILE` suffix (`KELSO_DATABASE_URL_FILE`,
`KELSO_IDENTITY_DATABASE_URL_FILE`, `KELSO_MIGRATE_DATABASE_URL_FILE`, `KELSO_RECOVERY_KEY_FILE`): the file holds
the value on one line, as compose secrets mount it (`KELSO_RECOVERY_KEY_FILE` also takes the web admin's download as
it is). Setting both forms is an error.

A Postgres on another host must be verified: its URLs need `sslmode=verify-full`, and `sslrootcert=/path/ca.pem` when
a private CA signed its certificate. Without that every command refuses to connect, since the driver's default
(`prefer`), `require` and `verify-ca` don't check who answers. A Unix socket and a loopback address need nothing. Where
nobody else can reach the network between the gateway and Postgres (Compose's internal network, a tunnel), set
`KELSO_DATABASE_ALLOW_UNVERIFIED_TLS=true`.

The state directory holds the keyring (`keyring.json`, with the identity key and the root key; the workspace's keys
are in the database, wrapped by the root key: ADR-0046), the identity rotation chain (`identity-chain.json`), the
TLS keys `tls bind` recorded (`tls-keys.json`), the bootstrapped workspace and origin (`gateway.json`), the audit
log's pins (`audit-pins/`) and the recovery key's public half (`recovery.pub`). Back it up with the database, except
`keyring.json`: back the keyring up sealed, with `keys export --to-recovery-key`. Export it again after every
`keys rotate-root` and every `identity rotate`, and with every dump: a dump newer than the export can hold keys
wrapped under a root version the export lacks. Restore an export never older than the dump: the newest, unless
`keys prune-root` retired a version since the dump (then the export made with the dump; see The root key below)
([16 Backups in R2](../../../docs/design/16-operations.md#backups-in-r2) has the steps and the order of a restore).

An AWS KMS key can seal `keyring.json`, so that a copy of it doesn't open by itself: `keys seal`, or `--kms-key` at `init` and
`keys restore`. The gateway then needs KMS to start, and the keyring export still opens without it: `keys seal` refuses while none has the
keys in use (`keyring-exported.json` notes it), unless you give `--without-recovery-copy`. It protects copies, not a running machine
([guide](../../../docs/setup/aws-kms.md)).

### The root key

`keys rotate-root` and `keys prune-root` change the keyring: run them with the gateway stopped (it reads the keyring
only at start), then start it again. They, `init`, `identity rotate` and `keys restore` take the keyring's writer lock
(`keyring.json.lock`), so a second one waits instead of writing over the first one's change.

- `keys rotate-root` makes a new root version and rewraps the stored keys of every workspace in the database under
  it. A workspace that fails is named and skipped; the run fails, and `keys rotate-root --rewrap-only` finishes it
  once the cause is fixed (it also finishes a run that was interrupted). Running it again is safe.
- `keys prune-root --backup-retention 30d` retires the old root versions: each one that no stored key of any
  workspace is still wrapped under, once the retention has passed since `keys rotate-root` last confirmed every key had
  moved off it (a rotation finished with `--rewrap-only` counts from then). `--dry-run` only says what
  it would do; `--backup-retention 0` means no backups are kept.

The trade-off: a dump taken while keys were wrapped under a version that is now retired restores only with an export
made before the prune, which still holds it. Keep each export as long as the dumps taken with it. Retiring is also
what makes crypto-shredding reach old dumps: once the version is retired and the exports that hold it are deleted, a
shredded workspace's keys in those dumps open with nothing (ADR-0046, Threat model notes). So set the retention to
how long you keep dumps, prune after it has passed, make a new export, and delete the exports older than the oldest
dump you keep.

### Signing keys

The workspace's token, grant and audit log keys live in the database, so `keys rotate-signing` runs while the gateway
serves (ADR-0047). The gateway also rotates them on schedule (token keys every 90 days, grant keys every 30, log keys
yearly) and audits each rotation as `key.rotated`.

- `keys rotate-signing --purpose token-sign` and `--purpose grant-sign` make a new key active at once; the previous
  key keeps verifying for the overlap (1 hour for token keys, 7 days for grant keys; `--overlap` sets another, never
  below the life of what the key signs). Brokers pick the new grant key up by themselves.
- `keys rotate-signing --purpose log-sign` stages a new key; the gateway's next audit checkpoint is signed by both keys
  and activates it.
- `--revoke-previous` is for a compromise: the previous keys stop verifying at once. Every broker then revokes the old
  grant key ids (`kelso-broker trust revoke-key`) and re-pins (its join command with `--rejoin`). Follow the runbook,
  `docs/security/host-compromise.md`, which also covers the root and identity keys.

### MAC and data keys

The other workspace keys are symmetric (ADR-0053), and also live in the database, so their commands run while the
gateway serves. Without `--workspace` they act on the gateway's own workspace; `--all` acts on every workspace with
keys.

- `keys rotate-mac` rotates the MAC key (list cursors, remote sign-in tickets, step-up challenges, DPoP nonces, audit
  keyed hashes) and the event cursor key. Whatever the previous key made keeps checking for the overlap (24 hours;
  `--overlap` sets another, at least 15 minutes); `--revoke-previous` stops it at once.
- `keys rotate-workspace` rotates the keys that wrap stored data keys: `data` (held calls' inputs, withheld values,
  the broker CA key, the audit pin), `event-queue` (subscription keys) and `file-handle` (file handles). New data keys
  are wrapped under the new version at once. The running gateway's sweep then re-wraps every stored data key under
  it (the data and its ciphertext don't change), waits 10 minutes for writes in flight, counts again and retires the
  previous versions, auditing `key.retired`. Several gateway instances share the work safely, and a crash resumes
  where the last batch committed.
- `keys rewrap status` shows each job: its state (`rewrapping`, `rewrapped`, `retired`, `superseded`, `stuck`), how many
  keys it moved and how many are left per table. `keys rewrap run` runs the jobs in the command itself (a stopped
  gateway, or a workspace no running gateway serves) and resumes stuck ones; it leaves the audit pin to the gateway,
  so a `data` job waits in `rewrapped` until the gateway has resealed its pin. A job is stuck when rows don't open
  under the version they name: its error names the table and row.

## First run and recovery

`init` prints, in sections with each value to copy alone on its line (`--json` prints the same as one JSON object, for
scripts such as the installer; colour only on a terminal, never with `NO_COLOR` or `TERM=dumb`):

- the gateway identity fingerprint (`kelso-gw:…`, which brokers and CLIs pin);
- a single-use enrol code valid for 10 minutes. Open `<origin>/enrol` and register the owner's passkey with it;
- the first broker's join token for the `default` broker group (valid 1 hour) and its `kelso-broker join` command
  (`--tunnel-origin` names the tunnel origin in it). The admin still approves the broker by typing the SAS it printed.

`init` doesn't make a recovery key, and nothing it prints is one
([ADR-0045](../../../docs/adr/0045-recovery-key-handover-in-the-web-admin.md)). After enrolling, the owner makes it
in the web admin (Account, Recovery key): it is generated in the browser, shown once to copy or download, and only its
public half reaches the gateway (`recovery.pub`). On the host, `recovery-key new` does the same and prints the key
alone, only to a terminal; `recovery-key show` prints the fingerprint to compare with the saved key's. Store the key
offline, apart from backups: `keys export --to-recovery-key` seals the keyring to it, and only it opens that export
(`keys restore`, which also accepts the downloaded file as it is).

`init --check` changes nothing. Before an update, the new release's binary says with it whether the policy of every
workspace can be converted, and names each place that must be written differently first (with
`KELSO_MIGRATE_DATABASE_URL`; the old gateway may run).

`init` prints only the identity once the workspace is bootstrapped, and every step of `init` is idempotent.
`kelso-gateway admin join-token` mints another join token on the host.

If the code expired or every passkey is lost, run `kelso-gateway admin enrol-code` on the host (`--account` with a
member's handle or an e-mail address for an account other than the owner's). Host access is the root of trust. The
code's creation is an audit entry, and it retires the account's earlier codes. Spending it registers a new account
passkey; an account that had passkeys loses them and its web sessions, in every workspace it is a member of
(`account.recovered`). The command names the account first and, when the code would remove passkeys or end sessions,
says how many and asks before issuing it; `--yes` answers for scripts, and without a terminal it refuses without
`--yes`.

## TLS and exposure

The broker tunnel needs end-to-end TLS to the gateway: brokers pin the gateway identity and check that it signed a
binding for the TLS key they see, at the origin they dial. Choose one of three setups.

1. **The gateway terminates TLS.** Start `serve --tls-cert … --tls-key …` on a public address. The web admin, the
   API and the tunnel share the origin.
2. **A proxy terminates TLS for everything except the tunnel.** Start `serve --listen 127.0.0.1:8080 --tls-cert … --tls-key
   … --tunnel-listen :8444 --tunnel-origin https://gw.example:8444`.
   - The proxy terminates TLS for the origin and forwards it to `127.0.0.1:8080` in plain HTTP. Name the proxy with
     `--trusted-proxy` so the gateway believes its `X-Forwarded-For`.
   - Run `kelso-gateway tls bind --cert <the proxy's certificate>` so that clients of the API origin can check the
     binding.
   - Pass port 8444 through as **raw TCP**, so brokers see the gateway's own certificate.
   - Join commands name the tunnel origin.
   - OAuth apps still register the gateway's origin: `https://gw.example/oauth/callback`. The gateway tells brokers
     this callback when the tunnel opens, and they send it as the redirect URI, not the tunnel origin's.
3. **Behind a proxy, without a tunnel listener.** `serve` without `--tls-cert` listens on loopback only. Brokers
   can't connect in this mode, so use it only when no broker joins.

When the gateway terminates TLS for an origin that isn't loopback, its answers carry
`Strict-Transport-Security: max-age=31536000` (no `includeSubDomains`, no preload). A proxy that terminates TLS sets
its own.

### Tailnet (`tailscale serve`)

Fetch a certificate for the machine's tailnet name with `tailscale cert`. Then:

```
kelso-gateway init --origin https://gw.tailnet-name.ts.net
kelso-gateway serve --listen 127.0.0.1:8080 \
  --tls-cert gw.tailnet-name.ts.net.crt --tls-key gw.tailnet-name.ts.net.key \
  --tunnel-listen 127.0.0.1:8444 --tunnel-origin https://gw.tailnet-name.ts.net:8444 \
  --trusted-proxy 127.0.0.1/32
tailscale serve --bg --https=443 http://127.0.0.1:8080      # web and API: tailscale terminates TLS
tailscale serve --bg --tcp=8444 tcp://127.0.0.1:8444        # tunnel: TCP passthrough, the gateway's TLS
kelso-gateway tls bind --cert gw.tailnet-name.ts.net.crt    # the certificate tailscale serve presents on 443
```

`tls bind` records the certificate that `tailscale serve` presents on 443. `tailscale cert` writes the certificate
tailscaled holds for the name; if the two differ, bind the one a TLS client sees on 443 instead. Run `tls bind`
again after every renewal: the serving gateway re-signs its bindings within a minute.

Simpler, as setup 1: the gateway terminates TLS with the `tailscale cert` certificate and `tailscale serve` forwards
raw TCP, so one origin carries the web admin, the API and the tunnel, with no `tls bind`:

```
kelso-gateway serve --listen 127.0.0.1:443 \
  --tls-cert gw.tailnet-name.ts.net.crt --tls-key gw.tailnet-name.ts.net.key \
  --proxy-protocol-from 127.0.0.1/32
tailscale serve --bg --tcp=443 --proxy-protocol=2 tcp://127.0.0.1:443   # TCP passthrough: the gateway's TLS
```

Passthrough hides the client: without the PROXY header every request comes from `127.0.0.1`, so the device sign-in
page shows that for every `kelso login`, and the per-address limits and `ip_allow` see one address.
`--proxy-protocol-from` (or `KELSO_PROXY_PROTOCOL_FROM` in `gateway.env`) names the peers whose PROXY v2 header the
gateway reads; it then sees the client's tailnet address. Both sides go together: with the flag a connection from
those peers without a header is refused (so a proxy that stopped sending one can't pass a client's own header
through); a header without the flag breaks the TLS handshake. A local check sends its own header
(`curl --haproxy-protocol`). Use it for the tunnel's passthrough in the first tailnet setup too
(`--tcp=8444 --proxy-protocol=2`). Why this and not a name the CLI sends:
[docs/design/03](../../../docs/design/03-deployment-and-topology.md#client-addresses-behind-a-proxy).

`tailscaled` holding 443 on the machine's tailnet addresses doesn't conflict with the gateway on `127.0.0.1:443`.
When the machine's name already serves something else on 443, give the gateway a tailnet node of its own (a second
`tailscaled` in userspace mode); [deploy/FRESH-INSTALL.md](../../../deploy/FRESH-INSTALL.md) has the steps.

## Web admin

`serve` serves the web admin on the public origin, next to the API. The binary embeds it: run `make webadmin`
before `go build` (without it, admin pages answer 404 "the web admin is not in this build"). Every admin response
carries the admin's security headers (`web/apps/admin/security-headers.json`): a Content-Security-Policy with
Trusted Types (`require-trusted-types-for 'script'`), `frame-ancestors 'none'` and no inline script or style,
`Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`, `Referrer-Policy: no-referrer`,
`X-Content-Type-Options: nosniff` and a `Permissions-Policy` that allows only passkeys. A proxy in front must
pass these headers through unchanged.

## Web sessions

Each web session is bound to the browser's DPoP key. A stolen session cookie alone doesn't authenticate.
`--insecure-unbound-web-sessions` also accepts unbound sessions. It exists for development only: never use it in
production.

## Health

`serve` answers two unauthenticated probes outside `/v1`, with a status only (never a reason, a value or workspace
data):

- `GET /healthz`: 200 while the process is up;
- `GET /readyz`: 200 when the gateway can serve, else 503 with the failing check named: `database` (Postgres
  answers), `keys` (the keyring has a current key of every purpose and the identity key; it answers from memory, so
  after start this fails only for disabled or missing keys) and `sequencer` (no audit entry has waited more than 30
  s to be sequenced). One evaluation answers every probe for a second. Why a check fails is logged once per change
  (`not ready`, `ready again`).

Point a load balancer's or orchestrator's readiness probe at `/readyz` and its liveness probe at `/healthz`. Brokers
are not a readiness check: `kelso brokers list` shows them
([16 Observability](../../../docs/design/16-operations.md#observability)).

## Limits

- **One instance per workspace.** Some state is kept in memory or in the state directory, so run exactly one `serve`
  process for a database:
  - OAuth connection flows in progress;
  - built approval statements;
  - approved-call results that no one has collected yet;
  - rate limits;
  - broker tunnel sessions, and with them the watch sources each broker polls;
  - approval wait subscriptions;
  - the audit log's pins, in the state directory.

  The event queue itself is shared through the database, but its long-poll and stream limits are counted per
  process.
- **Effects of a restart:**
  - a client's next request is answered `use_dpop_nonce` once, and the SDKs, the CLI and the web admin repeat it;
  - an actor token issued before it is refused, by the agent's clock: an agent whose clock runs behind is refused until
    its clock has passed the restart;
  - an OAuth flow started before it fails at the callback (start it again);
  - an approver re-touches to get a new statement;
  - an approved call's result that wasn't collected is lost (the approval still shows `executed`);
  - open long-polls and event streams end; clients resume from their cursor, and events not yet acknowledged are
    delivered again;
  - brokers reconnect on their own, and the gateway replays their watch sources.
- **Events by polling only.** Brokers poll the services (and hold the streams some offer); the gateway takes no
  webhooks from services and sends none to apps.
- **Little cross-instance invalidation.** Only new events and changes of provider links are announced to other processes
  (`LISTEN`/`NOTIFY`). Token families are read from the database on every call, so a revocation holds everywhere, but a
  policy activation reaches another process only when its cached policy expires (at most 5 seconds).
- **MCP tool lists follow other changes within 30 s.** Connection and broker changes made in the admin (create, adopt,
  narrow, disable, remove, credentials, broker approval and revocation) reach a listening `/mcp` client at once;
  anything else (a broker's own report, a policy change) within the 30 s re-read. Revocation also ends an open MCP
  listen stream within 30 s.
- **Narrowing waits for the broker.** A connection created at the gateway can be narrowed only after its broker
  reported the stored record; until then the gateway answers `conflict`.
- **Removed labels stay reserved.** Agent configurations name connections by label, so a removed connection's
  label can't be given to a new connection.
