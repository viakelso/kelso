# Build a product on kelso

You develop a product and want **your customers to connect their accounts**, at GitHub or Slack say. This page goes from
nothing to the first customer's first call, twice:

1. [against a fake gateway](#part-1-try-it-against-the-fake-gateway) on your computer;
2. [on a gateway of your own](#part-2-run-it-on-a-gateway-of-your-own), on one machine.

In both, one customer, `customer-1`, has one person, `person-1`, who connects a GitHub account. The product then reads
an issue with it.

## What kelso does for you

Your customer signs in at the service, or pastes a token or types a mail password on kelso's page. kelso keeps the credential, and your product
asks kelso to make the calls. **Your product never holds a customer's GitHub token.**

| Word | What it means |
|---|---|
| **gateway** | the server your product talks to. It checks each request and keeps a log |
| **broker** | the program that holds the credentials and calls the services |
| **broker pool** | one broker for many customers, with a separate store and key for each |
| **operator** | whoever runs the gateway and the pool. In part 2 that is you |
| **managing app** | your product, as the operator registered it, with an id `app_…` and limits |
| **managed workspace** | the closed-off space of one customer |
| **managed user** | one person in it. kelso knows them only by the id you choose, and believes you about who they are |
| **connector** | what kelso has for one service, such as `github` |
| **connection** | one account connected at a service |
| **operation** | one thing to do there, such as `github.issue.get` |

Your customers need no kelso account. If they **already use kelso**, you want
[the other kind of app](#the-other-kind-a-registered-app).

## What customers can connect today

They sign in at the service, or paste a token or type a password where the last column says so. Your product does the same for both.

| Service | Connector | Ways to connect |
|---|---|---|
| GitHub | `github` | one |
| GitLab.com | `gitlab` | full, or read only; or a pasted token |
| a GitLab server of their own | `gitlab` | a pasted token |
| Google | `google` | the usual one; calendar and sending mail; or mail and files |
| Linear | `linear` | full, or read only |
| a mailbox (IMAP and SMTP), but not at Microsoft | `mail` | its password or an app password |
| Mattermost | `mattermost` | a pasted token |
| Outlook.com and Microsoft 365 mail | `microsoft` | read only; a company's administrator may have to approve your app first ([setup](microsoft.md)) |
| Notion | `notion` | one |
| Slack | `slack` | as a bot, or as the person: full, without search, or read only |
| Telegram | `telegram` | the pasted token of the customer's own bot |

**Not there yet:**

- changing and sending mail at Microsoft 365 and Outlook.com, and Atlassian;
- one account shared by several people of a customer;
- handing a workspace over to a customer who gets a kelso account.

**kelso destroys its copy of a credential, but the service still lists your app.** Disconnecting an account or removing
a person destroys it as soon as the pool is connected. Deleting a whole workspace has a grace period, 7 days by default,
in which it can be restored; after that kelso also tries to revoke those of its GitHub tokens that came without a
refresh token, then destroys everything. That can take a week more. So tell your customers where to remove the app at
the service ([details](../design/40-oauth-app-use.md#revoking-at-the-service)). **A pasted token or a password goes on working at the
service** until your customer revokes it there: kelso only forgets it.

## Part 1: try it against the fake gateway

The fake speaks the same API as a real gateway and contacts no service.

You need git, openssl, Go 1.21 or newer (it downloads the version kelso needs) and Node 22 or newer with pnpm.
`corepack enable` brings pnpm; newer Node versions come without corepack, and there it is `npm install -g pnpm@9`.

### 1. Get the source

The TypeScript SDK is not a published package yet: you work in a checkout.

```sh
git clone https://github.com/viakelso/kelso ~/kelso-source
cd ~/kelso-source/web
pnpm install --frozen-lockfile
```

### 2. Make a certificate for your product

kelso sends people back over HTTPS only, on `localhost` too. This certificate is for testing.

```sh
mkdir -m 700 ~/product-test
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout ~/product-test/key.pem -out ~/product-test/cert.pem
chmod 600 ~/product-test/key.pem
```

### 3. Start the fake gateway

```sh
cd ~/kelso-source/conformance
go run ./cmd/kelso-fake-managed serve -dir ~/product-test -return-url https://localhost:3000/connected
```

It wrote `~/product-test/info.json`, which has the gateway's address, the product's id, its return address and **its two
private keys**:

- the **manage** key makes workspaces and users and lets people connect accounts;
- the **act** key makes calls in a person's name.

Whoever has these keys is your product. They belong on your server: never in a browser, a mobile app, a repository or a
log.

### 4. Start the product

In a second terminal:

```sh
cd ~/kelso-source/web/packages/sdk-ts
NODE_EXTRA_CA_CERTS=~/product-test/ca.pem pnpm sample-product ~/product-test
```

`NODE_EXTRA_CA_CERTS` makes this one process trust the gateway's test certificate. Never use
`NODE_TLS_REJECT_UNAUTHORIZED=0`: that turns the check off for every address.

It prints `open https://localhost:3000`. The product is one file,
[managed-product-main.ts](../../web/packages/sdk-ts/examples/managed-product-main.ts), on top of the sample client
[managed-product.ts](../../web/packages/sdk-ts/examples/managed-product.ts). `MemoryStore` and whatever has `test` in
its name are stand-ins that forget everything.

### 5. Connect an account and make a call

Open <https://localhost:3000>. The browser warns about the certificate, here and on the fake's page,
`https://127.0.0.1:4930`. Go on for these two addresses, and for no other. Then press:

1. **Sign in as person-1 (test)**. The product makes the workspace and the user.
2. **Connect GitHub**. You are on kelso's page now.
3. **Continue**, then **Sign in as octocat**, which stands for GitHub. You come back to the product: `Connected: …`.
4. **Read the issue**. The product shows kelso's answer.

That was the first call. To see what a pasted token is like, the fake has Mattermost, Telegram, GitLab and mail too:
[Let people paste a token](../../conformance/managed/README.md#let-people-paste-a-token). Stop both programs with Ctrl-C.

### What happened, and what your product must do

kelso can't check these duties. The sample does them, with the stand-ins named above.

1. **Sign the person in.** kelso believes what you say about who is who, so your own sign-in protects your customers'
   accounts. A new sign-in gets a new session cookie, `Secure`, `HttpOnly` and `SameSite=Lax`, and ends the old one.
   With `Strict` it would be missing when the browser comes back from kelso.
2. **Look up on your server what belongs to this person:** their workspace, user and connection. Never take these ids
   from the browser. Name customers and people to kelso by a random or internal id, never an e-mail address, and never
   reuse one. When a person leaves, remove them with `deleteManagedUser`.
3. **Check `Origin` on every form,** so that no other site can press your buttons.
4. **Start connecting for the person signed in.** Your server asks for a *connect session* and sends this browser to its
   address at once. Don't mail or show the address: whoever opens it connects *their* account. Keep a random `state` and
   the session's id in this browser's own session.
5. **Check who comes back.** The browser returns with the session's id, your `state` and, after a success, a `code`. Go
   on only if the **same browser** brings the same id and `state`. Otherwise a stranger could have your customer finish
   a connection to the stranger's account.
6. **Complete it from your server,** with the code and the person who is signed in *now*. Only then can the account be
   used. The address itself proves nothing.
7. **Get the code out of sight.** Redirect to a clean address, also after an error, and send `Cache-Control: no-store`
   and a `Referrer-Policy` that tells other sites nothing.
8. **Call with a stored key.** Each call carries an `Idempotency-Key`. Store it *before* you call: if the answer is
   lost, you can ask what became of the call, and repeating it with the same key doesn't do it twice. kelso keeps the
   key for 7 days by default. If it doesn't know the key, the call wasn't carried out, or was longer ago than that, or
   the operator stopped your product or restored the gateway since. Don't start the same work under a new key while the
   old one is open.
9. **Treat what comes back as a stranger's text.** Somebody else wrote that issue. Escape it in your pages, and never
   let a model take it as an instruction. A real gateway puts markers around it, `⟦untrusted:…⟧`, but **it doesn't stop
   a call made with the person's own token** because of what was read before. If a stranger's text steers such a call,
   only your product could have prevented it.

**Never log** the keys, tokens, signed assertions, cookies, the address of the connect page, or the address people
return with. Log the method, the path without its query, and kelso's error code.

**An AI agent** in your product needs a token of its own, never the act key or the person's token: kelso couldn't tell
its calls from yours. Derive it from the person's token by a token exchange with `kelso_session=child`; for that the
person's token needs the scope `agents:mint`, which step 3 doesn't give. Name what you hand it in
[`kelso_taint_from`](../design/37-managed-workspaces.md#what-the-product-must-do), or kelso takes the agent for clean.
Once an agent has read a stranger's text, all agents of this person ask before public writes, and their raw, GraphQL and
MCP writes are refused. Nobody can clear that for one person yet. So don't go live with an `automated` product, whose
model reads with people's own tokens.

## Part 2: run it on a gateway of your own

You need Docker with Compose, GNU make 4 or newer (macOS ships an older one) and what part 1 needed. Keep one terminal
open: later commands use what earlier ones set.

### 1. Install the gateway

```sh
cd ~/kelso-source
make local-release
sh deploy/install.sh --mode compose --release-url "file://$PWD/dist/release" --insecure-skip-verify
```

`--insecure-skip-verify` is right only for a release you built yourself, which has no signature to check. Never use it
for a download.

**Answer `yes` when the installer asks about certificate trust.** The default is no, and then the browser refuses the
passkey you need next. The authority it made can sign only for `localhost` and names under it; its key stays in
`~/kelso/ca`, for you alone to read. Then open the address it prints, `https://localhost:8443`, and enrol with the code:
that makes you the owner. [Run it](../../README.md#run-it) says more.

### 2. Make your product's keys

```sh
mkdir -m 700 ~/product
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout ~/product/key.pem -out ~/product/cert.pem
chmod 600 ~/product/key.pem
node --input-type=module - <<'E'
import { writeFileSync } from "node:fs";
import { homedir } from "node:os";
const dir = `${homedir()}/product`;
const info = { gateway: "https://localhost:8443", client_id: "APP_ID", return_url: "https://localhost:3000/connected" };
for (const set of ["manage", "act"]) {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const { kty, crv, x, y, d } = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const kid = `${set}-1`;
  info[`${set}_key`] = { kty, crv, x, y, d, kid };
  writeFileSync(`${dir}/${set}-public.json`, JSON.stringify({ keys: [{ kty, crv, x, y, kid, use: "sig", alg: "ES256" }] }));
}
writeFileSync(`${dir}/info.json`, JSON.stringify(info, null, 2), { mode: 0o600 });
E
```

`info.json` now holds the private keys and is **secret**. In production it belongs in your secret store. The operator
gets the two `…-public.json` files.

### 3. Register the product

As the operator, you say what the product, or a thief with its keys, may do at most. kelso calls this its *ceiling*.

```sh
~/kelso/kelso-gateway admin managing-apps add --name "Test product" \
  --automation interactive --mint-taint-floor none --users-per-hour 100 --destructions-per-hour 10 \
  --scope ops:read --scope ops:write --connector github --operation 'github.issue.*' \
  --manage-jwks-file /dev/stdin < ~/product/manage-public.json
```

Put the id it prints in here, then hand over the second public key:

```sh
APP=app_…
perl -pi -e "s/APP_ID/$APP/" ~/product/info.json
~/kelso/kelso-gateway admin managing-apps add-key --app "$APP" --set act --jwks-file /dev/stdin < ~/product/act-public.json
```

Three of these flags need a true answer for your own product. `--users-per-hour` is for how many different people the
product may get tokens; beyond it new ones are refused, and the gateway's log raises an alarm. Take a little more than
your busiest hour: a thief can reach that many unnoticed. `--automation interactive` says that no AI model reads what
people's own tokens read; if one may, it is `automated`. `--mint-taint-floor` says how much distrust an agent starts
with, and `none` is right only if the product names what it hands to an agent
([more](../design/37-managed-workspaces.md#the-ceiling-and-the-stop)).

**If a key leaks,** `managing-apps stop --app "$APP"` ends all access of the product at once, apart from calls already
on their way (90 seconds at most), and `start` undoes it. `managing-apps retire-key --app "$APP" --kid act-1` ends one
key for good, with its tokens.

### 4. Say where people return to

```sh
cat > ~/product/connect.json <<'E'
{"name": "Test product", "return_urls": ["https://localhost:3000/connected"], "connectors": ["github"]}
E
~/kelso/kelso-gateway admin managing-apps connect-settings --app "$APP" --file /dev/stdin < ~/product/connect.json
```

kelso sends people back only to an address in this list, compared letter by letter, so that the code can't go to
somebody else. The page also takes [a colour, a logo and links](../design/37-managed-workspaces.md#branding).

### 5. Put a broker pool beside the gateway

The installed broker is for your own accounts only, and the installer doesn't set up a pool. Two small files of your own
do; the installer's files stay as they are.

```sh
cat > ~/kelso/pool.yaml <<'E'
services:
  pool:
    extends: { file: compose.yaml, service: broker }
    command: ["pool", "run"]
    environment:
      KELSO_BROKER_HOME: /home/nonroot/pool
      KELSO_COMPOSE: "true"
    volumes:
      - pool:/home/nonroot
volumes:
  pool:
E
cat > ~/kelso/kelso-pool <<'E'
#!/bin/sh
# kelso-broker pool, in the pool's container: the running one, or one of its own before the pool runs.
cd "$(dirname "$0")" || exit
dc() { docker compose -f compose.yaml -f pool.yaml "$@"; }
if [ -t 0 ] && [ -t 1 ]; then T=; else T=-T; fi
if [ -n "$(dc ps -q --status running pool </dev/null)" ]; then
  dc exec $T pool /usr/local/bin/kelso pool "$@"
else
  dc run --rm $T ${KELSO_JOIN_TOKEN:+-e KELSO_JOIN_TOKEN} pool pool "$@"
fi
E
chmod 700 ~/kelso/kelso-pool
```

The commands that the pool prints are for the folder `~/kelso`: `./kelso-pool` there is `~/kelso/kelso-pool` here. Where the
gateway prints `kelso-broker pool` or `kelso-gateway`, run `~/kelso/kelso-pool` and `~/kelso/kelso-gateway`.

A pool from before, whose `pool.yaml` has no line `KELSO_COMPOSE: "true"`, prints `kelso-broker pool` too: run
`~/kelso/kelso-pool` for it. To have it print the right commands, add the line and make the container anew with
`(cd ~/kelso && docker compose -f compose.yaml -f pool.yaml up -d pool)`. Its volume stays.

### 6. Pair the pool with the gateway

```sh
~/kelso/kelso-gateway admin broker-pools token
```

This prints a command for the pool. The token in it is secret, works once and for an hour. Keep it off the command line,
where other programs and the shell's history see it. Run this, paste the token alone and press Enter:

```sh
read -rs KELSO_JOIN_TOKEN; export KELSO_JOIN_TOKEN
```

Then run the printed command without `--token` and with the new beginning:

```sh
~/kelso/kelso-pool setup --gateway https://localhost:8443 --gateway-identity … --trust-bundle-hash … --binding-only
```

With `--binding-only` the pool recognises the gateway by the identity in the command, not by who issued its certificate.
kelso prints it where no public authority signed the gateway's certificate.

The pool shows its id and a code (`SAS`), and waits. In a **second terminal**, approve it with both. Take the code from
the pool's own terminal, or you may let in somebody else's pool. If `setup` is refused at the first try, somebody else
may have used the token: approve nothing, and make a new one.

```sh
~/kelso/kelso-gateway admin broker-pools approve --pool brk_… --sas …
```

Back in the first terminal, `setup` has ended. Start the pool:

```sh
unset KELSO_JOIN_TOKEN
(cd ~/kelso && docker compose -f compose.yaml -f pool.yaml up -d pool)
```

The pool's volume holds your customers' credentials **and** the keys to them. Protect it and its backups, and never run
a copy of it.

### 7. Let the product use the pool

The pool has limits of its own, which nobody can lift from the gateway.

```sh
~/kelso/kelso-pool managing-app allow "$APP"
```

```sh
echo '{"products": [{"id": "test-product", "managing_app": "'"$APP"'"}]}' | ~/kelso/kelso-pool host-list apply
```

kelso now only reads with the accounts that customers connect, whatever the product asks for. GitHub still asks the
customer for full access to repositories, and the stored token has it. With `--allow-changes` in the first command,
accounts connected from then on can be changed, also by uploads, by requests kelso doesn't recognise and by the
services' own tools, as far as the ceiling allows those.

`host-list apply` replaces the whole list: name all your products in it. You choose the `id`, and it stays for good.

### 8. Enter your OAuth app

Customers sign in at GitHub to *your* OAuth app. Register one in
[GitHub's settings](https://github.com/settings/developers) with the callback address of the gateway,
`https://localhost:8443/oauth/callback`. `~/kelso/kelso oauth-app setup github` prints the steps, and
[Connecting a service](README.md) has the other services. Then:

```sh
CLIENT=…
~/kelso/kelso-pool oauth-app set github --client-id "$CLIENT"
```

`CLIENT` is the OAuth app's client id. `set` asks for its secret, which stays in the pool: your product and the gateway
never need it.

```sh
~/kelso/kelso-pool oauth-app allow github --client-id "$CLIENT" --managing-app "$APP"
~/kelso/kelso-pool status
```

`status` should say `"connected": true` and list your `app_…` id.

### 9. Start the product

```sh
cd ~/kelso-source/web/packages/sdk-ts
NODE_EXTRA_CA_CERTS=~/kelso/ca/kelso-ca.pem pnpm sample-product ~/product
```

### 10. Connect an account and make a call

Open <https://localhost:3000> and press **Sign in as person-1 (test)**, **Connect GitHub**, **Continue to GitHub**. If
kelso's page says that the space is still being set up, wait. Sign in at GitHub and agree. Back in the product, enter a
repository and the number of an issue that the account can see, and press **Read the issue**.

### 11. Let customers paste tokens

For GitLab, Mattermost and Telegram your customers can paste a token on kelso's page. This needs no OAuth app. Their
browser encrypts the token, so neither your product nor the gateway's database ever has it in clear.

Add the connectors to the product's ceiling and to its page. Each list replaces the one before, so name all you use:

```sh
~/kelso/kelso-gateway admin managing-apps change --app "$APP" \
  --connector github --connector gitlab --connector mattermost --connector telegram \
  --operation 'github.issue.*' --operation 'gitlab.issue.*' --operation 'mattermost.post.*' --operation 'telegram.message.*'
perl -pi -e 's/\["github"\]/["github", "gitlab", "mattermost", "telegram"]/' ~/product/connect.json
~/kelso/kelso-gateway admin managing-apps connect-settings --app "$APP" --file /dev/stdin < ~/product/connect.json
```

Telegram works now. For GitLab and Mattermost the person names a server, and the pool sends nothing to a server that you
haven't admitted. This admits every server with a public address:

```sh
echo '{"sign_in_servers": [{"service": "gitlab", "mode": "public"}, {"service": "mattermost", "mode": "public"}]}' |
  ~/kelso/kelso-pool sign-in-servers apply
```

To admit only some, or one in a private network, name them
([Admission of servers](../design/37-managed-workspaces.md#admission-of-servers-for-typed-sign-in)).
**`host-list apply` of step 7 replaces this too:** when you run it again, put `sign_in_servers` into its JSON, or both
services are closed.

In your product:

- **Show the ways that kelso offers.** `listManagedConnectors` with the workspace has them for each connector in
  `sign_ins`, with words for people: `description`, and `asks_for`, what the account lets kelso do. `method` is `sealed`
  where a token is pasted. Send the `id` of the one that the person chose as `sign_in` of `createConnectSession`. Don't
  write a list of your own: what is offered depends on the pool.
- **Always name the way for GitLab.** Without an OAuth app for it, the token is its only way and never the default: a
  session without `sign_in` is refused with `ceiling_denied`.
- **Say what a good token is.** It keeps the rights it was made with, also outside kelso. For GitLab the scope `read_api`
  is enough to read, and `api` also writes. For Mattermost, an account that isn't an administrator is better.
- **Expect one more reason.** After five tokens that the service refused, the session has `failed` with
  `tries_exhausted`. Offer to start again. A single wrong token is corrected on kelso's page, and your product hears
  nothing of it. The person has 30 minutes.
- **It needs JavaScript in your customer's browser.** kelso's page says so where it is off. Signing in at a service
  works without.

**Mailboxes** work the same way, with a password or an app password in place of the token. Add `--connector mail` and
`--operation 'mail.*'` to the command above, `"mail"` to the `connectors` of `connect.json`, and
`{"service": "mail", "mode": "public"}` to `sign_in_servers`. Know this before you offer it:

- **Gmail, Fastmail, iCloud, Yahoo, GMX and WEB.DE need only the address.** For others your customer types the servers, so a
  link to your own help page is useful. Outlook.com, Hotmail and Microsoft 365 can't be connected in this way.
- **Advise an app password** where the provider has them: your customer can take it back without changing their own.
- **A mailbox without a server for sending is connected without sending:** `mail.message.send` is then refused. Moving, marking
  and deleting mail still work, as far as you allow them.
- **Your product learns the mail address,** as the connection's `account_label`. kelso's page says so.
- **The public mode admits only the usual ports:** 993 and 143 for reading, 465 and 587 for sending. Add a server with another port to
  `servers`. To allow only some servers, list them, such as
  `"mode": "list", "servers": ["imap://imap.example.com:993", "submission://smtp.example.com:465"]`.

The sample product connects GitHub only. Its `connect` takes the connector and the way.

### If it doesn't work

- **"Your space isn't ready yet":** the workspace waits for its store in the pool. `~/kelso/kelso-pool status` must say
  `"connected": true` and list your `app_…` id; if the id is missing, run `managing-app allow` of step 7. The pool
  then takes up the workspaces that wait.
- **"GitHub can't be connected at the moment":** kelso answered `ceiling_denied`, and the product's terminal says why.
  `no_oauth_app`: the host list of step 7 or the OAuth app of step 8 is missing, or was entered for another `app_…`.
  `outside_ceiling` or `turned_off`: `github` is missing in step 3 or 4.
- **GitLab, Mattermost or mail isn't offered,** and `not_offered` is `needs_operator`, or `no_oauth_app` for GitLab: no server is
  admitted ([step 11](#11-let-customers-paste-tokens)). If kelso's page says that accounts on a server can't be connected, that one isn't.
- **The pool lost the gateway after the installer ran again:** a pool on `localhost` from before the broker had a network
  of its own shared the gateway's, which went with the old container. Make the pool's container anew; its volume stays:
  `(cd ~/kelso && docker compose -f compose.yaml -f pool.yaml up -d pool)`. The installer's end says so too.
- **Docker Compose warns about orphan containers:** it means the pool; never add `--remove-orphans`, which removes it.

## Before real customers

- **Write a real store and sign-in.** The sample's `Store` says what your database must keep, and how your product
  learns that the gateway was
  [restored from a backup](../../conformance/managed/README.md#after-a-gateway-or-product-restore).
- **[Test your product](../../conformance/managed/README.md#test-a-product)** with the conformance suite. It tries the
  mistakes that matter.
- **Put the gateway on a real address** with a certificate that browsers trust. Changing it later takes a fresh
  installation.
- **Back up** the gateway and the pool: [Operations](../design/16-operations.md).

## The API in the order you need it

Look for the operation's name in the OpenAPI file, [kelso.v1.yaml](../../api/openapi/kelso.v1.yaml).

| You want to | Operation | With the key |
|---|---|---|
| get a token for managing | `oauthToken` with `client_credentials` | manage |
| make a customer's workspace, and see when it is ready | `createManagedWorkspace`, `getManagedWorkspace` | manage |
| add a person | `putManagedUser` | manage |
| see what can be connected, and how | `listManagedConnectors` | manage |
| let the person connect an account | `createConnectSession` | manage |
| finish when they come back | `completeConnectSession`, `getConnectSession` | manage |
| get a token for a person | `oauthToken` with `jwt-bearer` | act |
| see which operations there are, and call one | `getCatalog`, `callOp` | act |
| learn what became of a call whose answer was lost | `getManagedOutcome` | manage |
| take away an account or a person | `deleteManagedConnection`, `deleteManagedUser` | manage |
| take away a customer, after the grace period | `deleteManagedWorkspace` | manage |

A call can answer `202`: kelso holds it until somebody approves it, also
[in your product](../design/37-managed-workspaces.md#approvals-in-the-product). Tokens are bound to a key that your
product makes (DPoP), so a stolen token alone is useless. For a client in another language, start from
[info.json](../../conformance/managed/README.md#from-infojson-to-a-product) and
[Keys](../design/37-managed-workspaces.md#keys).

## The other kind: a registered app

| | Managing app (this page) | Registered app |
|---|---|---|
| Your customers | have no kelso account | already use kelso |
| How they agree | by signing in at the service, or pasting a token on kelso's page | on kelso's consent page |

An administrator registers it: [Client apps](../../deploy/FRESH-INSTALL.md#10-client-apps) goes step by step.
