# Build a product on kelso

This page is for you if you develop a product and want **your customers to connect their accounts**, at GitHub or Slack
say, so that your product can work with them. It goes from nothing to the first customer's first call, twice:

1. [against a fake gateway](#part-1-try-it-against-the-fake-gateway) on your computer, without an installation or a real
   account;
2. [on a gateway of your own](#part-2-run-it-on-a-gateway-of-your-own), on one machine.

The example is the same in both: the product has one customer, `customer-1`, with one person, `person-1`. They connect
their GitHub account, and the product reads an issue with it.

## What kelso does for you

kelso stands between your product and the services. Your customer signs in at the service, kelso keeps the credential
that comes out of it, and your product asks kelso to make the calls. **Your product never holds a customer's GitHub
token.**

| Word | What it means |
|---|---|
| **gateway** | the server your product talks to. It checks each request and keeps a log |
| **broker** | the program that holds the credentials and calls the services |
| **broker pool** | one broker for many customers, with a separate store and key for each |
| **operator** | whoever runs the gateway and the pool. In part 2 that is you |
| **managing app** | your product, as the operator registered it, with an id `app_…` and limits it can't change itself |
| **managed workspace** | the closed-off space of one customer |
| **managed user** | one person in it. kelso knows them only by the id you choose, and believes you about who they are |
| **connector** | what kelso has for one service, such as `github` |
| **connection** | one account connected at a service |
| **operation** | one thing to do there, such as `github.issue.get` |

Your customers need no kelso account. If yours are people who **already use kelso** and should let your app into their
own workspace, you want [the other kind of app](#the-other-kind-a-registered-app).

## What customers can connect today

They sign in at the service, in their browser. That is the only way so far.

| Service | Connector | Ways to sign in |
|---|---|---|
| GitHub | `github` | one |
| GitLab.com | `gitlab` | full, or read only |
| Google | `google` | the usual one; calendar and sending mail; or mail and files |
| Linear | `linear` | full, or read only |
| Notion | `notion` | one |
| Slack | `slack` | as a bot, or as the person: full, without search, or read only |

Your product asks the gateway which of them it can offer, and gets the ids of the ways to sign in with the answer.

**Not there yet:**

- pasting a token or a mail password on the page where people connect. Mail, Mattermost and Telegram need that, so they
  can't be connected, and neither can Atlassian;
- one account shared by several people of a customer;
- handing a workspace over to a customer who gets a kelso account.

**Disconnecting doesn't end the access at the service.** kelso destroys its copy of the credential, but the service still
lists your app. There is one exception: when a whole workspace is deleted, kelso also revokes those of its GitHub tokens
that came without a refresh token. Tell your customers where to remove the app at the service.
[Revoking at the service](../design/40-oauth-app-use.md#revoking-at-the-service) has the details.

## Part 1: try it against the fake gateway

The fake speaks the same API as a real gateway and forgets everything when it stops. No service is contacted.

You need git, Go 1.21 or newer, Node 22 or newer with pnpm (`corepack enable` brings it) and openssl.

### 1. Get the source

The TypeScript SDK is not a published package, so you work in a checkout.

```sh
git clone https://github.com/viakelso/kelso ~/kelso-source
cd ~/kelso-source/web
pnpm install --frozen-lockfile
```

### 2. Make a certificate for your product

kelso sends people back to your product over HTTPS only, on `localhost` too. This certificate is for testing.

```sh
mkdir -m 700 ~/product-test
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout ~/product-test/key.pem -out ~/product-test/cert.pem
```

### 3. Start the fake gateway

```sh
cd ~/kelso-source/conformance
go run ./cmd/kelso-fake-managed serve -dir ~/product-test -return-url https://localhost:3000/connected
```

Leave it running. It wrote `~/product-test/info.json`, which is all your product needs to know: the gateway's address,
the product's id, its return address and **its two private keys**:

- the **manage** key makes workspaces and users and lets people connect accounts;
- the **act** key makes calls in a person's name.

There is no password and no API key. The product proves who it is by signing with these keys, so whoever has them is your
product. They belong on your server: never in a browser, a mobile app, a repository or a log.

### 4. Start the product

In a second terminal:

```sh
cd ~/kelso-source/web/packages/sdk-ts
NODE_EXTRA_CA_CERTS=~/product-test/ca.pem pnpm sample-product ~/product-test
```

It prints `open https://localhost:3000`. This is one file,
[managed-product-main.ts](../../web/packages/sdk-ts/examples/managed-product-main.ts), on top of the sample client
[managed-product.ts](../../web/packages/sdk-ts/examples/managed-product.ts). Whatever has `test` in its name, and
`MemoryStore`, is a stand-in that forgets everything when the product stops: the sign-in, the list of people, the store.

### 5. Connect an account and make a call

Open <https://localhost:3000>. The browser warns about the certificate, here and on the fake's page. Both are the test
certificates you just made, so go on. Then press, in this order:

1. **Sign in as person-1 (test)**. The product makes the workspace and the user.
2. **Connect GitHub**. You are on kelso's page now.
3. **Continue**, then **Sign in as octocat**, which stands for GitHub. You come back to the product: `Connected: …`.
4. **Read the issue**. The product shows kelso's answer.

That was the first customer's first call. Stop both programs with Ctrl-C.

### What happened, and what your product must do

kelso can't check these duties for you. The sample does them all.

1. **Sign the person in.** kelso believes what you say about who is who, so your own sign-in protects your customers'
   accounts. The sample sets a new session cookie at each sign-in, `Secure`, `HttpOnly` and `SameSite=Lax`. `Strict`
   would not do: the browser comes back from another site and has to bring the cookie.
2. **Start connecting for the person signed in.** Your server asks for a *connect session* and sends this browser to its
   address at once. Don't mail or show the address: whoever opens it connects *their* account. Your server makes a random
   `state` and keeps it, with the session's id, in this browser's own session. Refuse a form that another site sent; the
   sample checks `Origin`.
3. **Check who comes back.** The browser returns to your return address with the session's id, your `state` and, after a
   success, a `code`. Go on only if the **same browser** brings the same id and `state`. Otherwise a stranger could have
   your customer finish a connection the stranger began, and your customer would work with the stranger's account.
4. **Complete it from your server,** with the code and the person who is signed in *now*. Only then can the account be
   used. What the address says proves nothing; ask kelso what became of the session.
5. **Get the code out of sight.** Redirect to a clean address, and send `Cache-Control: no-store` and a `Referrer-Policy`
   that tells other sites nothing.
6. **Call with a stored key.** Each call carries an `Idempotency-Key`. Store it *before* you call: if the answer is lost,
   you can ask what became of the call, and repeating it with the same key doesn't do it twice.
7. **Treat what comes back as a stranger's text.** Somebody else wrote that issue. Escape it in your pages, and never let
   a model take it as an instruction. A real gateway puts markers around it, `⟦untrusted:…⟧`.

**Never log** the keys, tokens, signed assertions, cookies, the address of the connect page, or the address people return
with. Log the method, the path without its query, and kelso's error code.

If an AI agent works in your product, it must not get at the act key or a user's token: kelso couldn't tell its calls
from yours. [What each side must do](../design/37-managed-workspaces.md#what-each-side-must-do) gives the reasons.

## Part 2: run it on a gateway of your own

Now a real gateway with its database, a broker pool beside it, and the same sample product, all on one machine. At the
end a real GitHub account is connected. You need Docker with Compose, GNU make 4 or newer (macOS ships an older one;
`make` says what to install) and what part 1 needed. If you skipped part 1, do its [first step](#1-get-the-source).

Keep one terminal open for all of it, because later commands use what earlier ones set.

### 1. Install the gateway

```sh
cd ~/kelso-source
make local-release
sh deploy/install.sh --mode compose --release-url "file://$PWD/dist/release" --insecure-skip-verify
```

Open the address it prints, `https://localhost:8443`, and enrol with the code: that makes you the owner. The installer
puts everything into `~/kelso`. [Run it](../../README.md#run-it) says more.

The installation has a broker already. That one is for your own accounts; customers' accounts need the pool of step 5.

### 2. Make your product's keys

```sh
mkdir -m 700 ~/product
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout ~/product/key.pem -out ~/product/cert.pem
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

`info.json` now holds the private keys and is **secret**. In production it belongs in your secret store. The two
`…-public.json` files are not secret: they are what the operator gets.

### 3. Register the product

As the operator, you say what the product may do at most. kelso calls this its *ceiling*. It is what holds back somebody
who steals the product's keys.

```sh
~/kelso/kelso-gateway admin managing-apps add --name "Test product" \
  --automation interactive --mint-taint-floor none --users-per-hour 100 --destructions-per-hour 10 \
  --scope ops:read --scope ops:write --connector github --operation 'github.issue.*' \
  --manage-jwks-file /dev/stdin < ~/product/manage-public.json
```

It prints the product's id. Put it in here, then hand over the second public key:

```sh
APP=app_…
perl -pi -e "s/APP_ID/$APP/" ~/product/info.json
~/kelso/kelso-gateway admin managing-apps add-key --app "$APP" --set act --jwks-file /dev/stdin < ~/product/act-public.json
```

Two of these flags need a true answer for your own product. `--automation interactive` says that no AI model reads what
people's own tokens read; if one may, it is `automated`. `--mint-taint-floor` says how much distrust an agent starts with,
and `none` is right only if the product tells kelso what it hands to an agent.
[The ceiling](../design/37-managed-workspaces.md#the-ceiling-and-the-stop) explains both.

### 4. Say where people return to

```sh
cat > ~/product/connect.json <<'E'
{"name": "Test product", "return_urls": ["https://localhost:3000/connected"], "connectors": ["github"]}
E
~/kelso/kelso-gateway admin managing-apps connect-settings --app "$APP" --file /dev/stdin < ~/product/connect.json
```

The name stands on the page where people connect. kelso sends people back only to an address in this list, compared
letter by letter, so that the code can't go to somebody else. A colour, a logo and links to your privacy and support
pages [can be added](../design/37-managed-workspaces.md#branding).

### 5. Put a broker pool beside the gateway

The installer doesn't set up a pool. With Docker Compose, two small files of your own do. They leave the installer's files
as they are and give the pool a volume of its own.

```sh
cat > ~/kelso/pool.yaml <<'E'
services:
  pool:
    extends: { file: compose.yaml, service: broker }
    command: ["pool", "run"]
    environment:
      KELSO_BROKER_HOME: /home/nonroot/pool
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
  dc run --rm $T pool pool "$@"
fi
E
chmod 700 ~/kelso/kelso-pool
```

Where kelso prints a command that begins with `kelso-broker pool`, run `~/kelso/kelso-pool` instead, and
`~/kelso/kelso-gateway` for `kelso-gateway`.

### 6. Pair the pool with the gateway

```sh
~/kelso/kelso-gateway admin broker-pools token
```

This prints a command for the pool. The token in it is secret, works once and for an hour. Run the command with the new
beginning, and with `--binding-only` at the end:

```sh
~/kelso/kelso-pool setup --gateway https://localhost:8443 --token … --gateway-identity … --trust-bundle-hash … --binding-only
```

`--binding-only` is for the certificate that the installer made itself: the pool then recognises the gateway by the
identity in the command, not by who issued its certificate. Leave it out if your gateway has a public certificate.

The pool shows its id and a code (`SAS`), and waits. In a **second terminal**, approve it with both. Take the code from
the pool's own terminal: it is how you know that this is your pool and not somebody else's.

```sh
~/kelso/kelso-gateway admin broker-pools approve --pool brk_… --sas …
```

Back in the first terminal, `setup` has ended. Start the pool:

```sh
(cd ~/kelso && docker compose -f compose.yaml -f pool.yaml up -d pool)
```

The pool's volume holds your customers' credentials **and** the keys to them. Protect it, and its backups, like the
accounts themselves, and never run a copy of it.

### 7. Let the product use the pool

The pool has limits of its own, which nobody can lift from the gateway.

```sh
~/kelso/kelso-pool managing-app allow "$APP"
echo '{"products": [{"id": "test-product", "managing_app": "'"$APP"'"}]}' | ~/kelso/kelso-pool host-list apply
```

Accounts that customers connect are now **read only**, whatever the product asks for. To let accounts connected from then
on be changed too, run the first command with `--allow-changes`. The `id` is a name you choose for the product, and it
stays for good.

### 8. Enter your OAuth app

Customers sign in at GitHub to *your* OAuth app. Register one in
[GitHub's settings](https://github.com/settings/developers) with the callback address
`https://localhost:8443/oauth/callback`. That is the gateway's address, not your product's.
`~/kelso/kelso oauth-app setup github` prints the steps, and [Connecting a service](README.md) has the other services.
Then:

```sh
CLIENT=…   # the OAuth app's client id
~/kelso/kelso-pool oauth-app set github --client-id "$CLIENT"
~/kelso/kelso-pool oauth-app allow github --client-id "$CLIENT" --managing-app "$APP"
~/kelso/kelso-pool status
```

`set` asks for the client secret. It stays in the pool: your product and the gateway never need it. Don't put it on a
command line, where other programs can see it. `status` should say `"connected": true` and list your product.

### 9. Start the product

```sh
cd ~/kelso-source/web/packages/sdk-ts
NODE_EXTRA_CA_CERTS=~/kelso/ca/kelso-ca.pem pnpm sample-product ~/product
```

### 10. Connect an account and make a call

Open <https://localhost:3000> and press **Sign in as person-1 (test)**, **Connect GitHub**, **Continue to GitHub**. The
first time kelso's page may say that the space is still being set up; it goes on by itself. Sign in at GitHub and agree.
Back in the product, enter a repository and the number of an issue that the account can see, and press **Read the
issue**.

Your first customer has connected an account, and your product has made a call with it.

### If it doesn't work

- **GitHub can't be connected, with the reason `no_oauth_app`:** step 7 or 8 is missing, or was done for another `app_…`.
- **The space stays "still being set up":** it waits for its store in the pool. Look at `~/kelso/kelso-pool status`.
- **Nothing connects after the gateway was restarted or upgraded.** With a gateway on `localhost`, the brokers share its
  container's network and lose it. Make their containers anew; the volumes stay:

  ```sh
  (cd ~/kelso && docker compose -f compose.yaml -f pool.yaml up -d --force-recreate --no-deps broker pool)
  ```

- **Docker Compose warns about orphan containers.** It means the pool, which `compose.yaml` alone doesn't know. Don't add
  `--remove-orphans`: that removes the pool's container.

## Before real customers

- **Write a real store.** The sample's `Store` says what your database must keep, and in which transactions. It also
  tells your product when the gateway was
  [restored from a backup](../../conformance/managed/README.md#after-a-gateway-or-product-restore).
- **Use your own sign-in,** and your own list of who belongs to which customer.
- **Run the conformance suite** against your product. It tries the mistakes that matter, such as a stranger's browser
  coming back: [Test a product](../../conformance/managed/README.md#test-a-product).
- **Put the gateway on a real address** with a certificate that browsers trust. Choose the address before you begin:
  changing it takes a fresh installation, and your OAuth apps point at it.
- **Back up** the gateway and the pool: [Operations](../design/16-operations.md).

## The API in the order you need it

The full reference is the OpenAPI file, [kelso.v1.yaml](../../api/openapi/kelso.v1.yaml). Look there for the operation's
name.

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
| take away an account, a person, a customer | `deleteManagedConnection`, `deleteManagedUser`, `deleteManagedWorkspace` | manage |

A call can answer `202`: kelso holds it until somebody approves it.
[Approvals in the product](../design/37-managed-workspaces.md#approvals-in-the-product) says how your product can ask for
that itself.

Tokens are bound to a second key that your product makes (DPoP), so a stolen token alone is useless. To write a client in
another language, start from [From info.json to a product](../../conformance/managed/README.md#from-infojson-to-a-product)
and [Keys](../design/37-managed-workspaces.md#keys).

## The other kind: a registered app

| | Managing app (this page) | Registered app |
|---|---|---|
| Your customers | have no kelso account | already use kelso |
| Whose workspace | one you make for each customer | their own |
| Who connects accounts | the person, through your product | the person, in kelso |
| How they agree | by signing in at the service | on kelso's consent page |

Take a registered app to add something to a kelso that people already use. Step by step:

1. The administrator registers it with `kelso-gateway admin apps add`.
   [Client apps](../../deploy/FRESH-INSTALL.md#10-client-apps) has the whole command.
2. Your app sends the person to kelso's consent page and gets its tokens with PKCE, its own key and DPoP:
   [the flow](../design/13-public-api-and-integrations.md#third-party-app-integration).
3. To develop it without an installation, use [kelso-dev](../../conformance/cmd/kelso-dev/README.md), a test stack with
   prepared accounts.

## Where to read on

- [Managed workspaces](../design/37-managed-workspaces.md): the whole design, with the reasons.
- [The fake gateway and the conformance suites](../../conformance/managed/README.md).
- [Connecting a service](README.md): OAuth apps and what each service needs.
