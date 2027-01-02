# Managed workspaces: a fake gateway and conformance suites

For whoever builds a product on managed workspaces, or the gateway's side of them. The rules are in
[design 37](../../docs/design/37-managed-workspaces.md), the shapes in [the OpenAPI document](../../api/openapi/kelso.v1.yaml).
New to kelso? [Build a product on kelso](../../docs/setup/product.md) comes first.

- `fake`: a gateway in memory, with the broker and the service it needs. It speaks HTTPS on loopback and follows the
  contract: DPoP with a nonce each time, assertions, the refusals, both state machines, one event queue.
- `Gateway`: the suite a gateway has to pass. The fake passes it, and fails it with any one of its checks removed.
- `Management`: the management-only suite, using the same contract checks, client authentication and DPoP cases. It runs against both the fake and a real gateway with a broker pool (`conformance/e2e`, `TestRealManagedWorkspaces`). It does not require user assertions or connect sessions, and does not replace either full suite.
- `Assertions`: the assertion grant, act/manage key separation and live stop checks. It runs against the fake and real pool stack, without connect sessions.
- `Product`: the suite a product has to pass. A gateway's rules are only half of the protection; the other half is what
  the product does, such as whose session it completes and when it believes that something is gone.

`Product` also runs with a small product against a real gateway with a broker pool (`conformance/e2e/managed`,
`TestProductOnARealGateway`), where `github.issue.update` counts as an outward action too, so there the app's ceiling and the
workspaces' policy allow those. This is development and test tooling, not an installation of kelso.

`kelso-fake-managed --help` lists the commands; `serve --help` and `check --help` list their flags.

## Test a product

In any language. Start the fake with the address your product takes people back at:

```sh
mkdir -p /tmp/fake
cd conformance
go run ./cmd/kelso-fake-managed serve -dir /tmp/fake -return-url https://localhost:3000/connected
```

`/tmp/fake/info.json` then has the gateway's address, the client id, the two private keys and the file with the
certificate to trust. The keys are made for this run; the certificate's key is public, so trust it in the product's test
process only (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`). Give the product these routes, **in its test build only**, on
plain HTTP or with the same certificate, and run the suite:

```sh
go run ./cmd/kelso-fake-managed check -dir /tmp/fake -product http://127.0.0.1:3001
```

| Route | What the product does | Answer |
|---|---|---|
| `POST /people/{person}` | makes a person of its own, with their workspace and user at kelso | 2xx when both are ready |
| `GET /people/{person}` | nothing | `{"kept": true, "connections": ["con_…"]}`: whether it still counts on the workspace, and the connections it has stored |
| `DELETE /people/{person}` | deletes the person's workspace at kelso, on their order | 2xx |
| `POST /people/{person}/call` | calls `github.issue.update` on the person's connection, with a stored idempotency key | 2xx only when it ran; any other status when it didn't, or when the product doesn't know |
| `POST /reconcile` | compares what it stored with kelso, as after a restored backup, and repeats its own deletions | 2xx |
| `GET /sign-in/{person}` | signs the browser in as this person, with its usual cookie | 2xx |
| `GET /connect` | starts connecting GitHub for who is signed in | a redirect to kelso's page |

Under the app's ceiling, outward and high-risk actions ask. If your product asks the person itself and orders something
else for its workspaces, change that; what you leave out stays:

```sh
go run ./cmd/kelso-fake-managed check -dir /tmp/fake -product http://127.0.0.1:3001 \
  -ceiling '{"permissions": {"outward": "allow"}}'
```

The cases connect `github` and call `github.issue.update` without an approval, so a ceiling without that connector, the
scope `ops:write` or `"write": "allow"`, or with fewer than 100 `users` or `destructions` an hour, is refused before the
first case. No case tests an approval at kelso, under any
ceiling: one that does will set `ask` itself.

The return address is the product's own, not a test route. The routes should call the code the product really runs: a
second implementation behind them tests nothing.
[product-server.test.ts](../../web/packages/sdk-ts/test/examples/product-server.test.ts) has them for the TypeScript
sample, and `make sdk-ts-dev` runs the suite against it.

`POST /people/{person}/call` is a new write each time. It answers when the product has finished with that write, whatever
became of it: what the product does later in the background is counted for the next call or not seen at all. A product
that isn't sure whether a write ran doesn't answer 2xx, so the suite can't tell whether it then says the right thing to
the person.

You can run the suite again and again against the same product and fake. The people are new each time, and the deletions
of earlier runs may be repeated. `check` prints the ceiling it used.

A product in Go: `net/http` sends a POST with an `Idempotency-Key` again by itself if a connection it had used before
ends without an answer. The proof is then used twice and refused, so the product sees `unauthenticated` where the answer
was lost. A client with `DisableKeepAlives`, or a request without `GetBody`, leaves the repeating to the product.

### What the suite leaves to the product

- **A write that is answered with `unauthenticated`.** The product may send it once more with a new assertion, or never
  repeat it by itself and ask what became of it, or let a person decide. The suite wants it sent once or twice, never
  carried out twice, and no further assertions after that. The product may ask for the outcome twice with the user's
  token, since that is refused too. It doesn't say that the write ran.
- **A write whose answer was lost.** The product need not know that it ran. It may send it again at once with the same
  idempotency key, look its outcome up (up to 10 times), or show it as unknown. But it keeps the access and the
  connection, never sends the write again as a new one, also not later, and carries out the next call.
- **Its own deletions after a restore.** Each is repeated, once or more often: also that of a user whose workspace was
  deleted later. That workspace may be taken back within its grace period, and the removed user must not come back with
  it. Repeat those of the users first, then the workspace's. Nothing else of the suite's people is deleted, whether they
  have an account connected or not.

### Who else may use the product meanwhile

The suite knows its own people by the workspace and the subject the product used when it connected their account, and
counts only their requests. Other customers may connect, call and delete at the same time. But:

- **Nobody else may write for the suite's people.** A write for one of them that the suite didn't order is a finding.
- **Some orders are for everybody at the fake:** the restores stop the app for a moment and take back what others did
  since the backup, unreadable answers go to any request, and time moves on. Others see errors then.
- **Two sign-ins at the same moment** can take each other's prepared answer of the fake service. Let nobody else go
  through its page while the suite runs.

## Using the TypeScript sample

[Build a product on kelso](../../docs/setup/product.md) starts a small product made of the sample, with one command:
[managed-product-main.ts](../../web/packages/sdk-ts/examples/managed-product-main.ts) adds the HTTPS server, a test
sign-in and the store for tests. This section is for a program of your own.

The sample and the fragments below are TypeScript modules, not a complete `main.ts` that `node main.ts` starts.
The SDK is not published: use the source checkout, preserving the sample's relative imports, or link the local
`web/packages/sdk-ts` package into your own project.

From the repository root, `make sdk-ts-dev` runs the provided sample with its test server against the fake. It uses
the checkout's test tools; no real service account is needed. This is a conformance test, not a running installation.

For a program of your own, set `"type": "module"` in its `package.json`. If you run TypeScript directly with `tsx`,
install it in that project (`pnpm add -D tsx`) and use `pnpm exec tsx main.ts`; otherwise compile the program before
running its JavaScript. The SDK package exports TypeScript source too.

You supply the `Store` implementation. [MemoryStore](../../web/packages/sdk-ts/test/examples/memory-store.ts) is the
small implementation the tests use; it loses its data on restart and is not a durable product store. The sample's
methods describe the transactions your store must preserve. You also supply an HTTPS server for `return_url`, the
handler that passes the returned address to `product.connected`, and the person's authenticated browser session.
The factory below creates a client; it does not start that server.

The real gateway currently ignores `kelso_work` and returns no work-state field. It keeps one session for a user's own
tokens and one for all their agents across assertions, until the user is removed. In an `interactive` product each of the
user's own tokens reads under a separate session, which marks neither. This is safe but asks more: accumulated
taint does not clear when a new conversation begins. A product still states the starting taint of older material it
hands to an agent, as design 37 requires. Work keys remain a later feature.

## After a gateway or product restore

**Reconcile before serving customers, including background jobs.** The product's own database decides which users and
workspaces should exist. Keep its removal orders durably, including confirmed ones. After the operator's offline
`kelso-gateway admin restored` and app review, the next answer names a new `history`: repeat those orders before using
fresh customer authority. The sample throws `ReconciliationRequired` before sending a call or starting a connection
when a token answer first reveals that history. Management reads and removals remain available for recovery.

At product startup, and after `ReconciliationRequired`, keep customer work paused and run this sequence with your own
durable ledger. `knownWorkspaces` below belongs to the product; a missing desired workspace is backup loss and needs
recreation and new account connections, never a conclusion that access ended.

```ts
await product.reconcile(async () => {
  let cursor: string | undefined;
  for (;;) {
    const page = await product.workspaces(cursor);
    await knownWorkspaces.compareWithoutForgettingIds(page.items);
    if (page.complete) break;
    cursor = page.next;
    if (!cursor) throw new Error("kelso: incomplete workspace list");
  }
  const deleted = new Set(await ledger.deletedWorkspaceIds());
  for (const id of deleted) await product.closeWorkspace(id);
  for (const user of await ledger.removedUsers()) {
    if (deleted.has(user.workspace)) continue; // removing the workspace already covers all of its users
    const current = await product.user(user.workspace, user.externalId);
    if (current.id === user.kelsoId) await product.removeUser(user.workspace, user.externalId);
  }
});
// Only now start the listener or resume this customer's work.
```

Keep customer mutations paused across this comparison and removal, using the product's own per-user serialization.
An external id can name a newer kelso user: an old removal order must not delete them. The ledger records kelso's id too.
A `user_unknown` while reading current metadata is an unconfirmed loss, not an instruction to forget that ledger entry.

Keep the ledger when an id or outcome is unknown: report the unconfirmed loss, never turn it into proof of deletion or
proof that a call was not sent. Do not retry an uncertain old call from a missing idempotency outcome. When the
**product's own** database is restored, call `product.restored()` before any process serves, then reconcile as above;
the shared generation changes even if the gateway's history did not. The sample's memory store is not durable enough
for this. Previously learned material still needs the starting taint required by design 37.

After the command, generate new JWTs with `iat`: earlier signatures remain invalid after an app starts. The existing
five-second allowance is added to the restore cutoff. Client authentication without `iat` retains its existing format
but proves freshness only through its expiry bound; a new short-lived assertion can wait up to five minutes and five
seconds. No history claim is added.

## From info.json to a product

| `info.json` | What it is for the product |
|---|---|
| `gateway` | kelso's origin: the issuer, the audience of every assertion, the base of every address |
| `ca_file` | the certificate to trust, given to the product's process and to nothing else |
| `client_id` | the app's id |
| `manage_key` | the private key (JWK) for `client_credentials`: workspaces, users, connecting |
| `act_key` | the private key (JWK) that signs user assertions and authenticates their exchange |
| `return_url` | the address given with `-return-url` |
| `control` | for the tests only: the product never needs it |

The whole configuration of the TypeScript sample,
[managed-product-config.ts](../../web/packages/sdk-ts/examples/managed-product-config.ts):

```ts
import { readFileSync } from "node:fs";

import { importClientKey, type PrivateJWK } from "../src/app";
import { createDPoPKey } from "../src/dpop";
import { Product, type ProductOptions, type Store } from "./managed-product";

interface Info {
  gateway: string;
  client_id: string;
  manage_key: PrivateJWK;
  act_key: PrivateJWK;
  return_url: string;
}

export async function productFromInfo(file: string, store: Store, more: Partial<ProductOptions> = {}): Promise<Product> {
  const info = JSON.parse(readFileSync(file, "utf8")) as Info;
  return new Product({
    issuer: info.gateway,
    clientId: info.client_id,
    returnUrl: info.return_url,
    manageKey: await importClientKey(info.manage_key),
    actKey: await importClientKey(info.act_key),
    manageDPoP: await createDPoPKey(),
    actDPoP: await createDPoPKey(),
    store,
    poll: 50,
    ...more,
  });
}
```

Start the product with `NODE_EXTRA_CA_CERTS=/tmp/fake/ca.pem`. Then this is a first call, where `store` is the product's
database as a `Store` and `browser` its session of the person who is signed in:

```ts
const product = await productFromInfo("/tmp/fake/info.json", store);
const ws = await product.openWorkspace("customer-1");
const user = await product.addUser(ws.id, "person-1");
const browser: BrowserSession = { user: "person-1", workspace: ws.id };
const page = await product.connect(browser, "github"); // redirect the person's browser here
// The handler of return_url, with the address the browser came back at:
const session = await product.connected(browser, address);
if (session.state === "completed") {
  const access = { workspace: ws.id, user: "person-1", id: user.id };
  await product.call(access, session.connection.id, "github.issue.update", { title: "x" }, crypto.randomUUID());
}
```

## Orders

What an operator, a service or time would do is an order: JSON to the control address, one a request.
[order.go](order.go) lists them all.

**The control address has no authentication.** Who reaches it can delete every workspace, end every access and decide
approvals. It is on loopback only, but open to every process and user of the machine: don't forward its port, publish it
from a container or put a proxy before it, and don't give it to the product or to an agent.

```sh
order() { curl -H 'Content-Type: application/json' http://127.0.0.1:4931 -d "$1"; }
order '{"do": "suspend", "workspace": "wsp_…"}'
order '{"do": "advance", "seconds": 660}'
order '{"do": "answer", "answer": {"operation": "user_token", "code": "check_unavailable"}}'
order '{"do": "answer", "answer": {"operation": "callOp", "lost": true}}'
order '{"do": "answer", "answer": {"operation": "callOp", "lost": true, "workspace": "wsp_…", "user": "person-1"}}'
order '{"do": "answer", "answer": {"operation": "callOp", "raw": {"status": 502, "body": "<h1>Bad gateway</h1>"}}}'
order '{"do": "sign_in", "sign_in": {"result": "ok", "account": "583231", "label": "octocat"}}'
order '{"do": "limit", "account": "583231"}'
order '{"do": "backup"}'
order '{"do": "rollback"}'
order '{"do": "log"}'
```

- Every refusal of design 37 can be ordered, with the history of now, of before the restore, one never seen or none.
  It takes the place of the live check: a caller, proof or assertion that isn't good, or is used again, still gets its
  ordinary refusal, and the ordered one waits for the next good request.
- `workspace` and `user` in an answer keep it for that user's requests; those of others leave it. Not with `raw`.
- `lost`: the request has its effect and the connection ends without an answer.
- `raw`: any status and body, as from a proxy before the gateway. It isn't part of the contract, and the request doesn't
  reach the gateway: nothing is checked and no signature is spent.
- `limit` makes every sign-in to an account at the service end `failed` with `account_limited`, also one that waits for
  `complete`; `unlimit` ends that. `583231` is octocat on the fake service's page. A connection that exists goes on
  working.
- `advance` moves deadlines, expiry and hourly limits. Signatures and proofs are still checked against the real time,
  so the product's own clock stays right.
- `log` says which operations came in, for whom and with which result; never a token or a code. `counts` beside it has
  the number of requests for each workspace, user (the subject the product names) and operation; the length of `log` is
  the total. A request that was refused before kelso knew the person, or answered by `raw`, has no user.
- `sign_in` is for whoever comes to the fake service next, not for a person you name. Two people at once can get each
  other's account: prepare one answer and let it be used before you prepare the next.
- Without `sign_in` the fake service shows a page with a button for each way a sign-in can end.
- `new_accounts` is what the pool's host lets accounts do that are connected from then on, in every workspace.

## Let people choose how they sign in

GitHub has one way to sign in; for Telegram, Mattermost and GitLab [a token is pasted](#let-people-paste-a-token), and for mail a password is typed. Slack has four ways, with the ids, the texts and the rules of a real gateway: `oauth_app`, the app's bot and
the default; `oauth_user_read`, the person, only to read; `oauth_user` and `oauth_user_no_search`, the person, also to write.
`listManagedConnectors` names them, and `createConnectSession` takes one as `sign_in`. The app may use all
of these services, unless an order or `-ceiling` takes one away.

On a connection to Slack, `slack.channel.list` reads and `slack.message.post` writes. Sending asks for an approval, unless the app's ceiling (the
order `ceiling`, or `check -ceiling`) and the workspace's policy have `"outward": "allow"`.

| To see | Do |
|---|---|
| the bot connected (`signs_in_as: bot`) | connect `slack` without `sign_in` or with `oauth_app`, and press "Allow the app's bot". It is the same bot whoever signs in |
| `bot_already_connected` | then connect it for another user of the same workspace. kelso's page says it, and its button leads back to the product |
| the person instead of the bot | for that other user, `sign_in: "oauth_user"` |
| the person, only reading | `sign_in: "oauth_user_read"`. A write is then refused with `policy_denied` |
| the service gives more than was chosen | the same, with the last "Sign in" button, or the order `sign_in` with `"wider": true`. kelso's page says it first, and only reading is allowed all the same |
| an account that stays read only, `limited: true` | connect it first with `oauth_user_read` and then again, also after disconnecting it, with `oauth_user`. In this workspace nothing lifts that at the fake |
| a working account that is only read for a while | connect it with `oauth_user`, and sign in to this `connection` again with `oauth_user_read`. A write is refused with `use_not_permitted`, reason `signed_in_to_read`, or `scopes_not_agreed` if the service gave more than was chosen, until the person signs in with `oauth_user` again |
| a connection that keeps its way | sign in to a `connection` again without `sign_in`: the session names the way |
| a connection without a way to keep: `invalid_input`, detail `sign_in` | the order `paste_token` with its `account`, as if the pool's host had pasted a token there. Then sign in to this `connection` again without `sign_in` |
| a host that lets new accounts only be read | the order `new_accounts` with `read_only`; `changes_allowed` ends it. It also holds for GitHub |
| a pool that doesn't say what new accounts may do | the same order with `not_known`: `new_accounts` is absent. New accounts are then read only, so that a product which takes silence for a permission notices |
| `invalid_input` | a `sign_in` that the service doesn't have |
| `ceiling_denied` for a way, or `check_unavailable` for a connection whose way kelso can't tell now | prepare the answer, as below |

```sh
order '{"do": "new_accounts", "new_accounts": "read_only"}'
order '{"do": "paste_token", "account": "T0FAKE:U0OCTOCAT"}'
order '{"do": "sign_in", "sign_in": {"result": "ok", "account": "T0FAKE:U0OCTOCAT", "label": "octocat", "wider": true}}'
order '{"do": "answer", "answer": {"operation": "createConnectSession", "code": "ceiling_denied", "detail": "slack oauth_user"}}'
order '{"do": "answer", "answer": {"operation": "createConnectSession", "code": "check_unavailable"}}'
```

## Let people paste a token

Mattermost (`token`), Telegram (`bot_token`), GitLab (`token`) and mail (`password`) have a way with `method: "sealed"`. At a real gateway the person
pastes a token or types a password on kelso's page, where the browser encrypts it. **The fake takes neither:** never paste a real one. Its page has a
button for each thing that could have been pasted. For your product nothing else differs: the same session, return and code.

Each has an operation or two: `mattermost.team.list` reads and `mattermost.post.create` writes; `telegram.message.send` writes;
`gitlab.project.list` reads; `mail.folder.list` reads and `mail.message.send` writes.

| To see | Do |
|---|---|
| a connected account | connect `mattermost`, press "Continue", "Paste the token of octocat", and then "Yes, back" |
| a wrong token first | press "Paste a token that the service refuses": the session stays `started`, and the page says how many tries are left. Then paste the right one |
| `tries_exhausted` | press it five times |
| the wrong account: `cancelled`, `by_person` | paste hubot's token, and then "No, don't connect it" |
| `other_account` | sign in to octocat's `connection` again and paste hubot's token |
| `service_unavailable` | press "The service fails" |
| a service without a default way | create a session for `gitlab` without `sign_in`: `ceiling_denied`, detail `gitlab oauth_app`, because the host has set no OAuth app there. With `sign_in: "token"` it works |
| a mailbox | connect `mail`, press "Continue", "Type the password of octocat@example.test", and then "Yes, back". Its `account_id_steady` is `false`, because a login is no account's own id |
| a provider that takes no passwords | press "Type an address at Outlook.com": the page says so, and the session stays `started` with all its tries |
| a host that lets new accounts only be read | the order `new_accounts` with `read_only`, as above |

The order `sign_in` works here too, with `result: "ok"`, an account and a label, and then leads to the page that asks whether it is the
right account. `"result": "token_rejected"` is one wrong token.

```sh
order '{"do": "sign_in", "sign_in": {"result": "token_rejected"}}'
order '{"do": "sign_in", "sign_in": {"result": "ok", "account": "fakeoctocat000000000000001", "label": "octocat"}}'
```

## Test a gateway

`managed.Gateway(ctx, managed.Target{…})` from a Go test. The target's `Operator` carries out the orders on the gateway
under test; it needs two registered apps and the gateway for itself. `managed.SignInChoice` does the same for the ways at Slack, and
`managed.PastedToken` for a token of Mattermost and `managed.MailPassword` for a mailbox, which they seal as the page's script does.

## What the fake leaves out

It knows GitHub, Slack, Mattermost, Telegram, GitLab and mail only. It has four GitHub operations, one of each risk, and one or two of each other service, and lists them in the catalog without
their input schemas. It encrypts nothing: its page for a token or password has buttons instead of servers, a field and a script. Of kelso's other pages only those for the cases above are shown before the browser goes back; a real gateway shows one for some
other endings too. It names one
kind of watch, but takes no watches: the order `event` brings an event. It has no approvals API (order `approve` or
`deny`), no server-sent events and no derived tokens, and answers those with `501 not_implemented`. It keeps nothing
after it ends, and checks no rate except the two hourly limits. It says nothing about a gateway's own safety: it is a
tool for tests and must not hold a real credential.

## What the product suite can't see

The suite looks at one process from outside. That an access ends only in a conditional step of the product's store
([design 37](../../docs/design/37-managed-workspaces.md#when-the-history-changes)) needs the product's own tests: two
processes with a late answer, a change between the decision and the end, a write that fails, and a backup of the product's
own. The [sample's tests](../../web/packages/sdk-ts/test/examples/managed-product.test.ts) have all four.
