# Managed workspaces: a fake gateway and two suites

For whoever builds a product on managed workspaces, or the gateway's side of them. The rules are in
[design 37](../../docs/design/37-managed-workspaces.md), the shapes in [the OpenAPI document](../../api/openapi/kelso.v1.yaml).

- `fake`: a gateway in memory, with the broker and the service it needs. It speaks HTTPS on loopback and follows the
  contract: DPoP with a nonce each time, assertions, the refusals, both state machines, one event queue.
- `Gateway`: the suite a gateway has to pass. The fake passes it, and fails it with any one of its checks removed.
- `Product`: the suite a product has to pass. A gateway's rules are only half of the protection; the other half is what
  the product does, such as whose session it completes and when it believes that something is gone.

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
| `POST /people/{person}/call` | calls `github.issue.update` on the person's connection, with a stored idempotency key | 2xx only when it ran |
| `POST /reconcile` | compares what it stored with kelso, as after a restored backup, and repeats its own deletions | 2xx |
| `GET /sign-in/{person}` | signs the browser in as this person, with its usual cookie | 2xx |
| `GET /connect` | starts connecting GitHub for who is signed in | a redirect to kelso's page |

The return address is the product's own, not a test route. The routes should call the code the product really runs: a
second implementation behind them tests nothing.
[product-server.test.ts](../../web/packages/sdk-ts/test/examples/product-server.test.ts) has them for the TypeScript
sample, and `make sdk-ts-dev` runs the suite against it.

## Orders

What an operator, a service or time would do is an order: JSON to the control address, one a request.
[order.go](order.go) lists them all.

```sh
order() { curl -H 'Content-Type: application/json' http://127.0.0.1:4931 -d "$1"; }
order '{"do": "suspend", "workspace": "wsp_…"}'
order '{"do": "advance", "seconds": 660}'
order '{"do": "answer", "answer": {"operation": "user_token", "code": "check_unavailable"}}'
order '{"do": "answer", "answer": {"operation": "callOp", "lost": true}}'
order '{"do": "backup"}'
order '{"do": "rollback"}'
order '{"do": "log"}'
```

- Every refusal of design 37 can be ordered, with the history of now, of before the restore, one never seen or none.
- `lost`: the request has its effect and the connection ends without an answer.
- `advance` moves deadlines, expiry and hourly limits. Signatures and proofs are still checked against the real time,
  so the product's own clock stays right.
- `log` says which operations came in, for whom and with which result; never a token or a code.
- Without `sign_in` the fake service shows a page with a button for each way a sign-in can end.

## Test a gateway

`managed.Gateway(ctx, managed.Target{…})` from a Go test. The target's `Operator` carries out the orders on the gateway
under test; it needs two registered apps and the gateway for itself.

## What the fake leaves out

It has four GitHub operations, one of each risk. It has no approvals API (order `approve` or `deny`), no server-sent
events and no derived tokens, and answers those with `501 not_implemented`. It keeps nothing after it ends, and checks no
rate except the two hourly limits. It says nothing about a gateway's own safety: it is a tool for tests and must not
hold a real credential.

## What the product suite can't see

The suite looks at one process from outside. That an access ends only in a conditional step of the product's store
([design 37](../../docs/design/37-managed-workspaces.md#when-the-history-changes)) needs the product's own tests: two
processes with a late answer, a change between the decision and the end, a write that fails, and a backup of the product's
own. The [sample's tests](../../web/packages/sdk-ts/test/examples/managed-product.test.ts) have all four.
