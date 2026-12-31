# Test vectors

Fixed vectors for every signed or hashed format, shared by the Go packages that produce them and by the TypeScript
tests (web admin, SDK). Binary values are lower-case hex. The Go tests in the owning package read these files on
every run and fail if the implementation no longer reproduces them; `go test ./<pkg> -update-vectors` rewrites them
after a deliberate format change (which is a protocol change: see docs/design/06-broker-protocol-and-grants.md).

| File | Owner | What |
|---|---|---|
| `grant.json` | `pkg/grant` | grants (COSE_Sign1, alg -19, one legacy -8 that must be accepted, one bad signature that must be refused), keyset, receipts, trust bundle and its hash, chain hash, the openings of the v4 receipts with the commitment each gives (`receipt_openings`), request hash (`rh`, with the normalised URL and refusals), descriptor hash (`dh`, with the JCS form and refusals) |
| `approval.json` | `pkg/evidence` | approval statement and batch (dCBOR), their challenges, a floor action's statement (`floor_statement`, with `floor: true`) and its challenge (`floor_challenge`), and WebAuthn evidence (Ed25519 and ES256 passkeys; `valid: false` items must be refused); `web/packages/sdk-ts` decodes the statements and recomputes the challenges |
| `connection.json` | `pkg/brokerlocal` | owner confirmation of a connection: the connection statement (dCBOR, with the exact connection record), its challenge, an approver set and an Ed25519 assertion the broker accepts; the web admin decodes the statement, shows its host and fence, and recomputes the challenge |
| `aead.json` | `pkg/aead` | AAD framing for gateway rows and broker credentials, and AES-256-GCM values that open under exactly that AAD |
| `hpke.json` | `pkg/hpke` | HPKE `info` bytes and sealed blobs (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM) that open only under their number, tenant, broker, connection, slot and destination |
| `pool.json` | `pkg/poolwire` | the message a broker pool's store signs its offer over, with the signature, and digests of the retirements a store catches up with |
| `sas.json` | `pkg/sas` | short authentication strings (v2: over the gateway identity hash the broker joined under, ADR-0025) and the identity key's signature over the sealing key |
| `gatewayid.json` | `pkg/gatewayid` | gateway identity fingerprints, TLS bindings with the client's check (valid and refused, including the clock edges: `iat` up to 300 s ahead of the client is accepted, `now == exp` is not), identity rotation statements and chains |
| `jointoken.json` | `broker/internal/tunnel` | join token form: the join token id (`join_` + `<id>`) a broker derives from `kelso_join_<id>_<secret>`, which the SAS covers; the gateway's join token issuance must produce tokens that map to its own id |
| `stepup.json` | `sdk/go` | step-up `request_hash` (JCS form and hash); the gateway's step-up check must reproduce it |
| `display.json` | `screen` | display escaping (`EscapeForDisplay` for preview bodies, `EscapeLine` for single-line fields) with the hidden and confusable counts, and the look-alike code points; the web admin escapes signed statement values with it |
| `tlog.json` | `cli/cmd/audit` | audit log checkpoints (C2SP signed notes) opened under pinned keys and their windows, RFC 6962 consistency proofs, merging discovery's `public_keys.audit_log` into the pins (rotation checkpoints), and advancing the stored checkpoint (first, same, proven, rollback, fork); the web admin checks the log as the CLI does |
| `entry-content.json` | `pkg/tlog` | audit entries of version 2: the first part with its commitment, the content with its JCS form and `content_commit` |
| `event-ids.json` | `pkg/eventref` | stable event ids (`evt_`, over connection, item type, item id and version, no source), with each preimage |
| `item-refs.json` | `pkg/eventref` | item references (`itm_`, without the version) that op results and events carry per item and `kelso_taint_from` names |
| `receipt-v2.json` | `broker/internal/receipts` | receipts v1 and v2 (call, raw call, credential action, poll) and v2 shapes a verifier must refuse; the op a v2 receipt names for each grant action; a receipt log export holding both versions, which must verify, and a copy with one byte of an op changed, which must not |
| `watch-hashes.json` | `pkg/watchwire` | `WatchBatch.batch_hash` and `PollSummary.receipts_hash`, with each preimage |
| `app-widening.json` | `gateway/internal/apps` | app changes and the reasons they widen the app (a step-up), or the refusal; the web admin's app form must produce the same patch from the same edit and list the same reasons |
| `upstream-evidence.json` | `pkg/evidence` | upstream evidence (ADR-0027): the derived nonce, provider keys (JWK) with their RFC 7638 thumbprints, and decision evidences checked at their decision time against a key, a link and the challenge's creation (a statement, a batch item, a year-old decision, a dual floor evidence, and refused variants with the reason a verifier names) |
| `kelso-view.json` | `sdk/go/view` | the `Kelso-View` header: views with their RFC 8785 form and header value, header values every decoder must refuse, and `Narrow` results; the gateway decodes with the same package |
| `cli-items.json` | `cli/internal/argv` | the item grammar of generated commands: argv after the verb, the input schema and the input sent or the error (`usage`, `file_refused`); `cli/internal/resolve` also checks the table itself |
| `user-assertion.json` | `api/schemas` until the gateway checks assertions | user assertions of a managing app (37 Acting for a user), as the three parts of the compact JWS, with both key sets, the issuer and the time to check them at: valid ones in both algorithms, refused ones with the `detail` of `assertion_invalid`, and a sequence in which a `jti` comes twice |
| `agent-catalog.json`, `agent-catalog.golden` | `cli` (`kelso catalog`) | a catalog with the profile's accounts and defaults, and the agent catalog `kelso catalog` must print from it byte for byte; `cli/internal/resolve` checks the golden against the line grammar |

Deterministic outputs (CBOR encodings, hashes, Ed25519 signatures, the SAS) must match byte for byte. Randomised
outputs (AES-GCM nonces, HPKE ephemeral keys, ECDSA signatures) are fixed once; a consumer checks that they open or
verify, and that they don't under any other binding.

## Hash input structures

Exact CBOR shapes, so other implementations don't have to guess (all deterministic CBOR, RFC 8949 §4.2.1):

- **rh** = SHA-256 of the array `["kelso-req-v1" (text), method (text), url (text), headers, body_sha256 (bstr, 32)]`.
  `headers` is an array of two-element text arrays `[name, value]`, names lower case, sorted by name then value.
  `url` is `grant.NormalizeURL` of the URL. The `normalized_url` field of each vector shows it.
- **dh** = SHA-256 of the array `["kelso-op-v1", tenant, connection, op@version, JCS(input)]`. The first four items
  are text. `JCS(input)` is a **byte string** holding the UTF-8 bytes of the RFC 8785 form, shown as `jcs`.
- **chain.h** = SHA-256 of the array of chain ids (text), root first.

## Error codes

An `error` field in a vector means a conforming implementation must refuse the input. The value is a stable code
from `grant.ErrorCode` (`forbidden_header`, `invalid_request`, `invalid_json`). A consumer may match it or accept any
error.
