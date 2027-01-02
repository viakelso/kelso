# 06. Broker protocol and grant format

The broker is the only component that holds plaintext service credentials. It makes outbound calls itself and
acts only on **grants**: short-lived, single-use statements the gateway signs for one action. This document
specifies the tunnel, registration and identity, the grant format, broker-local state, what the broker checks
and in which order, and how it fails ([ADR-0004](../adr/0004-separate-broker-and-gateway.md),
[ADR-0005](../adr/0005-broker-dials-out.md), [ADR-0006](../adr/0006-grant-format.md),
[ADR-0007](../adr/0007-broker-verified-approval-evidence.md),
[ADR-0022](../adr/0022-broker-verified-approvals-later.md)).

The field `ten` below names the workspace ([29](29-workspaces-and-teams.md)): the CBOR key kept its earlier name,
"tenant" ([29](29-workspaces-and-teams.md#the-name-workspace-everywhere)).

## Invariants

1. **No secret leaves the broker.** No protocol message carries a credential, a key or a store export to the
   gateway. Echoed secrets in responses are replaced before the response leaves the broker.
2. **No action without a valid grant.** That includes outbound requests, OAuth steps, credential changes and
   tier-2 tool calls. Creating and narrowing broker-local state needs no grant; the creation cap and the narrowing
   rules bound it. Every grant is verified, single-use and bound to the exact request.
3. **The ceiling wins.** Broker-local limits per connection bound every grant, whoever signed it.
4. **Approvals are the gateway's in v1.** The broker doesn't check human approval. The grant format and the
   verification order keep a reserved slot for approval evidence that the broker verifies itself, which comes later
   for the hybrid placement ([Later: broker-verified approvals](#later-broker-verified-approvals-hybrid-placement)).
5. **Broker-local trust.** Fences, connection config, the account pin, manifests and ceilings are broker-local
   state. The gateway can narrow them, but only the local operator can widen them
   ([Broker-local state](#broker-local-state-and-the-trust-boundary)).
6. **No inbound network ports.** The broker dials the gateway, and all tunnel traffic, both ways, flows over that
   connection.
7. **Every execution leaves two records**: a gateway audit entry and a broker-signed receipt in the broker's own
   log.

## Transport

- **Protocol:** Protocol Buffers over **ConnectRPC** bidirectional streaming (gRPC-compatible wire format) on
  HTTP/2. The broker is the HTTP client and calls `kelso.broker.v1.Tunnel/Connect`. The gateway sends requests down
  the response stream and the broker answers on the request stream, correlated by `exec_id`. ConnectRPC was chosen
  over grpc-go for a smaller dependency tree in the broker ([ADR-0005](../adr/0005-broker-dials-out.md)).
- **TLS 1.3 with mutual authentication.** The broker presents its short-lived certificate from the workspace's broker
  CA. It authenticates the gateway through the pinned **gateway identity key** (its hash is in the join token): the
  TLS key the gateway presents must be listed in a TLS binding that key signed, in addition to normal certificate
  validation ([Gateway identity and TLS](#gateway-identity-and-tls)).
- **Through proxies:** `HTTPS_PROXY` (HTTP CONNECT) is supported. **TLS-inspecting proxies can't carry the tunnel.**
  They terminate TLS, so the broker's client certificate never reaches the gateway and the TLS binding check fails.
  The tunnel endpoint must be on the proxy's bypass list. The tunnel also needs end-to-end HTTP/2, because a proxy
  that downgrades to HTTP/1.1 breaks bidirectional streaming. Moving broker authentication to the application layer
  (a signed `Hello` bound to a TLS exporter) would let a trusted interception proxy sit in between. It is not
  planned unless users need it.
- **Multiplexing and flow control:** HTTP/2 stream windows plus application credit: the broker advertises
  `max_inflight` (default 32) and the gateway never exceeds it, nor its own limit
  of 1024, which also holds for a broker that announces none. Bodies stream in `ExecBody` chunks of ≤ 64 KiB.
  No message from a broker exceeds 128 KiB, the size the gateway reads: an MCP answer larger than a chunk (a vendor's tool
  listing) follows its result in `ExecBody` chunks too (`McpResult.result_size`, to a gateway whose `Welcome` says
  `mcp_result_body`), and an answer over a cap fails that execution alone (`response_too_large`), never the tunnel
  and the other executions on it. The call ran, so such an answer is `UNKNOWN_OUTCOME`, as for any answer lost
  after the request was sent: the broker's receipt says the call ran, and reconciliation settles it.
  Default caps: 10 MiB request body, 64 KiB request headers, 20 MiB response body. The request sizes are gateway
  settings (`KELSO_MAX_BROKER_REQUEST_MIB`, 1 to 64, and `KELSO_MAX_HEADER_KIB`, 4 to 1024): the gateway sends no
  larger request, `Welcome.max_request_body` and `max_request_headers` tell
  them to the broker, and the broker refuses more (`request_mismatch`). A broker's operator may set a lower ceiling on
  the body (`kelso-broker run --max-request-mib`, `KELSO_BROKER_MAX_REQUEST_MIB`, 1 to 64; default none).
  The response size is one gateway setting
  (`kelso-gateway serve --max-response-mib`, `KELSO_MAX_RESPONSE_MIB`, 1 to 1024, default 20) that covers HTTP
  bodies and MCP answers alike; `Welcome.max_response_body` tells it to the broker, which reads no more than it from
  a service (connectors and grants can only lower it), so the two can't disagree. A gateway that announces none
  assembles at most 16 MiB, and the broker keeps to that. The gateway's MCP endpoint names it on every response
  (`Kelso-Max-Response`), and `kelso mcp` reads no more than an answer of that size can encode to; the withheld
  store's largest kept value derives from it too. A broker's operator may set a ceiling of its own
  (`kelso-broker run --max-response-mib`, `KELSO_BROKER_MAX_RESPONSE_MIB`, 1 to 1024; default none): the broker
  then uses the smaller of it and the gateway's, and logs that at each `Welcome`, so a gateway can't make it hold
  answers larger than its operator allows (each execution in flight may hold one while it waits to be sent).
- **Results in turn, within a window:** the broker sends execution results a frame at a time, in turn with each
  other, so the chunks of a large answer don't hold back a small answer that finished after it. The gateway
  assembles each body as it arrives, so the broker keeps the bodies larger than one chunk that it has begun sending
  and not finished within twice the response size; a result past that waits (with its execution's in-flight slot)
  until enough of the others finished, and waiting results start in queue order, so a stream of smaller answers
  can't keep a large one waiting. A gateway's memory for bodies being assembled stays within that window per
  session: it fails alone, with `response_too_large`, a result that would exceed it. All sessions together have a
  limit too ([16](16-operations.md#fair-parts-of-several-workspaces)). A `Cancel` of a dispatched
  execution drops its result, waiting or part sent, so it frees its room in the window and its in-flight slot at
  once (the call itself runs to its end).
- **Liveness:** HTTP/2 PING every 15 s. A `Health` frame every 30 s. Reconnect with exponential backoff
  (1 s → 60 s, full jitter). A broker that takes no message for `kelso-gateway serve --tunnel-send-timeout`
  (`KELSO_TUNNEL_SEND_TIMEOUT`, default 30 s) loses its session. With several gateway instances the broker keeps two
  tunnels to different instances ([03](03-deployment-and-topology.md#routing)).
- **A session ends with its admission.** The gateway checks that the broker is active, and in which group, at `Hello`
  and again once the session is registered, so a revocation or a move during the handshake ends it as one during the
  session does. It reads both again a minute after the last check ended, with whether the broker CA that verified the
  session is still the workspace's. A check has 5 seconds and doesn't hold up the session's frames, nor they the check.
  So a session can outlive a change that didn't disconnect it by a little over a minute. A store that can't be read says
  nothing about the broker, so the session goes on and the next check decides, but not for longer than 5 minutes after
  the last check that succeeded: an outage of up to 3 minutes ends no session, and a long one doesn't keep a removed
  broker connected. A session also ends when the broker's certificate expires: a broker that renewed it meanwhile (only
  an active one can) goes on until the renewed one expires. The store must confirm that renewal at that moment, or the
  session ends also in a short outage, and the broker connects again.

### Gateway identity and TLS

Brokers and the CLI pin the gateway. They don't pin its **TLS key**: automated CAs (ACME clients rotate keys by
default) and tailnet certificates replace it on every renewal, and a pin on it would break every broker tunnel and
every short authentication string at the next renewal ([ADR-0025](../adr/0025-gateway-identity-key.md)). They pin
a long-lived **gateway identity key** instead, which vouches for whatever TLS keys the gateway currently uses.

- **The key.** Ed25519, one per gateway deployment (all instances behind one origin share it), held through
  `KeyWrapper` with purpose `gateway-identity`, created by `kelso-gateway init`. It is not workspace-scoped. Its
  fingerprint is `gid = SHA-256(identity_pub)`, shown as `kelso-gw:` plus base32.
- **TLS binding.** The identity key signs the TLS keys in use:

  ```cddl
  tls-binding = {                 ; COSE_Sign1 payload (dCBOR), signed by the gateway identity key
    v: 1,
    origin: tstr,                 ; "https://kelso.example.org"
    spki: [+ bstr .size 32],      ; SHA-256 of each SubjectPublicKeyInfo the gateway's TLS may present (current, next)
    iat: uint, exp: uint,         ; exp - iat <= 30 days
  }
  ```

  A verifier accepts a binding when `iat ≤ now + 5 min` and `now < exp` (`pkg/gatewayid.ClockSkew`). The gateway serves
  a binding as soon as it signs it, so a client whose clock is slightly behind would otherwise refuse a fresh one.
  `exp` has no tolerance.

  The gateway re-signs it daily and whenever its TLS key set changes. Listing a **next** key lets an operator bind a
  key before the renewal that starts using it.
- **Where the gateway learns its TLS keys.** If it terminates TLS itself, from the certificates it loads; it signs the
  new binding before serving a new key. Behind a TLS-terminating proxy, from certificate files it watches
  (`tls.binding_cert_files`) or from `kelso-gateway tls bind --cert <file>`, which an ACME deploy hook runs. A
  binding that is missing or doesn't cover the presented key fails closed with `tls_binding_missing`, and the error
  names that command.
- **Discovery.** `GET /.well-known/kelso` returns `gateway_identity_pub`, the current `tls_binding`, and the
  `identity_chain` (below). Clients fetch it over the **same TLS connection** they will use, without following
  redirects, and check that the SPKI the connection presented is listed in a binding that the pinned identity key
  signed and that hasn't expired. Only then do they send anything else.
- **Who checks it.** The broker, before `Register` and on every tunnel connection (the join token carries `gid`
  instead of an SPKI hash). The CLI, on every connection. Normal certificate validation still applies as well. An
  install with a self-signed or private-CA certificate turns it off explicitly at join and login, and then the
  binding alone authenticates the gateway.
- **TLS key rotation** needs nothing from brokers or users. A new TLS key signed into the binding is accepted
  silently. The CLI never wipes its broker pins because of a TLS change.
- **Identity key rotation** (rare: by choice or on suspected exposure). The old key signs the new one:
  `identity-rotation = { v: 1, prev: gid_old, next: identity_pub_new, iat }`. `identity_chain` lists these statements
  from the first key. A client or broker that pins key *k* accepts a newer key only through an unbroken chain from
  *k*, then re-pins. If the old key may be compromised, the chain is not trusted, and every broker and CLI re-pins
  locally (`kelso-broker trust repin --gateway-identity …`, `kelso login --gateway-identity …`), as for a stolen grant
  key.
- **Audit log keys.** The identity key also signs the workspace's audit log keys:
  `audit-keys = { v: 1, origin, log, keys: [{ vkey, from, until }], iat }` (`api/cddl/gatewayid.cddl`), served as
  `audit_keys_statement` beside `public_keys.audit_log` and signed again only when the keys change. The CLI pins the
  first log keys through it: the statement must verify under the identity it pinned and list exactly the served log
  origin and keys, or nothing is pinned (`audit_keys_mismatch`). So the identity fingerprint a person checks once at
  `kelso login --gateway-identity` also covers the audit log, and there is no second fingerprint to compare. It
  doesn't make the keys more trustworthy than the identity: a gateway compromised before the first login could
  announce its own log keys, as it could serve its own identity. Only where there is no statement (an older gateway)
  or no identity (a loopback http gateway) does the CLI still ask, and then it names where to compare: the key id
  on the web admin's Audit page, or the operator ([12](12-audit-log.md#verification)).

## Registration

```mermaid
sequenceDiagram
  autonumber
  participant Admin as Admin (web UI / CLI)
  participant G as Gateway
  participant B as Broker (new host)
  participant Op as Local operator of the broker host
  Admin->>G: POST /v1/admin/broker-groups/{g}/join-tokens (step-up)
  G-->>Admin: kelso_join_<id>_<secret> + gateway URL + gateway identity hash (gid) + trust-bundle hash
  Admin->>Op: hand over the join token (out of band)
  Op->>B: KELSO_JOIN_TOKEN_FILE=… kelso-broker join --gateway https://…
  B->>B: generate Ed25519 identity key + X25519 sealing key (keychain/TPM/file)
  B->>G: TLS (binding checked against gid) Register{join token, identity pub, sealing pub, CSR, version, attestation?, sealing_pub_sig}
  G->>G: verify token (single-use, unexpired, group) and sealing_pub_sig, record broker as pending
  G-->>Admin: approve new broker? (shows host claims, the address it registered from, since when, group, attestation)
  Op-->>Admin: the SAS kelso-broker join printed (read on the host, out of band)
  Admin->>G: approve {typed SAS} (step-up naming the broker); G checks the SAS against this broker
  G-->>B: RegisterResult{broker id, certificate (24 h), trust bundle (gateway grant keyset, broker CA, gateway identity), group config}
  B->>B: pin trust bundle (hash must match the join token)
  B->>G: Tunnel/Connect (mTLS)
```

- **Approval is a pairing.** The admin page never shows the SAS: the admin reads it on the broker host
  (`kelso-broker join`, the installer, or `kelso-broker status` while the join is pending) and types it into the
  waiting broker's card; the gateway approves only when it matches that broker. The card and the passkey step-up
  show what is approved (broker id, the host's claimed name and OS, the address it registered from as the gateway
  saw it, when it started waiting, its group), never the typed code back. The address is the TCP peer of the first
  registration: behind a NAT, a load balancer or Docker's proxy it is that hop's, so it is a hint, and the code
  decides.
- **The broker the installer starts** is approved on the gateway's host, by `kelso-gateway admin approve-broker
  --broker … --sas …`, with the id and SAS that this broker itself printed there ([16](16-operations.md#install)). It is
  the same check: the named broker, still waiting, its SAS, its group's assurance, an audit entry (`via: host`), and
  only the `default` group. The command never lists or picks a waiting broker, so one that joined with a stolen token
  still waits for an admin.
- **Join tokens** are single-use, valid ≤ 1 h, scoped to one workspace and one broker group, and carry the expected
  trust-bundle hash. The broker therefore does not trust on first use: it knows which gateway keys to expect before
  it connects. `--token` puts the token in the process list and the shell history; prefer a file only the joining user
  can read, named in `KELSO_JOIN_TOKEN_FILE`.
- **Join token form.** The token is `kelso_join_<id>_<secret>`, where `<id>` is the join token's id without its
  `join_` prefix (`[A-Za-z0-9]+`, no `_`). The broker derives the join token id the SAS covers as `join_<id>` from
  the token alone, so the gateway's `join_token_id` must be exactly that id (shared vectors:
  `api/testvectors/jointoken.json`). The token carries neither the gateway identity nor the trust-bundle hash, so
  the join command the admin copies names both: `kelso-broker join --gateway … --gateway-identity kelso-gw:… --trust-bundle-hash
  … --token …`. `RegisterResult.group_config` is the dCBOR `group-config` of `api/cddl/broker-local.cddl`:
  `{v: 1, group: "bgr_…"}`.
- **Who lets a broker in is read when it counts.** When a join token is made through the API and when a broker is
  approved, the gateway reads in that same transaction whether the person behind the request is still an active member
  with the right to manage brokers. What their session or token was given when the request arrived doesn't count. The
  host's own commands (`kelso-gateway admin join-token`, `approve-broker`) act for the gateway's operator and are not
  read this way. A group that lets brokers in by themselves does so only while whoever made the token may still manage
  brokers when the broker registers; otherwise the broker waits for an approval, as in any other group. That holds for a token from the host's command too,
  whose maker is the configured owner.
- **A broker pool's token is of its own kind** ([37](37-managed-workspaces.md#pool-and-gateway)). A pool says in `Register`
  that it is one (`pool`). It will hold the accounts of many workspaces, so only the gateway's operator makes such a token and
  approves the pool, both on the gateway's host (`kelso-gateway admin broker-pools`). A token for a broker never lets a pool in, nor the other way round, and the refusal doesn't use it up. A pool
  that was off comes back as a broker does.
- **An interrupted join resumes.** The first `Register` binds the token to the identity key, and the gateway
  refuses that identity with any other token while it is pending. So `kelso-broker join` saves the token it is
  joining with (`join-pending.json`, 0600, next to the identity) before it registers, and a later run on the same
  host, given a new token (an installer re-run mints one), first resumes with the saved token: the broker id and
  the SAS stay the ones the admin approves with, and approval still checks that SAS. The saved token is removed once
  the broker joined. If an admin revoked the identity before it ever joined, the gateway answers `Register` with
  "broker revoked" (only to a caller holding a valid join token and, by the CSR, the identity key), and the broker
  discards that identity and joins with a new one (a new broker id and SAS to approve). A broker that has joined
  keeps its identity: once revoked, it stays revoked.
- **Admin approval of new brokers** is on by default. Auto-approve can be set per group, e.g. for autoscaled
  broker pools whose platform attestation satisfies a policy. This approval is gateway state, so it doesn't protect
  against a compromised gateway. What does is in [Broker enrolment](#broker-enrolment).
- **Sealing key bound to the identity key.** The broker signs `pkg/sas.SealingKeyMessage(sealing_pub)` =
  `"kelso-sealing-key-v1" ‖ uint32_be(len) ‖ sealing_pub` with its Ed25519 identity key and sends the signature in
  `RegisterRequest.sealing_pub_sig` (field 8). The gateway refuses a registration whose signature doesn't verify, and
  every client checks it again before it seals anything, so a sealing key is only accepted together with the identity
  key that vouches for it.
- **Short authentication string.** `kelso-broker join` prints the broker id and a short string derived
  (`pkg/sas.Derive`) from the broker **identity key and sealing key**, the gateway identity hash `gid` and the join
  token id. It doesn't depend on the gateway's TLS key, so certificate renewals don't change it. The admin page
  shows a string for the pending broker. Comparing the two catches a swapped broker in an honest gateway's queue.
  The string the gateway computes (`RegisterResult.sas`, `Broker.sas`) is for display only.
- **Sealing from the CLI.** `GET /v1/admin/connections/{c}/seal-target` returns raw values only: `identity_pub`,
  `sealing_pub`, `sealing_pub_sig`, `join_token_id` and `join_gid` (the gateway identity hash the broker joined
  under), and the connection's [destination](#a-credential-is-for-one-destination), with no string computed by the
  gateway. The `kelso` CLI verifies the signature, checks that `join_gid` is its pinned identity or an ancestor of it
  in the verified `identity_chain`, recomputes the short authentication string itself from those values and
  `join_gid`, compares it with the string `kelso-broker join` printed (or its earlier pin), and only then seals. The
  response also has the broker's [number](#a-sealed-entry-is-for-one-change) for one credential, so the CLI fetches it
  again once the credential is typed, and goes on only if everything else is as it showed it. Because the string
  covers the sealing key, a gateway can't substitute a sealing key of its own.
- **Identity:** `brk_<base32(SHA-256(identity pub))[:26]>`, derived from the key, so it can't be reassigned.
- **Certificates:** X.509, Ed25519, 24 h, renewed over the tunnel from 12 h before expiry. The private key never
  leaves the broker. If renewal fails, the broker keeps trying, also after expiry.
- **An expired certificate renews itself and does nothing else.** A broker may be off for a weekend or for half a year. When
  it starts or reconnects, it asks `RenewCertificate` for a new certificate with the old one, and nobody has to do
  anything. The gateway takes the old one there however long ago it expired, if the workspace's present broker CA signed
  it, the broker proves that it has the key, and its record is active. The TLS handshake lets such a certificate through,
  because the procedure isn't known yet; every other procedure refuses it. The audit log has each such return as
  `broker.renewed_after_expiry`, with when the certificate had expired; a broker that can't store the answer and asks again
  within the hour adds none. The certificate that was shown decides, not the broker's record: a copy of the broker's folder
  that comes back beside the broker has an entry of its own. So the end of a certificate doesn't end a broker:
  [revoking it](04-threat-model.md#tb2--tb3-gateway-to-broker) does. A revoked broker is told so, at its next renewal or
  session, and what to do.
- **A certificate that begins later renews itself as well.** The host was started with a clock that was ahead, and the clock
  is right now. The gateway takes the certificate for the renewal alone, as an expired one, and the broker takes the new one
  although it ends earlier.
- **A certificate begins 5 minutes before it is issued,** the difference of clocks that the gateway's identity binding
  allows. So a broker whose clock is behind by less than that can connect. Grants allow 30 seconds only, so its calls are refused
  until its clock is right.
- **An active broker joins again with a new token** if it has the same identity key and sealing key, in the same workspace.
  That covers a join whose last answer was lost, and `kelso-broker join --rejoin`, which pins the gateway's identity
  and keys anew. The broker keeps its id, its approval, its group, whatever group the token is for, and everything it
  stores. Its short authentication string changes with the token, so a CLI that pinned the broker asks for the new one, or
  takes it from `--sas`, and replaces its pin. The keys must be the pinned ones all the same. The broker must be stopped
  for it: `join --rejoin` refuses beside a running one, before it uses the token. The audit log has it as `broker.rejoined`.

### Attestation

Optional evidence in `Register` and in each `Hello`. The result is the broker's **assurance level**:

| Level | Evidence | Typical use |
|---|---|---|
| `none` | nothing beyond the identity key | personal laptop broker |
| `self-reported` | binary digest and Sigstore bundle of the running release, host OS facts; the gateway checks that the digest is a published kelso release | default for all brokers |
| `platform-attested` | a TPM 2.0 quote over a gateway nonce (PCRs + AK certificate), a cloud instance identity document, or a confidential-VM attestation report binding the image digest | cloud broker pools, company brokers whose policy requires it |

Policy can require a minimum assurance for a connection (`connection.broker.assurance >= "platform-attested"`).
Attestation says which code runs. It does not make an operator honest. Its limits are in
[04](04-threat-model.md#hosting-operator).

### Gateway keys

- The gateway signs grants with a per-workspace **grant key** (Ed25519, held through `KeyWrapper.Sign`, so it can
  stay in a KMS). Keys rotate every 30 days with a 7-day overlap.
- The **keyset** sent to brokers is a COSE_Sign1 document signed by the *previous* grant key. A broker accepts a new
  keyset only if a key it already pins signed it, or if the local operator re-pins it
  (`kelso-broker trust repin --bundle FILE --bundle-hash …`; the protocol has no fetch by hash, so the operator
  supplies the bundle file and the broker checks it against the hash). A repin ends the live tunnel at once, so a
  distrusted gateway keeps no session. A gateway compromise followed by key theft is handled by local
  re-pinning, not over the tunnel.
- Unknown `kid` in a grant → the broker requests the keyset once, then refuses with `unknown_kid`.
- **A broker that was away while the key changed follows it.** The request says which keyset the broker has (`pinned_seq`),
  and the gateway answers with every later one, oldest first. The broker checks each by the rule above, so each step is
  signed by a key it pinned at the step before, and the first by one it got when it joined, under the trust-bundle hash in
  its join command. That is the only basis: a key that merely comes from the gateway's address changes nothing. The gateway
  keeps every one. It stores the keyset of a change in the same transaction as the change, because the key before can sign
  only while it overlaps, and a second change before that would leave out the key between. `kelso-gateway keys rotate-signing`
  does the same, so the gateway may be stopped meanwhile. Changes of a workspace's grant key and new keysets wait for each other.
- That way ends where a key was taken back (`rotate-signing --revoke-previous`, or `trust revoke-key` on the broker's host),
  which is its purpose, and at a change whose keyset was never stored: one before this rule, while no broker was
  connected. The broker then refuses every call with `unknown_kid`, and a person on its host gives it a new basis: a new
  join command with `--rejoin` added, or `trust repin` with a bundle and its hash.
- A grant key that a gateway made while its clock was ahead begins at that date. Until then the gateway signs with the key
  before, which the brokers still have.
- `rotate-signing` refuses to change a grant key that begins after the machine's present time. That key would end before it
  begins, and a broker that has its keyset takes none with an earlier date. Either it was made while the clock was ahead, or the
  clock is behind now, so check the clock first, and then wait. `--revoke-previous` still works; every broker joins again
  after it.
- A gateway that can call `Sign` can roll the keyset to a key only it controls. So a rotation off the schedule
  (earlier than 25 days after the previous one) is accepted but raises an alert in broker health and its local log.
  Locally, the broker logs it at warn level, keeps it in the running broker's `kelso-broker status` (`keyset_alerts`), and writes a
  change log entry (kind `settings`, id `keyset`, the previous and new keyset hashes, code `keyset_rotation_early`).
  Every accepted keyset gets such an entry, and a rejected one gets a refusal entry (`keyset_rejected`), so the
  change log shows every rotation without trusting the gateway's report of it. `kelso-broker trust revoke-key <kid>`
  removes a key locally, and a revoked key can't return through a later keyset. Recovery from a stolen grant key is
  a local re-pin on every broker ([03](03-deployment-and-topology.md#failure-modes)).

## Messages

Abbreviated `.proto`. The canonical file will live in `api/proto/kelso/broker/v1/tunnel.proto`.

```proto
syntax = "proto3";
package kelso.broker.v1;

service Tunnel {
  rpc Register(RegisterRequest) returns (RegisterResult);          // unary, join-token auth
  rpc Connect(stream BrokerFrame) returns (stream GatewayFrame);   // mTLS
}

message BrokerFrame {
  oneof frame {
    Hello hello = 1;           // first frame
    ExecResult result = 2;
    ExecBody body = 3;         // response body chunks
    BrokerEvent event = 4;     // superseded by WatchBatch (R2): stream messages are batches of a source
    Health health = 5;
    KeysetRequest keyset_request = 6;
    StateReport state = 7;     // digests of broker-local state, change results, local-operator changes
    StoreGet store_get = 8;    // gateway-sealed mode: fetch ciphertext by credential id
    // 9 reserved: EvidenceReport (broker-verified approvals, later)
    WatchBatch watch_batch = 10; // R2: a source's poll or stream result, with cursor_after, epoch, hash, receipt (23)
    PollSummary poll_summary = 11; // R2: receipt range of polls that produced no batch (23)
    RecordAnswer record_answer = 19; // the answer to a RecordRequest: the stored record
    EntryNumber entry_number = 20;   // the answer to an EntryNumberRequest
  }
}

message ChangeProposal {
  string change_id = 1;
  bytes object = 2;            // dCBOR(connection-record | broker-settings); empty for kind CREDENTIAL
  reserved 3, 4;               // change statement and evidence (broker-verified approvals, later)
  bytes sealed = 5;            // HPKE blob for credential.put/rotate (kind CREDENTIAL)
  enum Kind { KIND_UNSPECIFIED = 0; CREATE = 1; NARROW = 2; SETTINGS = 3; CREDENTIAL = 4; SOURCE = 5; REFRESH = 6; }  // SOURCE: R2; REFRESH: 09 Connector updates
  Kind kind = 6;
  string connection_id = 7;    // target; empty only for SETTINGS
  string slot = 8;             // CREDENTIAL: "default", "app", …
  bytes number = 9;            // CREDENTIAL: the broker's number that sealed is bound to; empty: none
}

message ChangeOutcome {
  string change_id = 1;        // empty for applied_locally
  string status = 2;           // "applied" | "clipped" | "refused" | "applied_locally"
  string code = 3;             // refusal code when refused
  ChangeProposal.Kind kind = 4;
  string id = 5;               // connection id, or "settings"
  bytes object = 6;            // clipped / applied_locally, or a credential change that pinned the account:
                               // the stored dCBOR record; never secrets
  string label = 7;            // applied_locally: the operator's --label
  string preset = 8;           // applied_locally: the operator's --preset hint
  string app_client_id = 9;    // the OAuth app's client id, for display (not secret)
  // 10 is the account label; 11 and 12 as account_kind and account_context of CredentialResult
  int64 record_revision = 14;  // the write that made the change, counted as in StateReport; 0 = none, or not told
}

message StateReport {
  bytes state_digest = 1;               // over all broker-local state
  repeated ObjectDigest objects = 2;    // per connection record, and the broker settings
  repeated ChangeOutcome changes = 3;
  int64 record_revision = 8;            // writes to connection records so far; orders the reports (below), 0 = no order
  string install_mode = 9;              // "hosted" or "standalone", set on the broker host (40); empty = before the field
  ConsentReport consents = 10;          // for whom people agreed to each slot, and who withdrew (40); absent = nothing new
}

message GatewayFrame {
  oneof frame {
    Welcome welcome = 1;       // protocol version, server time, keyset hash, config epoch
    ExecRequest exec = 2;
    ExecBody body = 3;         // request body chunks
    Cancel cancel = 4;
    Keyset keyset = 5;         // COSE_Sign1, signed by a pinned key
    ChangeProposal change = 6; // broker-local state: creation and narrowing (see Who can change it)
    Drain drain = 7;           // finish in-flight work, then reconnect elsewhere
    StoreBlob store = 8;       // gateway-sealed mode: ciphertext and signed credential head for a StoreGet
    // 9 reserved: ApprovalOffer (broker-verified approvals, later)
    WatchAck watch_ack = 10;   // R2: the batch is queued; the broker commits the cursor (23)
    SourceRenew source_renew = 11; // R2: extends a source's exp
    // 12, 13 reserved: PollNow, WebhookVerify (webhook ingress, later; WebhookVerify carries the raw body, capped)
    RecordRequest record_request = 16; // the record behind a digest the gateway doesn't know
    EntryNumberRequest entry_number_request = 17; // before a person's client seals a credential
    ServiceQuestionDrop service_question_drop = 18; // a live question nobody will answer
  }
}

message Hello {
  string broker_id = 1;
  string version = 2;                       // semver of kelso-broker
  repeated uint32 protocol_versions = 3;    // majors supported, e.g. [1]
  bytes attestation = 4;                    // optional evidence
  bytes state_digest = 5;                   // see Change proposals: records, settings, manifests, trust bundle
  repeated ManifestRef manifests = 6;       // connector manifests the broker enforces (id, version, digest)
  string store_mode = 7;                    // "local" | "gateway-sealed"
  uint32 max_inflight = 8;
  int64 boot_time_unix = 9;
  // 10, 11: watch_protocol, file_protocol
  uint32 destroy_protocol = 12;             // 1: a pool's store, which takes "destroy"; 0: every other broker
  string run = 13;                          // random, new at every start of the broker, the same in all its tunnels
  bytes pool_permit = 14;                   // only from a broker pool's store: lets this tunnel in (37 Pool and gateway)
  uint32 consumer_protocol = 15;            // 2: takes the consumer in every grant; 3: the use too; 4: a source's too; below: would refuse it
  uint32 receipt_version = 16;              // the newest receipt it can write (Receipts)
}

message ExecRequest {
  string exec_id = 1;
  bytes grant = 2;                          // COSE_Sign1(grant), see below
  oneof action {
    HttpRequest http = 10;                  // op, raw http, graphql
    McpCall mcp = 11;                       // tier-2 tool call
    CredentialAction credential = 12;       // put/rotate/delete/disable/check, oauth begin/complete
    StreamControl stream = 13;              // start/stop push streams
  }
  int64 deadline_unix_ms = 3;
  uint32 hold_ms = 4;                       // how long the broker may hold it for its rate tokens (Held requests)
}

message HttpRequest {
  string method = 1;
  string url = 2;                            // absolute; the broker parses and checks it
  repeated Header headers = 3;               // never Authorization/Cookie/Proxy-*: refused if present
  uint64 body_size = 4;                      // body follows in ExecBody frames
  string credential_slot = 5;                // which secret to inject ("default", "app", …)
}

message CredentialAction {
  string op = 1;               // "put" | "rotate" | "delete" | "disable" | "check" | "oauth.begin" | "oauth.complete"
  string slot = 2;             // equals the grant's credential-action slot
  string change_id = 3;        // put/rotate: the ChangeProposal carrying the sealed blob
  string oauth_state = 4;      // oauth.complete; SHA-256 of it equals the grant's sh
  string oauth_code = 5;       // oauth.complete
  repeated string scopes = 6;  // oauth.begin: requested scopes, within the manifest's list
  uint64 generation = 9;       // destroy: equals the grant's gen
}

message CredentialResult {     // metadata only; the canary test covers it
  string account_id = 1;
  string account_label = 2;
  repeated string scopes = 3;
  int64 expires_at_unix = 4;
  string authorize_url = 5;    // oauth.begin
  string state = 6;            // oauth.begin
  string client_id = 7;
  string account_kind = 8;     // "person", "bot", or empty when the manifest doesn't say
  string account_context = 9;  // where the account is, display only (Slack: the workspace name)
  uint64 generation = 11;      // only from a pool's store: the sign-in's number
}

message ExecResult {
  string exec_id = 1;
  enum Status { OK = 0; REFUSED = 1; FAILED = 2; UNKNOWN_OUTCOME = 3; }
  Status status = 2;
  string refusal = 3;                        // refusal code, see table
  HttpResponse http = 4;                     // status, filtered headers, body_size
  CredentialResult credential = 5;           // metadata only: account id, scopes granted, expiry; never secrets
  bytes receipt = 6;                         // COSE_Sign1(receipt)
}
```

`CredentialResult` deliberately has no field that could hold a secret. A test generates every message type with
canary secrets in the store and asserts that no serialised frame contains them in any encoding (raw, base64,
base64url, hex, URL-encoded).

## Grant format

A grant is a **COSE_Sign1** structure (RFC 9052) signed with **Ed25519**. Gateways emit the fully specified `alg`
`Ed25519` (`-19`, RFC 9864). Brokers also accept the deprecated polymorphic `EdDSA` (`-8`) for library
compatibility. The payload is **deterministically encoded CBOR** (RFC 8949 §4.2.1). Content type:
`application/kelso-grant+cbor`. CDDL (RFC 8610):

```cddl
grant = {
  v: 1,
  kid: tstr,                     ; grant-key id (also in the protected header)
  iss: tstr,                     ; gateway origin, e.g. "https://kelso.example.org"
  aud: tstr,                     ; broker id "brk_…"
  ten: tstr,                     ; workspace id
  gid: bstr .size 16,            ; grant id, random; single use
  iat: uint, exp: uint,          ; seconds; exp - iat <= 60
  call: tstr,                    ; gateway call id (audit correlation)
  con: tstr,                     ; connection id
  act: action,                   ; what the broker may do
  cls: class,                    ; classification the gateway decided
  chain: chain,                  ; delegation chain
  dec: decision,                 ; which policy decided
  ? appr: [+ evidence],          ; reserved: approval evidence the broker verifies (later); v1 brokers refuse it
  ? lim: limits
}

action = http-action / mcp-action / credential-action / stream-action
                                 ; each may also have ? csm: "kelso" / "programs" / an app's id: for whom it is
                                 ; (40 The consumer); only to a broker that announces consumer_protocol 2 or more;
                                 ; and ? use: "agent" / "without_agent" (05 The use of a caller); only from 3 on

http-action = {
  k: "http",
  op: tstr,                      ; "github.issue.comment.create@1", or "http.raw", or "graphql.raw"
  slot: tstr,                    ; credential slot
  rh: bstr .size 32,             ; request hash, see below
  ? dh: bstr .size 32            ; descriptor hash (op call); set on every op call. Whether the call was
                                 ; approved is in the gateway's audit entry (approval), not here; the broker
                                 ; ignores dh in v1
}

mcp-action = {
  k: "mcp",
  srv: tstr, tool: tstr,
  ( tdh: bstr .size 32 //        ; tool definition hash (pinned), or
    op: tstr, ? dh: bstr .size 32 ), ; the op the tool carries out, with its descriptor hash
  ah: bstr .size 32,             ; SHA-256 of the canonical (JCS) arguments
  egress: "read" / "write",      ; what the sandbox's outbound requests may do for this call
  ? reply: bstr .size 32         ; JCS hash of an exact mcpwire.Reply, only after service_questions protocol 1
}

credential-action = {
  k: "credential",
  op: "put" / "rotate" / "delete" / "disable" / "check" / "oauth.begin" / "oauth.complete" / "destroy",
  ? slot: tstr,                  ; credential slot ("default", "app"); default "default"; required for destroy
  ? change: tstr,                ; change id of the ChangeProposal that carries the sealed blob (put/rotate)
  ? sh: bstr .size 32,           ; oauth.complete: SHA-256 of the state the code belongs to
  ? gen: uint .gt 0              ; destroy: every sign-in of the slot up to this number (only a pool's store)
}

stream-action = { k: "stream", op: "start" / "stop", kind: tstr }

class = {
  kind: "read" / "write",
  eff: [* effect],               ; "outward" / "money" / "destructive" / "security" / "irreversible" / "cost"
  crit: bool                     ; floor applies
}

chain = {
  root: tstr,                    ; principal on whose authority it acts ("usr_…", "agt_…" or "app_…")
  leaf: tstr,                    ; immediate caller ("agt_…")
  h: bstr .size 32               ; SHA-256 over the canonical list of all chain ids
}

decision = {
  out: "allow" / "ask" / "ask_judge",
  pv: bstr .size 32,             ; policy version hash
  rules: [* tstr]                ; ids of the deciding rules
}

limits = { ? tmo: uint, ? maxb: uint, ? redir: uint }   ; timeout ms, max response bytes, redirects (default 0)
```

A service-question response or retained-result lookup carries `McpCall.reply`, whose exact JCS hash is `act.reply`.
The ordinary arguments and their hash stay unchanged. `Hello.service_questions = 1` and
`Welcome.service_questions = 1` negotiate the complete person-answering path; absent or unknown values
leave it disabled. Welcome also carries the bounded post-termination retention in seconds. No opaque server state
is carried to the gateway. The broker binds its local continuation to this requester, consumer, endpoint, definition
and actual sign-in, and commits dispatch before sending one response. A lookup can retrieve a retained known result
or an unknown outcome, never cause another tool dispatch. See [08](08-approvals.md#the-services-own-question).

`McpCall.can_ask` says that the gateway can hold this call for a person; without it the broker advertises no elicitation
on a live session. It isn't in the grant: it lets the service ask, and only a signed `act.reply` answers. When a live
question ends, `Health.service_question_end` names its continuation and a fixed reason, once and best effort. The gateway
takes broker and run from the tunnel. In the other direction `ServiceQuestionDrop` names a continuation that the gateway
gave up, live or stateless. It goes only to the session of the broker run that asked ([08](08-approvals.md#a-question-on-a-live-session)).


### Request hash

The broker recomputes `rh` over what it is asked to send and compares it with the grant. The gateway cannot get
one request authorised and another sent:

```
rh = SHA-256( dCBOR([ "kelso-req-v1",
                      method,                        ; upper case
                      url,                           ; scheme://host[:port]/path?query exactly as sent;
                                                     ; host lower-cased, default port removed, no fragment
                      [* [name, value]],             ; request headers, names lower-cased, sorted by name then value
                      body_sha256 ]) )               ; SHA-256 of the exact body bytes (empty body: hash of "")
```

`rh` covers the request **before** credential injection, for every auth placement: a header, a query parameter, a
body field or a request signature (SigV4). The gateway never knows the credential, so it can't be in `rh`. Headers
the broker strips (`Authorization`, `Cookie`, `Proxy-*`, hop-by-hop) must not be present at all. Their presence is a
refusal, not something to strip silently.

### Descriptor hash

`dh` identifies the *operation call*, independent of how many HTTP requests the op makes. The gateway sets it on
every op call, approved or not. An approval statement names the `dh` a human approved, and the broker ignores it in
v1:

```
dh = SHA-256( dCBOR([ "kelso-op-v1", workspace, connection, op_id_at_version, JCS(input) ]) )
```

### Approval statement

What a human approves with a passkey. **v1 uses this format already**: the gateway builds it, the approver signs it,
the gateway verifies it, consumes it and keeps it in the audit log. Later, brokers verify the same bytes
([Later: broker-verified approvals](#later-broker-verified-approvals-hybrid-placement)), so nothing in v1 statements or
audit entries changes then.

```cddl
approval-statement = {
  v: 2,
  ten: tstr, aid: tstr,           ; workspace, approval id
  nonce: bstr .size 16,           ; fresh per statement; the broker consumes (aid, nonce)
  iat: uint, exp: uint,           ; exp - iat <= 600: built when the approver is asked
  brk: tstr,                      ; the one broker that may execute, chosen when the statement is built
  con: tstr, op: tstr,            ; connection, op@version
  eff: [* effect],                ; effects as classified, shown to the approver
  root: tstr, ch: bstr .size 32,  ; requester chain root and chain hash, equal to the grant's chain
  dh: bstr .size 32,              ; descriptor hash
  ? rh: bstr .size 32,            ; exact write request, for wire:single ops
  bind: { * tstr => tstr },       ; route parameters (path, query) every request must carry
  ? bh: { * tstr => bstr .size 32 },  ; JSON pointer into the request body => SHA-256(JCS(value))
  n: uint,                        ; grants this approval may authorise (1 for wire:single)
  dec: "approve" / "answer"       ; "answer": a response to a service's own question, never in a batch,
                                  ; named in bind as service_answer.1, .2, …
}
approval-batch = { v: 2, items: [+ approval-statement] }
evidence = { st: bstr, ? i: uint, who: tstr, cred: bstr, wa: { ad: bstr, cdj: bstr, sig: bstr } }
```


- **Built when the approver is asked to sign**, not when the call was held. `brk` names the broker the gateway picks
  at that moment from the connection's group, `iat` is now and `exp` is at most 10 minutes later. `n` is 1 for
  `wire: single` ops, otherwise the number of requests the op declares for this input: for an upload, one per write
  route and staged file ([25](25-files.md#uploads)); for a mail write, one per verb it declares (`mail.message.send`:
  `smtp.submit`, the `imap.list` that finds the sent folder, `imap.append` of the sent copy), whatever the
  connection's folder settings, since its run sends each verb at most once and fewer where a setting names the
  folder ([32](32-mail.md#drafts-and-draft-send-what-is-approved-is-what-is-sent)); declared reads are not counted.
  A read gets the most requests one run may send (50), unless it is `wire: single`: it isn't planned, so how many it
  needs isn't known. Any other op gets 1. If that broker is gone before execution, the statement can't be used at another broker, and
  executing needs a new statement and one more touch.
- **Challenge.** `SHA-256("kelso-approval-v2" || st)`, where `st` is the dCBOR statement (or batch). For a batch, each
  item's evidence carries its index `i`.
- **The gateway verifies** the WebAuthn type (`webauthn.get`), the challenge, the `origin` (the gateway's web origin;
  for the CLI over CTAP2, the CLI sends the same origin in its client data, so for native clients the origin check is
  declarative and the authenticator's `rpIdHash` is what binds), `rpIdHash` for the instance's RP ID (one per
  instance, [29](29-workspaces-and-teams.md#the-instance-record)), the UP and UV flags, and the signature
  against the passkey of the deciding membership's account, whose provenance must reach the approval's workspace
  ([29](29-workspaces-and-teams.md#passkey-provenance)). Sign counters are advisory. The decider
  must be eligible ([08](08-approvals.md#who-may-decide)).
- **Consumption at the gateway.** `(aid, nonce)` is recorded in the same transaction as the decision. Grants signed
  for this approval carry its `dh` and, for `wire: single`, an `rh` equal to the statement's. At most `n` grants
  count: one the router or the broker refused without running it (`rate_limited`) goes back
  ([Held requests](#held-requests)). After `exp`, executing needs a new statement and one more touch.
- **Declared reads are not the approved request.** A held op that reads the service for its preview, its plan or a
  check in Run does it with declared reads ([09](09-connectors.md#declared-reads)): separate grants of class `read`
  for a read op the calling op declares, with `dec.rules` `["kelso.read.<purpose>"]` and an all-zero `dec.pv` (the
  gateway decides the read by policy before signing, but that check is not the call's decision), no `rh` or `dh`
  from the approval, and not counted in `n`. The plan, and so `rh` for `wire: single`, is the write alone. The
  broker checks a declared read as any read of that op (ceiling, route check), so it can't carry a write. The
  gateway decides each declared read by policy before signing it. A write's read in its preview, plan or Run is
  authorized as part of the write: a pre-decision of the read op (deny refuses the write, allow or ask permit the
  read) covers it when it is bound to the write's target, with no `ops:read` or token op constraint of its own; any
  other declared read is decided as the requester's call of the read op ([09](09-connectors.md#declared-reads)).
  Either way the broker checks it against the ceiling as a read.
- **In the audit log** the `approval.decided` entry stores `st`, the `evidence` structure and the passkey's credential
  id. Passkey public keys are themselves logged when registered (`passkey.registered`), so anyone with the log can
  re-verify a decision offline with `kelso audit verify-approval <aid>`.
- **What it does not prove in v1:** that the human saw what the statement says. The gateway served the page that
  computed the hash ([04](04-threat-model.md#compromised-gateway)).

## Broker-local state and the trust boundary

The broker must not take the gateway's word for **where a credential goes**, **which account it belongs to** or **how
much a connection may do**. That state lives at the broker. Its digest is reported in `Hello` and `StateReport`. In
v1 the gateway can create it within a cap the local operator set, and narrow it, but **only the broker's local
operator can widen it**. Widening it remotely, with evidence from approvers, comes with
[broker-verified approvals](#later-broker-verified-approvals-hybrid-placement).

### What is broker-local

| State | Content | Initial source |
|---|---|---|
| Trust bundle | pinned gateway keyset (grant keys), broker CA, `gateway_identity` (the `gid`, formerly `gateway_spki`) | the join token carries its hash |
| Broker settings | the **creation cap** for connections created over the tunnel, broker-wide rate cap | `kelso-broker join` writes the defaults (`--allow-changes`: a wider cap); the local operator changes them |
| Manifests | connector manifests by `id@version` and digest | first-party manifests are compiled into the signed broker binary (embedded from `api/manifests/<id>/v<major>.yaml`, [09](09-connectors.md#manifest)); installing third-party manifests locally, with their signature checked, is planned |
| Connection records | connector and major version, the **resolved fence**, the config values that shape it, slots, the **account pin**, scope (shared or personal), owner, ceiling | the gateway or the local operator, per the table below |
| Host's list | the products of a host that serves several, and their apps ([40](40-oauth-app-use.md#the-hosts-list)) | empty; the local operator |
| Account index | `(connector, server, account id) → connection id`, one entry per pinned account; the server only for a connector that takes one (GitLab, Mattermost) | the broker, when a pin is set |
| OAuth state | pending `state` values with PKCE verifiers, ≤ 10 min | the broker, on `oauth.begin` |
| Replay state | `gid`s seen | the broker itself |
| Source records (R2) | watch sources: connection, watch kind, canonical arguments, cadence and latency cap, one chain root, `exp`, and the committed provider cursor; the broker epoch (persisted, incremented at start) | the gateway (`ChangeProposal` `SOURCE`, renewed hourly), within the connection's ceiling and the manifest's poll specs ([23](23-events-and-watches.md#sources-and-the-broker)) |
| Change log | every applied or refused change, with the source (tunnel or local operator) | the broker itself |

### Who can change it

| Change | Over the tunnel (gateway) | Local operator (`kelso-broker …`) |
|---|---|---|
| Create a connection for a connector whose fence takes **no config** (the fence comes entirely from the compiled-in manifest: github.com, Slack, Gmail, all v1 connectors) | yes, with its initial ceiling **clipped to the creation cap** | yes, any ceiling |
| Create a connection whose fence **takes config** (Jira, GitLab, Mattermost, `http`) | only when every config value the fence uses matches a **well-known** pattern of the manifest (Jira Cloud, GitLab.com), or with an **owner confirmation** the broker verifies against its pinned approvers ([26](26-owner-confirmed-connections.md)); clipped to the creation cap either way | `connection add` |
| Change fence-shaping config | narrowing only (a new host never narrows, confirmed or not: [26 Editing config](26-owner-confirmed-connections.md#editing-config)) | yes; another server for a pinned account only with `--account` ([below](#account-pin-and-the-account-index)) |
| Approver pins (owners' passkeys, [26](26-owner-confirmed-connections.md#3-pinned-approvers)) | no (offered in `Welcome` and on the broker's `ApproversRequest`, never applied by itself) | pinned at `join`; `approvers pin --expect <digest>`, `approvers clear` |
| The host's list: which apps belong to one product, and what is open to the organisations' own apps ([40](40-oauth-app-use.md#the-hosts-list)) | no, and the gateway isn't told | `host-list apply`, for a pool's stores `pool host-list apply` |
| Withdraw a consumer's consent to a credential ([40](40-oauth-app-use.md#what-an-entry-cant-do)) | no | `consent withdraw` |
| Ceiling | narrowing | `ceiling apply` |
| Creation cap | narrowing | `settings apply`; for all stores of a managing app `pool managing-app allow APP --allow-changes` ([37](37-managed-workspaces.md#the-creation-cap-of-an-app)) |
| Install a third-party manifest | no | planned |
| Refresh a connection to its connector's current default fence and slots, same major ([09 Connector updates](09-connectors.md#connector-updates)) | yes (`REFRESH`: the broker derives the fence and slots itself and refuses any other change; remote mode with the gateway's owner step-up, confirmed mode with an owner confirmation; not in local mode or under a full lock) | `connection upgrade --major <same>` |
| Move a connection to a new connector **major** | no | `connection upgrade`, with `--account` if its server changes |
| `credential.put`, `credential.rotate` (HPKE-sealed blob) | yes, subject to the account pin and account index | `credential set` |
| OAuth app client id and secret (slots `app` and `mcp_app`) | yes, as an HPKE-sealed app-credential `{client_id, secret}` (put, rotate), unless the current app was set on the host, and never in a managed workspace; no action over the tunnel reads, probes or signs in with it | `credential set --slot app` (stricter: the secret never leaves the host); for a pool's managed stores `pool oauth-app set` |
| `oauth.begin` | yes, subject to the account pin and account index | `oauth start` |
| `oauth.complete`, `check`, refresh | yes (a grant) | — |
| Move the account pin, or pin an account already pinned to another connection | no | `connection set --account`, `connection add --allow-shared-account` |
| `disable` a connection | yes (narrowing) | yes |
| `credential.delete` (destroy the secret), delete a connection record | no, except `destroy` in a broker pool's store ([below](#planned-managed-workspaces)) | `credential delete`, `connection delete` |

- **Narrowing** applies as soon as the gateway sends it. The worst a compromised gateway can do with narrowing is deny
  service, and both sides log it.
- **The resolved fence** is the manifest's fence template filled with the connection's config values when the
  connection is created. The broker checks every outbound URL against this record, never against anything sent with
  a request.
- **Connection ids** are chosen by the gateway (`con_…`, random) and never reused. Creating an id that exists, or
  existed and was deleted, is refused (`connection_exists`). Ids are kept in the change log after deletion.

The local operator can also choose how far the tunnel may go (management modes `remote`, `confirmed`, `local`) and set
**locks**, maximum ceilings that no remote change exceeds
([27](27-platforms-and-tenancy.md#broker-management-modes-and-locks)). Narrowing and `disable` work in every mode.
Remote widening is planned: in `remote` mode the gateway could then widen, up to the creation cap, a connection whose
ceiling was only ever set over the tunnel, and the sentence below that a compromised gateway "can't widen what an
already connected account may do" would hold for host-set ceilings and locks only.

### Account pin and the account index

A ceiling is only a control if the gateway can't get a second, wider connection to the same account. So the pin is
both per connection and **unique per broker**:

- **Pin.** The first credential of a connection pins the service account id that the connector's identity probe
  reports (below). A later put, rotate or OAuth result for a different account is refused (`account_mismatch`).
  The gateway stores the account id the credential result names on the connection at once (it shows the
  connection and the catalog), and the broker's next record report replaces it with the pinned record's value.
  That report is the credential change's outcome, which carries the pinned record, so the gateway's copy matches
  the record digest it sees next and it can narrow or disable the connection at once.
- **Uniqueness.** The broker keeps an index from `(connector, server, account id)` to one connection. A credential whose
  account is already pinned to **another** connection is refused (`account_pinned_elsewhere`) unless the local
  operator allowed it for that connection (`--allow-shared-account`). Over the tunnel, a gateway therefore can't
  create `con_github_2` with a wide ceiling and bind it to the account that `con_github` already holds, even through a
  silent OAuth re-consent. A **disabled** holder blocks too. Removing a connection in the admin only disables it at
  the broker, and the gateway may disable alone (it is narrowing); if that freed the account, a gateway could disable
  `con_github` and pin its account to a sibling with a wider ceiling whose OAuth app the provider re-consents silently.
  So only the broker host frees an account: `kelso-broker connection delete --connection <id>` deletes the holder's
  record, credentials and index entry, or `--allow-shared-account` lets the new connection share it. The refusal
  names the holder: the local operator's message gives its id, and the gateway's answer names the holders the caller
  can see, each with that one-line host command; a removed connection's page in the admin shows it too.
- **Another server, another account.** Where the fence takes config, an account id counts within one server: the host and
  port of the connection's first `default` fence entry. A pin doesn't go along to another one, where the same id can be
  another person's. `kelso-broker connection set --config` and `connection upgrade` refuse such a change while an account
  is pinned, naming both servers, unless the operator adds `--account ''`, which removes the pin, or `--account <id>`, the
  account's id there. Without a pin the connection reports no account until its next credential pins one, or a check of
  the credential it has names it. Over the tunnel nothing moves a pin: a narrowing that would is refused, and a connector
  update keeps the config, and within a major a manifest keeps that server (lint `compat_account`). With another server the
  gateway drops the account's label, kind and context, also when the id stays. A check that such a change or a new
  credential overtakes ends in `request_mismatch`: it says nothing of what is there now, so the gateway leaves the
  connection's health as it was. A slot that the record lacks gets the same code, which the gateway tells by the record it
  has. The gateway stores an account only while the connection's record is the
  one it asked about, or already names that account, and it holds the record whose digest the broker reported last. A
  change made while the broker was stopped is first known by its digest alone; until the record follows, a check shows
  that the credential works and leaves the account as it was.
- **Creation cap.** Connections created over the tunnel get the ceiling the gateway proposes, **clipped** to the
  broker's creation cap. The cap is set locally. Its default, written at join, is `access: read`, `ops: ["*"]`,
  `raw: deny`, `mcp: deny`, with the default rates. A new account the gateway connects over the tunnel therefore starts
  read-only, and writes need `kelso-broker ceiling apply` on the broker host. An operator who trusts the gateway for new connections can raise
  the cap: `kelso-broker join --allow-changes`, which the installer passes only after a yes typed at its terminal, sets
  `access: read_write`, `raw: allow`, `mcp: allow` and `files: allow` and keeps the cap's other fields.
  `files` follows once the broker has met its gateway, which has to know the field, with the limit of 25 MiB if the cap
  has none. Settings applied in between, even the same ones, are the operator's last word: then nothing more opens,
  whatever another join does meanwhile. `kelso-broker settings apply` sets any of them later. A join without the flag
  leaves the cap as it is. `pool setup` refuses the flag: in a pool it is set for each managing app, with
  `pool managing-app allow APP --allow-changes`, and holds for all stores of that app
  ([37](37-managed-workspaces.md#the-creation-cap-of-an-app)); an ordinary workspace's store has its own settings. A cap holds for
  connections made after it: ceilings and locks that exist don't change. For a new connection whose shortcut isn't
  `read-only` the gateway proposes all four, each only where the connector has it, so the cap decides. The gateway keeps
  the proposal beside the ceiling the broker stored, and the connection's page names what is closed, with the command
  for it once an account is connected (before that the wider connection would take its first account on the host only,
  [Local connections and the gateway](#local-connections-and-the-gateway)). Where the settings allow no changes it says that
  nothing needs opening. The command is `kelso-broker ceiling apply --connection <id> --allow-changes`. It opens a
  connection as the join's flag does the cap; the ceiling's other fields stay. Uploads need a concurrency of 2. If files
  were off, the size comes from the cap; an account's shared limit keeps its own size where that is smaller
  ([25](25-files.md#broker-local-state-downloads-are-reads)). A lock holds against it as against any widening.

Together, a compromised gateway can't widen what an already connected account may do. It can still connect a **new**
account up to the cap, which needs the user to complete a consent flow for an account no connection holds yet.

### Planned: managed workspaces

[37](37-managed-workspaces.md) (proposed) adds these to the protocol, as new messages, fields and refusal codes, and
only for stores that a [broker pool](37-managed-workspaces.md#broker-pool) enrolled as managed. A gateway sends them
only to a broker that says it supports them. Every other broker keeps the rules above.

**Built at the broker:** generations, their durable retirement and `destroy`. A credential action `destroy` names the
grant's connection, slot and generation, and is answered `OK` only when it is `destroyed`. A sign-in that is retired
is refused with `generation_retired`, before its code is exchanged where that is known by then. If the key store
fails, the answer is `store_unavailable`: the sign-in is retired already, and the order comes again with a new grant.
An order for a connection or slot the pool's store doesn't know is carried out like any other (no
`connection_unknown`), and the connection's status, ceiling and rate don't apply to it. A broker whose store isn't a
pool's, or is an ordinary workspace's in a pool, announces `destroy_protocol` 0 and refuses with `local_only`. A store
with an enrolment record can't be used before it [caught up](37-managed-workspaces.md#after-a-restore). Only a
[pool](37-managed-workspaces.md#the-pools-host) opens such a store. The account limit is built there too. It changes the [account
index](#account-pin-and-the-account-index) in a pool's store only: a connection without a credential doesn't hold its
account any more, because the limit now does what holding it was for. The rest of the table is planned.

| Addition | Rule at the broker |
|---|---|
| Stage, activate, drop, destroy | the transitions in [37 Staged credentials](37-managed-workspaces.md#staged-credentials), each one transaction and safe to repeat |
| Generation | a number per sign-in that only grows within the store, unlike the store's version, which restarts after a delete |
| Retired generations | kept durably; a delayed *stage* or *activate* never brings one back ([37](37-managed-workspaces.md#staged-credentials)) |
| Opening a store | only after the gateway said what was destroyed ([37](37-managed-workspaces.md#after-a-restore)) |
| `destroyed` | confirmed only when nobody can read the credential through the store and its key backend any more ([37](37-managed-workspaces.md#destroying-a-credential)) |
| Account index | the key also holds the server, for a connector that takes one (as it does in every store today). A sign-in of the same user to an account that a connection holds goes to that connection instead of being refused, if no newer one was staged for it; another user's is refused ([37](37-managed-workspaces.md#two-sign-ins-to-one-account)) |
| Account limit | kept for the account, not the connection, and applied at every execution ([37](37-managed-workspaces.md#the-account-keeps-its-limit)) |
| Enrolment record | the workspace, its managing app and the allowed OAuth apps, written once by the pool |

So the sentence above about what a compromised gateway can't do still holds inside a managed workspace. It doesn't hold
from one workspace to another for a limit set only through the gateway
([37 The account keeps its limit](37-managed-workspaces.md#the-account-keeps-its-limit)).

### Identity probe

Each connector's manifest declares how the broker learns the account id ([09](09-connectors.md#manifest)):

```yaml
account:
  probe: { method: GET, path: /user }       # inside the fence, sent with the new credential
  ok: { pointer: "/ok", equals: true }      # optional success predicate, in addition to a 2xx status
  id: "/id"                                  # JSON pointer(s) into the response; joined with ":" when several
  label: "/login"                            # display only; never compared
  context: "/team"                           # optional, display only: where the account is (Slack's workspace)
  kind: { bot_when: "/bot_id" }              # optional: the account is a bot when the value there is true or a
                                             # non-empty string, a person otherwise; or { constant: bot } when
                                             # every account is of one kind (Telegram), known without a probe
  admin: { pointer: /roles, word: system_admin }  # optional: the account administers the service when the string there
                                             # has this word (Mattermost); a warning only
  alt: { probe: …, id: …, when_scopes_lack: […] }   # optional second probe (Gmail send-only)
```

Probes are broker-internal: they run only inside the connection's fence, need no grant, and aren't subject to the
ceiling's `access: read` (Slack's probe is a POST). They can't be called by the gateway.

**The kind only gets stricter by report.** A write that posts as a person asks for more than one that posts as a bot, so
a broker's report never turns a stored person account into a bot: when the same account reports another kind, the
gateway keeps `person` until an admin's credential action (reconnecting or *Check now*) records the new one. A label,
kind or context that a report leaves out keeps its stored value.

**`admin` is display only.** The admin UI and the CLI warn that such a token can read and change everything on the
server. kelso neither refuses nor loosens anything because of it, and a missing or malformed field means no warning.

| Connector | Probe | Account id |
|---|---|---|
| github | `GET https://api.github.com/user` | `/id` (numeric user id). GitHub App installation tokens can't call `/user`; they come later with their own probe |
| slack | `POST https://slack.com/api/auth.test`, success only when `/ok` is `true` (Slack answers HTTP 200 on errors) | `/team_id` + `/user_id` (for a bot token, `user_id` is the bot user, so bot and user tokens differ); label `/user`, context `/team`, a bot when `/bot_id` is set |
| mattermost | `GET <server>/api/v4/users/me` | `/id`; label `/username`, a bot when `/is_bot` is true |
| notion | `GET https://api.notion.com/v1/users/me`, success only when `/type` is `bot` | `/bot/workspace_id` + `/bot/owner/user/id` (`stable_id`); `/id`, the bot, for an internal integration, which has no person |
| google | the OIDC userinfo endpoint, which needs the `openid email` scopes; success only when `/email_verified` is `true` | `/sub` (`stable_id`); `/email`, lower-cased, is the address that rules and `primary` name (`acts_as`) |

- **When.** The broker runs the probe with the new secret before it commits a put, rotate or `oauth.complete`, and on
  `check`. Nothing is stored until the probe answers.
- **Connection health** is the gateway's record of the last probe: `ok` with the account after a put, rotate or
  `oauth.complete`, and after a `check` ("Check now" in the web admin, `kelso connections check`,
  `POST /v1/admin/connections/{c}/check`, no step-up: it stores nothing); `failing` with the refusal code;
  `offline` when the broker could not be reached; `unknown` until the first probe. The connection carries the time
  (`health_checked_at`) and the code (`health_code`).
- **Kind and context.** The probe also reports whether the account is a person or a bot, and where it is, for
  display and for ops that only one kind can run (`actors` in [09](09-connectors.md#manifest)). Only an explicit
  signal makes a bot; a missing field is a person. The kind isn't part of the pin, so a manifest may add or change
  it within a major. The gateway stores both with the label and drops them when the account changes. The alternative
  probe reports neither.
- **Same account** means equal id strings. A Slack bot token and a user token of one workspace are different accounts.
- **A better id later.** Where `account.id` can change while the account stays the same, the manifest names a better one
  in `account.stable_id`. The account id is that one when the answer has all its parts. If it hasn't, a pasted credential
  has `account.id`, and a sign-in is refused (`account_probe_failed`), because a sign-in is always a person's. A minor
  version may add `stable_id`; changing it needs a new major.
- **A pin made with `account.id` moves once.** It moves when an answer has the pinned id as `account.id` and the better
  one beside it. A check with the credential the connection has asks for just that. A new sign-in or token moves the pin
  only if the service still answers with the pinned id, which Notion doesn't promise: with another one it is
  `account_mismatch`, for the same person too. So check a connection while its credential works. If the credential is
  dead, the way out is on the broker's host: `kelso-broker connection set <id> --account ''` takes the pin off, and the
  next sign-in sets it anew.
  - The record, the account index, the change log and the account's
    [limits and locks](37-managed-workspaces.md#the-account-keeps-its-limit) move in one transaction. The gateway gets the
    new record, and its audit entry has the id before and after (`account_id`). A pin that has moved never goes back: an
    answer without the better id is another account. Nor does it move again: the broker keeps beside the pin that it is
    the better id, so another account whose `account.id` is the same text can't take it.
  - An id has one meaning: an answer is refused (`account_mismatch`) if its earlier id is known as an account's better one,
    or its better one as an earlier id. Otherwise two accounts would become one and share a limit.
  - While some connections haven't moved, both ids count when the broker looks for other connections of the account. If
    another one has taken the better id by then (the same person through another OAuth app), the move is refused with
    `account_pinned_elsewhere` until the operator allows sharing or removes one. Until then the connection's checks fail
    and its calls go on. The health view names the other connection to whoever may see it.
- **Whether an id is steady** ([09](09-connectors.md#steady-account-ids)) depends for some connectors on the form of the pin
  or on how the default slot was filled. The broker says it in `account_id_steady`, in a credential action's result and with
  the default slot in every `StateReport`, together with the account id it speaks of. The gateway shows it only while the
  connection has that account. A report from before the record it knows, or about an older credential, changes nothing.
- **The id in the service's answers** can be another one still: Notion names the bot as the author of its writes. The
  manifest's `account.acts_as` points to it; the broker reports it with the account, and the gateway compares the
  author of an event with it. It is never a pin. It belongs to the credential: the same person has another bot through
  another integration. So the gateway orders it by the broker's run and the credential's revision, as the scopes, and an
  answer or a report that comes late doesn't replace a newer one. The broker's report of a change isn't kept across its
  restart: if one is lost right after a move, the gateway gets the new record without this id, and takes kelso's own
  writes for somebody else's until the next check.
- **Where rules name that id too** (`account.acts_as_fixed`: Google's address), the broker keeps it in the record as
  `account_acts_as`, and policy and ops get it as the connection's account, never the stable id. The same account can get
  another address, and the old one can later be somebody else's. So a check that finds another one is refused with
  `account_renamed`: the connection counts as disconnected until somebody signs in again. The sign-in keeps the pin,
  stores the new address and has both in its audit entry (`account_acts_as`). Rules that name the old address then have
  to be changed. An address Google hasn't verified identifies nobody, and an answer without the `sub` doesn't name the
  account: the probe fails. It fails too if the better id has the form of an address, or the earlier one hasn't.
  - **A new sign-in with the same address proves nothing** about a connection that is still pinned to the address: it can
    be the address's next owner. So only a check with the credential the connection has moves such a pin, and a sign-in
    or a new token is refused with `account_mismatch`. If the old credential is dead, the person connects again as a
    new account once the old connection is out of the way, or the operator names the account on the broker's host (next
    point).
  - A new connection with that address is refused (`account_pinned_elsewhere`) while another one is pinned to the address,
    as for one account: it can be. In a broker pool that ends once the old credential is destroyed.
- **An account given by hand** (`kelso-broker connection set --account`) may be the stable id or the earlier one. For
  Google an address is enough, in any case. It is the operator's order, also when it repeats the address that is pinned
  already: the next check, sign-in or token whose verified address it is moves the pin to that account's stable id. An
  answer that confirms the account uses the order up: a pin that a credential has shown is no longer moved on the operator's
  word. **Check the connection right after.** Until then rules see the id as it was given, so with a stable id a rule that
  names the address, a deny rule too, doesn't match.
- **App-level tokens.** A socket-mode stream's own slot (Slack's `stream` slot) holds a token of the service app,
  which names no account: the identity probe can't run with it. The broker checks it with the stream's connect call
  instead (Slack's `apps.connections.open`: a 2xx answer with a `wss://` URL at `connect.url_pointer`, whose
  single-use ticket is dropped), and it neither sets nor is compared with the pin. So nothing checks that the app
  token belongs to the pinned account's app: the operator must put the connection's own app's token in the slot.
  What it streams stays in the pinned workspace: the socket's hello names the app (one stream per app per broker),
  and every message passes the target filter against the sources' canonical arguments, whose workspace comes from
  the pin. The manifest lint (`manifest.Lint`) refuses a manifest whose stream slot is also used by an op route, a
  watch poll or the identity probe (`stream_slot_shared`), so the app token never authenticates anything but the
  stream.
- **Failure.** If the probe fails (401, unexpected shape), the change is refused (`account_probe_failed`) and the
  old credential stays. A probe that can't reach the server (the host doesn't resolve, the connection is refused, no
  answer within the connect timeout, or for mail no sign-in answer within the probe's per-server bound) is refused
  `endpoint_unreachable` instead, naming the endpoint as the fence has it and how it failed
  (`submission://smtp.example.com:465: connect timeout (no answer in 8s)`): the network, not the credential. The
  broker builds that text from the connection's config and its own dial, never from a service's answer; over the
  tunnel it is the credential action's `ExecResult.refusal_detail`, which the admin shows with a credential change
  (Check now marks the connection failing with the code), and on the broker host the command prints it. The mail
  probe's bounds (the connection settings `connect_timeout`, 8 s by default, and `sign_in_timeout`, 12 s a server)
  keep it inside the gateway's wait for a credential change (30 s, or `--check-timeout` when longer), its
  `--check-timeout` for Check now (25 s by default, at most 2 min; the workspace settings show it as
  `check_timeout_ms`, and the admin page waits that long plus a margin); the credential grant carries that wait as
  its `lim.tmo`, since the broker otherwise ends a request at 30 s, and the control socket's minute, so the answer
  is the refusal, not the caller's timeout ([32 Settings](32-mail.md#settings)). A sign-in (OAuth) reports it as
  `account_probe_failed` when the account check after it fails so, and as `endpoint_unreachable` when the broker can't
  reach the server the sign-in itself needs (Errors the setup wizard explains, below). A connector without an `account` block can't be created over the
  tunnel.
- **During calls** (step 12 of the verification order), the broker compares an account id in the response only where
  the manifest declares one for that route. Otherwise the pin was checked when the credential was stored.

### Object formats

Broker-local objects are deterministic CBOR (RFC 8949 §4.2.1). `ChangeProposal.object` carries one of them.

```cddl
connection-record = {
  v: 1,
  id: tstr,                                  ; "con_…"
  connector: tstr, major: uint,              ; "github", 1
  config: { * tstr => tstr },                ; fence-shaping values only; never secrets
  fence: { * tstr => [+ fence-entry] },      ; resolved, per slot ("default", "oauth")
  slots: [+ tstr],
  scope: "shared" / "personal",
  ? owner: tstr,                             ; "usr_…" for personal connections
  ? account: tstr,                           ; set by the broker, never by a proposal
  ? account_acts_as: tstr,                   ; as account: its id in the service's answers, where rules name it (account.acts_as_fixed)
  ? allow_shared_account: bool,              ; set only by the local operator
  ceiling: ceiling,
  status: "active" / "disabled",
}
fence-entry = { scheme: "https", host: tstr, ? port: uint, path_prefix: tstr }   ; host exact, lower case
ceiling = {
  access: "read" / "read_write",
  ops: [* op-pattern],                       ; "github.issue.get" or "github.issue.*" or "*"
  raw: tier-level, mcp: tier-level,
  ? root_principals: [+ tstr],               ; "usr_…", "agt_…" or "app_…"
  rate: { rps: uint, burst: uint, concurrency: uint },
}
op-pattern = tstr                            ; an op id, or a prefix ending in ".*", or "*"
tier-level = "deny" / "read" / "allow"
broker-settings = { v: 1, creation_cap: ceiling, max_inflight: uint }
```

**Narrowing**, decided mechanically per field. A proposal is narrowing only if every field is narrower or equal:

| Field | Narrower or equal when |
|---|---|
| `access` | `read` ≤ `read_write` |
| `ops` | every new pattern is covered by some old pattern. `a.b.*` covers `a.b.c` and `a.b.x.*`; `*` covers all. No other glob forms exist |
| `raw`, `mcp` | `deny` ≤ `read` ≤ `allow` |
| `root_principals` | new set ⊆ old set; absent means any root, so adding the field narrows |
| `rate` | each component ≤ old |
| `fence` | each new entry equals an old entry, or has the same scheme, host and port and a `path_prefix` that extends the old one at a `/` boundary (old `/repos/` → new `/repos/acme/`; old `/repos` → new `/repos/acme`, never `/reposX`) |
| `config` | changes are allowed only if the resulting fence narrows |
| `status` | `disabled` ≤ `active` |
| `slots`, `connector`, `major`, `scope`, `owner`, `account`, `account_acts_as`, `allow_shared_account` | must not change over the tunnel |

`ops` patterns are matched by whole dot-separated segments (`github.issue.*` doesn't cover `github.issues.list`).
Because an op added in a manifest minor version is automatically inside any `prefix.*` pattern, operators should
prefer explicit op ids for writes ([Manifest versions](#manifest-versions)). A write's declared reads are checked as
reads of their own op ([09](09-connectors.md#declared-reads)), so an op list must name them too:
`["github.issue.*"]` refuses every GitHub issue write (github 1.2.0), whose repository lookup is `github.repo.get`;
`["github.issue.*", "github.repo.get"]` allows it.

**Broker settings** narrow by the same rules: `creation_cap` as a ceiling, and `max_inflight` only downwards.

**Clipping** a creation to the cap takes the field-wise minimum of the proposal and the cap. For `ops`, it is the
pairwise intersection: for each pair of a proposal pattern and a cap pattern where one covers the other, keep the
narrower one, then drop duplicates and patterns covered by another kept pattern. Proposal `["*"]` with cap
`["github.issue.*"]` gives `["github.issue.*"]`; proposal `["github.issue.get"]` with cap `["*"]` gives
`["github.issue.get"]`; disjoint patterns give nothing.

**Derived fields.** For a connection created over the tunnel, the broker computes `fence` and `slots` itself from its
manifest and the config, and refuses a proposal whose values differ (`invalid_object`).

### Change proposals

- **Authorisation.** A `ChangeProposal` is accepted only on the authenticated tunnel (mTLS, the pinned gateway) and,
  for `credential.put` and `credential.rotate`, together with a grant whose `credential-action` names its
  `change_id`. Creation and narrowing need no grant: the creation cap and the narrowing rules bound them, whoever
  sends them.
- **Outcomes** (`ChangeOutcome{change_id, status, code}`): `applied`; `clipped` (created with a ceiling below the
  proposal; the stored record is reported); or `refused` with `widening_requires_local`, `connection_exists`,
  `manifest_unknown`, `fence_requires_local`, `approvers_unpinned`, `confirmation_invalid`, `account_mismatch`,
  `account_pinned_elsewhere`, `account_probe_failed`, `endpoint_unreachable`, `app_secret_local_only`, `invalid_object`,
  `entry_used`, `entry_ended`, `connection_unknown` (*Deleted on the host*).
- **Digests.** `ObjectDigest{kind, id, sha256(dCBOR(object))}` per connection record and for the settings. The
  `state_digest` is SHA-256 over the dCBOR array of all object digests sorted by `(kind, id)`, followed by the
  manifest digests and the trust-bundle hash.
- **Lost outcomes.** For a change applied as proposed the broker reports no record, only the new digest. If the outcome
  is lost (the tunnel dropped, the gateway could not store it), the gateway has a digest without its record, and
  refuses to narrow or refresh the connection (`conflict`). It then asks for the record with
  `RecordRequest{connection_id}`. It also asks when a report names a connection that it doesn't have at all: the broker
  tells of a connection its host added only once, and that report was lost. A connection the gateway removed keeps its
  row, so it isn't asked for again.
  - **When.** After a report, once per session for each such digest, and each time someone tries to change the
    connection. Reading a connection asks for nothing. If storing the answer fails, the session asks again, at most
    three times. A session keeps one place per connection with something left to settle, for at most 4096 of them.
  - **The answer**, `RecordAnswer{connection_id, object, record_revision, no_connection}`, is stored only if the session
    asked for that connection, and the record is from after what the gateway knows (*Order*) or its digest is the one the broker
    reported last. An older one is dropped: the report of the newer change asks again. Every answer that changes the
    record is audited ([12](12-audit-log.md)). A connection the gateway didn't have becomes pending, as one a report adds,
    with its id as the label: the answer has no label, and an admin picks one at adoption. One whose owner is no user of
    the workspace is refused, and so is any while the workspace is being deleted. That session doesn't ask for the same
    record again; the broker's next one does.
  - **What an answer lacks.** It is the record alone. The scopes come with the next report. The account's label, kind and
    context, and the mark that its token administers the service, come back when the broker probes the account again: with
    a new credential or sign-in, or with **Check now** once the connection is adopted, which on a personal connection only
    its owner can press. Until then the kind counts as unknown, and the adoption says, on the page and in what the passkey
    signs, that the account's details are not known: a missing warning doesn't mean that it is no administrator. An
    account that the service gives no name, kind or mark for looks the same, also after a check: the gateway doesn't store
    that a probe has answered. The client id of the OAuth app comes back when an admin stores the app again. The preset
    hint doesn't come back; the admin picks a shortcut at adoption.
  - **The broker** sends no more than it does after a change on its host, and a record holds no secret. A broker before
    this frame is refused (*Order*).
  - **Known gap.** If another report comes after a caller got the outcome of a change and before the gateway stored it,
    the gateway asks although nothing was lost, and the change can have two entries: the caller's and the answer's.
- **Order.** A state report carries `record_revision`, how many writes to connection records the broker's store has
  counted. With the number of the broker's run (`Hello.run`) it orders the reports, whichever tunnel brings them. The
  gateway stores with each connection the place of the last report it took, and takes nothing about records from an
  earlier one. There is one exception: an outcome goes out on one tunnel only, and the digest of its record can come
  first on another. Such an outcome still counts if its record is the newest.
  - **A repeated report** is from the place the gateway knows already. Of its outcomes only one with the newest record
    counts.
  - **Outcomes and answers** carry a `record_revision` of their own: the write that made the change, and up to which write
    the answer is the record. So a change has its place also when the report with its outcome couldn't be stored, and
    nothing from before it counts, whichever tunnel brings it. The confirmation of a disabling stores the disabled record
    with its place too. An answer with the record the gateway has already changes only the place, without an entry: the
    record may have changed and changed back, and the outcome in between may still come.
  - **A `record_revision` that is negative or the highest int64**, in a report, an outcome or an answer, ends the session
    with an error that names it, and nothing of its frame counts. No later change of the run could come after the
    highest.
  - **A broker that names no place** is refused, with an error that says to update it: at once if its `Hello` has no `run`,
    else at the first report without `record_revision`, or the first outcome or answer with a record without its own. The
    gateway couldn't tell its old records from its new ones. An outcome that wrote no record (a refusal, the settings, a
    source, a deletion on the host) needs none.
- **Disabled at the gateway only.** When the gateway disables a connection, it waits for the broker to confirm that, by
  the outcome of a change that disables it. The gateway counts its disablings, and an outcome confirms the one it was
  proposed for: a late confirmation doesn't stand for a later disabling. Until then nothing the broker sends enables the
  connection, neither an answer nor a report, and also not after the host itself disabled it. If the broker couldn't be
  told, because it was away or its record wasn't known, the gateway sends it the disabling (`NARROW`) once it has the
  record, once per session until the broker has made it. It checks just before sending that the disabling is still
  wanted.
- **Deleted on the host.** A broker refuses a `NARROW` of a connection it doesn't have with `connection_unknown` and a
  `record_revision`, and refuses nothing else that way: a malformed proposal is `invalid_object`, whether or not there is
  a connection. It answers a `RecordRequest` for one with `no_connection`, so a gateway that doesn't know the record, and
  so can't propose the disabling, hears it too.
  - **What it means.** For as long as it holds, no disabling is owed: the gateway stops asking, notes that the connection was
    deleted, and audits it as `connection.deleted_at_broker`, once for each deletion. It confirms no disabling, because a
    record can still come. The broker never uses the id of a connection it had again, but its store can be restored from a
    backup. And it answers the same for an id it never had, whose creation may still be on its way.
  - **What doesn't count.** Any other refusal, an answer that is only empty (the broker may have a record this gateway
    can't read), one without a place in the broker's order or from before what the gateway knows, and one from another
    broker than the connection's.
  - **How long it holds.** The gateway keeps the place of the broker's word, and it holds only while that is the place of
    what the gateway knows last. A record from a later place ends it, whichever gateway stores it, also one that doesn't know
    of the deletion. An unconfirmed disabling is then owed as before: the broker is sent it, and until it has made it no edit
    on its host enables the connection. A deletion doesn't count as a write, so a record from the same place is from before it.
  - **A broker before this** answers `invalid_object` or an empty record. The gateway then goes on asking, ever later.
- **A store from before a disabling.** A confirmed disabling is owed again when the broker comes back with a store that was
  restored from a backup older than it.
  - **How the gateway sees it.** It keeps the place of the outcome that confirmed the disabling. The count of writes in a
    store only goes back by a restore, so a store that starts a later run before that place is from before the disabling.
    Where it starts is told by the whole report: its `record_revision` or, if lower, the write before the first of its
    changes. That is decided before any of the report is stored, for every report of the run.
  - **What follows.** Every disabled or removed connection of the broker whose disabling is lost gets a new one, all in the
    transaction of the report, and the restore is audited as `broker.store_restored` with their number. An edit on the
    host doesn't enable the connection before the broker has confirmed that. A connection that was enabled on the host
    since the disabling is left alone: an enabling that counts ends the disabling for good, also when the host disables
    the connection later.
  - **What is no restore.** A new run alone, changes that weren't reported yet, and a disabling whose place isn't known,
    because a gateway from before this confirmed it. A confirmation from a run before the one the gateway has heard from
    doesn't count: the disabling stays owed.
  - **An enabling in the restored store** before its first report looks like any other edit there. The connection stays
    disabled, and the operator enables it once more after the broker has confirmed.
  - **Limit.** A restore isn't seen if the restored store passes the place before the gateway hears of its first writes: it
    was edited while it couldn't reach the gateway, and then restarted, or more changes piled up than the broker keeps.
    Nor is it seen when the disabling's place isn't known. An edit on the broker's host, a lock included, then makes the
    connection active at the gateway again.
- **Enabling** is a change on the broker's host. It enables the connection at the gateway, audited as
  `connection.enabled_at_broker`, unless a disabling waits for its confirmation. Then the connection stays disabled
  (`connection.kept_disabled`, once per disabling), the broker is sent the disabling, and the operator enables the
  connection again after that. The connection's page says so.
- **Change log.** `kelso-broker state log` prints the broker's hash-chained change log, the same structure as the
  receipt log ([12](12-audit-log.md#broker-receipt-log)). An entry is `{seq, at, source: "tunnel" | "local",
  change_id?, kind, id, prev_digest, new_digest, outcome}`. Changes made locally are also reported to the gateway in
  the next `StateReport` as `applied_locally`.

### Local connections and the gateway

A connection created on the broker host has to become a gateway connection with a label, a policy entry and a broker
group ([07](07-policy-model.md#rules)). The flow:

1. `kelso-broker connection add github --label work-github [--preset approve-writes]` creates the record and prints
   its id.
2. The broker reports it in its next `StateReport` as `applied_locally`, with the label and preset hint.
3. The gateway creates a **pending** `connections` row for that broker's group. An admin adopts it in the web UI or
   with `kelso connections adopt <id>` (step-up), confirming label, scope, owner and preset. Adoption creates the
   connection's policy entry. Until then, the gateway refuses calls to it (`connection_pending`). If the report was lost,
   the account's details can be missing ([Lost outcomes](#change-proposals)).
4. The gateway never changes the record's ceiling or fence by adopting it.

A connection created over the tunnel is the reverse: the gateway row exists first, and the broker reports the stored
(possibly clipped) record, which the gateway shows next to the requested ceiling.

A local connection whose ceiling allows more than the creation cap in any field (access, ops, raw, mcp, root
principals the cap restricts, rates; how ops are written and fields outside the ceiling don't count) gets its first
account on the broker host (`kelso-broker credential set`, or `kelso-broker oauth start`). While its account pin is
empty, the broker refuses a `put`, `rotate` or `oauth.begin` sent over the tunnel (`widening_requires_local`).
Otherwise a gateway could pin any account no other connection holds, such as a second account of the same user after
a silent re-consent, and give it more than the cap allows ([04](04-threat-model.md#compromised-gateway)). A staged sign-in of a
managed workspace isn't refused: its activation cuts the ceiling to [the cap as it is then](37-managed-workspaces.md#the-creation-cap-of-an-app). Once the
pin is set, the account pin keeps it. The gateway adds the way out to the refusal, with its command: connect the
account on the host. It can't say so before the attempt, because it doesn't know the broker's cap; for the same reason it
names no way to narrow the connection until the broker accepts the sign-in.

### OAuth apps and callback routing

- **The app.** Each OAuth connector needs the client id and secret of an OAuth app (bring your own app in v1). They
  are stored at the broker in the connection's `app` slot, set in one of two ways:
  - **on the broker host** (stricter): `kelso-broker credential set <connection> --slot app --kind app --client-id
    …`, the secret on standard input. It never passes through a gateway-served page or the gateway at all, and once
    it is set the broker refuses a put or rotate of the slot over the tunnel (`app_secret_local_only`): only the
    host replaces or deletes it, so a gateway can't swap in its own app and receive the next sign-in's code. On a
    terminal the prompt says, per slot, what it asks for and where to get it (the client secret, or which token),
    from the connector's setup guide (`secret` in api/manifests/<id>/setup.yaml);
  - **sealed in the web admin or the CLI** (`kelso connections credential --slot app --client-id …`) to the broker's
    key like a pasted token ([Putting a credential in](#putting-a-credential-in)), with a passkey step-up. The
    plaintext is an app-credential `{client_id, secret}` (api/cddl/broker-local.cddl), so the gateway can't pair the
    secret with another app; the broker accepts only put and rotate for the slot, stores it without a probe, and no
    tunnel action reads, probes or signs in with it. The trade-off, which the form states in one line: a compromised
    gateway serving the page could capture the secret before it is sealed, which weakens the account index below
    unless the provider enforces PKCE. This is the owner's call for the first-run path (it was host-only before);
    the host command stays offered next to the form.

  Several connections of one connector on one broker can share an app (`--app-from <connection>`). A broker pool
  holds each app of its managed workspaces once, for a managing app or for the host, and their stores have no such slot
  ([37 OAuth apps](37-managed-workspaces.md#oauth-apps)).
  The client id is not secret and is reported to the gateway for display (`ChangeOutcome.app_client_id`).

  A connection can hold a second app, in the slot `mcp_app`, where the connector's MCP servers have a sign-in with an app
  of its own ([31](31-rules-and-reach.md), `client: own`). Everything said here of the slot `app` holds for it too, but it
  signs in to the slot `mcp` only, and the gateway shows that it is there and not its client id.
- **Why the secret matters.** The code reaches the gateway's callback, and with silent re-consent a gateway can make
  the provider issue a code for an account that already authorised the app. Only a party that holds the app secret
  can exchange that code. So the account index holds against a compromised gateway only while the app secret is known
  to the broker alone. Two rules follow:
  - the app must be a **confidential client**. Public-client apps (PKCE without a secret) are refused for connections
    created over the tunnel, because whoever builds the authorize URL could exchange the code;
  - the broker always uses PKCE (`S256`), and where the provider lets an app require PKCE, the setup guide says to
    turn it on, so that a code from an authorize URL the broker didn't build can't be exchanged even with the secret.
- **Redirect URI.** The app is registered with `https://<gateway>/oauth/callback`, where `<gateway>` is the gateway's
  public origin (`KELSO_ORIGIN`, canonical: lower-case host, its port unless 443). The gateway prints it when the
  connection is created. Setup guides use each provider's current field name and mention the older one (GitHub's
  form now says Redirect URI; older forms said Authorization callback URL). The broker sends the same URL as
  `redirect_uri`. It learns it from the gateway's `Welcome.oauth_callback` at every tunnel session, because a broker
  dials the tunnel origin, which differs from the public one when the tunnel has its own listener
  (`--tunnel-origin`, another host or port). It keeps it in `broker.json` for its next start, and falls back on
  its tunnel origin's callback until a gateway names one. It takes only a canonical https origin followed by
  `/oauth/callback`, and an authorization keeps the redirect URI it began with through its code exchange. Letting
  the gateway name it gives a compromised gateway nothing new: the provider redirects only to the URIs the app
  registered, the gateway already receives every code, and only the broker can exchange one (the client secret and
  the PKCE verifier).
- **State routing.** `oauth.begin` returns a `state` of the form `<broker id>.<connection id>.<random 128 bit>`. The
  gateway callback parses the broker and connection ids, and sends `oauth.complete{state, code}` to that broker in a
  grant. The broker accepts it only if it holds that exact `state`, unexpired (10 min), for that connection, and it
  consumes the `state`. The gateway keeps no table; a callback for an unknown or offline broker fails with
  `oauth_state_unknown` or `broker_unavailable`.
- **The answer** to the callback is always `303` to the web admin's `/oauth-done` with codes only
  (`result=connected|denied|refused|error`, the connection when the gateway or the broker vouched for the `state`, and
  the refusal or problem code), so the code and `state` leave the address bar and the history at once and nothing
  from the request is echoed. The page explains the codes ([22](22-user-interfaces.md#screens)).
- **The exchange** happens at the broker, with the verifier and the app secret, followed by the identity probe and the
  pin checks above. The gateway sees only the code and `state`.

#### The setup wizard

Connecting an OAuth connector needs an OAuth app the owner creates at the service first. The web admin's connection
page and `kelso oauth-app setup <connector>` walk through it in the same three steps, taken from the connector's
setup guide (api/manifests/<id>/setup.yaml; the gateway adds each step's `phase`):

1. **Create the app** at the service: links to the service's console pages, this gateway's exact callback URL (the
   discovery `issuer`, `KELSO_ORIGIN`, plus `/oauth/callback`, never the name the page was opened by), the scopes,
   the consent-screen settings (Google's test users and publishing status). The phases are derived from the guide:
   the steps before the one that shows `app_secret_command` create the app, that step gives it to the broker, the
   rest sign in.
2. **Give the broker its client ID and secret**: sealed in the browser (or by
   `kelso connections credential --slot app --client-id`) to the broker, with a passkey step-up, or set on the
   broker host with `kelso-broker credential set --slot app --kind app`, which is stricter
   ([The app](#oauth-apps-and-callback-routing) above). The secret is never shown again; the page shows only the
   client ID the broker reports. Nothing about the security model changes: the broker holds the secret, the gateway
   relays the code.
3. **Sign in to test it**: the ordinary `oauth.begin`, with the variant the owner picked when the connector has
   several (Slack's bot and user tokens, Linear's read-only one), which runs the whole round trip: the authorize page,
   the callback, the code exchange with the secret and the verifier, the identity probe. For a connection that is signed
   in, the wizard starts at the kind it has now ([09](09-connectors.md#manifest)). If that isn't known, it says so and
   starts nothing before the person has chosen; so do the buttons after an update of the connection and after a failure.

A connector without an OAuth variant (Telegram, whose manifest has a token only) has no wizard: adding one is a new
auth variant, so a new major once kelso is released ([Manifest versions](#manifest-versions)). GitHub's is an OAuth
App; a GitHub App (installation tokens) would also be a new variant.

#### Signing in from the CLI

`kelso connections oauth <connection> [--variant V] [--scopes a,b] [--no-browser]` runs the same sign-in for an
admin at a terminal, a headless host included. The OAuth client is the broker, a confidential client whose
registered redirect URI is the gateway's https callback; the CLI is not an OAuth client and gets no code or token,
so RFC 8252's loopback redirect (for native apps that are the client) doesn't apply and the CLI opens no listener.
What RFC 8252 does ask of it holds: the sign-in runs in an external user-agent, the system browser or any browser
on another device, never an embedded one (section 8.12).

1. The CLI resolves the connection and begins the flow (`beginConnectionOAuth`): the top level
   (`kelso login --admin`) and a passkey step-up bound to the body (variant, scopes), as in the web admin, since an
   account attached to a connection widens access.
2. It prints the service's address (a QR code on a terminal) and opens it only in the system browser on a terminal
   and without `--no-browser`. An address that isn't https is refused. So is one whose host isn't the authorize
   endpoint's in the connector's manifest, which the CLI carries like the broker: a compromised gateway could
   otherwise send the owner to a look-alike sign-in page of its own and collect the account's password (phishing;
   the broker's account pin and the app secret don't help against that). For a connector or major the CLI doesn't
   know, it prints the address with a warning and doesn't open it.

   Before the address it says what the sign-in asks for, read from the address itself, and that kelso still limits the
   connection: a sign-in asks for all rights of its kind, whatever the connection's ceiling. The web admin says the same
   before it leaves for the service.

   Both also say which kind of sign-in runs, as the broker answered, and whether that is the one the connection has now or
   a change. Without `--variant` the broker keeps the present kind. When the broker doesn't know it and the connector has
   several, the CLI asks on a terminal; without one it exits 2 and names the option and the kinds.

   `--scopes` takes scopes as a person types them, separated by commas or spaces. A manifest's scope entry can be a
   comma-separated set (Linear's `read,write`): a list that names no entries one by one means the entry that is exactly
   that set. Anything else is refused (`request_mismatch`), and the CLI names what the sign-in can be asked for.
3. The service answers the gateway's callback, which ends the browser's trip at the result page, as for the web
   admin, and records the outcome under the flow's id (`flow` in the begin answer, `oaf_` and 128 random bits, not
   the state).
4. The CLI polls `getConnectionOAuthFlow` every 2 seconds until it is done or the state expires (10 minutes). Only
   the principal that began the flow reads it; it carries the result page's codes (and `detail`, for `endpoint_unreachable`), so the CLI explains them with the
   web admin's texts, exits 4 for a denial or refusal and 1 for an error, and warns on `scopes_missing`.

The outcome lives in the gateway's database (`oauth_flows`, one short-lived row per flow, scoped to the workspace
and the principal that began it): any instance's callback records it, found by the state's SHA-256 (the state
itself, the code and the token are never stored), and every instance reads it, after a restart too. The row holds
the scopes asked for, so a callback that reaches another instance still reports `scopes_missing`. A denial that
reaches an instance that didn't hand out the state is recorded provisionally: nothing checked the state there, so
the real answer (at the instance that began the flow, or through the broker) replaces it. Beginning a flow and the
gateway's background work delete rows 10 minutes after their state expired, and a workspace has at most
`maxOAuthStates` flows in progress. While the gateway answers for the flow, only the flow decides, pending included.
When it has no record (`not_found`: an older gateway that kept it in one instance's memory, or a flow already swept)
or an older gateway gave no flow, the CLI falls back on the connection, best effort: connected once it shows another
account than before the sign-in, or the same account with a check newer than the sign-in's start (the broker probes
the account when it stores the credential). The fallback can't say why a sign-in failed (it ends when the state
expires), a check someone else runs meanwhile reads as connected, and the CLI says so (`best_effort` in its output).

The web admin reads the same record for the sign-ins it begins: while the result window is open (after a 2-second
pause, so the window's own message usually wins; the window still gets its acknowledgement and closes) and once a
result arrived by address or channel. The record replaces the address's codes, which anyone can put in a link, and
lets the page show a connection without waiting for the connection's newer check; without a record the address and
the check decide as before.

#### Errors the setup wizard explains

Every way the sign-in fails ends at the result page with codes only, and each OAuth variant's guide says per code
what it means at that service and what to fix (`troubleshooting`, checked to cover the six common ones). The wizard
opens the step where the cause is fixed: the app's settings (step 1), its credentials (step 2), or the sign-in (step 3).

| Code | Where it comes from | Fixed in |
|---|---|---|
| `no_return` | the service showed its own error page and never came back: most services do this for a redirect URI they don't know. The wizard shows the hint while it waits | 1 |
| `redirect_uri_mismatch`, `invalid_scope`, `unauthorized_client`, `app_blocked`, `access_denied`, `provider_error` | the service ended the sign-in at the callback with an OAuth `error`: the gateway maps the services' codes to this fixed set (`result=denied&reason=…`), anything else is `provider_error`, nothing is echoed | 1, 1, 2, 1, 3, 3 |
| `oauth_client_rejected`, `oauth_redirect_mismatch`, `oauth_code_rejected` | the broker's refusal of the code exchange (`result=refused`): the token endpoint refused the client (a 401, or `invalid_client`, GitHub's `incorrect_client_credentials`, ...), the redirect URI, or the code (`invalid_grant`, `bad_verification_code`, ...). Other failures stay `upstream_error` | 2, 1, 3 |
| `host_oauth_app` | the gateway's, in a workspace that an app manages: it stands for the broker's `oauth_client_rejected`, `change_required` and `credential_moved`, because the OAuth app is [the pool host's](37-managed-workspaces.md#oauth-apps) and nobody in the workspace can enter one. The audit entry keeps the broker's code. The connection's `health_code` is the same after a check that fails on the host's app, and a refused call keeps the broker's code with a text that says who can help. Where the app is the managing app's own (`pool oauth-app set --owner`), its owner has to give the host the new secret; the gateway can't tell the two apart, and the log of the pool's host says it, with the connector, the client id and the managing app | none: the pool's host |
| `endpoint_unreachable` | the broker's too: no connection to the token endpoint came about (the name doesn't resolve, the connection is refused, no route, no answer in time), so it is the network of the broker's host and the code was not sent. The result page's address has the code alone; the flow's record has `detail`, the server and how it failed in the broker's fixed words, for who began the sign-in, and the broker logs the same line once. No address the name resolved to is in either. For an MCP server's own sign-in it can come already when the sign-in begins; a host that only the server's answer named is not repeated, unless the connection's fence has it | none: the broker's host |
| `request_mismatch`, `account_probe_failed` | the broker's checks after the exchange | 3 |
| `scopes_missing` | the gateway's: the service granted fewer scopes than `oauth.begin` asked for (identity scopes aside; for an MCP server's own sign-in, only the scopes the caller named, not the server's whole list). The sign-in still counts (`result=connected&reason=scopes_missing`), so nothing that works today breaks; the page warns | 1 |
| `oauth_refresh_rejected` | after the sign-in: the service refused to renew it (Refresh, below). Not a sign-in outcome: the connection's health shows the entry as the `help` of its `sign_in_expired` issue | 3 |

An older gateway doesn't know the refusal codes of the exchange or `endpoint_unreachable` here and shows a generic error for them, so upgrade brokers
first, as usual.

### Manifest versions

- **What a broker carries.** Each broker binary contains, per first-party connector, the newest manifest of every
  major it supports. Manifest **minor** versions only add ops or routes, or narrow existing ones. A change that
  removes or widens a route, an effect or a fence is a new **major** (the manifest lint (`manifest.Lint`) enforces
  it against the previous release). **Adding a raw or GraphQL tier is a minor change**: a connection's ceiling
  denies the raw tiers until its owner raises them (`raw: deny` in the creation cap), so nothing an existing
  connection runs widens; a tier that exists may only narrow (each base kept, its prefixes covered by the previous
  ones).
- **Pre-release widenings.** Before the first release the raw tiers added fence entries and OAuth scopes within
  major 1: google 1.7.0 (Drive's scopes and two fence entries), jira 1.7.0 (REST API 3, agile and Confluence's
  `/wiki/` roots), gitlab 1.4.0 (`/api/graphql`). A record's fence is resolved when the connection is created, and
  an OAuth token holds the scopes it was granted: an existing connection gets the new entries when an owner
  refreshes it (`REFRESH`, [09 Connector updates](09-connectors.md#connector-updates)) and the new scopes when it
  signs in again. Until then its requests to the new roots are refused at step 10 (`fence`).
  notion 1.12.0 and gitlab 1.13.0 added OAuth variants in the same way: a connection made before them has neither the
  `app` slot nor the token endpoint in its fence, so it can't start that sign-in until an owner refreshes it.
  google 1.16.0 added two OAuth variants that ask for less than the first; their token endpoint and `app` slot are the
  first one's, so an existing connection can use them without a refresh. linear 1.17.0 added a read-only one in the
  same way.
- **Connection records pin `connector` and `major`**, not the minor. The broker checks routes against its newest
  manifest of that major. Upgrading a broker within a major therefore needs no change to records, and it isn't a
  widening of broker-local state: the release that adds a route is itself reviewed and signed.
- **Skew.** If the gateway calls an op that the broker's manifest doesn't have yet, the broker refuses with
  `route_mismatch` and reports its manifest versions in `Hello`. The gateway hides ops a connection's broker group
  can't run in the catalog, and marks them `broker_upgrade_needed`.
- **Upgrade order:** brokers first, then gateways. The gateway supports brokers one kelso minor release behind (the
  release version, not a manifest version); older ones are shown as outdated and keep working for the ops they know.
- **Moving a write's lookups to declared reads** reverses the order. A minor that takes a write's own GET routes
  away and has the write read through declared reads instead (github 1.x `github.pull.merge`; jira and linear
  1.4.0; notion, telegram and mattermost 1.3.0) narrows the write's routes, and may add the read op it reads through. An
  old gateway sends the lookup under the write's grant, which a new broker refuses (`route_mismatch`), so such
  writes fail until the gateway is upgraded. A new gateway with an old broker sends the lookup as a read of the
  read op: a read op the old broker knows works, and one it doesn't know is refused with `route_mismatch`, which
  the gateway turns into the call's `broker_upgrade_needed` naming the read op (the write isn't sent). So upgrade
  gateways first, then brokers right after; both must run the new manifests before every such write works.
- **A new major** is a local operation (`kelso-broker connection upgrade <id> --major 2`), because it can widen
  routes. The gateway takes the major from the record the broker then reports, and offers that major's ops. One that
  doesn't know the major yet offers none until it is upgraded. The recorded version stays the old major's until the
  connection is refreshed, so the refresh says when the new major's sign-in asks for more scopes.

### Broker enrolment

A gateway can enrol brokers on its own authority: join tokens and the admin's approval of a pending broker are
gateway state. So a compromised gateway can add a broker it controls to a group and steer **new** credentials to it:

- tokens pasted into the web UI, which seals them to whatever broker key the gateway supplies;
- OAuth flows that the web UI starts at that broker.

It can't move existing credentials. They exist only in the honest brokers' stores, and replicating a `local` store
is a local operation on both hosts ([03](03-deployment-and-topology.md#rotation-and-lifecycle)). It can't steer
credentials entered locally either. The CLI seals only to a sealing key that the broker's identity key signed and
whose short authentication string, recomputed by the CLI, matches the one `kelso-broker join` printed. High-value
credentials should go through the local paths ([Putting a credential in](#putting-a-credential-in)).

### Ceiling

The ceiling is part of each connection record ([object formats](#object-formats)): narrowing at once, widening only by
the local operator. Its effective form, as `kelso-broker ceiling show` prints it and `ceiling apply` reads it (YAML
mapped one-to-one onto the CDDL):

```yaml
connections:
  con_jira_internal:
    access: read_write              # read | read_write; read refuses any non-read route
    ops: ["jira.*"]                 # op ids or "prefix.*" patterns
    raw: read                       # deny | read | allow   (raw http and graphql; read: GraphQL queries only, no sensitive field)
    mcp: deny                       # deny | read | allow   (tier-2 servers on this connection)
    root_principals: [usr_2k9]      # personal binding: grants must have chain.root in this list
    rate: { rps: 5, burst: 20, concurrency: 4 }
    # account: shown, set by the broker; require_evidence: reserved (later)
settings:
  creation_cap: { access: read, ops: ["*"], raw: deny, mcp: deny, rate: { rps: 5, burst: 20, concurrency: 4 } }
  max_inflight: 32
```

- **Within the ceiling, the broker runs what the gateway signs.** In v1 the broker checks no human approval, so a
  compromised gateway can execute any request the ceiling and fence allow. That includes every read
  ([04](04-threat-model.md#compromised-gateway)). Narrow `ops`, `access` and `raw` to what the agents need.
- **`root_principals`** is checked against the chain the gateway signs. It lists users, agents or apps. A chain starts at
  a user or at an [agent of the workspace](05-identity-and-tokens.md#agents-of-the-workspace), so an entry that names an
  app, or an agent of a person, admits nobody. A record with `scope: personal` admits only
  chains rooted at its `owner` whatever the list says (except the `oauth.complete` of a flow begun on the broker
  host, recognised by its pending state), and its creation writes `root_principals: [owner]`. So the
  personal binding holds against members who are not admins, not against whoever controls the gateway
  ([14](14-team-mode.md#shared-and-personal-connections)).
- **Rates.** Defaults are 5 requests per second, a burst of 20 and 4 concurrent requests per connection. Laptop
  brokers also cap the whole broker at 32 in flight.

## Verification order at the broker

For each `ExecRequest`, stop at the first failure and answer `REFUSED` with the code:

| # | Check | Refusal |
|---|---|---|
| 1 | COSE structure; `alg` is Ed25519 (`-19`, or `-8` from older gateways); `kid` in the pinned keyset; signature valid | `grant_invalid`, `unknown_kid` |
| 2 | `aud` = this broker; `ten` = this broker's workspace | `wrong_audience` |
| 3 | `iat ≤ now + 30 s`, `exp ≥ now - 30 s`, `exp - iat ≤ 60`, `iat ≥ boot_time` | `grant_expired` |
| 4 | `gid` not seen. Each `gid` is kept until `exp + 30 s`. Grants issued before the broker booted fail step 3, so an in-memory cache is enough across restarts. The broker reckons its boot time back from now by how long it has run, so a clock that is put right meanwhile moves it too. "Before" is in the gateway's time: the broker moves its boot time forward by how far the gateway's clock runs ahead (`Welcome.server_time`, at most 30 s), so an honest gateway's grant accepted just before a restart doesn't pass again after it. A grant whose `iat` runs ahead of the gateway's own reported clock can still replay across a restart; only the gateway can sign one, and it can sign fresh grants anyway | `grant_replayed` |
| 5 | connection known in broker-local state; store available | `connection_unknown`, `store_unavailable` |
| 6 | ceiling: access, ops glob, tier (raw/mcp), root principal, rate and concurrency ([background reads](39-long-reads.md#budget) take part of them; a ceiling that never lets one run is `ceiling_denied`, and `refusal_detail` names the setting; once they are kept out for long, that of `rate_limited` says so) | `ceiling_denied`, `rate_limited` |
| 7 | action matches: recomputed `rh` (http) or `ah`/`tdh` (mcp; an op's tool has no `tdh`) equals the grant; credential actions are allowed over the tunnel ([Who can change it](#who-can-change-it)) and name a matching change | `request_mismatch`, `change_required`, `state_mismatch` |
| 8 | manifest: method and path match a route of `op` (for `http.raw`, the manifest router classifies them), or the server and tool are a route of `op`; route kind and effects not weaker than `cls`; `read` connections accept read routes only | `route_mismatch` |
| 9 | reserved for approval evidence ([later](#approval-statement-and-checks)). A v1 broker refuses a grant that carries `appr`, so a gateway can't believe evidence was checked when it wasn't | `evidence_unsupported` |
| 10 | outbound: URL inside the slot's resolved fence from the connection record; resolve, check addresses, connect to the checked address | `fence_violation`, `ssrf_blocked` |
| 11 | send with the credential injected per the connector's auth spec; no cross-host redirects | `upstream_error` (FAILED) |
| 12 | response: size cap, decompression refused unless the connector allows it, leak scan for every form of every secret value of the connection; account id checked against the pin where the manifest declares one for the route | `response_too_large`, `account_mismatch` |
| 13 | sign receipt, append to the local receipt log, answer | — |

Property tests cover the order. A request that fails any check never reaches step 11 (no network call), and the
refusal code names the earliest failing check ([17](17-engineering-standards.md#testing)).

Every `rate_limited` refusal carries `retry_after_ms` and leaves a broker log line with the connection and the limit
that refused it (`rate`, `concurrency`, `rate group`, the broker's in-flight cap, a draining tunnel): the wait until
the next token for the rate and the rate group, a short fixed wait (250 ms) for limits a request in flight holds.
Such a request was never sent, so the gateway's op runtime waits and sends it again under a fresh grant when the
wait is short (at most 2 s; for at most 20 s a request and 30 s a run; in an approved run too, whose statement gets
back each grant no broker executed, [Held requests](#held-requests)): an op of many requests (a mail search reads
each message it lists, up to 50 requests) keeps to the ceiling's pace instead of failing midway, and a burst of
calls on one connection queues behind its concurrency instead of failing the calls that wait longest (for example 26
reads on a connection that serves 4 at a time). After four refusals in a row a request's waits double, at most three
times, spread by its exec id so queued calls don't return at once. The gateway's own in-flight limit on a broker's
tunnel refuses before sending and is paced the same way. Only those two, the busy wait (250 ms or less) and the
router's, are paced for the whole budget: a rate or rate group refusal carries its bucket's real wait and is sent
again at most 8 times, so a drained group still refuses its callers. A longer wait is the caller's `rate_limited`
with `retry_after`. Declared reads ([10](10-content-pipeline.md)) are not paced: a refused one fails its call with
`rate_limited` and the wait.

An MCP server's own limit (429) is the caller's `rate_limited` too, with the time from its `Retry-After`, or a minute. The
broker's result is `FAILED` with `upstream_error` and that `retry_after_ms`, since the request did go out; it isn't sent
again by itself. A write that got this answer is `unknown_outcome` as after any other. A 401 or 403 is the same result with
`sign_in_refused` as its `refusal_detail`: the server doesn't take the sign-in, so the gateway says what to check instead of asking to
try again.

### Held requests

An approved run can't be retried from the start: its first request may already have done what was approved (a mail
send's submission), and its statement allows `n` grants. So the broker holds a request of an approved run for its
rate tokens instead of refusing it, and a grant it refused without running doesn't count against the statement:

- **The gateway asks for it.** A held call's approved run (and an approved download handle's file step) sends each
  request with `hold_ms` (20 s) and a deadline that much later than an unapproved request's, so the request still
  has its whole execution timeout once it runs. Other runs send none and are refused at once, as before: an agent's
  call learns the connection is busy and backs off with `retry_after`, which holding it would hide, and a held
  request keeps a tunnel slot, a concurrency slot and a place in the broker's in-flight cap while it waits (approved
  runs are few, and each holds at most 20 s). A broker before `hold_ms` ignores it and refuses.
- **The broker holds within the deadline.** At step 6 a request with `hold_ms` that finds no token in the
  connection's rate or its rate group, but would have one within its hold, takes the token ahead of its time (the
  bucket goes into debt) and runs when the later of the two is due. Its hold is at most `hold_ms`, at most 60 s, and
  only while the grant's execution timeout (`lim.tmo`, 30 s by default) still fits before the request's deadline and
  the grant (`exp` plus the 30 s skew) is still valid; a request whose token is due later is refused at once with
  the wait, taking nothing. Concurrency and the broker's in-flight cap are never held (a slot frees when a request
  ends, which the broker can't foresee): those refusals are short busy waits the gateway paces.
- **First come, first served.** A held request's token is taken when it arrives, so calls, polls and other held
  requests after it wait behind it: a busy group can't starve it, and polls (which take only what leaves the calls'
  reserve) come after it. It keeps an urgent poll's claim: it is due when the group would hold the claim and one more,
  and the poll is admitted when the group holds its claim, as without it
  ([23](23-events-and-watches.md#cadence-budgets-and-backoff)). A bucket in debt is never evicted.
- **Ending.** When the broker stops (or the request's context ends) before its token is due, the request is refused
  `rate_limited` with reason `broker stopping` and its tokens go back; when the gateway cancels it (`Cancel`: its
  caller gave up), it ends the same way with reason `canceled`, since it hasn't reached the service. A held request
  refused at steps 7–9 gives its token back too. Each held request that ran leaves a log line
  (`request held for its rate`, with the connection, the limit and how long it waited); each refusal's line carries
  `hold`, the hold it had, so a `retry_after` above it reads as a wait that didn't fit before the deadline.
- **Unexecuted grants go back.** A grant the router refused before sending (not an upload step's, whose body may
  have started), or the broker refused `rate_limited` or `endpoint_unreachable` (a mail verb whose connect failed,
  before any byte of it left: [32 Unreachable servers](32-mail.md#unreachable-servers)), ran nothing, so the gateway
  gives it back to the statement (`ApprovalService.ReturnGrant`): `n` counts the grants a broker may have run, and
  an approved run is paced as any other. A grant that may have run (an answer, a failure, an unknown outcome) stays
  counted. An approved handle's file step is counted only once the broker answered ([25](25-files.md#approvals)), so
  one it refused `rate_limited` isn't counted at all. Its refusal receipt is still on the call's entry (`receipts`),
  so reconciliation is unchanged: the refused grant reconciles with its refusal receipt, as any run's paced retry
  does.
- **A returned grant is proved.** The gateway takes the refusal from the broker's signed receipt, not from the frame
  alone: the frame's receipt must verify under the broker's identity key and name the broker, the grant, the request
  hash and the call (as every receipt is checked), with `out` `refused` and the frame's refusal as its `ref`. A
  frame whose receipt is missing, forged or says anything else leaves the grant counted, and the gateway logs why
  (`approved grant kept counted`). `endpoint_unreachable` always needs its receipt: it comes after the rate limiter,
  where the broker signs every refusal (one whose receipt the broker couldn't log comes without it, and its grant
  stays counted). A `rate_limited` refusal without a receipt still goes back: the broker's tunnel refuses a busy
  request (its in-flight cap, draining, buffered bodies) before it verifies the grant, and a full replay cache's
  refusal (step 4) and the limiter's refusals beyond the receipt budget are only tallied
  ([Verification order](#verification-order-at-the-broker)), so none is signed. All come before any execution, and
  returning such a grant can't hide one: every request a broker runs has its receipt in the broker's log, which
  reconcile matches against the gateway's entries, so a broker that ran a request and answered it as refused shows
  up there (a `receipt_mismatch` for the call's last grant, a learned execution for an earlier, paced one). A
  `rate_limited` refusal that does carry a receipt is proved like any other, and so is an approved handle's file
  step refused `rate_limited` before it is counted. `endpoint_unreachable` counts for every action kind, not only
  the mail verbs that send it today: on an execution it means the broker's connect failed before any byte of the
  request left, and the broker's signed receipt binds it to that claim. (An identity probe also reports a sign-in
  that didn't answer in time as `endpoint_unreachable`, after its connect; a probe is a credential action, which no
  approved run sends.)

- **Which refusals sent nothing.** `reached_service: no` ([13](13-public-api-and-integrations.md)) needs more codes than a
  returned grant, and the same proof. For any action the broker gives these only before it connects: `rate_limited`,
  `endpoint_unreachable`, `grant_invalid`, `unknown_kid`, `wrong_audience`, `grant_expired`, `connection_unknown`,
  `ceiling_denied`, `local_only`, `request_mismatch`, `xfer_mismatch`, `change_required`,
  `state_mismatch`, `evidence_unsupported`, `sender_not_allowed` and `provider_rule`. For a request over HTTP or a mail verb also
  `fence_violation`, `ssrf_blocked`, `credential_missing`, `credential_moved`, `use_not_permitted`, `store_unavailable`,
  `oauth_refresh_rejected`, `oauth_client_rejected` and `conflict`; in a session with an MCP server these can follow its
  first request. Every other refusal may have come after a request, and leaves it unknown. A code belongs here only while no path of the broker gives
  it after sending: an error of an HTTP call that has sent a request is never signed as one of these refusals. A tool call that
  writes at a remote MCP server is an unknown outcome after any answer but the tool's own, a 401 included. One
  exception: the owner's decision on held mail, which reads the mailbox and then may not be stored (`store_unavailable`); it
  is no operation, and its answer says nothing about what was sent. Except for `rate_limited`, a refusal without a receipt
  leaves it unknown too. The broker signs none for steps 1 to 4 (`grant_invalid`, `unknown_kid`, `wrong_audience`,
  `grant_expired`), and for steps 5 and 6 only within its budget. None of this changes how many grants an approval has left.

### The use and a provider's rule

Step 8 begins with the rules a service has about AI agents ([09](09-connectors.md#a-providers-rule)). The broker takes them
from its own manifest and goes by its own clock. A request, a mail verb or a tool call that such a rule keeps off its way is
refused with `provider_rule`, before anything is sent, and `refusal_detail` names the provider, the date and the place where the rule
stands. The use is the gateway's word, in the grant (`use`): the broker can't know
who holds a token. A grant without it counts as an agent's, so a gateway that is older than its broker gets refusals and never
more than the rule allows.

The broker asks again for every request as it goes out: for one that waited, one sent again after a renewal, one that follows a
redirect, and those without a grant. A poll and a stream go by the use of their source
([23](23-events-and-watches.md#source-records)); a stream for both uses goes on for those that may. A stream that is open when a rule begins delivers nothing more and ends at the
host's next look at its sources, at most 30 seconds later. A call whose first request was answered 401 before the rule began, and
whose second one the rule stops, ends with that 401; one whose redirect it stops fails like any refused redirect. A renewal, an account check and an action on a stored credential, its
destruction among them, are no calls of an agent: a rule doesn't touch them.

### The app and the consumer

After step 8, once the slot and the route are known, the broker asks whether the consumer the grant names may use this
slot's credential ([40](40-oauth-app-use.md#where-it-is-decided)). It asks with the credential that is about to be sent,
so again after a renewal, and also for a file host's link and an upload that carry no credential. A poll and a stream ask
for the consumers of their sources. If the answer is no, nothing is sent: `use_not_permitted`, and `refusal_detail` is
the reason. Two things refuse today: a withdrawn consent, and on a hosted install a credential that somebody made for
another consumer. If the host's list can't be read and the use would be refused, the answer is `store_unavailable`.
An account check, a renewal and a revocation don't ask. The consents are in every state report (`ConsentReport`), with
a number that orders those of one run, so the gateway can decide about [what it has
already](40-oauth-app-use.md#where-it-is-decided). For that the result of an MCP action names the `credential_slot` that
the session used.

**Planned:** whether the app that made the credential may be used for this at all, for the services that tie a use to it.
Later the limit that a ceiling sets belongs to the account, so that [several connections to one
account](40-oauth-app-use.md#several-authorizations-for-one-account-later) are possible and none gets round it. Until
then the broker refuses a second one as today. The first service that is bound comes with a protocol number of its own.

## Outbound

Inside the broker:

- **Fence**: each credential slot has hosts and path prefixes it may be sent to: the resolved fence in the
  broker-local connection record, e.g. `https://api.github.com/`, with the OAuth token URL as an exact entry
  ([Broker-local state](#what-is-broker-local)). The check runs on the parsed URL before injection; userinfo,
  sibling paths and encoded tricks are refused.
- **SSRF guard**: resolve, then connect only to the checked address with the original Host/SNI. Always deny
  link-local and metadata (`169.254.0.0/16`, `fd00:ec2::/32`, …). Deny loopback, RFC 1918, CGNAT `100.64.0.0/10` and
  ULA `fc00::/7` unless the fence names the private host. (R1 brokers keep the allowed private hosts in one local
  list set at join, `--allow-private-host`, and require the fence to name the host too; no R1 manifest has a
  configurable host, so a connection created over the tunnel can't point at one.) IPv4 embedded in IPv6 (NAT64,
  6to4, IPv4-mapped, Teredo) is checked as IPv4.
- **Redirects**: none across hosts. Same-host redirects only if the op allows them, only for GET and HEAD (step 8
  checked the first request's route and access; a 307 or 308 would resend a write elsewhere), re-checked against the
  fence.
- **Leak scan**: every secret value of the call's connection (the injected credential, every other slot's values
  such as a stream slot's token, OAuth refresh tokens and an app's client secret, and a live socket ticket), in raw,
  base64, base64url, hex and URL-encoded forms, is replaced with `‹redacted›` in headers and bodies of the response;
  a stream's pushed messages are scanned the same way. Compressed bodies are refused, because they can't be
  scanned, unless decompressed by the broker. Hits are counted in the receipt. To scan for other slots without
  opening them on every call, the broker keeps their decrypted values in memory, dropped on rotation or deletion and
  after ten minutes without a call of the connection.
- **Header hygiene**: `Set-Cookie` and auth challenges are dropped from responses. Only the connector's allow-list
  of request headers passes.
- **Signed credentials** (AWS SigV4 and similar) are signed inside the broker. The fence includes service and
  region.

## Receipts

```cddl
receipt = {
  v: 1, brk: tstr, gid: bstr, call: tstr,
  rh: bstr .size 32,
  st: uint,                        ; upstream HTTP status (0 if none)
  out: "ok" / "refused" / "failed" / "unknown",
  ? ref: tstr,                     ; refusal code
  ? aid: tstr,                     ; approval id, when the call was approved
  ? acct: tstr,                    ; service account id used, where known
  respd: bstr .size 32,            ; SHA-256 of the response body as returned to the gateway
  t0: uint, t1: uint,              ; ms timestamps
  scrub: uint                      ; leak-scan replacements
}
```

From R2 the broker signs receipt `v: 2`: version 1 plus `op` and `con`, the op (the tier name for raw and MCP
calls: `http`, `graphql`, `mcp`, which the CDDL comment lists without `mcp`; the action for credential grants) and
connection the grant was for, and for a poll of a source its `src` ([23](23-events-and-watches.md),
`api/cddl/receipt.cddl`), so reconciliation catches an entry that describes an execution as another op or
connection. A file step's receipt is [`v: 3`](25-files.md#receipt-v3).

**Receipt `v: 4`** has no open hash of content: one salted commitment stands for the hash of the request, that of the answer,
the account's id and a file step's hosts. The broker sends these values and the salt beside the receipt
(`ExecResult.receipt_opening`, for a streamed file `ExecTrailer.receipt_opening`) and keeps neither. It also names the
grant's consumer (`csm`). A broker writes it to a gateway whose `Welcome.receipt_version` is 4, and the earlier versions to
any other ([12](12-audit-log.md#the-receipt)). Verifiers accept every version.

Signed with the broker's identity key. The broker appends receipts to its own hash-chained log
([12](12-audit-log.md#broker-receipt-log)). The gateway stores the receipt hash in its audit entry. Reconciliation
compares the two ([12](12-audit-log.md#reconciliation)).

Brokers that keep no local state (`gateway-sealed` pools) can't keep that log themselves. Storing their receipts only in
the gateway's database would make reconciliation compare the gateway with itself. Such brokers therefore also ship
receipts to a **receipt sink the workspace chooses**: an object-storage bucket, a webhook or a witness-style log. If no
sink is configured, the trust page and the health view say that reconciliation is not independent.

## Credential store

| Mode | Where ciphertext lives | Key | Use |
|---|---|---|---|
| `local` (default) | an embedded store on the broker host (bbolt file, 0600) | broker store KEK through `KeyWrapper`: OS keychain, TPM-sealed, PKCS#11, OpenBao transit, or a passphrase-derived file key | keys stay on the host |
| `gateway-sealed` (planned, broker pools) | rows in the gateway's Postgres, opaque to the gateway | per-workspace KMS key usable only by the broker pool's runtime identity | stateless, horizontally scaled brokers |

On Unix the broker opens the `local` store only if it is a regular file owned by the broker's user with mode 0600, in a
directory others can't write to. **On Windows, R1 does not check the file's ACL**: the file inherits the ACL of the
state directory, so the operator must put the state directory where only the broker's account can read it (the
default per-user profile directory is). Checking the ACL (owner and no access for other principals) is an open
item ([known limits](../roadmap.md#known-limits)).

Both use envelope encryption: a fresh AES-256-GCM DEK per secret version, AAD binding
`workspace, broker group, connection, slot, kind, version` with length framing
([11](11-data-model-and-keys.md#aead-framing)).

In `gateway-sealed` mode the broker asks for ciphertext with a `StoreGet` frame, keyed by credential id, and the
gateway answers with a `StoreBlob`. The gateway cannot open the ciphertext, and an RLS bypass or a database dump
yields only ciphertext. The gateway can, however, serve an **older** ciphertext of the same credential (a rollback).
The AAD binds `version`, but a stateless broker doesn't know the latest version. The partial fix: each write also
stores a `credential-head` (credential id, version, ciphertext hash), signed with a pool key that only the broker
pool's runtime identity can use. Pool brokers cache the highest version they have seen per credential and refuse
lower ones. Residual: after a full pool restart, a rollback to an older version can't be detected. So rotation
should always revoke the old secret at the service where the service allows it. Pools are for a gateway and brokers
run by one operator, who is already trusted with more than this
([03](03-deployment-and-topology.md#data-visibility)).

### Putting a credential in

| Path | Flow | What the gateway sees | Trusts the gateway? |
|---|---|---|---|
| Local prompt (strictest) | `kelso-broker credential set <connection>` on the broker host | nothing | no |
| Local OAuth | `kelso-broker oauth start <connection>` on the broker host: the broker creates `state` and the PKCE verifier, and prints or opens the authorization URL. The provider redirects to the gateway callback, and the gateway forwards the code to the broker that owns `state` (`oauth.complete`). The broker exchanges the code with the app's client secret, which it also holds, and stores the tokens | the code and `state` (useless without the verifier and client secret); account metadata | no |
| OAuth from the web UI | the same, but the gateway sends `oauth.begin` over the tunnel (a grant). The account pin and the account index still hold: a code for another account, or for an account another connection holds, is refused | as above | **partly**: a compromised gateway chooses which broker runs the flow, so it could start it at a broker it enrolled ([Broker enrolment](#broker-enrolment)). It can't switch an existing connection to another account |
| Token pasted in the CLI | the CLI encrypts the secret to the broker's X25519 sealing key with **HPKE** (RFC 9180, `DHKEM(X25519)`, `HKDF-SHA256`, `AES-256-GCM`), sealing only to a sealing key signed by the broker's identity key, after recomputing the short authentication string itself ([Registration](#registration)). The HPKE `info` is `"kelso-entry-v1" ‖ number ‖ ten ‖ brk ‖ con ‖ slot ‖ destination` (each part length-prefixed), so a blob can't be used after the broker's number has ended, for another workspace, broker, connection or slot, nor for [another server](#a-credential-is-for-one-destination), and the broker takes it [for one change only](#a-sealed-entry-is-for-one-change); the broker opens with the values of the `ChangeProposal` and its own record, and refuses a mismatch (`seal_mismatch`). The blob travels in a `ChangeProposal` through the gateway | ciphertext only | no for the secret; the gateway can drop or delay the change |
| Token pasted in the web UI | the same sealing, but in a gateway-served page | ciphertext only | **yes**: a compromised gateway's page could capture the token before sealing, or seal it to a broker it controls. The UI says so and offers the local or CLI path |
| Refresh | inside the broker, before a call or a check (`check` probes the renewed credential) when the token expires within 60 s, or once after an auth error; rotated refresh tokens are committed and read back before use. It needs no manifest setting: the broker keeps a refresh token whenever a token answer carries one (GitHub: always for an OAuth app registered from 5 January 2027 on, for an older one only with "Expire user access tokens" on, which its setup guide asks for). When the answer to a renewal is lost, the broker can't know whether the service spent the refresh token, so later calls post it again: one at a time, the first at once, the next after 5 s, twice as long each time up to 1 min; until then a call that needs the renewal ends in `upstream_error`. If the service did spend the token, it refuses. A refused renewal is not posted again for that credential (a refusal of the client: until the `app` slot changes too), and from then on every call or check is refused without being sent: `oauth_refresh_rejected` (the refresh token expired or was revoked, e.g. Google's 7 days for an app in Testing; the gateway's health shows `sign_in_expired` with the setup guide's explanation) or `oauth_client_rejected` (the app's client). The renewed token's expiry and scopes go to the gateway in the next state report: a service may renew with fewer scopes than before ([09](09-connectors.md#manifest), op scopes) | expiry and scopes | no |

#### A credential is for one destination

The person who types a credential does it for the servers they see, so the credential goes to those or nowhere. A
connection's **destination** is its connector and major, its config and its fence, written as sorted lines
(`brokerlocal.ConnectionRecord.Destination`: `connector gitlab 1`, `config host=git.example.org`,
`fence default https://git.example.org/api/v4/`). A file host with `cred: inject` ([25](25-files.md)) gets the credential
too, outside the fence, and is a line of its own (`files default https://uploads.github.com/`). The record doesn't hold
these: gateway and broker each take them from their manifest of the connector, and a new or changed one needs a new major
(`compat_files_inject`, `compat_files_host`).

- **Before the secret is typed**, the client gets the destination and shows its servers, the file hosts apart ("also sends
  it to … for files"): the CLI and the web admin with
  the seal target, `kelso-broker credential set` from the broker's own record.
- **The secret is bound to it.** The CLI and the web admin seal under those lines; the host command sends them along with
  the secret. The broker opens or takes the secret only while its record has the same destination, tries it at no other
  server, and compares again in the transaction that stores it. The same holds for a sign-in from its start.
- **A changed host or fence** in between ends in `seal_mismatch` (`request_mismatch` on the host and for a sign-in), and
  the person checks the server and enters the credential again. A narrowed fence and a connector update count as a change.
  The account, the ceiling and the status don't.

- **It holds while the credential is stored.** The broker keeps, encrypted with a pasted token, password or app secret,
  the servers it was entered for: scheme, host and port of each fence entry and file host of its slot, and of the token
  endpoint's for the app's secret. Before each use (a call, a check, a renewal, the start of a sign-in, sharing the app with another
  connection) it compares them with the record it acts on. A server that isn't among them, after a config change or a
  connector update, ends the use: `credential_moved`, nothing is sent, and `refusal_detail` names the old and the new
  server. Fewer servers, or another path on the same ones, change nothing.
- **One place hands it out.** The store gives a credential's plaintext only for a server that is named with it, the one the
  request goes to, and refuses a server the credential wasn't entered for (`store.Credential.SecretFor`). So a retry, a
  redirect, a file step, an identity probe or a new way of sending can't skip the comparison. The few uses that send
  nothing (finding the secret in an answer) are listed in a test, which fails when one is added.
- **A slot is checked at its own servers.** The MCP server's own slot has no identity probe, when a credential is stored or
  checked later: the service's API isn't where it was entered for. Such a check says only that the credential is there and
  not moved, so the gateway answers with that alone (`slot_check`) and leaves the connection's health as the last probe
  left it. A stream's own slot (Slack's app token) is tried, with the stream's connect call, but that says nothing about
  the connection's own credential either: its outcome is a `slot_check` too.
- **It isn't deleted.** Entering it again binds it to the present servers, and a connection that goes back can use it
  again. `kelso-broker connection set`, `upgrade` and `list` say which credential to enter again (`enter_again`), the
  refresh's step-up screen says it before the change, and the gateway's health after it. The health is that of the connection's own credential: for the MCP server's slot and a
  stream's, a check of the slot says it.
- **A credential stored before brokers recorded this** gets the servers its connection's record has at the first start
  that does. From then on it is bound like any other.
- **Going back to an older broker** isn't possible with the stored credentials: a broker from before this can't read one
  that has servers recorded, so nothing is sent, and it can't replace one until it is deleted. The newer broker reads them
  again. A credential the older broker stored itself gets, at the newer one's next start, the servers its connection has by
  then.
- **A changed TLS pin or login name** (mail) is no other server: the credential stays.
- **A sign-in's tokens** aren't compared this way: nobody typed them for a server. The broker refuses to change the
  config to another host or port, a file host's included, while it holds one, and a connector update that adds a server keeps it.

A gateway that names a false destination gains nothing: the broker compares with its own record. In the web admin the page
itself comes from the gateway, so there this protects against a change, not against the gateway.

For high-value credentials, use the local prompt or local OAuth.

#### A sealed entry is for one change

The [managed staged-input path](37-managed-workspaces.md#typed-secrets-on-the-staged-path) reuses the sealing suite
and framing with a separate number namespace. It binds a try before probing, never routes through ordinary
credential.put and cannot make a secret live before activation. Its unspent number ends at restart, but its durable
thirty-minute session can prepare another. The gateway-served browser page has the same origin trust limit as the
web admin: the normal handler sees ciphertext, but malicious page-serving code could read plaintext before sealing.

A seal binds a credential to its place, not to the moment it was entered. So the broker remembers a SHA-256 of each
sealed entry that opens, as soon as its proposal comes and not only with the grant. The entry gets its number then: that of
the [consent](40-oauth-app-use.md#what-an-entry-cant-do) it is once its credential is stored. So a grant that comes after a
withdrawal makes no new consent of it. Sealing is random, so the digest says nothing about the credential, and the same one
entered again is a new entry.

- **The same bytes under another change** are refused with `entry_used`, and the person enters the credential again. This
  holds also when the first change failed.
- **The same change again,** after a lost answer or a restart, is the one act it was. If its credential is stored, the
  answer is that, and nothing is stored a second time, also when both run at once. If it isn't yet, the change goes on,
  one with a number only while it waits for its grant.
- **The newer one wins.** An entry is refused too once the slot doesn't hold the same credential as when it came, or a
  newer entry has come for it, whether that one was stored or not. Deleting the credential on the host ends the entries
  that aren't stored yet. The person can always enter the credential again.
- **The digests go with the connection** when the broker deletes it. A store restored from a backup doesn't know the
  newest ones.
- **A number of the broker says from when an entry is.** Before the credential is sealed, the gateway asks the broker
  for one (`EntryNumberRequest`), and the client binds it into the seal. It is random, so nobody can seal ahead for a
  later one. The broker keeps the open ones in memory only. One is good for one entry in one slot, for ten minutes at
  most, and ends earlier with a withdrawal on the connection, another credential in the slot, a deletion on the host
  or a restart. An entry whose number has ended is refused with `entry_ended`, and an entry without a number isn't
  taken. An entry that came in time waits two minutes for its grant, and that too is in memory only. So after a
  restart, or in a restored store, an entry that came and was never stored is refused, and only a stored one is still
  answered as the act it was. The broker gives no number where it would refuse the entry anyway.
- **Nobody's number ends because somebody else asks for one.** A slot has four open numbers, and a fifth ends its own
  oldest. The broker keeps 16,384 in all and gives none beyond that (`rate_limited`). One person gets 1,024 in ten
  minutes from the gateway, over all connections, sessions and agents, and is then told to try again later, so that one
  person doesn't use up what the others need. Each gateway counts this for itself and in memory: several gateways give a
  person that many each, and a restart begins the count anew. The broker's own limit holds in any case.
- **The digest of an entry goes after 24 hours,** or when the slot has got many newer ones. The number refuses the entry
  from then on, also as the same change.
- **The person never reads about numbers.** The page and the CLI fetch one when the credential is typed, just before
  they seal it. If it ends all the same, they seal once more with a new one and ask for the confirmation again, since
  that is for the sealed bytes; nobody types the credential twice for it. A second time, the refusal says that storing
  took too long or that something changed, and to enter the credential again. A broker that isn't connected is told
  before anything is typed, because it gives no number.
- **Only who may put the credential gets a number** from the gateway, because a new one can end the oldest open one.
- **Entries without a number:** a credential entered on the broker's host isn't sealed and needs none of this. A
  broker pool takes no sealed entries. The gateway's [keyring export](16-operations.md) uses the same suite, but goes
  to no broker.
- *Built.* What stays open is in [04](04-threat-model.md#compromised-gateway).

## Tier-2 MCP servers next to the broker

Third-party MCP servers run **next to the broker**, because their egress needs the credential swap
([09](09-connectors.md#tier-2-sandboxed-mcp-servers)). They don't run *inside* it. Sandboxes, the MCP client and the
sandbox runtime are third-party-facing code, and they would break "the broker is small" if they shared its process.

- **`kelso-sandboxd`** is a separate process and binary on the broker host, under its own OS user. It starts servers
  with a `SandboxRuntime` (gVisor `runsc`, rootless Podman, Firecracker), speaks MCP to them over stdio or a local
  socket, and holds only dummy credentials. It never sees a real secret, a grant key or the broker store.
- **The broker** exposes to `kelso-sandboxd` one narrow API on a unix socket: an egress proxy. Each outbound request a
  server makes during a call goes through it. The broker checks the request against the connection's fence, the
  call's `egress` class (a `read` call can't `POST`), the ceiling and the leak scan. It replaces the dummy with the
  real secret only toward fence hosts.
- **A tool call** arrives at the broker as an `mcp` action. The broker verifies the grant (the same order, steps 1–9)
  and hands the call to `kelso-sandboxd`, which returns the result.
- Each egress request gets its own receipt, linked to the call's `gid`.
- **A sandbox escape** gives the attacker the `kelso-sandboxd` user on the broker host. It doesn't give the broker's
  store or keys, as long as OS users are separated. Hosts that also hold high-value credentials should run tier-2
  servers on a separate broker group ([04](04-threat-model.md#residual-risk-register-top-items)).

## Later: broker-verified approvals (hybrid placement)

**Not in v1** ([ADR-0022](../adr/0022-broker-verified-approvals-later.md)). In v1, every approval happens in the
gateway: the web UI and the CLI. A compromised gateway can't read or take credentials, but within fences and ceilings
it can execute actions through the broker. Broker-verified approvals close that gap. They matter most in the hybrid
placement (P3), where the gateway and the broker are run by different parties. The v1 seams are:

- the grant's optional `appr` field;
- the reserved step 9 of the verification order;
- the reserved `ApprovalOffer` and `EvidenceReport` frames.

### The setting

There is **no policy layer at the broker**. Policy stays in the gateway. A broker gets **one setting** per connection
or broker-wide:

```yaml
require_evidence: none | critical | writes
```

- `critical` covers routes whose manifest declares a critical effect (`destructive`, `money`, `security`,
  `irreversible`). It reuses the risk class that connector manifests already declare per operation. The broker reads
  it from its own copy of the manifest, not from the grant.
- On personal connections, the evidence must come from the connection's owner.
- The gateway can read the setting and raise it. Lowering it is broker-local: the local operator, or a change statement
  from approvers (below).

### Approvers the gateway doesn't serve

A passkey signs an opaque hash, and the OS prompt names only the relying party. If the gateway served the program that
shows the approval and computes that hash, a compromised gateway could show one action and get a signature over
another. So evidence that brokers accept must be signed in an **approver whose code the gateway doesn't serve**, and
that approver **renders from the exact bytes it hashes**. The candidates are:

- **a CLI approver:** it fetches the statement and request bytes, recomputes the hashes, and signs
  with a security key over CTAP2 or Windows' WebAuthn API;
- **a small page served by the broker itself** on its own origin;
- **an independent open approver app.**

Which of these to build is decided when the feature is scheduled. Whichever is built must be open source
([15](15-open-vs-cloud.md#promises)).

**Each action is still approved exactly once.**

- The gateway knows which approvals the setting covers. It routes them straight to the approver, and its own UI and
  notifications only link there.
- The approver's evidence also settles the gateway's approval.
- A gateway approval never substitutes for broker evidence.

### Approval statement and checks

The statement and batch formats are the v1 ones ([Approval statement](#approval-statement)); brokers verify the
same bytes the gateway already verifies and logs.

The broker checks:

- **Signature.** The challenge is `SHA-256("kelso-approval-v2" || st)`. The broker checks the WebAuthn type, the
  challenge, the `origin` against the approver origins pinned for that credential, `rpIdHash`, UP and UV, and the
  signature. Sign counters are advisory.
- **Fields.** The statement must match the grant and the broker: `brk`, `con`, `op`, `root`/`ch`, and the time window.
- **Binding.** `rh` for `wire: single`, otherwise route, `bind` and `bh`.
- **Consumption.** `(aid, nonce)` is recorded durably before sending and kept until `exp + 60 s`. At most `n` grants
  use it. One named broker means no shared replay state is needed.
- **Quorum.** Distinct pinned users. Several keys of one user count once.

The policy version is deliberately absent. The broker can't evaluate policy, so a version the gateway asserts adds
nothing.

### Approver pins and remote changes

- **Pins.** Approver keys are pinned at the broker with their allowed origins. The first approver is pinned by the
  local operator, after the user compares a short authentication string. Adding a new user needs the local operator
  or approvals from `configure_quorum` distinct pinned users, and the new key never counts toward that quorum.
  Adding a key for an existing user needs that user's existing key, plus the other users of any quorum.
- **Change statements.** With pinned approvers, widening broker-local state no longer needs the local operator. A
  **change statement** carries the kind, the object, `prev` and `new` digests, a nonce and a short expiry, with
  evidence from the `configure` quorum. Examples: creating a connection with a configurable fence, raising a ceiling,
  moving the account pin, installing a manifest, lowering `require_evidence`.

### Reaching an approver at the broker

If the approver is a page served by the broker, the gateway must never serve or relay its code. The candidate paths
are:

- **Loopback** on the broker host. A phone can sign through the browser's cross-device sign-in.
- **A private listener**, opt-in, on a tailnet, LAN or company VPN interface.
- **An optional open layer-4 relay** for phones anywhere. The relay forwards TLS that ends at the broker. The name is in
  a domain the customer controls. Certificate issuance is pinned to the broker's ACME account (CAA `accounturi`,
  RFC 8657), and the broker watches Certificate Transparency for its name.
  - The relay **may** see connection metadata and drop connections.
  - It **may not** terminate TLS, hold a key for the name, or serve or change any byte.

## Failure behaviour and versioning

- **Protocol versions:** `Hello.protocol_versions` / `Welcome.selected`. A gateway and a
  broker without a common major refuse each other here, before any other frame. Brokers are upgraded independently, so
  from the first release on the gateway supports the current and the previous major
  ([17](17-engineering-standards.md#versioning)). [36](36-contracts.md#how-a-contract-may-change) says how the
  protocol may change.
- **Timeouts:** the grant's `lim.tmo` (default 30 s, max 120 s). On timeout of a write the result is
  `UNKNOWN_OUTCOME`, and the gateway never retries `at_most_once` writes. The same holds for a write whose response
  fails a step-12 check (`response_too_large`, `account_mismatch`, an undecodable body): the request reached the
  service, so the status is `UNKNOWN_OUTCOME` with that refusal code, never `REFUSED` or `FAILED`, which mean nothing
  was executed.
- **Cancellation:** `Cancel{exec_id}` aborts if not yet sent upstream. Once sent, the outcome is whatever happens.
  R1 brokers honour Cancel only while the request body is still arriving (the answer is `FAILED`). Once an execution
  is dispatched it runs to completion, even if it is still waiting on the rate limiter or a token refresh: never
  wrong, only narrower than this rule.
- **Drain:** before gateway instance shutdown, `Drain` lets in-flight work finish (≤ 30 s) and the broker
  reconnects elsewhere.
- **Refusal codes are part of the API** ([13](13-public-api-and-integrations.md#errors)). A broker refusal reaches
  the caller as `broker_refused` with the code, and is an audit entry.

## Why this format, not macaroons, Biscuit or JWT

| Option | Why not (here) |
|---|---|
| Macaroons | holder-side attenuation with caveats is the strength, and kelso doesn't need it: the gateway mints each grant for one broker and one request. HMAC verification needs a shared key, while kelso needs public-key verification with keys pinned at the broker |
| Biscuit | public-key, attenuable, Datalog policies; strong design, but its value is offline attenuation and embedded policy, neither of which the gateway → broker hop uses. The Go implementation lagged the spec (third-party blocks, v3.2) in 2026, and a Datalog engine in the broker grows its TCB. Reconsider for **client-held** capability tokens later |
| JWT / JWS | workable, but JSON canonicalisation, `alg` confusion history and string-typed binary hashes make it worse for request binding; COSE/CBOR is compact, deterministic and has mature Go libraries (`fxamacker/cbor`, `veraison/go-cose`) |
| HTTP Message Signatures (RFC 9421) | binds an HTTP message, but the grant must also cover non-HTTP actions (tool calls, credential ops) and travel with approval evidence |

The grant is deliberately boring: one signer, one audience, one action, one minute.
