# 03. Deployment modes and multi-broker topology

All modes run the same components ([02](02-architecture.md)) from the same signed images. A mode is only a
choice of **where** each component runs and **who operates** it. Nothing in the code branches on the mode. The
differences are configuration, plugin endpoints and which `KeyWrapper` backend is used
([ADR-0016](../adr/0016-one-architecture-many-placements.md)).

## Placements

| Id | Name | Gateway + screening + Postgres | Brokers | Typical user |
|---|---|---|---|---|
| **P1** | Self-hosted | you | you | solo developer, small team, air-gapped company |
| **P2** | Hosted | a hosting operator | the same operator | someone who trusts the operator with everything |
| **P3** | Hybrid | a hosting operator, or another team | you (any number) | a team that won't hand over keys, or whose services sit on private networks |

P1 is what kelso supports today. P2 and P3 describe what changes when someone else runs the gateway; approvals that the
broker verifies itself, which P3 needs to protect actions as well as keys, are planned
([06](06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement)).

One workspace can mix broker placements: a personal-mail broker on a laptop, a corporate broker inside the VPN and a
broker next to the gateway for public SaaS can all serve the same workspace at once.

```mermaid
flowchart TB
  subgraph host[Where the gateway runs]
    GW[Gateway]
    CB[Broker: public SaaS]
  end
  subgraph corp[Company network]
    BC[Broker: corp-vpn]
    JIRA[(Internal Jira)]
  end
  subgraph laptop[A user's laptop]
    BL[Broker: personal]
    MAIL[(Personal mail API)]
  end
  SaaS[(GitHub, Slack, …)]
  CB -- tunnel --> GW
  BC -- tunnel, outbound only --> GW
  BL -- tunnel, outbound only --> GW
  CB --> SaaS
  BC --> JIRA
  BL --> MAIL
```

## Data visibility

Who can see each kind of data, by placement. "Sees" means the party's software processes it in plaintext, so
an operator with full control of that party's infrastructure could read it.

| Data | P1 self-hosted | P2 hosted | P3 hybrid |
|---|---|---|---|
| Service credentials (plaintext) | your broker only | the operator's broker only | **your broker only** |
| Credential ciphertext | you | the operator | you (broker store) |
| Request content (op inputs, write bodies) | you | the operator's gateway | **the operator's gateway** (passes through), your broker |
| Response content (what services return) | you | the operator's gateway | **the operator's gateway** (passes through) |
| Approval previews (diffs, message text) | you | the operator | the operator |
| Pseudonym vault, withheld items | you | the operator (encrypted under workspace keys) | the operator (likewise) |
| Policies, rules, members | you | the operator | the operator |
| Audit entries (metadata, summaries, no bodies) and checkpoints | you, witnesses | the operator, witnesses | the operator, witnesses |
| Broker receipts | you | the operator, plus the workspace's receipt sink if configured ([06](06-broker-protocol-and-grants.md#receipts)) | you (broker log) and the operator (copy) |
| Text sent to model plugins (classifier, judge, model masking) | only if you enable a plugin | as the operator configures it | as the operator configures it |

Rules that keep the table true:

1. **A gateway never asks a broker for anything but grant execution.** The tunnel protocol has no
   message that returns a credential, a store dump or a key ([06](06-broker-protocol-and-grants.md#messages)).
2. **The gateway can't decrypt credentials.** Gateway and broker never share a key-encryption key
   ([11](11-data-model-and-keys.md#key-hierarchy)).
3. **Model plugins are explicit.** A plugin endpoint outside the gateway's placement is shown in the UI and the
   audit log as a data flow ("text from connection X is screened by model Y at Z").

What P3 does **not** protect ([04](04-threat-model.md#compromised-gateway)):

- **Content in transit.** Content passes through the gateway in memory.
- **Ceiling-allowed actions.** A malicious or compromised gateway can make a broker run any request
  the broker's **ceiling** and fence allow, reads and writes alike. Approvals are gateway decisions in v1.
  Broker-verified approvals, with evidence signed in an approver the gateway doesn't serve, close this for writes
  ([06](06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement)).
  Until they ship, keep the ceilings narrow.
- **Credentials entered through gateway-served pages.** Credentials pasted into, or OAuth flows started from, those
  pages trust the gateway's operator. The local paths don't: `kelso-broker credential set` and
  `kelso-broker oauth start` ([06](06-broker-protocol-and-grants.md#putting-a-credential-in)).

What P3 **does** protect against a compromised gateway:

- existing credentials;
- fences;
- the connection's service account;
- widening of ceilings, fences and manifests.

All of these are broker-local state ([06](06-broker-protocol-and-grants.md#broker-local-state-and-the-trust-boundary)).
Someone who needs more runs the gateway too (P1).

## Multi-broker topology

### Broker groups and binding

- A **broker group** is a named set of interchangeable brokers in one workspace (`corp-vpn`, `laptop-alex`,
  `saas-eu`). Brokers in a group share a store backend or a replicated store, so any of them can serve any
  connection of the group ([06](06-broker-protocol-and-grants.md#credential-store)).
- **Every connection is bound to exactly one broker group**, chosen when it is created. The credential is created
  at that group's broker (OAuth code exchange or pasted token) and never leaves it.
- A group has **labels** (`network=corp`, `region=eu`, `owner=user:alex`) and an **assurance level** (`none`,
  `self-reported`, `platform-attested`; [06](06-broker-protocol-and-grants.md#attestation)). Policy can require
  labels or assurance for a connection, e.g. a personal connection may only bind to a group labelled with its
  owner.
- **Changing groups** (admin, step-up, audited: `kelso brokers group-set`, `rename`, `move`, and the Brokers page).
  Group labels, required assurance and a broker's group are policy inputs, so creating a group with labels, editing
  labels or assurance and moving a broker need `admin:policy` as well as `admin:brokers`, and a step-up, because
  `admin:brokers` alone must not relax policy outcomes. Renaming a group or a broker needs `admin:brokers` only:
  - a group's name, labels and required assurance can change. Policy reads the group and its labels at each call,
    so a label change reaches every connection of the group at once. A required assurance above an active member's
    is refused. Requests and join commands that named the group by its old name stop resolving; ids don't change;
  - a broker can carry a name for people; it is still addressed by id;
  - a broker can **move** to another group whose required assurance it meets. Once a broker records a connection, the
    connection is held by that broker and its credentials never leave it. So the connections the broker holds move
    with it: each stays bound to exactly one group, the one its broker is in, and from its next call policy sees the
    new group and its labels. Connections of the old group that no broker holds yet stay there. The gateway closes
    the broker's tunnel, and the broker reconnects into the new group. Its local store keeps the group id it was
    created with in its credentials' AAD: that binds a ciphertext to the store it was written in, not to the
    gateway's grouping.

```mermaid
flowchart LR
  subgraph workspace[Workspace acme]
    C1[conn: github-org<br/>shared] --> G1[group saas-eu]
    C2[conn: jira-internal<br/>shared] --> G2[group corp-vpn]
    C3[conn: gmail-alex<br/>personal: alex] --> G3[group laptop-alex]
  end
  G1 --- B1a[broker b_7f..] & B1b[broker b_9c..]
  G2 --- B2a[broker b_31..] & B2b[broker b_44..]
  G3 --- B3[broker b_a2..]
```

### Routing

1. The gateway resolves the connection's group.
2. It picks a broker in the group that has a live tunnel, preferring (a) one connected to this gateway instance,
   (b) the least in-flight requests, and (c) one whose last health report is fresh (≤ 30 s).
3. If the chosen broker's tunnel ends on another gateway instance, the request is forwarded over the internal
   instance mesh (mTLS between gateway instances). Brokers keep tunnels to two instances when more than one exists,
   so most requests need no forwarding.
4. No live broker in the group gives `503 broker_unavailable` with `retryAfter` and the group's last-seen time.
   Nothing is queued silently. An approved call keeps its approval until expiry and can be retried.

Presence is kept in memory per instance and in a `broker_sessions` table (instance id, broker id, connected at,
last heartbeat), so any instance can route.

### Instance mesh

Planned (R4). v1 runs one gateway instance, so there is no mesh. When HA arrives ([roadmap](../roadmap.md)),
instances forward executions to the instance that holds a broker's tunnel:

- **Identity.** Each instance gets an Ed25519 key and a 24 h X.509 certificate from a workspace-independent **mesh CA**
  whose key is in the gateway's `KeyWrapper`. Instances accept only peers with a mesh certificate and a live row in
  `gateway_instances` (heartbeat ≤ 30 s). The mesh listens on its own port or ALPN `kelso-mesh/1`, never on the public
  API path.
- **What is forwarded.** `Forward{grant, ExecRequest, call_id, deadline}`. The grant is already signed by the
  originating instance with the workspace's grant key, so the receiving instance **adds no authority**: it only relays
  the frames into the broker's tunnel and streams `ExecResult` and body chunks back. It doesn't re-sign, re-decide or
  change the request. The broker verifies the grant as usual.
- **Authorisation.** An instance forwards only to a peer listed in `broker_sessions` for that broker. The peer checks
  that the broker is connected to it and that the grant's `aud` is that broker. Anything else is
  `mesh_misrouted`, and nothing is sent.
- **Failure.** If the peer is unreachable or its tunnel drops, the call follows the tunnel-drop rules in the table
  below. Reads may retry on another broker of the group, and writes never retry.
- **Threat model.** A compromised instance is a compromised gateway ([04](04-threat-model.md#compromised-gateway));
  the mesh gives it nothing more, because every instance can already sign grants.

### Failure modes

| Failure | Effect | Behaviour |
|---|---|---|
| Broker offline (laptop asleep) | its connections are unavailable | `503 broker_unavailable`; the catalog marks those connections `offline`; approvals stay pending or approved until expiry; reads in other groups unaffected |
| Gateway unreachable from broker | broker idle | broker reconnects with backoff (1 s → 60 s, jitter); it executes nothing without a tunnel; no local queue |
| Tunnel drops during an execution | outcome unknown | reads retried once on another broker of the group; writes declared `at_most_once` → `unknown_outcome` (never retried); `idempotent` writes retried with the same idempotency key |
| Broker clock skew > 30 s | grants rejected | broker reports `clock_skew` in health; gateway marks the broker unhealthy and routes around it |
| Broker store unavailable | its connections fail | `503 broker_store_unavailable`; health shows it; no fallback to another group (credentials are not portable) |
| Gateway grant key rotated while broker offline | first grant after return uses an unknown `kid` | broker asks for the keyset; it accepts only a keyset signed by a key it already pins ([06](06-broker-protocol-and-grants.md#gateway-keys)) |
| Broker compromised | attacker holds that group's credentials | revoke the broker (gateway refuses its tunnel), rotate the group's credentials at each service, review its receipts against the gateway log ([12](12-audit-log.md#reconciliation)) |
| Gateway compromised | attacker can sign grants | brokers still enforce ceilings, broker-local fences and account pins; existing credentials don't leak, but ceiling-allowed actions run; rotate grant keys by re-pinning at every broker ([04](04-threat-model.md#compromised-gateway)) |

### Rotation and lifecycle

| Event | Procedure |
|---|---|
| Broker certificate renewal | automatic, every 24 h over the tunnel; the private key never leaves the broker |
| Broker identity key replacement | not built: a broker keeps the key it joined with. To replace it, revoke the broker, join a new one with a new token and connect its credentials there |
| Adding a broker to a group | planned: one broker per group today. A second member will need the group's `local` store copied to it, sealed to its key, by the local operators on both sides |
| Moving a connection to another group | not a gateway operation: re-connect it (a new credential or OAuth grant at the new broker). A local export sealed to the target broker's public key is planned |
| Retiring a broker | `POST /v1/admin/brokers/{id}/revoke`: tunnel refused, receipts kept; then delete the broker's state directory on its host |
| Credential rotation | `kelso-broker credential set` or `oauth start` on the broker host, or `POST /v1/admin/connections/{id}/credentials`, which sends an HPKE-sealed `credential.rotate` ([06](06-broker-protocol-and-grants.md#who-can-change-it)); the account pin refuses a different service account |

### Network requirements for a broker

- Outbound HTTPS to the gateway's tunnel endpoint, end to end over HTTP/2. HTTP CONNECT proxies (`HTTPS_PROXY`) work.
  TLS-inspecting proxies must bypass the tunnel endpoint: interception breaks the broker's client certificate and
  the gateway pin ([06](06-broker-protocol-and-grants.md#transport)).
- Outbound access to the services its connections use, subject to its own SSRF policy. Private addresses are
  allowed only for hosts named in the connection's fence (`jira.corp.internal`).
- No inbound ports. No DNS names to publish.

## Client addresses behind a proxy

The gateway uses the client's address in four places: the device sign-in page ("Asked from", so the owner can tell
which machine asked before approving with a passkey), a family's `ip_allow` constraint, the per-address limits on
unauthenticated endpoints ([16](16-operations.md#rate-limits-and-budgets)) and the audit entries. By default it is the
TCP peer. Behind a proxy that is the proxy, so every request comes from the same address: on a tailnet install
(`tailscale serve --tcp=443 tcp://127.0.0.1:443`, the gateway terminating TLS) every `kelso login` showed
"Asked from 127.0.0.1", one machine that ran out of device sign-in tries locked out every other, and `ip_allow`
could only say "loopback".

The address the gateway believes comes from exactly one of these, chosen by the operator per peer:

- **The peer itself.** The default; nothing a client sends changes it.
- **`--trusted-proxy <cidr>`**: an HTTP proxy that terminates TLS; the right-most `X-Forwarded-For` hop not in a
  trusted range. The header is read only from those peers: from any other, `X-Forwarded-For` is ignored.
- **`--proxy-protocol-from <cidr>`** (`KELSO_PROXY_PROTOCOL_FROM`): a TCP proxy that passes TLS through and sends a
  [PROXY protocol v2](https://www.haproxy.org/download/3.1/doc/proxy-protocol.txt) header ahead of the client's
  bytes; its source address. `tailscale serve --tcp=443 --proxy-protocol=2 tcp://127.0.0.1:443` sends one carrying
  the tailnet peer's address (`100.x` or `fd7a:…`), which the owner can match to a machine in `tailscale status`.
  Only connections from those peers are read for a header: from any other peer a header is just bytes in front of
  the TLS handshake, which fails. A trusted peer must send one: if it could leave it out, a proxy that stopped sending
  headers (`tailscale serve` re-run without `--proxy-protocol`, or the minute between the two switches) would pass a
  client's own header through, and any client could name any address to `ip_allow`, the limits and the sign-in page.
  A local tool speaks for itself with a v2 LOCAL header or a v1 one (`curl --haproxy-protocol`, as the installer's
  health check does), and its own address stands. No header, a malformed one, or none within 10 s ends the
  connection. v2 and v1 are read.

Trusting a peer means trusting every process that can connect from it: on `127.0.0.1/32` that is every local user
of the gateway's host, who could already reach the gateway directly. The address stays a hint for the approver and a
key for limits, never an authenticator: a device sign-in is still approved with the owner's passkey, and the user code
remains the thing to check.

Considered and not chosen as the fix:

- **A device name the CLI asserts** (hostname, OS, CLI version), shown as unverified. Simple and it works behind any
  proxy, but it is exactly what a phisher controls: someone who sends the owner a code from their own machine can name
  it after the owner's laptop. Showing it, even labelled, puts the attacker's words where the owner looks for the
  answer. It also fixes only the display, not `ip_allow` or the limits.
- **Tailscale whois** through the local API (`tailscaled`'s socket) for the node and user behind a tailnet address.
  It names the machine outright, but couples the gateway to one VPN's socket and permissions (the userspace node of
  [the fresh install](../../deploy/FRESH-INSTALL.md) has its own socket), and it still needs the real address first,
  which only PROXY protocol gives behind `tailscale serve --tcp`. A possible later, opt-in addition on top of this.
- **`X-Forwarded-For` from any peer**: never. Any client can send one.

## Sizing guide (initial estimates, to be replaced by benchmarks)

| Install | Gateway | Broker | Screening | Postgres |
|---|---|---|---|---|
| Solo (≤ 5 agents) | 1 × 0.5 vCPU, 256 MB | 1 × 0.1 vCPU, 64 MB | 1 × 1 vCPU, 512 MB rules only; + 1–2 GB with a local classifier | 1 × small |
| Team (≤ 50 users) | 2 × 1 vCPU | 2 per group | 2 × 2 vCPU | managed or replicated |
