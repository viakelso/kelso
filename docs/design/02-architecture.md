# 02. Architecture and components

## Components

```mermaid
flowchart LR
  subgraph clients[Clients]
    A[Agents<br/>MCP / CLI / SDK]
    APP[Third-party apps]
    H[Humans<br/>web UI, CLI]
  end
  subgraph gw[Gateway: no credentials]
    AUTH[Auth and token service]
    POL[Policy engine]
    APR[Approvals]
    PIPE[Content pipeline]
    CAT[Operation runtime<br/>and catalog]
    RT[Broker router<br/>and tunnel hub]
    AUD[Audit log]
    EVT[Events and webhooks]
  end
  SCR[Screening service]
  PG[(Postgres)]
  subgraph b1[Broker group A]
    B1[Broker]
    S1[(Encrypted<br/>credential store)]
  end
  subgraph b2[Broker group B<br/>e.g. corporate network]
    B2[Broker]
    S2[(Encrypted<br/>credential store)]
  end
  SRC1[(GitHub, Slack, Google, …)]
  SRC2[(Internal Jira)]

  A & APP & H --> AUTH
  AUTH --> POL --> APR --> CAT
  CAT <--> PIPE <--> SCR
  CAT --> RT
  B1 -- dials out, mTLS --> RT
  B2 -- dials out, mTLS --> RT
  B1 --> SRC1
  B2 --> SRC2
  B1 --- S1
  B2 --- S2
  gw --- PG
```

| Component | Binary | Holds | Does | Never does |
|---|---|---|---|---|
| **Gateway** | `kelso-gateway` | workspaces, principals, policies, approvals (sealed inputs), pseudonym vault, audit log, token signing keys, grant signing keys, webhook verification secrets | client auth and token service, policy, approvals, op runtime (input validation, request building, response projection), content pipeline orchestration, routing to brokers, audit, events | hold or see a service credential; open a connection to a service itself |
| **Broker** | `kelso-broker` | encrypted service credentials, its store KEK reference, pinned gateway keys, local ceiling, connector manifests, its own receipt log | verify grants; keep broker-local state (fences, connection records, account pins, ceilings); enforce fence, SSRF guard and ceiling; inject the credential, make the outbound call, leak-scan the answer; OAuth code exchange and refresh; tier-2 egress proxy | return a secret; act without a valid grant; widen its own state on the gateway's word; run third-party code; listen on an inbound network port |
| **Sandbox daemon** (optional) | `kelso-sandboxd` | dummy credentials only | runs tier-2 MCP servers in sandboxes on the broker host, under its own OS user; their egress goes through the broker's egress proxy ([06](06-broker-protocol-and-grants.md#tier-2-mcp-servers-next-to-the-broker)) | see real secrets, grant keys or the broker store |
| **Browser worker** (optional, planned) | `kelso-browserd`, in a container | browser profiles with their sign-ins, its journal | runs signed-in browsers on a machine of yours and dials out to the gateway, which passes agents' CDP and people's live view to it ([38, annex](38-browser-host.md)). The first [provider](38-browser-sessions.md); cloud providers, whose keys the broker holds, follow | decide who may open a profile; hold kelso tokens or service credentials from the broker |
| **Screening service** | `kelso-screen` | a cache of context-free detector results (by text hash and versions) | normalise, chunk, detect (secrets, OTP, PII), screen for injection; call model backends | hold policy, keys, pseudonym maps or source text beyond a request |
| **CLI / MCP shim** | `kelso` | the user's or agent's own token and DPoP key | admin and user commands; `kelso mcp` exposes the catalog to stdio MCP clients and adds DPoP | hold service credentials |
| **Witness** | `kelso-witness` | its last cosigned checkpoint per log | checks audit-log consistency, cosigns | see log entries' content |
| **Postgres** | — | gateway state | — | — |

The gateway is stateless apart from Postgres: instances scale horizontally. The broker is small on purpose. Its
code is a separate Go module with a short dependency list ([17](17-engineering-standards.md#module-boundaries)),
so it can be reviewed, fuzzed and later attested on its own.

## Trust boundaries

```mermaid
flowchart TB
  subgraph TB1[TB1: client side, untrusted]
    agent[Agent and its model]
    appc[Third-party app]
  end
  subgraph TB2[TB2: gateway, trusted for decisions]
    g[Gateway]
    s[Screening service]
    db[(Postgres)]
  end
  subgraph TB3[TB3: broker, trusted for credentials]
    b[Broker]
  end
  subgraph TB4[TB4: services, partly trusted]
    svc[Service APIs]
    content[Content written by third parties]
  end
  subgraph TB5[TB5: plugins]
    plug[Model plugins: classifier, judge, masking]
  end
  agent -->|kelso token| g
  appc -->|OAuth client| g
  g -->|signed grant| b
  b -->|credential| svc
  svc -->|responses carry| content
  g -->|text to screen| plug
```

- **TB1 → TB2.** Callers are untrusted. Their models may be steered by injected text. Everything is decided at
  the gateway.
- **TB2 → TB3.** The broker trusts the gateway only as far as a grant, its ceiling and its fences allow
  ([06](06-broker-protocol-and-grants.md)). A compromised gateway can make the broker act within the ceiling. It
  cannot extract a credential, exceed the ceiling or move a fence. Broker-verified approvals, which would also stop
  it faking an approval, come later ([ADR-0022](../adr/0022-broker-verified-approvals-later.md)).
- **TB3 → TB4.** Services are trusted to be themselves, which TLS checks. Their *content* is not trusted: anyone
  can write an issue comment or send a mail.
- **TB5.** Plugins see what the gateway sends them; that is a placement decision with a visible setting
  ([03](03-deployment-and-topology.md#data-visibility)). Whatever sits beside the gateway uses
  the public API or an open plugin interface ([15](15-open-vs-cloud.md)).

## The call path

One typed write op from an agent, with an approval, end to end:

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent (kelso mcp)
  participant G as Gateway
  participant S as Screening
  participant U as Approver (passkey)
  participant B as Broker
  participant X as Service API
  A->>G: POST /v1/connections/{c}/ops/github.issue.comment.create (DPoP token)
  G->>G: authenticate, resolve act chain, work session, access level
  G->>G: validate input (JSON Schema), build request descriptor
  G->>S: screen outbound text (detokenise check, URL policy)
  G->>G: policy: rules + CEL + floor + taint → ask
  G-->>A: 202 approval_required {approval id, summary}
  G->>U: notify (web UI, CLI, the approver's own channel)
  U->>G: decision (passkey step-up)
  G->>G: re-run decision on the stored sealed input
  G->>B: ExecuteRequest(grant{req hash, descriptor hash}, HTTP request)
  B->>B: verify grant, replay, ceiling, account pin, fence, SSRF
  B->>X: HTTPS request with injected credential
  X-->>B: response
  B->>B: leak-scan for the injected secret
  B-->>G: ExecuteResponse + signed receipt
  G->>G: project output, mask, screen inbound text, add markers
  G->>G: audit entry (summary, decision, grant id, receipt hash)
  A->>G: wait on approval
  G-->>A: result + screening block
```

Order of the pipeline stages for every tier (a fixed order, tested; other gateways had bugs
when the order varied):

1. **Authenticate**: token, DPoP proof, revocation, act chain, constraints.
2. **Resolve**: connection visible to this principal, op exists, input valid against the op's schema.
3. **Describe**: build the [request descriptor](07-policy-model.md#request-descriptor), including target fields
   canonicalised by the connector.
4. **Outbound content checks**: pseudonym resolution, unresolved-label refusal, URL policy in tainted sessions
   ([10](10-content-pipeline.md#outbound-checks)).
5. **Decide**: policy rules, CEL conditions, floor, taint → outcome.
6. **Approve** when the outcome is `ask` or `ask_judge` ([08](08-approvals.md)).
7. **Execute**: the op code builds HTTP request templates; each goes to the broker with a grant.
8. **Shape**: the response is projected to the op's output schema, then masked by structured **paths**.
9. **Screen**: free-text fields go through the screening service (detectors and injection screening); detector-based
   masking, withholding, markers, taint update.
10. **Wrap**: random-keyed untrusted-content delimiters and the `screening` block.
11. **Log**: audit entry with the same redactions as the response (the log never shows more than the response).
12. **Emit**: thin events to subscribers.

Steps 1–6 run before any network call to a service. A refusal at any step produces a typed error and an audit
entry ([13](13-public-api-and-integrations.md#errors)). A failure after the service answered (steps 8–11, or a request
of the same call that kelso or its broker then stopped: no grant could be signed, no broker was there, the broker
refused it) is never the call's result. A write ends as `unknown_outcome`, whatever failed, unless the service had
refused every write before it. A read ends as the step's error, `internal` in place of a `not_found`. A refusal by the
service stays, a `not_found` too, and so does the finding of an op that knows that nothing was done (`kit.NotDone`).
Another session of the requester that waits for an approved write and can't take its result gets `unknown_outcome` too.

## Where each concern lives

| Concern | Gateway | Broker | Screening | Why there |
|---|---|---|---|---|
| Client authentication | ✔ | | | one token issuer per instance, signing keys per workspace ([29](29-workspaces-and-teams.md#tokens-are-bound-to-one-workspace)) |
| Policy decision | ✔ | ceiling only | | rules need identity, history, taint, approvals |
| Approval collection | ✔ | later: verifies evidence | | the broker is often unreachable to humans; later it only checks signatures |
| Building requests from op input | ✔ | checks route against manifest | | op code is large and changes often; keep it out of the broker TCB |
| Credential injection, fence, SSRF | | ✔ | | only the secret holder can enforce where the secret goes |
| Leak scan of responses | | ✔ | | it knows the exact secret bytes sent |
| OAuth code exchange, refresh | | ✔ | | tokens must never transit the gateway |
| Projection, masking, markers | ✔ | | detection only | policy and the pseudonym vault live in the gateway |
| Injection screening | orchestration | | ✔ | separate process: different scaling, models, failure modes |
| Audit | ✔ (workspace log) | ✔ (receipt log) | | two logs that can be reconciled |

## Processes and ports

| Process | Listens | Dials |
|---|---|---|
| `kelso-gateway` | public HTTPS API (default `:8443`), broker tunnel listener (default `:8444`, mTLS, may share the port via ALPN), local admin unix socket, metrics on localhost | Postgres, screening service, plugin endpoints, webhook targets |
| `kelso-broker` | **no network port**; a local unix socket for `kelso-broker` admin commands; the egress-proxy unix socket for `kelso-sandboxd`; metrics on localhost | the gateway tunnel; service APIs; `kelso-sandboxd` |
| `kelso-sandboxd` (optional) | its control unix socket for the broker | sandboxed MCP servers via stdio or local sockets; the broker's egress proxy |
| `kelso-screen` | unix socket or localhost gRPC | model backends (optional) |

<a id="seam-for-monitoring"></a>

## Events from services

kelso can watch services and hand their changes to apps
([ADR-0030](../adr/0030-event-ingestion.md), [23](23-events-and-watches.md)):

- **The broker polls.** Watches made by apps, agents or admins become **sources**, broker-local records bounded by
  the connection's ceiling and the manifest's declarative poll specs. The broker polls them with the connection's
  credential, on a per-source cadence within the connection's rate budget, and holds WebSocket and long-poll streams
  where the service offers them. It sends batches up the tunnel and commits its cursor only when the gateway has
  queued them.
- **The gateway normalises and screens.** Connector code turns batches into events; each event's item goes through
  the same content pipeline as a read op result, for the subscriber.
- **Apps pull.** Events wait in durable per-subscriber queues (encrypted, deleted at ack or after a few days) and are
  delivered by long-poll or SSE over the public API, at least once, with cursors and acks.
- **Webhook ingress is designed, not built:** a verified webhook will only poke a source to poll now; its body is
  never content. A gateway without a public URL can't receive webhooks, so polling comes first.
- **Copies stay out.** The queue is not a store: no history of service content beyond it. Copies, history and feeds
  would be a separate component.

## Design rules that hold everywhere

1. The gateway has no code path that can obtain a plaintext service credential. The broker protocol has no
   message that can carry one back ([06](06-broker-protocol-and-grants.md#messages)).
   Planned exception: the address of one running browser session, which whoever has it can use until the session ends
   ([38](38-browser-sessions.md#direct)).
2. Every call, from every tier, becomes a request descriptor and goes through the same decision function.
3. Every refusal and every execution produces an audit entry, and every entry is in a verifiable log.
4. Every component fails closed for writes. Reads may degrade, and must say so in the response.
5. Every external input is untrusted: tool descriptions, connector-supplied text, MCP annotations and service
   error messages included. None of it is rendered as markup or acted on ([04](04-threat-model.md)).
