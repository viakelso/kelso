# kelso design

Each document covers one topic. They link to each other instead of repeating content.
Decisions that are hard to reverse have an ADR in [`../adr`](../adr/README.md). What is planned next, and what
the phases R0 to R6 mean, is in the [roadmap](../roadmap.md), and what each release contains is
in the [changelog](../../CHANGELOG.md).

## Reading order

Missing numbers were internal notes and are not in this repository.

| # | Document | What it settles |
|---|---|---|
| 01 | [Vision and scope](01-vision-and-scope.md) | users, jobs, goals, non-goals |
| 02 | [Architecture and components](02-architecture.md) | the components, the call path, the trust boundaries |
| 03 | [Deployment modes and multi-broker topology](03-deployment-and-topology.md) | placements, who sees what, broker routing |
| 04 | [Threat model](04-threat-model.md) | assets, boundaries, STRIDE, abuse cases |
| 05 | [Identity, authentication and tokens](05-identity-and-tokens.md) | principals, passkeys, OAuth flows, DPoP, act chains, access levels |
| 06 | [Broker protocol and grant format](06-broker-protocol-and-grants.md) | tunnel, registration, grants, broker-local state, verification order, later broker-verified approvals |
| 07 | [Policy model](07-policy-model.md) | rules, CEL, outcomes, floor, taint, evaluation |
| 08 | [Approvals](08-approvals.md) | state machine, solo and team, reviewers, routing hooks |
| 09 | [Connectors](09-connectors.md) | typed operations, manifests, sandboxed MCP, raw HTTP and GraphQL |
| 10 | [Content pipeline](10-content-pipeline.md) | filters, markers, pseudonyms, injection screening, judge, LLM processing |
| 11 | [Data model, storage, encryption and keys](11-data-model-and-keys.md) | schema, RLS, envelope encryption, key hierarchy, rotation |
| 12 | [Audit log](12-audit-log.md) | entries, chain, Merkle checkpoints, witnesses, erasure |
| 13 | [Public API, SDK, events and third-party apps](13-public-api-and-integrations.md) | REST API, MCP, SDKs, webhooks, app registration |
| 14 | [Team mode](14-team-mode.md) | users, roles, shared and personal connections |
| 15 | [What is open, and the extension interfaces](15-open-vs-cloud.md) | what is open, the promises, the interfaces closed code may use |
| 16 | [Operations](16-operations.md) | install, upgrade, backup, observability, rate limits |
| 17 | [Engineering standards](17-engineering-standards.md) | repo layout, boundaries, testing, review, release, versioning |
| 21 | [References](21-references.md) | standards, prior art, research |
| 22 | [User interfaces](22-user-interfaces.md) | CLI, embedded web admin, shared UI packages, frontend stack |
| 23 | [Events from services](23-events-and-watches.md) | watches, polling and streams at the broker, events through the content pipeline, queues, delivery to apps |
| 24 | [The agent interface](24-agent-interface.md) | CLI grammar for agents, profiles and the folder map, several accounts per service, the MCP shape, skills |
| 25 | [Files](25-files.md) | download and upload ops, file hosts, streaming with caps, delivery, screening of file content |
| 26 | [Owner-confirmed connections](26-owner-confirmed-connections.md) | connections to self-hosted hosts from the admin, confirmed by a passkey the broker pinned |
| 27 | [App grants, broker management and the admin window](27-platforms-and-tenancy.md) | who manages a workspace, app connection rules, broker management modes and locks, the admin window |
| 28 | [Owner confirmations from the CLI](28-cli-owner-confirmations.md) | the same confirmation from a terminal, through a browser hand-off |
| 29 | [Workspaces and teams](29-workspaces-and-teams.md) | global accounts and memberships, what is per workspace and per person, identity providers per workspace, sessions |
| 30 | [Agent permissions and approving in bulk](30-agent-permissions.md) | permissions by category, service and action; what never relaxes; agent-driven setup; the grouped inbox |
| 31 | [Rules and reach](31-rules-and-reach.md) | one model for every tier: classify, decide, shape; custom APIs and MCP servers; surfaces and credentials |
| 32 | [Mail beyond Google](32-mail.md) | the IMAP and SMTP connector, Proton Mail through Bridge, sender authenticity, later mail services |
| 34 | [Project setup and multi-profile MCP](34-project-setup-and-multi-profile-mcp.md) | `kelso init`, folder entries, read-only child profiles, one `kelso mcp` for several profiles |
| 35 | [Client approvals](35-client-approvals.md) | a registered app decides a held call for its person with a signed decision |
| 36 | [Contracts](36-contracts.md) | how a contract may change, where each one is, and the ones no other document holds: the step-up request hash, the `Kelso-View` header, the agent catalog, the profile directory, event ids, watch batches on the wire |
| 37 | [Managed workspaces](37-managed-workspaces.md) | largely built: an outside product runs a workspace per customer, and the customer connects accounts without signing up. To begin: [Build a product on kelso](../setup/product.md) |
| 38 | [Browser sessions](38-browser-sessions.md) | proposed: agents use signed-in browser profiles at a provider, in the cloud or on an own machine; who opens one, for how long, and how it ends. Annex: [an own browser host](38-browser-host.md), resting |
| 39 | [Long reads](39-long-reads.md) | proposed: everything written in a channel or repository since a time, page by page, and what such a read can't show |
| 40 | [Whose OAuth app, and for whom](40-oauth-app-use.md) | proposed: which app made a credential, which product uses it, where that is decided, and how an authorization ends |

## Requirements traceability

The decided requirements, and where each is designed. "v1" marks what the first releases deliver.

| Requirement | Where | v1 |
|---|---|---|
| The gateway never holds or sees a service credential; a separate broker injects it | [02](02-architecture.md#design-rules-that-hold-everywhere), [06](06-broker-protocol-and-grants.md#invariants), [ADR-0004](../adr/0004-separate-broker-and-gateway.md) | yes |
| Brokers dial out; several brokers and broker groups per workspace, e.g. one in a corporate network | [03](03-deployment-and-topology.md#multi-broker-topology), [ADR-0005](../adr/0005-broker-dials-out.md) | one broker per group |
| A compromised gateway can't widen where credentials go or which account they belong to | [06](06-broker-protocol-and-grants.md#broker-local-state-and-the-trust-boundary), [04](04-threat-model.md#compromised-gateway) | yes (local-operator widening) |
| A compromised gateway can't execute actions no human approved | [06](06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement), [ADR-0022](../adr/0022-broker-verified-approvals-later.md) | no: later (R5) |
| One architecture for every placement, with a table of who sees what | [03](03-deployment-and-topology.md#placements), [03](03-deployment-and-topology.md#data-visibility) | self-hosted |
| Closed code plugs in only through open interfaces; no security feature is closed | [15](15-open-vs-cloud.md), [ADR-0015](../adr/0015-open-core-boundary-and-plugins.md) | yes |
| Content pipeline: field maps, hash cache, rules → classifier → judge, taint by provenance, withholding, markers, pseudonyms | [10](10-content-pipeline.md) | without pseudonyms and labels |
| Policies with allow, deny, ask and a judge; CEL; minimums no policy lowers | [07](07-policy-model.md) | `ask_judge` falls back to `ask` |
| Approvals with passkeys, exactly once, bound to the request | [08](08-approvals.md) | gateway decisions |
| Own token service: passkeys, device flow, act-as chains, DPoP, MCP authorization metadata | [05](05-identity-and-tokens.md) | yes |
| Postgres with a workspace id and forced RLS everywhere, per-workspace envelope encryption, `KeyWrapper` | [11](11-data-model-and-keys.md) | yes |
| Verifiable audit log: chain, Merkle checkpoints, witnesses, broker receipts | [12](12-audit-log.md) | witnesses from R3 |
| API first; embedded open admin; CLI as a first-class client | [13](13-public-api-and-integrations.md), [22](22-user-interfaces.md) | core screens |
| Teams: shared and personal connections, roles, N distinct approvers | [14](14-team-mode.md), [29](29-workspaces-and-teams.md) | yes |
| CLI and MCP as agent interfaces: several profiles per person with a central folder map, several accounts per service, never a silent wrong account, small agent context | [24](24-agent-interface.md), [ADR-0033](../adr/0033-cli-as-agent-interface.md)–[ADR-0036](../adr/0036-mcp-shape.md) | yes |
| Events from services: watches polled by the broker, the content pipeline on events, durable per-subscriber queues; copies later | [23](23-events-and-watches.md), [ADR-0030](../adr/0030-event-ingestion.md) | yes, without webhooks |
| Engineering: module boundaries, testing, reproducible signed releases | [17](17-engineering-standards.md) | yes |

## Conventions

- **MUST / SHOULD / MAY** are used as in RFC 2119 when a document states a contract.
- Message shapes are in protobuf (broker tunnel), CDDL (grants, approval statements) or JSON Schema / TypeScript-like
  notation (REST API). The canonical forms are the `.proto`, `.cddl` and OpenAPI files in `api/`.
- Go interface sketches show the shape of a seam, not the final signatures.
- The Go module path is `viakelso.com/kelso`, a vanity import path for the repository `github.com/viakelso/kelso`.

## Glossary

| Term | Meaning |
|---|---|
| **Workspace** | An isolation unit: a team, or one person. Every row carries its id ([29](29-workspaces-and-teams.md)). Older text and some format names call it a tenant. |
| **Principal** | Anything that authenticates: `user`, `device`, `agent`, `app`, `service`, `broker`. |
| **Act chain** | The delegation path of a request, root first: e.g. user → device → agent (RFC 8693 `act`). |
| **Work session** | The unit that taint and pseudonyms attach to: one token family minted for one agent task ([05](05-identity-and-tokens.md#work-sessions)). |
| **Access level** | A ceiling on what a token may do: `standard`, `reviewer`, `top` ([05](05-identity-and-tokens.md#access-levels)). |
| **Connector** | Code plus a declarative manifest for one kind of service (github, jira, …). |
| **Connection** | One account at one service, bound to one broker group, owned by the workspace (`shared`) or by one user (`personal`). |
| **Operation (op)** | A named, typed, policy-tagged call on a connection: `github.issue.create@1`. |
| **Tier** | How a call reaches a service: `op` (typed), `mcp` (third-party MCP server), `http` (raw passthrough), `graphql`. |
| **Request descriptor** | The normalised description of any call that policy rules match against ([07](07-policy-model.md#request-descriptor)). |
| **Outcome** | A policy result: `allow`, `deny`, `ask` (a human approves), `ask_judge` (the judge decides or escalates). |
| **Floor** | Built-in minimums that no policy can lower, e.g. a raw write kelso doesn't recognise always needs `ask` ([07](07-policy-model.md#floor)). |
| **Gateway** | The component that holds no credentials. It handles client auth, policy, approvals, the content pipeline, routing and audit. |
| **Broker** | The component that holds encrypted credentials and makes the outbound call. It runs only signed grants. |
| **Broker group** | One or more interchangeable brokers that serve the same connections (for HA). |
| **Grant** | A short-lived, single-use statement signed by the gateway that authorises one broker action ([06](06-broker-protocol-and-grants.md#grant-format)). |
| **Approval evidence** | An approver's passkey signature over an approval statement. In v1 the gateway verifies and logs it. Later, for the hybrid placement, it can travel inside a grant and be checked by the broker. |
| **Ceiling** | Broker-local limits per connection that no grant can exceed. |
| **Screening service** | The synchronous content service: normalisation, detectors, injection screening, cache. |
| **Taint** | A work-session state raised by reading untrusted content. It makes later outward writes need approval. |
| **Marker** | Inline text the gateway inserts where it removed or replaced content: `[kelso:removed otp]`, `[PERSON_1]`. |
| **Management mode, lock** | Broker-local settings that decide how far the gateway may manage a broker or a connection (`remote`, `confirmed`, `local`), and a maximum ceiling no remote change exceeds ([27](27-platforms-and-tenancy.md#broker-management-modes-and-locks)). |
| **Witness** | An independent party that cosigns audit-log checkpoints after checking consistency (C2SP tlog-witness). |
