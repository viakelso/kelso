# 01. Vision and scope

## Problem

Agents now act in the services people work in: they read issues and mail, post messages, open merge requests.
Today this usually means one of three things:

1. **A personal token pasted into each agent or MCP server.** It is long-lived and broad, copied into many
   config files, and no single place logs what it did.
2. **One vendor MCP server per service.** Each has its own auth, its own idea of permissions and no shared policy,
   approvals or audit.
3. **A hosted integration platform.** It holds every credential for you, in someone else's cloud, under a policy
   model you cannot read.

Two risks are specific to agents. They read text written by strangers (prompt injection), and they act fast and
many times (excessive agency). The defences that hold up are architectural: least privilege, a gate on
consequential actions after untrusted input, human approval, and an audit trail
([04](04-threat-model.md), [10](10-content-pipeline.md)). Those defences belong in one place between agents and
services, and that place should be software people can read, run themselves and verify.

## What kelso is

A gateway with a separate credential broker:

- **One door.** Agents and apps reach services only through kelso: typed operations, sandboxed third-party MCP
  servers, or a narrow raw HTTP/GraphQL door.
- **Credentials stay in the broker.** The broker never returns a secret. It runs where the owner of the keys wants:
  next to the gateway, inside a company network, on a laptop.
- **Every call is decided.** The gateway authenticates the caller, evaluates policy (allow / deny / ask / ask the
  judge), collects approvals, runs the content pipeline both ways and logs the result.
- **Evidence over trust.** Hash-chained and witnessed audit log, broker receipts, approvals signed with passkeys,
  reproducible signed releases. Anyone who hosts kelso runs the same signed images.

## Users

| User | Situation | What they need from kelso | Typical deployment |
|---|---|---|---|
| **Solo developer** | runs several coding and assistant agents against their own GitHub, mail, chat, tracker | one place for tokens; agents get narrow, revocable access; approve risky writes from the phone or terminal; nothing personal leaks into prompts | self-hosted on a home server or VPS |
| **Small team (2–30)** | shares service accounts and bots, each member also has personal connections | shared and personal connections, roles, one approval inbox, an audit trail the lead can read | self-hosted compose stack |
| **Company** | security team, SSO, compliance, internal systems on private networks | brokers inside each network, keys never leave, sign-in through their identity provider, audit export, claims they can verify | self-hosted, with brokers in several networks |
| **Third-party app** (acting for its users) | an app that wants to act in services for its users without becoming a credential vault | OAuth app registration, act-as-user tokens, events, embeddable approvals | any; the app is a client |

## Jobs (in the users' words)

- "Give this agent access to *these* repos, read-only, for the next hour."
- "Let agents comment and open MRs, but ask me before anything is merged, deleted or sent outside."
- "My mail is full of codes and personal data; agents may triage it, but keep the codes kelso recognises away from
  them unless I say otherwise."
- "If an agent read a stranger's issue, don't let it post anywhere without me."
- "Our internal Jira is only reachable inside the VPN; agents must still work with it, without our
  token ever leaving the network."
- "Show me, and prove to auditors, what every agent did."

## Goals

1. **No credential ever reaches an agent, an app, the gateway's database in plaintext, or whoever runs the
   gateway.** The broker is the only process that holds plaintext credentials ([02](02-architecture.md),
   [06](06-broker-protocol-and-grants.md)).
2. **Least privilege is the default and is cheap.** Narrow, short-lived, sender-constrained tokens; default-deny
   policy; per-operation and per-target rules ([05](05-identity-and-tokens.md), [07](07-policy-model.md)).
3. **Consequential actions are gated by provenance, not by detector scores.** Taint from untrusted content leads to
   approval; classifiers only add friction ([10](10-content-pipeline.md)).
4. **One typed surface per service.** One operation definition produces the API route, MCP tool, CLI command,
   policy metadata, approval card and audit summary ([09](09-connectors.md)).
5. **Verifiable.** Open code on the whole security-critical path; reproducible signed releases; witnessed audit
   checkpoints; everyone runs the same images ([12](12-audit-log.md), [15](15-open-vs-cloud.md),
   [17](17-engineering-standards.md)).
6. **All deployment modes from one architecture**: self-hosted, hosted, hybrid, several brokers per workspace
   ([03](03-deployment-and-topology.md)).
7. **Easy to run for one person.** Single binaries, a compose file, a one-line installer; a personal install is
   one workspace and needs no knowledge of several workspaces ([16](16-operations.md)).

## Non-goals

- **Not an agent framework or an LLM proxy.** kelso does not run agents, route model traffic or inspect prompts
  sent to model providers. It guards the agent's tool calls into services.
- **Not a general secrets manager.** It stores only the credentials its connections use. It does not hand secrets
  to workloads (use OpenBao/Vault, Infisical or SOPS for that).
- **Not a data warehouse or a sync engine.** The gateway keeps no copies of source content. Events from services
  wait in a per-subscriber queue only until they are acked or expire ([23](23-events-and-watches.md)). A later,
  opt-in component may keep copies and history; it has its own store and no credentials
  ([02](02-architecture.md#events-from-services)).
- **Not a full IAM product.** kelso has its own token service because agent delegation needs it
  ([ADR-0010](../adr/0010-own-token-service.md)). For human identity it uses passkeys or an upstream OIDC IdP.
- **No guarantee against prompt injection.** No product can give one. kelso limits what an injected agent can do
  and makes what it did visible.
- **Not a network firewall for agents.** Calls an agent makes outside kelso (its own web fetch, shell, `git push`)
  are out of scope. The threat model says so and recommends harness settings ([04](04-threat-model.md#out-of-scope)).
- **Not a workflow or automation builder.** LLM processing of content sits behind an open
  interface ([10](10-content-pipeline.md#llm-processing)), not a general workflow product.

## Success measures (first year after release)

| Measure | Target |
|---|---|
| Time from download to the first agent call through kelso (solo, self-hosted) | ≤ 15 minutes |
| Share of calls in the reference corpus that need a human approval | low enough that approvals are read, not rubber-stamped; tracked as "approved without opening the preview" |
| Critical security bugs found by an external audit before 1.0 | fixed and published before 1.0 |
| Releases reproducible from source by a third party | 100 % |
| Outside contributors with merged changes | ≥ 10 |

## Principles

1. **Keep keys where their owner wants them.** Design for brokers anywhere, with no inbound ports.
2. **Default deny, narrow first.** It must be easier to grant less.
3. **Architecture over detection.** Detectors give signals and friction. Gates do the protecting.
4. **Tell the agent what happened.** Never silently drop data: leave markers and machine-readable reasons, so
   agents don't guess.
5. **Open where it touches secrets, data or decisions.** Sell convenience, scale and smart models, never security.
6. **Prove, don't promise.** Every claim on the trust page maps to a check a user can run.
