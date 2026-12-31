# 15. What is open, and the extension interfaces

## The rule

> Everything that touches credentials or data, or makes a security decision, is open source (Apache-2.0).

That covers the gateway, the broker, the screening service, the CLI, the witness, all first-party connectors and their
conformance suites, tokens and sign-in, policy, approvals, the audit log and its verifier, the content pipeline with
its deterministic filters, the public API, the SDKs, the web admin and its packages, workspaces and teams.

Closed code may exist beside kelso, for example in a hosted service or a company's own add-on. It follows these
rules ([ADR-0015](../adr/0015-open-core-boundary-and-plugins.md)):

- **The data plane stays unmodified.** A hosted service runs the same signed open images as everyone else: no forks,
  no build tags, no private patches.
- **Closed code sits outside the data plane.** It is either a client of the public API, or a separate service behind one
  of the open interfaces below. Whatever it needs from kelso is added here first, in public.
- **No security feature is closed.** A self-hosted install has the same protection as a hosted one, not a
  "community edition" of it. Limits a deployment sets on a workspace may refuse new things; they never weaken
  screening, approvals, audit or broker checks.

## The open interfaces

| Interface | What it is for | State |
|---|---|---|
| REST API `/v1`, SDKs, events ([13](13-public-api-and-integrations.md)) | everything the CLI and the web admin do; other clients use the same routes | built |
| Registered apps ([ADR-0031](../adr/0031-registered-app-clients.md)) | an app that acts for a person within their consent | built |
| Upstream OIDC and signed deprovisioning events ([ADR-0026](../adr/0026-one-generic-upstream-oidc.md), [ADR-0027](../adr/0027-confirmations-without-passkeys.md)) | sign-in through any OpenID Connect provider, and removal of its people | built |
| Audit export and offline verification ([12](12-audit-log.md#export)) | the log in a documented format, with an open verifier | built |
| `KeyWrapper` ([11](11-data-model-and-keys.md#keywrapper-interface)) and `Signer` ([ADR-0047](../adr/0047-signing-keys-behind-a-signer.md)) | where keys live: a file, an HSM, a KMS. Adapters are open, because they touch keys | interface and file backend built |
| `Notifier` ([ADR-0054](../adr/0054-approval-notifications.md)) | telling people that approvals wait, and that an access of theirs ends soon | built: Telegram, ntfy, webhook |
| `Classifier`, `Judge`, `Masker`, `Processor` ([10](10-content-pipeline.md#model-plugins)) | model-based screening and processing of content | planned |
| `ApprovalRouter` ([08](08-approvals.md#routing-hooks)) | choosing among the deciders a rule allows | planned |
| `AuditSink` ([12](12-audit-log.md#export)) | continuous export of the log | planned |
| `IdentityProvider`, `ConfigSource`, `Metering`, `SandboxRuntime` ([below](#interfaces)) | provisioning, signed configuration, usage counters, sandboxed MCP servers | planned |

The rest of this document describes the planned parts, so that they are built in one shape. "Planned" means that no
code exists yet.

## Signed config

A planned channel for configuration that another system authors (policy versions, settings, group-to-principal maps,
plugin endpoints). It reaches a gateway as **config bundles**:

```cddl
config-bundle = {
  v: 1,
  wsp: tstr,
  seq: uint,                       ; monotonically increasing per workspace
  prev: bstr .size 32,             ; hash of the previous bundle (a chain)
  issued: uint,
  items: [+ config-item],
}
config-item = { kind: "policy" / "settings" / "groups" / "plugins" / "oauth-app" / "ceiling-proposal",
                body: any }
```

- **Off by default.** Accepting bundles is a workspace setting an owner turns on with step-up. It pins the config
  keys, shown as fingerprints. A bundle is signed (COSE_Sign1, Ed25519) by a pinned key; the workspace may require a
  second signature by a key it holds itself.
- **Key rotation** is a key set signed by a key already pinned, with an overlap. A key set signed by an unknown key is
  refused, and a key change never comes from inside a bundle. After a lost or stolen key the workspace re-pins with
  step-up.
- **Replay and rollback:** `seq` is exactly one more than the last applied bundle, and `prev` matches its hash. A gap is
  fetched, not skipped.
- **A signature never widens.** Narrowing items (a new `deny`, a removed group member, a shorter token lifetime) apply
  at once. Widening items (a new `allow`, an added approver, a looser setting, a wider OAuth scope, any new plugin
  endpoint or changed data flow) wait until an admin of the workspace confirms them with step-up, or carry the
  workspace's own second signature.
- **Ceilings stay the broker's.** A `ceiling-proposal` that narrows is applied; one that widens needs the broker's local
  operator ([06](06-broker-protocol-and-grants.md#who-can-change-it)).
- Every applied bundle is an audit entry (`config`) with its hash and signers.

## Plugin mechanism

Go has no safe dynamic loading, and everyone runs unmodified images. So an extension point has:

1. A **Go interface** in the open code.
2. An **open default implementation** compiled in.
3. An **open remote adapter** that implements the interface by calling a plugin service over a versioned protobuf
   protocol (ConnectRPC over a unix socket or mTLS). Configuration selects `builtin` or `remote: <endpoint>`.

`KeyWrapper`, `Signer` and `Notifier` have the first two today. The remote adapter and its protocol are planned.
Anyone can write a plugin: the protocol is public, and a conformance suite checks each service against the open
default.

Every remote plugin call has a timeout, a declared failure mode (fail closed or fall back to the built-in), and an
audit-visible identity (plugin id and version in the entries it influenced).

### Remote plugin protocol

One ConnectRPC service per interface. Every service starts with the same handshake:

```proto
service PluginInfo {
  rpc Describe(DescribeRequest) returns (PluginDescription);
}
message PluginDescription {
  string id = 1;                 // "acme-judge"
  string version = 2;            // semver; recorded in audit entries
  repeated string interfaces = 3; // "classifier.v1", "judge.v1", "masker.v1", "processor.v1", ...
  DataFlow data_flow = 4;
}
message DataFlow {               // shown to the admin before the plugin is enabled; changing it is a widening
  repeated string receives = 1;  // field classes: "chunk_text", "summary", "masked_preview", "descriptor", ...
  repeated string sends_to = 2;  // external processors, by name and region ("model-provider-x eu"), or "none"
  uint32 retention_seconds = 3;  // 0 = kept only for the request
  bool trains_on_workspace_data = 4;
}
```

What each plugin receives, and what happens when it fails:

| Interface | Receives | Never receives | Timeout | On failure |
|---|---|---|---|---|
| `Classifier` | normalised text chunks (≤ 512 tokens), chunk ids, model id | connection credentials, identities, policy, pseudonym maps | sync budget (300 ms per call) | chunks count as `unscreened`: taint `high` ([10](10-content-pipeline.md#budgets-and-fail-modes)) |
| `Judge` | descriptor (op, connection id, target fields), the summary, the masked preview, session taint and recent call summaries | raw bodies, secrets, unmasked content | 5 s for `ask_judge`, async for escalations | `ask_judge` becomes `ask`; escalations are dropped and logged |
| `Judge.Learn` | the final human decision on a case the judge saw: verdict, rule ids, edited rule text | anything the judge didn't already see | async | retried, then dropped |
| `Masker` | field text after deterministic masking, requested kinds | pseudonym maps, identities | sync budget | fields keep deterministic masking only and are marked `mask_partial` |
| `Processor` | the input its `ProcessorSpec` declares, after masking | anything not in the declared schema | per spec, ≤ 60 s | the op fails with `processor_unavailable`; no fallback to raw text |
| `Notifier` | recipient ids, the count of waiting requests, or of accesses that end soon and when the first does, the link and, at the user's opt-in `names` level, app or agent names and action categories ([ADR-0054](../adr/0054-approval-notifications.md)) | summaries, previews (unless E2E-encrypted to devices), inputs, decision tokens | 10 s | retried with backoff; the web inbox always has the approval |
| `ApprovalRouter` | the approval record without the sealed input | sealed input, secrets | 2 s | the open default routing applies; it may only narrow or order the approvers and raise the quorum, never add a decider ([08](08-approvals.md#routing-hooks)) |
| `AuditSink` | log entries as stored (already redacted) | anything not in the log | async | buffered with a bound; `sink_lag` alarm |
| `IdentityProvider` | sign-in callbacks, SCIM user and group changes | passkeys, tokens | 10 s | sign-in fails closed; SCIM changes are retried |

Transport: unix socket or mTLS with a pinned plugin certificate. Requests carry the workspace id and a request id.
Plugins get no gateway credentials and can't call back into the gateway, except `IdentityProvider` through the public
API with its own token.

## Interfaces

Sketches of the planned interfaces that no other document describes; final signatures come with the code.

```go
// IdentityProvider maps an external identity to a kelso user and keeps membership in sync.
// The open default is the upstream OIDC sign-in.
type IdentityProvider interface {
	BeginSignIn(ctx context.Context, workspace WorkspaceID, hint string) (Redirect, error)
	CompleteSignIn(ctx context.Context, workspace WorkspaceID, callback url.Values) (ExternalIdentity, error)
	// User and group changes from a provisioning protocol arrive through the public API; the gateway
	// applies them and runs the leave procedure on deprovisioning.
}

// SandboxRuntime runs tier-2 MCP servers next to the broker.
// Open: gVisor (runsc), rootless Podman, Firecracker.
type SandboxRuntime interface {
	Start(ctx context.Context, spec SandboxSpec) (Sandbox, error) // image digest, env (dummies), limits, egress socket
	Stop(ctx context.Context, id SandboxID) error
}

// ConfigSource yields verified config bundles.
type ConfigSource interface {
	Next(ctx context.Context, workspace WorkspaceID, afterSeq uint64) (VerifiedBundle, error)
}

// Metering reports usage counters. Open default: counters in the database.
type Metering interface {
	Record(ctx context.Context, workspace WorkspaceID, m Meter, n int64)
}
```

## Promises

1. **Never relicense** released code. Apache-2.0 stays Apache-2.0.
2. **Never move** an open feature to a paid or closed edition.
3. **No security feature will be closed.** One acknowledged exception: provisioning over SCIM is not in the open build.
   The leave procedure covers the same need: any identity provider or script can trigger it through the admin API
   (`DELETE /v1/admin/users/{id}`, [14](14-team-mode.md#members-leaving)) or with a signed deprovisioning event
   ([ADR-0027](../adr/0027-confirmations-without-passkeys.md)).
4. **A hosted kelso runs public images.** The digests it deploys are published in an append-only release log
   ([17](17-engineering-standards.md#release)).
5. **Security fixes are not held back.** A fix deployed to a hosted kelso before disclosure is published within 14 days
   or at disclosure, whichever comes first, and the release log shows the gap.
6. **A trademark policy** protects the name and logo, not the code: forks and hosted copies are allowed by the license
   but may not call themselves kelso.

These promises follow from the history of open-core projects: the lasting damage came from *changes* of license and
removed rights (Terraform → OpenTofu, Vault → OpenBao, Redis → Valkey, Elastic), not from starting licenses. GitLab's
public stewardship promise is the model.
