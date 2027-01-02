# Architecture decision records

Format and process: [ADR-0001](0001-record-architecture-decisions.md), [template](template.md).

Numbers are never reused. 0020, 0023, 0024, 0028, 0032, 0042 and 0049–0052 are not in this repository.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | accepted |
| [0002](0002-go.md) | Implement kelso in Go | accepted |
| [0003](0003-apache-2-dco-pledge.md) | Apache-2.0, DCO, never-relicense pledge, trademark policy | accepted |
| [0004](0004-separate-broker-and-gateway.md) | Separate the credential broker from the gateway from day one | accepted |
| [0005](0005-broker-dials-out.md) | Brokers dial out over a ConnectRPC tunnel | accepted |
| [0006](0006-grant-format.md) | Grants: COSE_Sign1 over deterministic CBOR, bound to the exact request | accepted |
| [0007](0007-broker-verified-approval-evidence.md) | Broker ceilings and broker-verified approval evidence | accepted; evidence deferred (0022) |
| [0008](0008-credential-store-modes.md) | Broker credential-store modes: local and gateway-sealed | accepted |
| [0009](0009-policy-rules-with-cel.md) | Own rule model with CEL conditions and four outcomes | accepted |
| [0010](0010-own-token-service.md) | Own token service: passkeys, DPoP, token exchange, access levels | accepted; amended by 0026, 0027 |
| [0011](0011-postgres-rls.md) | Postgres with tenant_id and forced RLS | accepted |
| [0012](0012-envelope-encryption-keywrapper.md) | Per-workspace envelope encryption behind KeyWrapper | accepted |
| [0013](0013-audit-log-chain-merkle-witness.md) | Audit log: hash chain, Merkle checkpoints, witnesses | accepted |
| [0014](0014-content-pipeline-and-taint.md) | Content pipeline with a screening service; taint by provenance | accepted |
| [0015](0015-open-core-boundary-and-plugins.md) | Open data plane; closed code only behind open interfaces | accepted |
| [0016](0016-one-architecture-many-placements.md) | One architecture, many placements | accepted |
| [0017](0017-work-sessions.md) | Taint and pseudonyms attach to work sessions | accepted |
| [0018](0018-connectors-code-plus-manifest.md) | Connectors: gateway code plus a manifest the broker enforces | accepted |
| [0019](0019-public-api-rest-openapi-webhooks.md) | One public REST API, RFC 9457 errors, Standard Webhooks, thin events | accepted; amended by 0030 |
| [0021](0021-api-first-user-interfaces.md) | API-first user interfaces: CLI, embedded open admin, shared open packages | accepted |
| [0022](0022-broker-verified-approvals-later.md) | v1 approvals live in the gateway; broker-verified approvals come later for the hybrid placement | accepted; §4 amended by 0038 |
| [0025](0025-gateway-identity-key.md) | Pin a long-lived gateway identity key, not the TLS key; the SAS covers it | accepted |
| [0026](0026-one-generic-upstream-oidc.md) | One generic upstream OIDC sign-in is the only way to plug in external authentication | accepted; §3 and §8 amended by 0041 |
| [0027](0027-confirmations-without-passkeys.md) | An explicit workspace mode confirms step-ups and approvals with a fresh upstream sign-in instead of a passkey | accepted |
| [0029](0029-release-signatures.md) | Sign releases twice: Sigstore keyless and an offline maintainer key | accepted |
| [0030](0030-event-ingestion.md) | Watch services at the broker, put events through the call pipeline, deliver them from durable per-subscriber queues | accepted |
| [0031](0031-registered-app-clients.md) | Before full app registration, third-party apps are admin-registered confidential clients acting for a user | accepted |
| [0033](0033-cli-as-agent-interface.md) | The CLI is an agent interface: service commands with schema-typed key=value fields, a compact catalog, errors that say what to run next | accepted |
| [0034](0034-profiles-and-folder-map.md) | Profiles and a central folder map in the user config, one resolution order, no config from repositories | accepted |
| [0035](0035-account-selection.md) | Choose the account explicitly, then by local default, then the only one; otherwise refuse with the choices | accepted |
| [0036](0036-mcp-shape.md) | One kelso MCP server per profile, sized by a token budget: direct tools when small, search and call by class otherwise | accepted |
| [0037](0037-file-downloads.md) | Download files through typed two-step ops bound to their targets, file hosts the broker host accepts, and a streamed, capped transfer that delivers bytes only on request | accepted |
| [0038](0038-owner-confirmed-connection-specs.md) | Let the broker accept configured-host connections from the gateway on well-known hosts or with an owner passkey it pinned | accepted; amends 0022 §4 |
| [0039](0039-broker-management-modes.md) | Broker management modes and locks as first built: a broker-local object, full locks, re-authorising in local mode | accepted |
| [0040](0040-cli-owner-confirmations.md) | Confirm owner-confirmed connections from the CLI through a browser hand-off tied to the terminal by a check code | accepted |
| [0041](0041-workspaces-and-global-accounts.md) | Workspaces with global accounts and memberships; a workspace's identity provider admits only to that workspace | accepted; amends 0026 §3 and §8 |
| [0043](0043-remote-widening-up-to-the-cap.md) | In `remote` mode the tunnel may widen a ceiling up to the remote cap, never above a lock or a host-set ceiling | accepted; not built yet |
| [0044](0044-agent-permissions-by-category.md) | Agent permissions by four action categories, each allowed, with confirmation or forbidden; only changes of kelso itself never relax; approving in bulk from the inbox; the taint gate as a setting | accepted |
| [0045](0045-recovery-key-handover-in-the-web-admin.md) | Hand over the recovery key in the web admin (made in the browser, shown once, only the public half sent), never in install output; `recovery-key new` prints it only to a terminal | accepted |
| [0046](0046-root-key-and-workspace-keys-in-the-database.md) | One root key per deployment or cell (keyring file, cloud KMS, Vault transit) wraps each workspace's keys, which the database keeps bound to the workspace; shredding deletes them; no KMS key per workspace | accepted; amends 0012 |
| [0047](0047-signing-keys-behind-a-signer.md) | Sign by key reference through one `keywrap.Signer` (file default; KMS, Vault transit and PKCS#11 adapters behind `signer.Remote`); key ids on everything signed, key sets with an overlap, scheduled rotation and `keys rotate-signing --revoke-previous` | accepted |
| [0048](0048-file-uploads.md) | Upload files by staging them on kelso first, deciding on what kelso computed from the staged bytes, and sending exactly those bytes under a grant that pins the stage and its hash | accepted |
| [0053](0053-mac-and-data-key-rotation.md) | Rotate the MAC and event cursor keys with a version on everything stored and an overlap (`keys rotate-mac`); rotate the data KEKs (`keys rotate-workspace`) and re-wrap every stored DEK in a resumable background job that several instances share, then retire the old version (`keys rewrap status`) | accepted |
| [0054](0054-approval-notifications.md) | Tell a person that approvals wait through a channel they own (their Telegram bot, ntfy, a signed webhook): a count and a link by default, never content or a decision token; coalesced, rate-limited, with a reminder and a follow-up | accepted |
| [0055](0055-classify-decide-shape.md) | Classify every request into an action or an unknown request, then decide and shape it the same way for every tier; unknown requests refused by default, unknown writes never without a person | accepted; API definitions not built yet |
| [0056](0056-response-shaping-in-the-gateway.md) | Shape responses of every tier with the gateway's data rules, opt-in, with visibility per consumer group (always, never, on request as an approval); the broker scans for its secrets and, with the hybrid placement, hard-redacts | proposed; not built yet |
| [0057](0057-api-definitions-for-custom-apis-and-mcp.md) | Custom APIs and MCP servers become hash-pinned API definitions, reviewed in bulk and accepted by the broker with the owner's confirmation; MCP tools classified like any op | proposed; not built yet |
| [0058](0058-staged-sign-in-flows-at-the-broker.md) | Run staged sign-in flows at the broker from declarative steps; what can't be automated becomes an owner re-auth task | proposed; not built yet |
| [0059](0059-instance-capabilities-and-api-surfaces.md) | Probe each instance's edition and version at the broker, let ops declare what they need, and give a connection API surfaces with own or shared credential slots (one Atlassian sign-in for Jira, Confluence and its MCP server) | accepted; instance probes not built yet |
| [0060](0060-mail-transport-in-the-broker.md) | Reach IMAP and SMTP from the broker through a fixed set of mail verbs (`pkg/mailwire`), built on go-imap v2 and go-smtp; fence entries `imap://` and `submission://`, TLS always, a pin for servers with their own certificate | accepted |
| [0061](0061-managed-workspaces.md) | Let an outside product run workspaces for its customers within limits the operator sets: no owner, connect sessions instead of a step-up, credentials staged and destroyed at a broker pool, the account's limit kept | proposed; largely built ([37](../design/37-managed-workspaces.md)); amends 0031 §3 |
| [0062](0062-browser-sessions.md) | Give agents signed-in browsers at a provider, and decide only who may open one: provider and profile are connections, and a session has ended when the provider says so | proposed; not built |
| [0063](0063-an-app-outlives-its-work-session.md) | Let an app's access go on when its work session ends by time: a renewal starts another session with the old one's taint; a closed session stays closed, and agents keep their limits | accepted |
| [0064](0064-long-reads.md) | Read everything written in a channel or repository since a time with one operation per service: bounded pages, a position of times and ids, repeats recognisable, and what isn't covered stated | proposed; not built; with 0065, item 10's two kinds of app become three, and the operator may also lengthen item 11's 30 days |
| [0065](0065-oauth-app-and-consumer.md) | Decide what a credential may be used for by the app that made it and the product that uses it: one decision at broker and gateway, a list of consents beside each credential, limits with a named switch, and a fixed order for ending an authorization | proposed; not built |
| [0066](0066-every-access-has-a-life-of-its-own.md) | Give every access a life of its own, apart from sign-ins, tokens and work sessions: agents can have one, it ends without use and not without a renewal, rights are checked live before each signed order, and a person can reset an agent's credentials | proposed; not built; would amend 0063 points 5 to 7 and 0026 §6 |
| [0067](0067-log-content-apart-from-evidence.md) | Keep the content of an audit entry in a second part that the entry commits to with a salt of its own, and take content out of the broker's receipts the same way, so that content can later be deleted from a log that still verifies and reconciles | proposed; the readers are built |
| [0068](0068-service-confirmations.md) | Put a service's MCP confirmation in approvals with its exact choices, the connection's human decision rules, durable continuations and precise outcomes | proposed; stateless first, live sessions last |
| [0069](0069-seal-the-keyring-file-with-a-kms-key.md) | Let a KMS key seal the keyring file: asked once at start, the machine's own role as credential, the plain file still the default, the recovery export independent of KMS | proposed; built for the gateway and the broker; amends 0046 |
