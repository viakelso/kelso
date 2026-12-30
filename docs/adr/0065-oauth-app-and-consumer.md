# ADR-0065: Decide a credential's use by the app that made it and the product that uses it

- Status: proposed; not built
- Date: 2026-12-30
- Deciders: owner, maintainers
- Related: [40 Whose OAuth app, and for whom](../design/40-oauth-app-use.md) (the design),
  [39 Long reads](../design/39-long-reads.md), [37 Managed workspaces](../design/37-managed-workspaces.md),
  [ADR-0061](0061-managed-workspaces.md), [ADR-0064](0064-long-reads.md)

## Context

Some services tie what may be done with an access to the OAuth app behind it and to the product that uses it. kelso
doesn't record which app made a credential, and a grant doesn't say which product is calling. ADR-0064 decided for one use,
reading a history, that "permitted" depends on the app, and knows two kinds of app: an organisation's own and one shared
by whoever runs kelso. An app that belongs to an outside product and serves its customers is neither.

ADR-0061 also says that kelso doesn't revoke a token at the service. Google's policies ask apps to do that.

## Decision

1. **Three kinds of app:** own, shared, and a product's. The broker records with each credential the app that the service
   named or accepted. What somebody typed is no proof, and *unknown* stays unknown.
2. **Each credential says whom the person authorized:** the workspace and its people, or one named product. That condition
   holds for every app. The host's permission comes on top.
3. **The gateway derives the consumer from its own records** and signs it into grants and sources. Only a signed-in web
   session is kelso itself. The CLI, `kelso mcp` and agents of a person are that person's programs.
4. **One pure decision for all uses,** history included, at the broker before a request leaves and at the gateway before
   content is handed out.
5. **For bound uses a shared app is closed to outside products,** and a product's app to everybody else. Only the host
   opens a shared app, for one app, consumer and use.
6. **Standalone or hosted is set on the broker.** The stricter side wins. A standalone install doesn't change.
7. **An authorization ends in a fixed order:** mark, fence, drafts, revoke, destroy, erase, record. Revoking has one hour
   that never starts anew, and the credential is destroyed in any case. This replaces what design 37 said about revoking.
8. **A service with bound uses can be turned on for a hosted install only when every part it needs is there.**

## Consequences

- One connection serves the workspace's people or one product. Changing that takes a new sign-in.
- On a hosted install a pasted token whose app can't be determined doesn't work for a bound use.
- Grants, sources, credentials and the handshake get new fields, with a protocol number. Brokers are updated first.
- Watches of different products on one connection no longer share a source, so they cost more of the service's limit.
- Whoever runs a hosted install keeps a list of apps and products on the broker host.
- **Accepted:** a compromised gateway can name another consumer that is allowed in the same workspace. In a managed
  workspace it can't.
- **Accepted:** after an authorization has ended, an erased approval can't be proven by itself any more.
- **Accepted:** revoking may fail or stay unknown. The record says so.

## Alternatives considered

- **Leave it to the workspace's policy.** An owner could then permit what only the app's operator can answer for.
  Rejected.
- **Check in the gateway only.** Simple, but one missing check would open every credential. Rejected.
- **Count the CLI as kelso itself.** Any program can hold its token, so the rule would mean nothing. Rejected.
- **A second mechanism beside ADR-0064's.** Two answers to one question would drift apart. Rejected.
- **A signing key per consumer.** The same gateway would hold them all. Rejected.
- **Keep the credential until revoking worked.** An outage at the service would keep it alive. Rejected.
- **A second connection for further scopes.** It would need two connections to one account, which the broker refuses for
  good reason. Rejected.
