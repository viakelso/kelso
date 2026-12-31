# ADR-0065: Decide a credential's use by the app that made it and the product that uses it

- Status: proposed; not built
- Date: 2026-12-30
- Deciders: owner, maintainers
- Related: [40 Whose OAuth app, and for whom](../design/40-oauth-app-use.md) (the design),
  [39 Long reads](../design/39-long-reads.md), [37 Managed workspaces](../design/37-managed-workspaces.md),
  [ADR-0061](0061-managed-workspaces.md), [ADR-0064](0064-long-reads.md)

## Context

Some services tie what may be done with an access to the OAuth app behind it and to the product that uses it. kelso
doesn't record which app made a credential, and a grant doesn't say which product is calling. ADR-0064 decided for one
use, reading a history, that "permitted" depends on the app, and knows two kinds of app: an organisation's own and one
shared by whoever runs kelso. An app that belongs to an outside product and serves its customers is neither.

ADR-0061 also says that kelso doesn't revoke a token at the service. Google's policies ask apps to do that.

## Decision

1. **Three kinds of app:** own, shared, and a product's. The broker records with each credential the app that the
   service named or accepted. What somebody typed is no proof, and *unknown* stays unknown.
2. **Each credential has a list of consents:** the workspace and its people, and any named product, each with its own
   scopes. Only a sign-in that the broker finished adds one, with what was asked for that consumer and not with all
   that the sign-in asked for. On a hosted install a **bound** use needs the consumer's consent, and the host's
   permission comes on top. Other uses need neither and stay as they are, but a credential with consents for products
   only is theirs alone for every use.
3. **The gateway derives the consumer from its own records** and signs it into grants and sources. Only a signed-in web
   session is kelso itself. The CLI, `kelso mcp` and agents of a person are that person's programs.
4. **One pure decision for all uses,** history included, at the broker before a request leaves and at the gateway before
   content is handed out.
5. **For bound uses a shared app is closed to outside products,** and a product's app to everybody else. Only the host
   opens either, for one app, consumer and use, and a product's app only at the product's request. **A person's own
   agent may use a shared app.** That is switched off only for a service and use whose permission is uncertain, until
   it is cleared.
6. **Standalone or hosted is set on the broker.** The gateway learns it from there and has no setting of its own; what
   isn't known counts as hosted. A standalone install doesn't change, except that a withdrawn consent stays refused
   there too: ending the access at the service and erasing the log are choices there, and off.
7. **Taking away access, disconnecting, ending the authorization at the service and deleting are four acts,** each
   with a result of its own. Ending is the default where the provider demands it or no other use is disturbed; for an
   own app the person chooses.
8. **An authorization ends in a fixed order:** mark, fence, drafts, then erasing and, beside it, revoking and
   destroying, then the outcome. Nothing can use the credential from the start. If revoking fails, the broker keeps it
   for that purpose only and tries for up to 7 days, unless the person has it destroyed at once. A failed ending is
   shown as one; deleting doesn't prevent it, erasing doesn't wait for it, and kelso sends no further try once a newer
   authorization is stored. This replaces what design 37 said about revoking.
9. **Only operational data that may be kept stays afterwards.** Content from the service goes. How is a design of its
   own.
10. **Several authorizations for one account are possible.** Its limit belongs to the account, so a further connection
    can't get round a ceiling. Only an owner or the operator widens it.
11. **An app that can't be determined** is refused for bound uses on a hosted install until an owner states that it is
    the workspace's own, as ADR-0064 has it for a history. The statement holds for that credential alone and is never a
    consent.
12. **A limit that protects only the user has a switch,** and the design names who holds it.
13. **A service with bound uses can be turned on for a hosted install only when every part it needs is there.**

## Consequences

- One connection can serve the workspace's people and several products of one app. Each takes one sign-in, once. A
  product's own app takes a further connection, within the account's limit.
- Consumers of one credential share its fate: if the service ends it, it ends for all of them.
- **The first version is smaller:** one active consent for each connection, one connection for each account, and a
  list of apps that the operator writes by hand. What is stored fits the rest from the start. What is left out is
  refused with a reason.
- A withdrawn consent stays recorded with the connection. An empty list would mean "from before".
- A consumer whose consent has fewer scopes than the credential can't send raw requests or use MCP tools on it.
- On a hosted install a pasted token whose app can't be determined needs an owner's statement for a bound use. kelso
  can't check it.
- Grants, sources, credentials and the handshake get new fields, with a protocol number. Brokers are updated first.
- Watches of different products on one connection no longer share a source, so they cost more of the service's limit.
- Whoever runs a hosted install keeps a list of apps and products on the broker host.
- **Accepted:** a compromised gateway can name another consumer that is allowed in the same workspace and has a
  consent, or show the person a wrong name before a sign-in. In a managed workspace it can't.
- A person's own agent can't use kelso's shared app for Slack or for the scopes Google restricts until that is cleared.
- **Accepted:** while the service can't be reached, a sealed credential that nobody can use for calls lives some days
  longer. After that the authorization may still stand there, and the page says so, with the way to end it by hand.
- **Accepted:** a try to end an old authorization whose answer was lost may still be carried out by the service and
  end a newer one. The person is warned before the sign-in, or after it when the account is only then found in another
  workspace of the pool, sees the possible cause, and signs in again.

## Alternatives considered

- **Leave it to the workspace's policy.** An owner could then permit what only the app's operator can answer for.
  Rejected.
- **Check in the gateway only.** Simple, but one missing check would open every credential. Rejected.
- **Count the CLI as kelso itself.** Any program can hold its token, so the rule would mean nothing. Rejected.
- **A second mechanism beside ADR-0064's.** Two answers to one question would drift apart. Rejected.
- **A signing key per consumer.** The same gateway would hold them all. Rejected.
- **Destroy the credential at once, or after an hour.** An outage at the service would then prevent an ending that the
  provider demands. Rejected.
- **Keep the credential until revoking worked,** without an end. Rejected.
- **One consumer for each credential.** Whoever uses an account in kelso and in a product would sign in again at every
  change. Rejected.
- **Consent on kelso's page only,** without the service. The broker would have only the gateway's word. Rejected.
- **A second connection for each consumer or for further scopes.** Two credentials, two ceilings and double polling,
  for one app. Possible, but not the ordinary way.
- **One connection for each account, for good.** It keeps the ceiling safe, but forbids legitimate uses. Rejected.
- **A general ban on people's own agents for shared apps.** Uncertainty about two services isn't a reason to limit all.
  Rejected.
