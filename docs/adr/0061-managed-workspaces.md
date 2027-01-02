# ADR-0061: Let an outside product run workspaces for its customers, within limits the operator sets

- Status: proposed; largely built, as the state at the top of 37 says
- Date: 2026-12-30
- Deciders: owner, maintainers
- Related: [37 Managed workspaces](../design/37-managed-workspaces.md) (the design),
  [29 Workspaces and teams](../design/29-workspaces-and-teams.md),
  [06 Broker-local state](../design/06-broker-protocol-and-grants.md#broker-local-state-and-the-trust-boundary),
  [35 Client approvals](../design/35-client-approvals.md), [ADR-0031](0031-registered-app-clients.md) (would amend §3),
  [ADR-0041](0041-workspaces-and-global-accounts.md), [ADR-0043](0043-remote-widening-up-to-the-cap.md)

## Context

A product built on kelso wants to give each of its customers a workspace, let them connect their own accounts, and act
for them, without asking them to sign up for kelso. Today that isn't possible:

- a gateway serves one workspace ([29](../design/29-workspaces-and-teams.md#what-is-built));
- connecting an account needs a signed-in kelso user and step-ups, which someone without a kelso account can't give;
- an app acts for a user only after that user's consent on kelso's page ([ADR-0031](0031-registered-app-clients.md) §3);
- a broker serves one workspace, and destroys a credential only on its own host
  ([06](../design/06-broker-protocol-and-grants.md#who-can-change-it)).

The model for users without an account exists already: a membership with no account, which nobody can sign in as
([27](../design/27-platforms-and-tenancy.md#the-managed-user)).

## Decision

1. **The product runs the workspace; the operator bounds the product.** A **managed workspace** is an ordinary workspace
   plus a record naming the **managing app**. Only the gateway's operator, on the host, makes an app a managing app and
   sets its ceiling. The ceiling also limits per hour how many users the app may act for and in how many workspaces it
   may destroy something. A managed workspace has no owner and nobody signs in to it. It is reached with tokens the
   product obtains and through connect sessions. It belongs to one customer of the product, a person or a team, whom
   kelso knows only by an opaque id. Its users carry opaque ids too, and kelso vouches for nobody's identity.
2. **One live check enforces the ceiling, the workspace state and the operator's stop,** at every request and before
   every grant is signed. It fails closed. It knows three classes of action: use, manage and clean up. Cleaning up is
   kelso's own work, can only take away, and goes on when the app is stopped or the workspace suspended. Every cause of
   a refusal has one stable code, so that a stop, a suspension or a failure of kelso never looks like the end of an
   access.
3. **The product vouches for its users with a versioned assertion profile,** kelso's own, over RFC 7523's `jwt-bearer`
   grant. The audience is kelso's issuer and nothing else, the stricter of the forms
   [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html#section-4) allows for a grant and the only one it allows
   for client authentication. A profile never changes; a new one gets a new `typ`. Calls, approvals and audit entries
   name the acting user as the product's statement, never as a user kelso verified.
4. **Connect sessions replace the step-up** for connecting an account in a managed workspace, and only there. The
   credential is staged at the broker, unusable, until the product completes the session for the user signed in to it.
   The broker decides every race between activating, cancelling and destroying, and never takes back a sign-in it has
   retired. Only services on fixed hosts can be
   connected.
5. **The broker destroys a credential on the gateway's order, for managed workspaces.** The limit belongs to the account
   and stays: a later connection to it in that workspace starts under it.
6. **A broker pool holds many managed workspaces,** each with its own identity, store and key. The pool host keeps, per
   managing app, the creation cap and the OAuth apps. Which app a workspace belongs to is fixed when it is enrolled.
7. **OAuth apps belong to the managing app or to the host,** per connector. The secret stays in the pool. A connection
   keeps the app it was made with, and only a reconnect changes it. The app's secret can be rotated in one place.
8. **The product chooses the policy within the ceiling.** Its calls, an agent's too, may send without asking only if the
   operator allows it; otherwise they ask. What was read counts against an agent's call, never against the user's own.
9. **Approvals work through the product** with [client approvals](../design/35-client-approvals.md), unchanged. Each
   is a request of its own in the user's name, and the log records it as decided through the product.
10. **A later take-over moves the whole workspace** to somebody with a kelso account: the same workspace, with the same
   ids. It isn't built now and gets its own ADR. Now only the data model allows for it: "managed by" is a separate
   record that can end, and no id depends on the managing app. The product may delete the workspace before a take-over;
   after it, the product can only detach. It starts only for somebody the product names as entitled, and that alone is
   never enough: it also takes a key used for nothing else, the person's own acceptance, a waiting period, and a new
   sign-in to each connected account. It ends all access the product had, before the new owner gets any.
11. **Several workspaces per gateway come in two parts.** The runtime (workspace per request, tunnel, jobs) comes first.
    What people need (switcher, workspace URLs, a choice at sign-in) follows on its own. Until then every route is
    closed to other workspaces unless it is listed as converted.

## Consequences

- Any product can build on kelso without its customers learning kelso. Self-hosted and hosted gateways run the same
  code and API ([15](../design/15-open-vs-cloud.md#the-rule)).
- **The operator's ceiling, not a person, limits a stolen product key.** It is enforced twice, at the gateway and as the
  pool's creation cap. The hourly limits slow a thief down and raise an alarm; they don't stop a patient one.
- **Restoring a backup is a security step.** It stops all managing apps until the operator has checked them, and a pool
  opens no store before it knows what was destroyed since.
- **kelso relies on the product's word** for who a user is and that they agreed. A dishonest product can misuse
  accounts connected for it, within its ceiling. kelso can't detect that.
- **What gets weaker against a compromised gateway.** Within a workspace no account gets more access: it keeps its
  limit. A limit set on the pool host holds for the account in all of the pool's workspaces. But a limit set only
  through the gateway in one workspace doesn't follow the account to another: a compromised gateway could connect the
  same account there, up to the product's cap. It could also destroy credentials, which it can't do today. That reveals
  nothing, but every customer would have to reconnect.
- **What several people connect in one workspace stays together.** It can't be split in a later take-over, so a product
  gives a person a workspace of their own if they should be able to take it along.
- One pool process holds many customers' credentials, so a break-in there reaches all of them.
- More to review: the tunnel's workspace selection, staged credentials, destruction and connect sessions each need an
  adversarial review before release.

## Alternatives considered

- **A nominal human owner per workspace.** The customer has no kelso account, so the owner could never confirm
  anything, and the rules that count on an owner would be hollow. Rejected.
- **The customer signs in through the product's OpenID provider.** Requires every product to run a provider, and gives
  each customer two identities to keep in step. Not needed for a page that only connects an account.
- **One app credential that works in every workspace.** ADR-0031 already refused a credential that acts as anyone. Every
  token here names one user in one workspace.
- **Record the customer as the holder of single connections, who can claim them later.** kelso would have to keep an
  identity it can't check, and a workspace split between a person and a product needs rules for every shared part of it.
  Moving the whole workspace needs neither. Rejected.
- **Full ID-JAG interoperability.** It expects an identity provider as the issuer, and it is still a draft. The profile
  borrows its idea, doesn't claim its name, and leaves room for it next to this one.
- **Ask the customer to confirm a reconnect in kelso.** They have no way to confirm anything there. Keeping the
  account's limit gives the same protection without a question.
- **One account index for the whole pool.** It would close the gap named above, but one customer's choice would then
  limit, and reveal itself to, another customer's workspace. Rejected, except for limits the operator sets on the host.
- **A broker process per workspace.** Stronger separation between customers, but not practical for thousands of small
  workspaces. A customer-run broker stays possible later.
