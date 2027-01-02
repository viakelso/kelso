# ADR-0068: Let a person answer a service's own confirmation

- Status: proposed
- Date: 2027-01-01
- Deciders: maintainers
- Related: [issue 488](https://github.com/viakelso/kelso/issues/488), [08 Approvals](../design/08-approvals.md),
  [31 Rules and reach](../design/31-rules-and-reach.md), [35 Client approvals](../design/35-client-approvals.md)

## Context

An MCP server can ask its client to obtain a person's decision during a tool call. This is a decision of the service,
not an approval that kelso's policy can give in advance. It must not be answered by an agent or turned into a local
standing permission.

The wire has two forms. [MCP 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/client/elicitation)
introduced `elicitation/create` as a server request; [2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation)
keeps that form. The tool call is still waiting, and the answer uses the server request's id. MCP 2025-03-26 has no
elicitation. [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr) instead
returns `input_required`, with `inputRequests` and optional opaque `requestState`. A continuation is a new request
with the original tool and arguments, the unchanged opaque state and the person's `inputResponses`.

[Google Workspace's public guide](https://developers.google.com/workspace/guides/mcp-elicitation) is an example of
the latter: it describes asynchronous confirmation, finite choices, an unchanged tool call on continuation and
service-owned saved permissions. The ability belongs to the MCP client, rather than a Google-specific UI.

The [2026 versioning specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)
explicitly distinguishes modern requests from an `initialize` selecting legacy semantics, including at dual-era
endpoints. Its HTTP binding permits caching the era and probing again when the assumption fails.

## Decision

1. **A service question is its own kind of approval.** Run kelso's policy before the original call. An allowed call
   has no additional kelso approval; if the service asks, that is the only question. A call whose policy asks first
   receives kelso's approval, then the service's. The second page explains that the first was already given. Never
   probe a service for a preview before policy allows the call: a service that has no question may execute at once.
2. **Implement stateless confirmation first.** Do not advertise elicitation until the complete person-answering
   path is present, and on a live session only for a call the gateway can hold. A live session's question keeps the
   original bounded response stream open, in the final part. A response names the server request on that session; a lost
   session cannot be reconstructed by calling the tool again. A question the service no longer waits for ends through one
   best-effort health notice or with the next broker run the gateway sees, else at its deadline or at the answer. There is
   no list of open sessions to compare and no epoch besides the broker run. In the other direction one best-effort
   frame names a question the gateway gave up, so that it doesn't keep its place at the broker.
   A server that asks nothing follows its ordinary call path, without an extra approval or discovery request.
3. **Remember the newest mutually supported protocol with the connection.** Learn it once for a server's endpoint.
   Probe a new endpoint with `server/discover` before selecting a legacy handshake: `initialize` selects legacy
   semantics even at an endpoint supporting both families. A different endpoint is a different binding. A remembered
   stateless server needs no handshake per action; a legacy server offers the newest legacy revision at initialize
   and is probed again after 24 hours to detect modern support. Cache failures are misses or best-effort writes.
   A refused version in the pre-call listing can be learned again once, before dispatch; a tool call is never repeated
   for negotiation. Independent endpoints do not share a network-held lock. No cache skips tool-definition,
   credential, destination or grant checks.
4. **Show the service's exact words as plain text.** Keep its preview, question and ordered choices together and
   attribute them to the service. They create no formatting, links or images. Support confirmation choices,
   including a finite enum or `oneOf` property used to encode buttons, rather than arbitrary input fields or URL
   interactions. A single boolean is a choice of two. A schema's default is never selected for the person. An unsupported
   or oversized question is refused clearly, not shortened or interpreted into another question. On a live session an
   unsupported one gets a protocol error in the running call, so that a tool which also works without it still finishes. A person can always use the protocol's refusal action. Closing the page sends nothing.
5. **Use the connection's existing approval rules.** Call the existing eligibility check, rather than duplicating
   it. Use the same confirmation method: require a passkey where that connection's approvals require one, and do
   not add one where they do not. In every method, evidence binds the question digest, chosen option, continuation,
   requester and expiry. No batch, policy rule or agent can answer. Preserve the authorized outside-app approval
   path and its decision record; the representation must not exclude that path if its UI follows later.
   Record the response as an answer that names the choice, never as an approval: the choice may say no.
6. **A lasting choice needs settings permission.** A service's lasting permission can affect everyone using the
   account. Require permission to change the connection's settings, in addition to approval eligibility. Keep
   unavailable choices visible with the reason. A person without settings permission may still make a known
   one-time choice or refuse. Use explicit service information or documented connector declarations to recognize
   one-time choices; an unknown lifetime is treated as lasting. Describe what is known of the service's saved
   permission, and state what is unknown. It never becomes a kelso permission.
7. **Keep the continuation at the broker.** Bind its endpoint, protocol, original arguments, definition and sign-in
   to a private continuation id. Seal opaque state and original request material in the broker's local store. The
   gateway keeps the human-readable question sealed with the workspace key, with its digest, choices, requester,
   origin and linked call/approval ids. Agents receive a pending status, ids and page link, not continuation state.
8. **Respect the service's lifetime.** Do not inspect opaque state to infer expiry. Use a supplied deadline or a
   documented service duration; where neither is available, show an earlier local timeout as such. A service may
   expire a question earlier. An expired answer does not start a fresh call to obtain another question.
9. **Continue once, under the rights of now.** Recheck access, policy and consent after the person answers. A
   refusal sends nothing and tells both person and agent why. Issue a fresh grant binding the exact continuation
   and answer. Both sides claim a round atomically, and the broker records dispatch before sending it. A duplicate
   or late answer cannot dispatch again. Uncertain delivery or a lost result is `unknown`, never a definite failure
   and never an automatic retry. A further service question is a new bound round, not an automatic answer.
10. **Make pending work and results durable.** A gateway restart restores pending questions. A stateless broker
    restores an unsent continuation. A live session cannot generally be recreated after a broker restart: without
    actual server-supported resumption, it is interrupted and its outcome may be unknown. Never start the original
    tool again to repair a lost session or result. An answer refused on the way leaves a live call unknown too: the
   service had begun it. Reuse approval wait/notification and normal content-delivery
    checks. Keep terminal results sealed with the workspace key and readable only by the requesting agent.
11. **Bound retention and removal.** Questions and results have named size limits. After the call ends, the default
    retention is 24 hours, adjustable by the operator. This does not extend an open question's service deadline.
    Include their workspace tables and sealed content in workspace removal. The audit log names the choice and
    digest; the service's question text stays sealed.

## Consequences

This needs broker continuation records and tunnel messages, a distinct approval kind with bound choice evidence,
durable result delivery, a plain-text person-facing page and tests of races, restarts and refusals. The existing
in-memory result cache alone cannot recover a result after a gateway restart.

Ship three reviewable parts: the stateless broker foundation; the complete stateless approval and UI flow; then
live-session elicitation. The first part alone offers no new answering capability to agents. Use protocol fakes for
faults and boundary tests. Public specifications establish the wire; a service's particular policies, error shapes,
expiry and saved-permission scope still need an authorized interoperability trial.

Every request to a service needs a grant, and between the calls of a live question there is none. Two things are left out
for that reason:

- **Pings.** A server's `ping` is not answered while a person decides. A server that insists on an answer ends the call,
  and the question with it.
- **Telling the service that nobody will answer.** At the deadline, after a cancellation and when the broker shuts down,
  the broker closes the stream without `notifications/cancelled`. It sends that notification only where a call's grant
  still holds and the stream is still open: when a running call ends its session with the tool unanswered. A call that
  already let go of the stream, because it broke off, grew too large or brought more unsupported questions than a call may
  ask, sends none. A service sees the closed stream, but may go on with its tool, so the outcome is unknown.

One more thing is left out because the gateway claims an answer once, before the broker gets it:

- **Trying the tool list again.** The broker reads `tools/list` again before it sends the answer, to check the tool's
  definition. If that fails, even for a moment, the answer isn't sent and the question ends: the gateway ends a call on any
  refusal of a claimed answer. Trying again would need an outcome of its own that says that nothing was sent and the
  question still waits.

## Alternatives considered

- **Treat the service's question as another policy prompt.** A policy decision cannot stand in for unseen service
  text or authorize a service's saved permission.
- **Repeat the original call after interruption.** An unknown outcome is not evidence that the action did not run.
- **Show arbitrary forms or open supplied URLs.** They need different rendering and data-sharing decisions; do not
  guess their meaning in a confirmation-only UI.
- **Offer the broker's capability before a person can answer.** It would turn a supported protocol declaration into
  a question the client cannot complete.
