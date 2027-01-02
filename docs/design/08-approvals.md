# 08. Approvals

An approval holds one call until someone allowed to decide does so. It binds the decision to the exact request,
executes the stored request once, and leaves a passkey signature in the audit log. In v1 approvals are gateway
decisions. Evidence that brokers verify themselves comes later for the hybrid placement
([06](06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement)).

## Record

```ts
Approval = {
  id: "apr_…", workspace_id,
  call_id,                                  // gateway call id
  requester: { leaf, root, chain_hash, session_id },
  connection_id, op: "github.pull.merge@1", tier,
  descriptor_hash,                          // dh
  request_hash?,                            // rh, for wire:single ops (rendered before asking)
  bind: map<string,string>,                 // target fields shown and signed
  summary: "Merge PR acme/api#412 into main",   // from the op's summary template (summary-safe fields only)
  preview: { before?, after?, text?, risk_notes: string[] },   // op-provided; masked like any response
  context: { taint, conf_max, copied_spans: [...], judge?: { verdict, rationale, model } },
  input_sealed,                             // AEAD under the workspace key; deleted when the approval ends
  rules: string[], policy_version,
  approvers: ApproverSpec,                  // intersection of all asking rules
  quorum: 1,                                // distinct approving users; rules may require more (open build)
  status, decisions: Decision[],
  created_at, expires_at, executed_at?, result_summary?
}
Decision = { by: principal, level, verdict: "approve" | "answer" | "deny", comment?, evidence?: bytes, at }
// "answer": a person chose a response to a service's own question, which may itself say no
```

`input_sealed` uses AAD that binds workspace, approval id, connection, op and descriptor hash. A sealed input moved to
another approval fails to open (tested).

## State machine

```mermaid
stateDiagram-v2
  [*] --> pending: outcome ask (or ask_judge escalated)
  pending --> approved: quorum of valid approvals
  pending --> denied: any valid deny
  pending --> expired: expires_at (default 24 h)
  pending --> cancelled: requester cancels / chain revoked / policy no longer asks / access stopped or ceiling lowered
  approved --> executing: re-decision passes
  approved --> failed: re-decision refuses (policy changed, token revoked, broker refused)
  approved --> expired: not executed before expires_at
  approved --> cancelled: access stopped or ceiling lowered
  executing --> executed: broker OK
  executing --> failed: broker refused / upstream error (definite)
  executing --> unknown: timeout or crash after send (at_most_once ops)
  executed --> [*]
  denied --> [*]
  expired --> [*]
  cancelled --> [*]
  failed --> [*]
  unknown --> [*]
```

Rules:

1. **Exactly once.** (The approval of a [long read](39-long-reads.md#one-approval-for-a-whole-read) also covers the pages
   that follow, as calls of their own.) `approved → executing` is a compare-and-set in one transaction. Two concurrent approvals, a
   double tap or a replayed link can't execute twice. An approval left in `executing` by a gateway that ended
   becomes `unknown` ([16](16-operations.md#background-work)). It is never re-run. While a gateway records the end of a
   call, it says `executing` to who asks for the approval, until it knows whether a result comes with that end.
2. **Execute the stored input, not a new one.** The requester cannot change the request after asking. The gateway
   re-validates the stored input against the op version in the approval.
3. **Re-decide at execution.** Steps 2–5 of the [pipeline](02-architecture.md#the-call-path) run again with the
   approval counted. Step 1 can't run as written, because the requester's access token has usually expired by then.
   Instead, the stored chain is checked: the requester's token family and every ancestor must still be unrevoked,
   the family must still be in the work session the request was made in, or in one that [it went on
   in](05-identity-and-tokens.md#going-on-with-a-session), and the request must still fit the family's current constraints. If
   the session ran out and nobody has renewed since, running the approval starts the next one. One that somebody closed, a
   lent agent's and one in a managed workspace end with their approvals: these fail as `unauthenticated` ("session ended"). The
   **current** session taint is used, not the taint at request time. A revoked requester, a refusal by the policy of now or
   one by the broker's ceiling fails the approval, and nothing is sent. Taint that has risen since is no reason of its own:
   it fails the approval only if the policy of now refuses the call because of it. An approval decided but not executed within 10 minutes needs one more passkey
   touch. (The same window applies to the later broker-verified statements, which name one broker and expire 10
   minutes after they are built: [06](06-broker-protocol-and-grants.md#approval-statement-and-checks).)
4. **Same request, one approval.** An identical pending request (same chain root, descriptor hash, and session or one it went
   on in) joins the existing approval. A joining chain from another leaf is recorded on it (at most `joiners_per_approval`, default
   16; a further one gets its own approval): it views and waits on the approval (without the preview) and receives
   its `approval.*` events, but only the first requester's chain cancels it. A principal may hold at most
   `pending_approvals_per_principal` pending approvals (default 20). Beyond that, `429 too_many_pending`, naming the
   setting and its value. Both are workspace settings ([23 Limit settings](23-events-and-watches.md#limit-settings))
   an owner or admin changes with a step-up (`POST /v1/admin/workspace-settings`, `kelso workspace set --pending-approvals-per-principal
   <n>`, the admin's workspace settings), to any positive integer; 0 puts one back to its default. The default of 20
   is set for the approvers' attention, not a service's capacity: it caps how many open requests one principal (an
   agent above all) can put in front of approvers at once, so a looping or hostile agent can't flood their queues
   and wear them into approving by habit ([Approval fatigue](#approval-fatigue)). So raising either is a widening:
   while the [two-person rule](14-team-mode.md) holds, the raise is held for a second owner or admin
   (`kelso.settings.limits@1`, 202 with the approval) and runs, once approved, only against the limits it was asked
   for and while its requester is still an owner or admin. Lowering one goes ahead at once. The joiners bound is a
   limit on the approval's record (the chains listed on it), not a safety bound: past it nothing is refused, the
   call gets its own approval.
5. **Expiry:** default 24 h, configurable per rule down to 5 min. A late decision is refused.
6. **Deny deletes the sealed input** at once. Every terminal state deletes it. The summary stays in the audit log.

## The service's own question

An MCP server can return a confirmation instead of a tool result, or ask for one while the call is still open
([below](#a-question-on-a-live-session)). This creates `kind: service`, one approval for that exact round, without
joining another call or entering a batch. It is separate from kelso's own policy: allow and Full Access create no
kelso prompt; an asking policy is approved first, and the service page explains why this second question is necessary.
A further question creates a new approval for the same held call.

The existing connection eligibility resolver, current content and consent checks, confirmation method and outside-app
signed-decision path all apply. No agent, policy rule or standing permission answers. The displayed words and choices
belong to the service; kelso renders plain text, makes control and direction characters visible, and numbers choices
by their original position. Where the only things in the way are harmless invisible characters (a word joiner, a zero-width
space) and wide forms of ordinary characters, as in an address that a service keeps from becoming a link, the page adds a
line below the exact words: "Kelso's reading", with how many characters it left out or changed. It says that these aren't the
service's words. There is no such line for a text with anything else hidden in it, such as a direction character or a
look-alike letter. A joiner, a soft hyphen or a variation selector is left out only between ASCII characters: beside others, as
in Persian or in an emoji, it changes what people see, so that text gets no such line either. The line is not part of what is
signed. Nothing is selected automatically. Unsupported forms and oversized questions are refused
with a named reason. Closing the page sends nothing. A person can always decline through the protocol's refusal action,
without inventing a service choice or requiring an extra passkey.

A lasting choice also requires the existing connection-settings permission. Unknown lifetimes count as lasting. Such
choices remain visible with a reason when unavailable. The page shows documented coverage where known and explains
that the service, rather than kelso, remembers the permission. Current settings permission is checked when preparing
and confirming the exact response. Each statement nonce has its own sealed selection; another tab cannot replace it.
Evidence binds the question digest, escaped display, original choice positions, call, requester and expiry.

**A response is an answer, not an approval.** Choosing "Don't allow" sends a choice like any other, so its verdict is
`answer`; the protocol's refusal is `deny`, and nothing of this kind is ever `approve`. The statement has
`dec: "answer"` and names each choice in `bind`: `service_answer.1` is `choice 2`, `accept` or `decline`, counted as the
page shows them. The page checks that against the choice before it asks for the passkey, and shows it with the service's
own words for it. The decision, the audit log and the finished page name the choice the same way, for those who may decide
the approval. The requester learns that it was answered, not how. An approval signed for an answer or the other way
around is refused.

The service's deadline is retained; a documented duration may supply it. Otherwise a 24-hour local timeout is labelled
as local. Every late response is refused before dispatch. Current access, policy and actual-sign-in consent are checked
after the person's decision. The recorded human decision must still satisfy the current connection eligibility check.
A lasting choice also rechecks the actual decider's current settings permission at claim and before each later dispatch, including decisions
given through an outside app.
If these checks no longer permit the call, neither an answer nor a fresh original call is sent,
and both the person and requester receive a value-free reason, in a sentence. The agent's error then has `unanswered`:
no response to the question was sent, whatever became of the call before it. A service decision never satisfies a newly asking
kelso policy.

The broker's local sealed record binds the endpoint, protocol, tool, original arguments, definition, sign-in lineage,
question and response. Its opaque state never leaves the broker. The gateway's workspace-owned sealed records keep
question, nonce-bound answer, ordered operation journal and terminal result separately from ordinary approval previews.
A journal reuses completed steps; a durable intent is written before each later dispatch. An uncertain held response
can only retrieve a result; another uncertain step ends unknown. Restart never grants permission to repeat a request.
A run whose closing transaction fails releases that call to durable recovery while its gateway remains alive; failed handoff writes are retried by the existing recovery job.
Declared reads retain their separate audit ids and grants. The log records action, ordinal and digest, not service text.

**A question that nobody can answer any more ends at once.** When the agent, its person or its app loses access, or the
agreement to this use of the account is withdrawn, the question is cancelled with the reason and its place at the broker
is freed. This is so for both forms of question. A right, a role or a rule that changes doesn't cancel it, and neither does
taking away a connection, even the only one: each can change back before the deadline, and counts when the answer is to be sent.
An access that reaches nothing for now still ends its questions when its person is disabled, its time runs out or the
agreement is withdrawn.

### A question on a live session

With MCP 2025-06-18 and 2025-11-25 a server asks (`elicitation/create`) while its tool call is still open. The broker
keeps that response stream and its session open while a person decides, and posts the answer as the JSON-RPC response to
the server's request, on the same session. It never sends the `tools/call` again. Before the answer it checks the tool's
current definition and the sign-in. The result, or the next question, comes from the same stream.

- **When it is offered.** The broker advertises elicitation only for a call that a person can answer: the gateway has the
  answering path, says that it can hold this very call (`McpCall.can_ask`), and there is room for one more waiting call
  and its sealed record. Otherwise the server learns that this client takes no questions. Questions outside the tool's own
  response and resuming a broken stream are unsupported.
- **What can be asked.** One choice: an enum or `oneOf` of strings, a yes or no (`boolean`, shown with the schema's titles
  or as Yes and No), or only accept or decline. The field may be optional or have a `default`; kelso shows neither a
  selected choice nor the default, and who accepts always chooses. Anything else, such as text, a number, several fields
  or a URL, is no question for a person: the broker answers that request with the JSON-RPC error `-32602` within the
  running call, and the tool goes on and may finish. A server gets 32 such errors per call, then the call ends as unknown.
- **How many wait.** At most 16 live calls per connection and 256 per broker store (`mcp_live_sessions`). A waiting call
  takes no place among the broker's running calls. Each holds one connection to the service, one unread message of at most
  64 KiB and, over HTTP/2, a receive window of 256 KiB that the service can fill. The response size bounds the whole
  stream, every question, comment and pause included.
- **Other messages.** While the call is open, the server's pings, notifications and other requests are ignored, as
  before. A second question waits until the first is answered; until then the broker reads no further, so it notices a
  cancellation or a lost stream only after that answer.
- **When the service stops waiting.** It may cancel the question, finish the call, or lose the stream or session. The
  broker then closes its side and sends one short notice in `Health`: the continuation's id and a fixed reason, no service
  text. It is best effort, and follows the question: if the service stops waiting before the question has left the broker,
  the call ends and nobody is asked. If the tunnel breaks while the question is on its way, the broker can't know whether it
  arrived: it ends the question and sends the notice on the next connection. At the question's deadline there is no notice, as the gateway has the same deadline.
  The gateway closes the approval as unknown at once. Its recovery job then ends the call, with
  kelso's own approval of it, its audit entry and the start of the retention clock, and says that no response to this
  question was sent. A result that the service sends without waiting for the answer is delivered only if it comes before
  the question has left the broker. The page says that the service may stop waiting before the time shown.
- **The deadline** ends what has not been sent. An answer already on the wire has the ordinary time of a call.
- **Broker and gateway restarts.** A new broker run ends every live question still pending from an earlier one; the
  gateway knows the run from `Hello`. A reconnect of the same run, or a gateway restart, keeps them. An answer already on
  its way keeps its own outcome.
- **What slips through** ends at the answer, or expires at its deadline. The page then says that the service no longer
  waits and that nothing was sent.
- **A refused answer.** If access, policy, consent, the definition or the sign-in no longer allow the answer, nothing is
  sent, and person and agent read why. The call's outcome is still unknown, because the service had begun it.
- **A question given up.** When the agent cancels, the question is [cancelled](#the-services-own-question), the answer is refused or the gateway can't hold the question, it tells
  the broker run that asked (`ServiceQuestionDrop`), once and best effort. The broker closes the stream, frees the place
  and deletes the record, and sends no notice back. An unknown question, or one whose answer is on its way, is left alone.
  An older broker ignores the frame and keeps the place until the deadline.
- **After a gateway stops with an answer on its way**, recovery reads only a result the broker kept. If that fails for any
  reason, the outcome is unknown; kelso never says then that no response was sent.

A notice of an earlier run or about an ended question changes nothing, and nothing here ever sends a call or an answer
again.

The default retention after termination is 24 hours, set by `--service-question-retention`
(`KELSO_SERVICE_QUESTION_RETENTION`), in whole seconds from 1 second to 365 days. In-flight records are protected while
their executor is live. Workspace removal deletes all three private tables before approval statements. Retained
results are readable only by the requesting leaf and app, through the ordinary current content, policy and consent
checks; a viewer's approval eligibility does not grant access to the agent's result. A lost or oversized retained
result is unavailable, never evidence that the action failed. A fresh delivery applies its current grant, manifest
and broker response bounds; refusing that delivery leaves the original retained result intact.

Fixed bounds: exported question 64 KiB, eight questions per round, 32 choices per question, eight rounds, reply 8 KiB,
broker private material 2 MiB (sealed envelope at most 3 MiB) and 64 continuations per connection,
operation journal 8 MiB and 1000 steps, sealed gateway
call 10 MiB, question record 1 MiB plus 128 KiB for the question and metadata, and terminal result 2 MiB. These protect
parsers, storage and opened response memory; exceeding one names its limit. Ordinary calls discard an overflowing
optional RAM trace and continue; if a question later arrives, they cannot be held without that prefix and are refused.

## Who may decide

| Decider | May decide | Never |
|---|---|---|
| A **user** in the rule's approver spec (role, user list, connection owner) | any approval whose spec includes them | their own requests, unless the rule sets `allow_self: true` (off by default, step-up to enable, never for floor ops) |
| A **reviewer-level agent** | approvals whose spec has `reviewers: true` | floor ops; approvals requested by its own chain (defined below); approvals already decided |
| The **judge** | only `ask_judge` outcomes, before they become approvals | anything that became `ask` |

Today no agent decides: the reviewer level isn't built. What is said here about reviewers is the design for it.

"Own chain" means: the requester's chain shares any principal with the decider's chain, other than the workspace
root user, and the decider is not that root user deciding with a passkey. A user can approve their agents' requests
with their passkey. Their agents can't approve each other unless a rule enables reviewers, and a reviewer can never
approve something in its own lineage: among agents, one that it made or whose key it set counts as itself, and so do the
agent that made it and that one's other agents ([the rule](30-agent-permissions.md#what-never-relaxes-changes-to-kelso)).

**An app's request** ([ADR-0031](../adr/0031-registered-app-clients.md)): a registered app's own token names the
user as its subject and the app beside it, so its calls have the user as the chain's leaf. Such a request is the
app's, not the user's own: the app is the requester and the user decides it on kelso's page, with a passkey to
approve, without `allow_self` and under the floor too (the floor asks for a human, and the user is one who didn't
make the request). The app's token decides only as a client approval ([35](35-client-approvals.md)): when an admin
turned on the app's `signed_approval_decisions`, the app may send the user's decision on what it reads in full (its
own requests, or, with `approvals:read_all`, every approval the user may decide) signed with its registered key over
kelso's statement, after its own step-up of the user, and every eligibility rule here applies to the user as on the
page; otherwise the app's token never decides (reviewer-level apps come with R4). An agent the app minted is the
requester of its own calls, as any agent is. A user's direct call (web UI, kelso's own clients) stays their own
request. A call by the user and an identical one by the app never join one approval. An app (its token, or an agent
it minted) sees and cancels only its own requests, never its user's own nor another app's (unless the admin granted
it `approvals:read_all` with client approvals: then it sees every approval its user may decide,
[35](35-client-approvals.md)); the user sees all of them, from any of their own clients: the web UI and, without
`approvals:decide`, the CLI's device login, which lists and views every approval the user may decide (its own inbox)
without the preview, and hands the decision to the passkey page. Its `approval.*` events go to that app's
subscriptions and to the user's own, never to another app's. Approvals an app held before apps were recorded on them
count as the user's own until they expire.

**A request of an [agent of the workspace](05-identity-and-tokens.md#agents-of-the-workspace)** has no person who asked. Whoever the
rule names decides, by the role they have at that moment, and without a name the workspace's owners. Nobody is left out as the one who
asked, also not whoever made the agent, so a rule that wants two people has to say so with `min: 2`. The agent sees, waits for and
cancels its own requests only. One that was [handed over](05-identity-and-tokens.md#handing-an-agent-over) starts anew: what waited for an
approval is cancelled at that moment, and the requests from before stay its former person's.

**Empty approver set:** when the approver sets of several asking rules intersect to nobody, the outcome becomes `deny`
with reason `no_eligible_approver`, shown by `kelso policy explain`. It never silently falls back to admins.

**Evidence:** a user approval is a WebAuthn assertion over the approval statement
([06](06-broker-protocol-and-grants.md#approval-statement): descriptor hash, bound target fields, chain, broker,
nonce, expiry, use count). The gateway verifies it, consumes it and keeps the statement and assertion with the
decision in the audit log, so anyone with the log can re-verify a decision offline. In v1 it is a **gateway
decision**: it is signed on a page the gateway serves, and brokers don't check it. A reviewer agent's decision is
signed with its DPoP key and recorded the same way. In the `upstream` confirmation mode
([05](05-identity-and-tokens.md#confirmations)) the approver signs in again at the workspace's OIDC provider
instead: the ID token's `nonce` is derived from the statement, and the gateway keeps the statement, the ID token and
the provider key in the log, so `kelso audit verify-approval` re-verifies it offline and reports the method. Such a
decision is a gateway decision too, and never counts as broker evidence.

Later, broker-verified approvals add evidence that brokers check, signed in an approver the gateway doesn't serve.
The human still approves each action once: the gateway routes covered approvals to that approver
([06](06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement)). Reviewer agents' decisions
will never count as broker evidence.

## Solo mode

One user, the default for personal installs:

- Approver spec defaults to "the workspace owner".
- Surfaces: the web UI inbox, `kelso approvals list|show|approve|deny` (the list with the inbox history's filters;
  passkey through a roaming security key over CTAP2, Windows' WebAuthn API, or a browser hand-off;
  [22](22-user-interfaces.md#the-cli)), and outgoing webhooks so any app the user trusts can show the request
  ([13](13-public-api-and-integrations.md#events)).
- **Notifications to the phone** ([ADR-0054](../adr/0054-approval-notifications.md)): each user can have kelso tell
  them, within seconds, that requests wait, through a channel they own: their own Telegram bot, an ntfy topic, or a
  Standard Webhooks endpoint. A burst becomes one message, never two within a minute; one reminder after a chosen
  time; an optional follow-up when nothing waits any more. The message says how many requests wait and links to the
  approvals page; at the opt-in `names` level, also who asked and the action categories. It never carries a preview,
  an argument, a summary or any text a service supplied, and never a decision token: approving stays on the approval
  page, with a passkey. Settings: the Account screen and `kelso notify`. The same channel says when an access of the
  person ends soon ([05](05-identity-and-tokens.md#the-clock)).
- On a phone, the web inbox works as an installable PWA, reachable on the user's own network. Another channel, such as
  mobile push, can be added behind the `Notifier` interface ([15](15-open-vs-cloud.md#the-open-interfaces)).

## Team mode

Teams ([14](14-team-mode.md)):

- Approver specs by role (`approver`, `admin`), by user list, or `connection_owner`.
- **Quorum.** A rule can require N distinct approvers (`approvers: { roles: [approver], min: 2 }`). The default
  is 1, where the first valid decision wins. Any deny ends the approval. Distinct means distinct users: several
  passkeys of one user (one account) count once. (With the later broker-verified approvals, brokers check the same
  quorum themselves.)
- Notifications go to every eligible approver through the open notifiers (web UI, webhooks, and each approver's own
  notification channel, [ADR-0054](../adr/0054-approval-notifications.md)).
- **Several workspaces** ([29](29-workspaces-and-teams.md#approval-routing-among-several-people)): an approval is
  decided only in its own workspace, by an active membership of that workspace, with a web session grant for it and
  in its confirmation method; the statement binds the workspace, so a passkey touch for A never decides in B. Quorum
  counts distinct memberships. The planned cross-workspace inbox is a client view over per-workspace queries
  (`GET /v1/me/inbox`, web sessions only).

Groups, per-group routing, escalation chains, on-call schedules and delegation while away are not built. They belong
behind the planned `ApprovalRouter` interface.

### Routing hooks

```go
// ApprovalRouter decides who is asked and in what order. The open default returns
// every principal matching the approver spec, all at once, with the rule's quorum.
type ApprovalRouter interface {
	Route(ctx context.Context, a ApprovalView) (Plan, error)
	// OnTick lets a router escalate or re-notify; called every minute for pending approvals.
	OnTick(ctx context.Context, a ApprovalView, now time.Time) (Plan, error)
}

type Plan struct {
	Stages []Stage // tried in order; a stage times out after Stage.Timeout
	Quorum int     // distinct approving users; may raise the rule's min, never lower it
}

type Stage struct {
	Approvers []PrincipalRef
	Notify    []NotifyTarget // channel ids understood by Notifier implementations
	Timeout   time.Duration
}
```

The router can only **narrow or order** the approver set computed from policy, and raise the quorum. It can't add a
decider who doesn't satisfy the rule's spec, or lower the rule's quorum. The gateway checks every decision against the
spec, whatever the router returned.

## Delivery

- **Preview content is sensitive** (diffs, message bodies). Previews are masked by the same profile as the
  requester's responses, and only users with `approvals:decide` on the connection can open them.
- **Links** in notifications carry the approval id only. Opening one requires a session, and deciding requires a
  passkey assertion. A passkey assertion is the evidence, so the link needs no secret of its own.

## Agent experience

| Client | What the agent sees on `ask` |
|---|---|
| REST / SDK | `202 Accepted` + `{approval: {id, summary, expires_at, wait_url}}`; `GET /v1/approvals/{id}/wait?timeout=30` long-polls and returns the result once executed, to the principal that made the call and to the user it acts for (that user itself or one of their own devices, never another agent or a web session), as often as they ask while the gateway keeps it (15 minutes) and they [may still have it](05-identity-and-tokens.md#the-live-check); an internal op's released value goes once, to the session the release raised |
| MCP (any client) | a tool result with `isError: false`, `structuredContent: {status: "approval_required", approval_id, summary}` and text: "Waiting for approval apr_… (‘Merge PR acme/api#412’). Call `kelso_approval_wait` with this id." |
| MCP client supporting the tasks extension (`io.modelcontextprotocol/tasks`) | the call returns a task; `tasks/get` polls; the task completes with the op result after execution |
| CLI | exit code 5, the id and the summary on stderr; `kelso approvals wait <id>`; `kelso approvals cancel <id>` withdraws the requester's own pending request |

Elicitation is not used for approvals: the person running the agent is often not the approver, and the decision
must be bound to a passkey on kelso's relying party.

A pending approval is never edited: what it binds is what its approver decides. A requester that needs a change
(another body, another target) cancels its own pending request (`POST /v1/approvals/{id}/cancel`,
`kelso approvals cancel <id>`, or **Take back** on the approval's page for a person who asked and can't decide it) and
sends a new one, which gets an approval of its own. Taking back needs no passkey: it only ends what waits.

**Dry run:** any write may be sent with `dry_run: true` and returns the outcome, the approver spec and the
descriptor hash without creating an approval. It applies the checks the real call applies before it is held or sent:
the outbound checks, the decision, and the op's own input checks (a write's preview: a Telegram text with a bot
command or a start link, a blank text), whose refusal it answers as the real call would; a dry run that passes them
says what the call would do. It answers only for connections and ops the token may call, counts against the same
rate limits, and is logged, so it reveals nothing a real call wouldn't. A UI can use this to offer one-tap "run and
approve" when the user is also the approver.

## Approval fatigue

- Every decision records whether the preview was opened and how long it was shown. Rates of "approved without
  opening" per user and per rule are shown in the UI. A high rate suggests the rule should become `allow` or `deny`.
- **Agent permissions and approving in bulk** ([30](30-agent-permissions.md),
  [ADR-0044](../adr/0044-agent-permissions-by-category.md)): what asks at all is set per category (`read`, `write`,
  `outward`, Risky actions: allowed, with confirmation or forbidden); loosening needs a fresh confirmation; only
  changes of kelso itself never relax. **Groups replace batching**: the inbox groups pending requests by account,
  service and action with counts and offers "approve all"; opening a group shows every request, and one touch over
  an `approval-batch` of exactly the listed requests (at most 20) approves them, never a later one. Approvals of
  other members' requests, internal ops, requests held by the taint gate and, while `high_risk_touch` is `each`,
  risky requests stay one touch each, and `approvers.batch` is gone
  ([30 Approving in bulk](30-agent-permissions.md#approving-in-bulk)). There is no cadence setting and no approval
  window; an admin window never covers approval decisions.
- **One touch over several requests:** one passkey touch signs an `approval-batch` that lists every statement, and
  the UI shows every item; each item is consumed separately. Any of the decider's pending requests may be listed
  together, across groups, sessions and time, at most 20, unless one has a `single_reason`: `not_own` (its chain is
  rooted at another member), `internal` (a release or detokenisation), `taint` (held by the taint gate's
  one-approval-per-call, or its session is tainted now, [07](07-policy-model.md#taint-gate)) or `high_risk` (the
  policy kept it to one touch, `ApproverSpec.one_touch`). The gateway checks it when it builds the statement,
  whatever a client selected, and refuses with `not_groupable` naming the request. Each item's
  [entry in the audit log](12-audit-log.md#entry-shape) holds the whole statement, so that it can be verified alone; that
  is why a touch covers no more than 20, and why requests that are very large together are refused (`invalid_input`). One
  request that is too large for its entry alone can't be approved, only denied; the refusal comes before anybody signs.
- **Groups in the list:** `GET /v1/approvals` gives each approval its `categories`, its `group` (key, connection,
  service and action: the op without its version) and, for one the caller may decide now that can't be grouped, its
  `single_reason`. The group is a hint for the UI, re-derived on each list, never an authorization.
- **The inbox** ([22](22-user-interfaces.md#screens)) keeps deciding fast without hiding what is decided. Each
  waiting request shows who asked (the leaf, for whom, through which app), the connection, the op and its bound
  targets, the risk labels (floor op, taint, the highest confidentiality read, hidden characters, effects) and, a
  tap away, the write's display-escaped content. A deny, with an optional reason, needs no passkey and can be given
  from the list; an approval is always given on the request's own page, where the passkey signs the statement the
  page decoded and checked itself. The list refreshes in the background without moving: new requests wait behind
  "Show new", and ones decided elsewhere leave with a notice. History filters decided requests by status,
  connection, op (with or without its version), requester (anywhere in the chain) and creation time (`since`,
  `until`).
- **Suggestions:** after N identical approvals of the same narrow shape, the UI offers a narrow `allow` rule. This
  is a widening, so it needs step-up.
- **Quiet hours** per user (later). Notification preferences per user are built: channel, content level, reminder
  and follow-up ([ADR-0054](../adr/0054-approval-notifications.md)).

## Withheld-content release and detokenisation

The same machinery covers non-write approvals ([10](10-content-pipeline.md)):

- `content.release`: an agent asks for a withheld field (`w_…`). The approver sees the original, masked by the
  approver's own profile. On approval, the value is returned to that session once. The session stays tainted. Only
  the decision to withhold is lifted: the value is screened as any read is (secrets, codes and sign-in links stay
  removed, a lock still drops), the approver sees what the agent will get, and the agent gets it inside untrusted
  delimiters. Today only a person decides a release, alone (no reviewer agent, never in a batch), and the gateway
  runs it, so the statement names no broker. The value is screened again in its reading context: what of the output
  screening it depends on (the path to it, its item, the scope and author fields), under the original op, path,
  scope and authors, so a rule scoped to any of them still applies; lifting removes the withhold rules and adds no
  keep, so a broader mask under them still masks. The rules are re-checked at release and at each preview: the
  stricter of those recorded with the request and the current ones, so tightening a rule while a release waits
  applies to it and loosening one does not. kelso keeps with the value by which way it was read, for a
  [provider's rule](09-connectors.md#a-providers-rule) about who may get what came by the API.
- **No approval is asked for when the caller may not [use the connection's
  credential](40-oauth-app-use.md#where-it-is-decided)** (`use_not_permitted`). If that ends while one is open, it
  can be denied and not approved, also with a statement that was made before. Once whoever it came for withdrew, or the
  credential is for others only, its preview and result aren't shown: `withheld` says why and who can change it.
- `detokenize`: a write carrying pseudonyms to a target other than their origin. The preview shows the
  real values highlighted.
