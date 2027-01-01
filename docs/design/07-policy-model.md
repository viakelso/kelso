# 07. Policy model

kelso has its own rule model. Structured matchers carry most rules, **CEL** expressions handle conditions, and there
are four outcomes ([ADR-0009](../adr/0009-policy-rules-with-cel.md)). One decision function serves every tier:
typed ops, tier-2 MCP tools, raw HTTP and GraphQL.

## Request descriptor

Every call is first normalised into a descriptor. Rules match descriptors, never raw requests.

```ts
RequestDescriptor = {
  workspace: string,
  connection: { id, label, connector, env?: string, scope: "shared" | "personal", owner?: string,
                broker: { group, labels: map<string,string>, assurance } },
  tier: "op" | "mcp" | "http" | "graphql",
  action: "call" | "detokenize" | "release",
  op?: { id, version, kind: "read" | "write", risk: 1|2|3|4, effects: Effect[],
         flow: FlowRole[], resource, wire: "single" | "multi" },
  http?: { method, path_template, path },            // raw tier, and ops' route
  graphql?: { type: "query" | "mutation", roots: string[], operationName?: string },
  mcp?: { server, tool, definition_hash, class },
  args: map<string, any>,                            // validated input; targets canonicalised by the connector
  targets: map<string, string[]>,                    // canonical target fields incl. implied ones (e.g. a page's space)
  principal: { id, kind, level: "standard" | "reviewer" | "top", roles: string[],
               chain: string[], root: string, client_id?, dpop: bool, app?: string,
               of: "person" | "workspace" },
  session: { id, taint: "none" | "base" | "high", conf_max: ConfLabel, read_sources: string[] },
  now: timestamp
}
Effect   = "outward" | "money" | "cost" | "destructive" | "security" | "irreversible"
FlowRole = "untrusted_content" | "private_data" | "public_sink"
ConfLabel = "public" < "org" < "private" < "restricted"
```

- `risk`, `effects` and `flow` come from the op definition ([09](09-connectors.md#operation-definition)). For raw
  requests they come from matching the request to an op's route. Unmatched raw writes get `kind: write`, `risk: 4`,
  `effects: [destructive]` (the worst case), so the floor applies.
- **Targets** are canonicalised by the connector before matching (a Jira key and its numeric id, a Slack user id
  and their DM channel). Where an alias can't be resolved offline, the connector accepts only the stable form: GitLab
  projects are named by numeric id, and a project path is unresolved (a path changes on rename or transfer, so a rule
  written for it could match another project). Unresolvable targets refuse the call (`target_unresolved`), and the
  policy compiler refuses a rule value no canonicaliser accepts. This closes "name it differently" bypasses.
  A canonicaliser that needs the service to resolve an alias does it with a declared read before the decision
  ([09](09-connectors.md#declared-reads)): a read of a read op the op declares, audited, within the
  connection's ceiling and the caller's scopes, and itself decided by policy as the caller's call of that read op
  (allow only: a lookup is never held). A failed or refused lookup refuses the call with `target_unresolved`, never
  matches the alias as written; its detail names the lookup's read op and the layer that refused it, never a rule
  ([09](09-connectors.md#declared-reads)). An approved call is described again before it runs and refused
  (`conflict`) if a target now resolves differently.
- **GitHub `repo_id`** (github 1.2.0). Every GitHub write that takes a repository has the target `repo_id` next to
  `repo`, `owner` and `name`: the repository's numeric id, looked up with `github.repo.get` before the decision, so a
  rule on `repo_id` holds under any name the repository has had, while a rule on `repo` still matches the name as
  before. Rule values are ids (`repo_id: ["1296269"]`); a name is refused at save. **Scope a `repo_id` rule to
  writes:** `{match: {op: {kind: write}, targets: {repo_id: ["42"]}}, outcome: deny}`. GitHub reads have no
  `repo_id` (a read op can't look it up), and a missing target counts as every value, so an unscoped `repo_id` deny
  denies every GitHub read of the connection, `github.repo.get` included, and with it the lookup of every GitHub
  write. The same goes for a deny or ask of `github.repo.get` itself: it refuses the GitHub writes it covers, since
  a lookup is allow only.

## Rules

There is **one policy document per workspace**, versioned as a whole (`policy_versions` in
[11](11-data-model-and-keys.md#tables)). It has workspace-wide `rules`, a `connections` section and an optional
`audit` section for witnesses ([12](12-audit-log.md#structure)). Each connection gets its own entry when it is
created, with a preset and optional rules that implicitly match only that connection. "No connection without a
policy" means that this entry always exists. All rules, workspace-wide and connection-scoped, are collected and
evaluated together, as described below.

```yaml
# policy document, version-controlled per workspace; also editable in the UI. As a person writes it: with names
version: 1
defaults:
  unmatched: deny                        # deny | ask
connections:
  github-org:
    shortcut: approve-writes             # this connection's permission settings (30 Policy shape)
    rules:
      - { id: members-read, match: { op: { kind: read } }, outcome: allow }
rules:
  - id: reads
    match: { op: { kind: read } }
    outcome: allow

  - id: comments-in-own-repos
    match:
      connection: [github-org]
      op: { id: ["github.issue.comment.create", "github.pull.comment.create"] }
      targets: { repo: ["acme/api", "acme/web"] }
    outcome: allow

  - id: other-writes-ask
    match: { op: { kind: write } }
    outcome: ask
    approvers: { roles: [approver], reviewers: true }   # reviewer-level agents may decide

  - id: small-refunds-ask-judge
    match: { connection: [billing-api], op: { id: [api.billing.refund.create] } }
    when: 'args.amount_micros <= 50000000 && now.getHours("Europe/Berlin") in [8, 9, 10, 11, 12, 13, 14, 15, 16, 17]'
    outcome: ask_judge

  - id: bots-never-write
    match: { principal: { app: [app_7k2m...] }, op: { kind: write } }   # an app's id, never its name
    outcome: deny

  - id: raw-reads-only
    match: { tier: [http], http: { methods: [GET, HEAD] } }
    outcome: allow

  - id: require-dpop-for-writes
    match: { op: { kind: write } }
    when: '!principal.dpop'
    outcome: deny
    reason: "writes need a sender-constrained token"

masking:
  profiles: { agents: [...] }            # see 10-content-pipeline.md
  assign: [ { match: { principal: { kind: [agent] } }, profile: agents } ]
```

### Connections by id

A person writes a connection's name in a policy; kelso stores its id. Rights are decided by id alone, so a name can be
given to another connection without giving it a right.

- **In:** wherever a document names a connection (the keys under `connections`, `permissions.services`,
  `trust.connections` and `modes.connections`, a rule's `connection` matcher, `masking.rules` and `masking.locks`), it may
  be the id (`con_…`), the label (`github-org`) or `<connector>@<label>` (`github@github-org`). Saving replaces each name
  by the id of the connection it leads to now, at its own place: comments, order and quotes stay. The same file saved
  again gives the same document, and so the same version.
- **Refused:** a name that leads to no connection, or to several, with every such place named at once. Connections come
  first: create the connection, or propose a change set that creates it and sets its rules
  ([30](30-agent-permissions.md#agent-driven-setup)). A name behind a YAML anchor, alias or merge key is refused too.
- **Out:** the API and the CLI give a stored version with ids. `kelso policy show --names` (`?names=true`) gives the same
  source with today's names, to read or to keep as a file, for this installation or another. Reasons, lint findings,
  diffs and the pages of the web admin show `<connector>@<label>`.
- **Who learns a name:** whoever may read the policy (`admin:policy`, `admin:propose`), and anybody else only for the
  connections they may see. In what they get, such as an explanation, the id of any other connection stays an id.
- **Conditions:** `when` has `connection.id` and no `connection.label`. A name inside a condition isn't replaced, neither
  on saving nor by `--names`.
- The ids of rules that kelso makes (`permissions.services.con_….outward`) contain the connection's id.

An installation from before this is converted when the gateway is updated ([16](16-operations.md#upgrades)).

### Matchers

Structured matchers cover the common cases and stay editable in a form-based UI:

| Field | Semantics |
|---|---|
| `connection`, `tier`, `op.id`, `op.kind`, `op.risk`, `op.effects`, `op.flow`, `http.methods`, `http.path`, `graphql.type`, `graphql.roots`, `mcp.server`, `mcp.tool`, `principal.kind`, `principal.level`, `principal.roles`, `principal.app`, `principal.of`, `connection.scope`, `connection.env` | lists mean "one of"; fields AND together; globs (`github.issue.*`) on ids and paths |
| `targets.<field>` | list membership on canonical targets. On a **list** argument (several recipients), an `allow` holds only if **every** element is listed; a `deny`/`ask` holds if **any** is. A missing or empty target field counts as "all values": a deny holds, an allow does not |
| `args.<field>` | comparisons `{eq, ne, lt, lte, gt, gte, in, not_in, glob}`, type-checked against the op's input schema at save |

A target rule holds for the ops its `op` scope names and for the ops that [cover](#covered-ops) them, and only for
those. Every op that sends a mail covers the plain one, so a recipient rule scoped to `google.message.send` also holds
for `google.draft.send` and `google.message.attach.send`. Ops that act alike, with no cover declared, are still
separate ops: saving a draft sends nothing, so that rule doesn't hold for `google.draft.create`. Where several such ops
name the same rule field (Google's `recipient` on mail and draft writes), scope one rule to all of them; keep the
scope, since an op without the field counts as "all values" ([setup/google.md](../setup/google.md)).

<a id="no-role"></a>**An agent of the workspace has no role.** `principal.of` says whose the caller is: `person`, or `workspace` for an
[agent of the workspace](05-identity-and-tokens.md#agents-of-the-workspace). A rule about roles was written with people in mind, so
for such an agent it errs on the side of refusing:

- A rule that names `principal.roles` and refuses or asks matches on that field. Its other fields still have to match. One that
  allows doesn't match.
- In a condition the roles are unknown, not empty. Where the outcome doesn't depend on them, it stands (`false && unknown` is false,
  `true || unknown` is true). Where it does, the condition counts as met in a rule that refuses or asks, and as not met in one that
  allows; a negation changes nothing about that. A condition that takes `principal` as a whole, such as
  `[principal].exists(p, p.kind == "agent")`, counts as one about roles.
- A data rule that names roles removes or masks for such an agent, and one that keeps doesn't keep.

**Which rules these are** is said before it matters. `POST /v1/admin/agents/rules` names the rules about roles that refuse,
ask or change data for such agents, with the connections and the agents they hold for: for a choice of connections, or, for
the active version or a draft (`source`), for the agents there are. It also names the rules that allow by role, in the matcher or in `when`,
with the outcome `allow`: they open nothing for such an agent, so a connection that only they open stays closed to it. Rules
for another level than `standard`, which it always has, are left out, and so is an agent on a connection whose member list
doesn't name it. The Team page shows them before an agent is made or gets other connections, the policy editor while a draft
is written, and `kelso team agent add` and `kelso team agent connections` before the confirmation. It goes by connection and
by what the rule names of the caller; whether the rule meets a certain call depends on the rest of it. An answer of `policy
explain`, and the reason of a refused call, says when a rule holds only because such an agent has no role.

An agent that is [handed over](05-identity-and-tokens.md#handing-an-agent-over) changes sides with its first call after that: rules that
name its person by id or use `of: person` no longer hold, and those with `of: workspace` can hold. A rule naming the agent's own id stays;
role-dependent rules follow the conservative treatment above. The former identity is not retained as a hidden policy bound.

Beside the role rules, the handover page, CLI and confirmation name `deny` and `ask` rules that hold for the personal agent now but will
stop holding, on connections in the offer only. This includes person-only matchers, the former person's id in a condition, and conditions
that depend on that person. Where call-specific facts leave the result undecided the warning says the rule may stop holding. Each says
how to retain it: use `of: workspace` or a rule for the agent's id. Allowing rules that end need no warning. The active policy is read again
when acceptance derives its confirmation details; a rule changed meanwhile can require a new confirmation. The owner or admin handing
over their own agent sees the same warnings. A person without policy-read permission sees only a general explanation; the accepting
administrator sees the rules. With no affected restrictive rules, nothing is shown.

To leave these agents out of a rule about roles, add `of: person` to it. To write one for them alone, use `of: workspace`. A data rule
takes `of` too.

### CEL conditions

`when` is a CEL expression (via `cel-go`) over the descriptor. Rules:

- Type-checked at save against a CEL environment built from the descriptor schema plus the op's input JSON Schema,
  for rules scoped to specific ops. An expression on `args.x` of an unscoped rule is allowed only through
  `has(args.x)` guards.
- Cost-limited (CEL runtime cost limit, default 10 000 units per expression; total per decision 100 000). An
  over-budget expression **fails closed**: the rule is treated as matched if its outcome is `deny` or `ask`, and
  not matched if `allow`.
- Functions: standard CEL, string extensions, `time` helpers with an explicit zone, `net.ip` checks, `glob()`,
  `matchesTarget(field, list)`. No functions that read the network, the database or response bodies. Literal
  `matchesTarget` values are compared as written, so a value not in the connector's canonical form (`Acme/API` for
  the GitHub repo `acme/api`) is refused when the policy is saved, with the form to write. In any rule,
  the list for a field a connector canonicalises must hold string literals only: a variable or an expression can't
  be checked, and a value that never matches fails open in a `deny` and in a negated call in an `allow`. These
  checks run at save and on activation (a rollback included). The active version that no longer passes them (a
  canonicaliser changed in an upgrade) still loads, so the gateway doesn't deny everything. The gateway logs a
  warning naming the rule, and the version lists it under `warnings` (`kelso policy show`).
- Kubernetes ValidatingAdmissionPolicy, Envoy RBAC and agentgateway use CEL for the same reasons: non-Turing-complete,
  terminates, typed, sandboxed.

### Lint

A rule can save and still never match. The gateway lints every document it checks, stores, tests or returns
(`kelso policy check`, `push` and `test` print the findings, a stored version carries them in `lint`, and the web
admin's editor shows them as the draft is typed) and reports each finding with its path, source line and column;
nothing is refused for a lint finding, because a rule written ahead of an app is legitimate.
`kelso policy check --strict` fails on findings, for CI. The source is parsed once per lint, and at most 100 findings
are listed; the rest are counted (`lint_omitted`), so a pathological draft costs one pass. The editor's fix replaces
the token at the finding's line and column only, never a matching substring elsewhere (a rule id, a comment).

| Code | When | Fix offered |
|---|---|---|
| `never_matches` | `principal.kind` lists no kind a caller can have, or none an app's calls can have where the rule also names `principal.app`, or not `agent` where `principal.of` is `workspace` only; or the rule is for agents of the workspace alone and names `principal.app`, or allows by `principal.roles` | |
| `principal_kind_app` | `principal.kind` lists `app`. No caller's leaf is an app: a consented app calls as its user (kind `user`), and agents an app mints are kind `agent`, both with `principal.app` set to the app's id. Match `principal.app` instead | |
| `principal_app_name` | a `principal.app` value isn't an app id (`app_…`) | the app's id, when exactly one app of the workspace has that name |
| `principal_app_unknown` | a well-formed id no app of the workspace has (removed, or a typo) | |
| `trust_collaborators_without_orgs` | a trust spec sets `collaborators: true` and lists no `orgs`. A repository association counts only on a repository whose owner `orgs` lists ([10 Source trust](10-content-pipeline.md#source-trust)), so it trusts nobody by association | |

`principal.app` matches **ids only**, and names are not accepted, also not as an alias resolved at save. An app's
name is a display label: an admin may rename it, and nothing makes it unique, so a rule by name would change meaning
when an app is renamed or another app takes the name (the same reason connection rules match a repository by id, not
by path). The lint, the editor's fix and `kelso policy add-rule --app NAME` turn a name into the id once, visibly, when
exactly one app has it; with several, they name none and ask for the id.

The web admin's rule form (and `kelso policy add-rule`) writes the common rules through the gateway
(`POST /v1/admin/policies/draft-rule`), which keeps the draft's comments and key order: allow one exact explicit op
on a connection (`tier: [op]`, `op.id: [<op>]`), read-only (deny writes), ask for writes, each optionally only for
the calls through one app. A connection entry or rules list that uses YAML anchors, aliases or merge keys (`<<`) is
refused (`invalid`, "add the rule in the editor"): a rule added there would also land in every connection sharing
the node, or a merged-in list would be dropped, and the gateway checks after the edit that only the target changed.
The same request with `kind: trust_shared` adds no rule: it moves what the draft trusts for whole services beyond the
active version under `trust.connectors.<service>.shared` ([10](10-content-pipeline.md#source-trust)).
A connection's page lists its connector's explicit ops that no rule names yet, each with an "Add rule" that drafts
the narrow allow for that op on that connection.

## Outcomes and evaluation

```mermaid
flowchart TD
  D[Descriptor] --> M[Collect matching rules<br/>structured match AND when]
  M --> W{Any match?}
  W -- no --> U[defaults.unmatched]
  W -- yes --> R[Most restrictive outcome wins<br/>deny > ask > ask_judge > allow]
  U --> F
  R --> F[Apply floor]
  F --> T[Apply taint gate]
  F2[Apply hard invariants:<br/>personal root binding, access=read,<br/>level ceilings] --> O
  T --> F2
  O[Outcome + deciding rule ids + reasons]
```

1. Collect every rule whose matchers and `when` hold.
2. The most restrictive outcome wins: `deny` > `ask` > `ask_judge` > `allow`. Approver sets of all matching `ask`
   rules are intersected: the approval must satisfy every rule that asked. Whether approvals may be approved
   together is not a rule's business: the inbox groups them, and only a risky ask under `high_risk_touch: each` is
   kept to one touch (`one_touch`, [30 Approving in bulk](30-agent-permissions.md#approving-in-bulk)). Two approver
   fields concern client approvals ([35](35-client-approvals.md#policy)): `kelso_page_only: true` keeps the approval
   on kelso's own page (any asking rule that sets it wins), and `client_step_up: [passkey, totp, password]` names
   the step-up methods a client app's approve must report (the lists of several rules intersect; an empty
   intersection leaves only kelso's page). Dropping either, or adding a method, is a widening.
3. No match → `defaults.unmatched` (`deny` unless set to `ask`).
4. **Floor** (below) may raise the outcome.
5. **Taint gate** (below) may raise the outcome.
6. **Hard invariants**, in code, may only lower to `deny`: connection `access: read` refuses writes; personal
   connections refuse chains rooted elsewhere; the token's level and constraints, among them what it may do on the
   connection ([05](05-identity-and-tokens.md#act-chains)).
7. The rules, the permission settings and the taint gate decide the call as every op it [covers](#covered-ops) too; the
   strictest decision stands.
8. The result carries the deciding rule ids, the policy version hash and human-readable reasons. These go into the
   audit entry and the grant (`dec`).

### Covered ops

A manifest names the ops an op also reaches ([09](09-connectors.md#operation-definition), `covers`):
`slack.dm.message.post` covers `slack.message.post`, and `github.issue.list` covers `github.pull.list`, since GitHub
lists pull requests as issues. **A rule for an op also applies to the ops that cover it.** The engine decides a call as
its own op and as every op that one covers, through any number of steps, each with that op's kind, risk, effects and
categories and the call's own caller, targets and arguments. The strictest decision stands. When it is `ask`, all that
ask are joined as asking rules are: approver sets intersect, the largest quorum, the shortest expiry. A high-risk call
stays a person's to decide even when only a rule on the read it covers asks.

- **Everywhere the policy is asked**: calls, raw requests on the op's route (with each of its candidates; on a route of a [long
  read](39-long-reads.md#rules-filters-taint-and-approvals) as the reads which that route returns, not as the long read), the catalog
  people and agents see, watches and their events, steps and files, approvals decided again before they run, kept
  items, `policy explain`, coverage and the permission settings' preview. Per-action overrides count as rules do.
- **Set by name.** When the op itself has a per-action override, or an `allow` rule with its exact id (no pattern)
  matches the call, a mere category of an op it covers doesn't count, nor does `defaults.unmatched` for that op. What is
  said about the covered op by name still holds: its own override, and every rule that matches it, one with a pattern
  included. So do the taint gate, a person's approval for a high-risk action that is asked for, and the hard invariants.
  With `outward: ask` and `telegram.message.reply` allowed, a reply runs and a new message asks; with
  `telegram.message.send` denied as well, replies are refused too. A raw request that may be one of several ops is held
  by the category unless each of those that cover the op is set by name. On a personal connection an owner's `allow`
  doesn't count as set by name while the admin's `permissions.services` entry for that connection refuses or asks for
  anything; where the admin set nothing, it does.
- **Conditions.** A target or argument the call doesn't have counts as for any rule: a `deny` or `ask` holds, an
  `allow` doesn't. So a `deny` of `slack.message.post` for one channel also refuses direct messages, whose call names a
  user and no channel.
- **Data rules** ([10](10-content-pipeline.md#data-rules)) that name an op hold for the results of the ops that cover
  it, at the paths they name. A `keep`, which only loosens, stays with the ops it names.
- **A write that answers with the item it changed** (`answers_with`, [09](09-connectors.md#operation-definition)) isn't
  decided as the read of that item: who may close an issue may close it, whatever holds for reading it. After it has
  run, the policy is asked about the read, with the caller, targets and arguments of the write. Unless that is an
  `allow`, the answer keeps only what says what was done (id, state, times, link), and [says which fields it leaves out
  and by which rule](10-content-pipeline.md#markers). An `ask` leaves them out too, also when a person approved the
  write: an approval of the write isn't one of the read. An op can have both, `covers` and `answers_with`. Data rules on
  the read hold for the answer. The item needs no place among a token's `ops`: they list what may be called.
- **The answer to any other write**, a raw request or a tool of a remote server, has no part kelso knows to be free of
  content. The policy is asked about a read of the connection the same way, and for a raw request on an op's route
  about the read that op answers with. Unless each is an `allow`, the answer keeps only the outcome: the HTTP status, or
  whether the tool reported an error and its code. Here too a token's `ops` don't count, except for GraphQL: its caller
  chooses what the answer shows, which can be other items than the changed one.
- **A raw answer that shows more than the op.** A service can answer with an item that the op on the route leaves out of
  its output: `gitlab.mr.approve` returns the approval alone, GitLab's own answer can hold the merge request. The op
  names the read of that item (`raw_answers_with`, [09](09-connectors.md#operation-definition)), and a raw request on
  its route, a read too, is treated the same way: a `deny` of `gitlab.mr.get` leaves its caller the HTTP status. A rule
  on one read by its id reaches a raw answer through `answers_with` and `raw_answers_with` only. For raw requests on no
  op's route, and for tools, the rules and categories for reads in general decide.
- **The outcome is the service's.** What is left out never changes it: a failure stays a failure, an unknown outcome
  stays unknown, and nothing is filled in.
- **Covered for some calls.** A field update closes an issue only when it sets the state. The manifest says so with
  `covers_when` ([09](09-connectors.md#operation-definition)): `github.issue.update` covers `github.issue.close` when
  its input has `fields.state` with a value other than `open`. With a `deny` of `github.issue.close`, an update of the
  title goes through and one that sets `state: closed` is refused.
  - A call uses the part when the field is there, also as `null` or an empty list, unless its value is one the manifest
    excludes. Where several conditions name the same op, any of them is enough. The arguments are those the op's own
    code validated; an unknown one is refused before.
  - **When it is unclear, the rule holds**: a raw request, a value of another type or one the manifest doesn't name, a
    field name that differs only in case, a held call whose arguments are no longer there. Text of only spaces is text.
    Through several steps, the call's input settles the first; a later step that depends on an input counts as taken.
  - A held call is decided again on its stored arguments. Before a call there are none: the catalog shows the op as it
    is for a call without the part, coverage says `conditional` and gives the rule the condition `args`. Data rules
    don't follow these covers, and only writes have them.
- **What decided** is named: `decided_as` on the decision, the explanation and the audit entry lists the covered ops
  whose rules are part of the answer, and of a raw request that counts as several operations, or as one because of a `/` too many,
  those of them whose rules are; a refusal's `detail` says "decided as", and an approval names them to the person
  who decides.
- **Keeping one way open.** An `allow` on an op doesn't lift a `deny` by name on what it covers. To keep only the plain
  way of sending, refuse the others by name: with `google.message.attach.send` and `google.draft.send` denied,
  `google.message.send` stays open, while a `deny` of `google.message.send` closes all three. Refusing only the covered
  op isn't possible by op id, because the covering one does the same. Where their inputs differ, a condition on an input
  only the covered op takes says so: `{match: {op: {id: [slack.message.post]}}, when: 'has(args.channel)', outcome:
  deny}` refuses posts to a channel id and leaves direct messages by user open.
- **What belongs to the call** is checked once, against the op it really calls: the hard invariants (step 6), the file
  settings, and the floor for a release. An agent's `ops` constraint and a ceiling are lists of what may be called, so
  they don't follow covers. A token limited to `github.issue.list` can call it without naming `github.pull.list`, and
  one limited to `github.pull.list` can't call `github.issue.list`.
- **Which manifest.** The gateway decides, with the manifests it ships. A broker reads no `covers`, so one with an
  older manifest changes nothing. The manifest check refuses an unknown name (`op_covers_unknown`) and a circle
  (`op_covers_circle`), in `covers` and in `covers_when`; if one got through, the unknown name would still close the op
  for a rule on it, and the circle would end where it closes.

### `ask_judge`

`ask_judge` sends the decision to a `Judge` plugin ([10](10-content-pipeline.md#model-plugins)). The judge may return:

- `allow`: the call proceeds; the audit entry records the judge, model version and rationale.
- `escalate`: the outcome becomes `ask` (human).
- `deny`: refused, with the judge's reason.

The judge never sees a call whose outcome is `deny`, `ask` from another rule, or floor-raised. If no judge is
configured, or it times out (default 5 s) or fails, `ask_judge` becomes `ask`. The open build ships the interface
and a rule-based judge (deterministic allow lists); a judge backed by a model is a plugin.

## Floor

Actions with critical effects have no fixed minimum: they form the **Risky actions** category (`high_risk`) of the agent
permissions, `ask` by default and decided by a person, which a person may set to `allow` for the workspace, a service or
one op, with a fresh touch ([30](30-agent-permissions.md#permission-settings)). What never relaxes is changes of kelso
itself ([30](30-agent-permissions.md#what-never-relaxes-changes-to-kelso)).

When an action of this category (op effects `money`, `destructive`, `security` or `irreversible`, `cls.crit`) does
ask, whatever rule or gate asks, a **human** decides it, with a passkey or, where the workspace confirms at its
identity provider, a fresh sign-in there ([05](05-identity-and-tokens.md#confirmations)): never a reviewer agent,
the judge or the requester.

Built-in minimums in code, not in policy:

| Condition | Minimum outcome | Also requires |
|---|---|---|
| a raw write or tool call kelso doesn't recognise (no op route, no pattern, no pinned definition), except under [`unknown: allow`](31-rules-and-reach.md#unknown-requests) | `ask` | a rule or setting that allows it; otherwise `deny` |
| a vendor MCP tool (tier 2r) whose definition changed since the owner pinned it | refused (`definition_changed`), at the broker too | the owner pins it again ([31](31-rules-and-reach.md#custom-mcp-servers)) |
| detokenising a pseudonym into a target other than its origin | `ask` | — |
| releasing withheld content to an agent | `ask` | — |

The floor constrains the **decider**, not the requester. An agent with a `standard` token can request a merge or a
delete. Under the default permission that is an `ask`, and a human approves it. This is the job "ask
me before anything is merged or deleted" ([01](01-vision-and-scope.md)).

One relaxation exists while the permission is `ask`. An admin may let `top` tokens call a high-risk op directly, as
`allow`, per connection and op, with step-up. A `top` session starts only with a fresh passkey assertion by a
person, never for an agent, and the person chooses its length on the consent page: 15 minutes unless they pick
longer, up to the operator's cap ([05](05-identity-and-tokens.md#authorization-server)). Its access tokens live at
most 15 minutes and are refreshed, without a new assertion, only with the same DPoP key. So the person who opened
the session *is* the decider until it ends, for every relaxed op called with that key: a longer session keeps the
direct path open longer, to anything on the machine that can use the key. The relaxation is an audit entry and is
shown on the connection page. `standard` and `reviewer` tokens have no such path.

The floor is enforced by the gateway. In v1, brokers don't check approvals. Later, for the hybrid placement, a broker
setting (`require_evidence: none | critical | writes`) lets brokers require human evidence for the same critical
effects, read from their own copy of the manifest
([06](06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement)). Policy stays in the
gateway either way.

## Taint gate

The gate is a setting, *Protection against steering agents through other people's text* (`permissions.steering`): off
(the default; taint is still computed and shown), ask, or per service. This section says what it does when it is ask
([30](30-agent-permissions.md#protection-against-steering)).

Integrity and confidentiality labels in the spirit of FIDES and the Agents Rule of Two, enforced at the gateway
without agent cooperation ([10](10-content-pipeline.md#taint)):

| Session state | Op flow includes `public_sink` | Op is a write without `public_sink` | Reads |
|---|---|---|---|
| `taint: none` | as policy says | as policy says | as policy says |
| `taint: base` (read any field from an untrusted author) | at least `ask` | as policy says | as policy says |
| `taint: high` (a detector or rule hit, hidden text, marker forgery) | at least `ask`, one approval per call (no batching) | at least `ask` | as policy says |
| any taint, tier `http`/`mcp` write | `deny` (an opaque write after untrusted input is not approvable in a meaningful way) | `deny` | as policy says |

An ask of the gate is a person's to confirm. Whoever confirms a call has to be accepted by everything that asked about it,
so a rule or a setting that asks as well and lets a reviewer agent confirm doesn't change that.

An admin can mark sources or authors as trusted, which keeps reads from them from tainting
([10](10-content-pipeline.md#source-trust)). Classifier scores can raise taint, never lower it.

## Policy lifecycle

- **Versions:** every change creates an immutable version with a hash. The active version is a pointer, and a
  rollback is a pointer change. Both are audit entries.
- **Widening vs narrowing:** the gateway computes whether a new version can allow something the old one could not
  (structured diff + replay, below). Widening needs passkey step-up. Teams may require a second admin (the
  two-person rule).
- **Dry run:** `kelso policy test --since 7d` replays recent audit entries' descriptors against the draft and lists
  every decision that would change. Audit entries keep no argument values except fields the op marks `summary_safe`,
  and query text only where the op marks it safe ([12](12-audit-log.md#entry-shape)). Replay uses targets,
  classification and those fields. Today it replays the decisions an entry holds whole: raw requests, whose entry
  carries the full class (kind, risk, effects, flow, the op, pattern or candidate ops), the method and path or
  GraphQL type and roots, the connection, the chain and the session's taint, and which have no targets or arguments.
  Each call counts once, and the active policy and the draft are compared on the same descriptor. A typed op call's
  entry doesn't keep its targets yet, so typed calls are not replayed (`policy apply` reports `replayed 0` for
  them).
- **Connection rename:** a rename changes a connection's name and nothing else. The policy holds the connection's id
  ([Connections by id](#connections-by-id)), so no version is made, and what the connection may do is the same before,
  during and after it, also for a call that is running and for the answer it brings back. A name that another connection
  gets later leads to that one's own rules. The old label stays reserved to the connection (it may take it back), like a
  removed connection's: no other connection can take it, and an agent configuration that names it stops matching (fails
  closed). A login that is limited to connections holds their ids and goes on.
- **Explain:** `kelso policy explain --as agt_… --conn github-org github.issue.delete '{…}'` prints the matched
  rules, floor and taint effects and the final outcome. Explain and dry runs describe the call through the live
  runtime, so an op whose canonicaliser looks a target up sends that declared read: explaining a GitHub write sends an
  audited `github.repo.get` through the broker, and fails `target_unresolved` while the broker is offline, holds no
  credential, or the repository is unknown. Such a rule can't be explained offline.
- **Explain as another caller (what-if):** with `admin:policy`, `--as-kind`, `--as-level`, `--as-app` (an app's name
  resolves to its id) and `--as-workspace-agent` (`of: workspace`, an agent without a role) explain the call as if a caller with those attributes made it: each replaces the caller's own
  `principal.kind`, `.level`, `.app` or `.roles` in the descriptor, and the rest (id, chain, session) and the call's
  description stay the admin's. A consented app's calls are kind `user` with `principal.app` set, an app's agents kind
  `agent`. The web admin's Policy page asks the same endpoint (`POST /v1/policy/explain` with `principal`), against
  the active version or the draft (`source`).
- **Coverage:** `POST /v1/admin/policies/coverage` answers, per op of a connection (its explicit ops, or every op with
  `all`), which rules can match it, by the engine's own call matchers (connection, tier, action, op id with globs,
  kind, risk, effects), against the active version or a draft. A rule's caller, session, target, input and `when`
  matchers can't be known without a call, so they are listed as its conditions. It follows Evaluate's order: a
  connection without an entry, and a write on a connection whose ceiling is `access: read`, are `refused` with a
  `reason`. Otherwise the outcome of a call no conditional rule matches is the most restrictive unconditional rule's,
  or `defaults.unmatched` (listed as that rule) when none matches. A deny there is `refused` (a deny rule) or
  `needs_rule` (`defaults.unmatched`), unless a conditional allow or ask can match (`conditional`). An allow or ask is
  `covered`, unless a conditional deny can match, or a conditional asking rule can make the approver sets intersect
  to nobody (`conditional`); unconditional asking rules whose approvers already intersect to nobody are `refused`.
  The floor only raises allow to ask, so it doesn't change the status; checks that depend on the caller alone (its
  level, a personal connection's owner, the taint gate) are not part of it. A property test generates policies and
  checks the status against Evaluate for callers the conditions tell apart. A connection's page uses it for "needs a
  rule", so a workspace rule by kind (`op: { kind: [read] }`) or by glob counts as it does in a decision.
- **Signed bundles** (planned): policies authored in another system can reach a gateway as signed config bundles
  ([15](15-open-vs-cloud.md#signed-config)).
- **Export to Cedar** (later, optional): structured rules map onto Cedar `permit`/`forbid` with `@outcome`
  annotations, so Cedar's analyser can prove "version B allows nothing version A did not". This is an offline
  check, not the runtime engine.

## Presets

The presets are **shortcuts** that set the four permissions of [30](30-agent-permissions.md#shortcuts) (read, write,
outward, risky actions); `full-access` allows all four and
sets how far that reaches ([30](30-agent-permissions.md#how-far-allow-reaches)). The table shows the same shortcuts by risk.

Chosen when a connection is created (no connection exists without a policy):

| Preset | Reads | Writes risk 2 | Risk 3 (outward) | Risk 4 / floor |
|---|---|---|---|---|
| `read-only` | allow | deny | deny | deny |
| `approve-writes` | allow | ask | ask | ask (human) |
| `trusted-writes` (default; *Balanced* on the settings page) | allow | allow | ask | ask (human) |
| `reviewer-assisted` | allow | ask (reviewer may decide) | ask (reviewer may decide) | ask (human) |

An ask without an approver spec goes to the workspace owner ([08](08-approvals.md#who-may-decide)). Asks may be
approved in a group from the inbox, except the ones [08](08-approvals.md#approval-fatigue) keeps to one touch each.
Ops under the floor count as risk 4 whatever their risk. The new-connection form explains the chosen preset with the
connector's own ops per column, from each op's `kind`, `risk` and floor effects in the connector list
(`GET /v1/catalog/connectors`).

**Explicit ops** ([09](09-connectors.md#operation-definition), manifest `explicit`) are in no column: no preset
allows one, unless the settings say [`marked: follow`](30-agent-permissions.md#how-far-allow-reaches). A preset's allow
rules skip it, so an explicit read is refused (`defaults.unmatched`) until a rule allows it, and the preset's deny and ask rules still match, so the preset never becomes less strict for it: under
`read-only` an explicit write stays denied even with an admin `allow github.*`. Any rule the admin writes that matches
the op allows it, not only one naming it: a glob such as `github.*` or `*`, or a kind-only rule (`op: {kind: [read]}`)
reaches it too. The new-connection form shows explicit ops in their own row ("Needs a rule"), and a denial says why.

## Performance

A decision is in-memory: compiled matchers indexed by connection and op prefix, and pre-compiled CEL programs. The
target is p99 < 1 ms for 1 000 rules per workspace. Policies are cached per process: an activation drops the cache
in its own process at once, and any process asks the database again after at most 5 seconds. What has no later request that
would notice a change reads the version from the database each time: a stream or long poll that hands out an event of a
watch, the fetch of a file link, and an approved call when it runs.

## Why not Rego or Cedar at the core

- **Rego/OPA** can return any outcome, but users can't write it and UI-generated Rego is opaque. That's a poor fit
  for "read the policy you are trusting".
- **Cedar** has the best analysis story, but only permit/forbid. `ask` and `ask_judge` would need encoding, and
  `cedar-go` lagged the Rust core in validation and partial evaluation.
- **CEL alone** is an expression language, not a policy model.
- Own structured rules + CEL conditions keep the common case readable, the rare case expressible, and the third and
  fourth outcomes first-class.
