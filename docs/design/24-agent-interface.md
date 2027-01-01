# 24. The agent interface: CLI, MCP, profiles and accounts

> **State:** built, except positional targets and [views](#the-shape) for remote MCP clients
> ([State of the parts](#state-of-the-parts)). The decisions are in [ADR-0033](../adr/0033-cli-as-agent-interface.md),
> [ADR-0034](../adr/0034-profiles-and-folder-map.md), [ADR-0035](../adr/0035-account-selection.md) and
> [ADR-0036](../adr/0036-mcp-shape.md). [34](34-project-setup-and-multi-profile-mcp.md) adds `kelso init` and one MCP
> server for several profiles.

How people and agents use the services behind kelso from a terminal and over MCP, when a person has several kelso
**profiles** and a profile has several **accounts** at one service. It builds on the CLI of
[22](22-user-interfaces.md#the-cli), the MCP surface of [13](13-public-api-and-integrations.md#mcp-surface), the catalog
conventions of [09](09-connectors.md#catalog-conventions) and the tokens of [05](05-identity-and-tokens.md).

## Words

| Word | Meaning here |
|---|---|
| **Service** | A connector id as the user sees it: `github`, `jira`, `slack`, `google` ([09](09-connectors.md)). |
| **Account** | One connection ([glossary](README.md#glossary)) seen from the caller's side: one account at one service. Written `github@work`. |
| **Alias** | A short local name for an account inside one profile (`work`, `oss`). The server-side connection label also works. |
| **Profile** | A named sign-in: one gateway, one workspace, one account, one credential (a device login, or a narrower child token minted from another profile), plus local settings. |
| **Child profile** | A profile whose token is minted from a parent profile by token exchange, with constraints the gateway enforces (connections, ops, TTL): a **hard** limit ([05](05-identity-and-tokens.md#act-chains)). |
| **Folder entry** | A path prefix in the user config with the profiles allowed under it, an optional default, account defaults, a **focus** and a note for agents. |
| **Focus** | A **soft** limit on what the CLI and `kelso mcp` show and call under a folder. It keeps agents on task. It is not security. |
| **Agent catalog** | A compact, token-cheap text listing of the ops a caller can use, one line per op. |

## Requirements

What the design is checked against:

1. **The CLI is first-class for agents**, not a debug tool. Many users prefer it to MCP: MCP is configured per project
   and per client, and global MCP servers fill the agent's context with tool definitions whether or not they're used.
2. **Less noise than `kelso call <connection> <op> --input <json>`.** The service shouldn't be named twice, agents
   shouldn't have to escape JSON in shell words, and discovery must be good.
3. **MCP gets a deliberate shape** that keeps the agent's context small.
4. **Several profiles per person**: different gateways, workspaces, or narrower child tokens per project. One login,
   with project folders mapped centrally in the user config, not config files spread through repositories. Profiles are
   defined apart from folders. A folder lists allowed profiles, an optional default and a note for agents. Soft
   per-folder limits on one token sit next to hard per-profile child tokens. Re-login is easy, in the browser, and
   keeps settings. When several profiles apply, the choice follows a clear rule: an explicit flag or env, then the
   folder default, else an error listing the options.
5. **Several accounts of one service inside a profile.** One account is the usual case and must need no account name
   at all. Several must work cleanly: aliases, defaults per folder, an error listing the choices when ambiguous,
   **never a silent wrong account**.

## What others do

Sources are in [21](21-references.md#agent-interfaces-clis-and-tool-aggregation). Each row says what kelso takes from
it.

### Aggregating MCP servers and tool platforms

| Project | How it handles many services, many accounts, context | Taken |
|---|---|---|
| **Composio** (Tool Router) | A session per user with its own MCP URL. Meta tools: search tools, get schemas, manage connections, multi-execute. Several accounts per toolkit are opt-in; by default a session uses the **most recently connected** account; aliases (`work`, `personal`) are passed as `account` at execution; a `requireExplicitSelection` setting makes the agent name the account when several are active (the page's defaults for it differ between its table and its API notes). | aliases; explicit selection; meta tools. **Rejected:** "most recent account" as a default, which is exactly the silent wrong account the owner rules out. |
| **Arcade** | MCP gateways with per-user authorization. "Multi-profile": several accounts of one provider on one gateway, tools take an optional profile id. | the account as an optional tool argument, present only when it matters |
| **Pipedream Connect** | One MCP endpoint per app and end user (`/{user}/{app}`); a specific account chosen by a query parameter or a header. | per-service subsets as an option; account by parameter |
| **Zapier MCP** | Per-server tool lists configured in a web UI ("managed"), or an "agentic" mode where the agent searches for and enables actions itself. | the two modes: fixed tools when small, search when large |
| **Klavis Strata** | One server for thousands of tools through staged discovery (integration → category → action → schema), plus documentation search. | staged discovery; but kelso's catalog is small enough for one search step |
| **MetaMCP** | Namespaces group servers into one endpoint; tools are prefixed with the server name; tools can be turned off or renamed per namespace. | a view that narrows a catalog; prefixing by service |
| **Docker MCP Gateway** | Profiles are named sets of servers (`--profile web-dev`); dynamic tools `mcp-find` and `mcp-add` add servers to a session on demand. | naming sets; discovery tools |
| **IBM ContextForge** | "Virtual servers": subsets of a tool catalog, each with its own endpoint. | per-subset endpoints (later, as views) |

### Large tool sets and context

- The MCP client best practices describe **progressive discovery**: the host defers tool definitions and gives the
  model a search tool instead. Their illustration: ~150,000 tokens of definitions loaded upfront against ~2,000 with
  discovery; as an example of a switch point they give a share of the context window such as 1–5%. They also warn
  that adding or removing tool definitions mid-conversation invalidates the provider's prompt cache.
- Model providers now ship **tool search** with deferred loading; one reports tool definitions of 134K tokens before
  optimisation in its own use, and recommends keeping the 3–5 most used tools always loaded.
- **Code execution** presents tools as a code API instead of direct tool calls, so intermediate data stays outside
  the context and is filtered in code. One gateway exposes an API of more than 2,500 endpoints through two tools,
  `search()` and `execute()`, in about 1,000 tokens.
- **Measured on kelso's own catalog** (the committed `catalog.golden` of the github and slack connectors, 16 ops: 12
  and 4; compact JSON at bytes/4): one MCP tool per op with name, description, input and output schemas costs about
  **380–390 tokens per op**; without the output schema, about **250**; a compact one-line signature, about **26**.
  bytes/4 **under**estimates JSON Schema text, which tokenizes nearer 3 bytes per token, and real tool entries also
  carry a title, annotations and `_meta`, so the true figures are higher. At the 259 ops of the first catalog
  ([09](09-connectors.md#initial-connectors)) that is roughly **98,000 against 6,700 tokens**; for one service
  of ~30 ops, about 11,000 against 800.

A shell is a code execution environment. An agent that has one can run `kelso github issue list … | jq …` and keep
the intermediate data out of its context. **The CLI is kelso's code mode**, with no new runtime to build or secure.

### Mature CLIs with several accounts and contexts

| CLI | Mechanism | Taken |
|---|---|---|
| **gh** | Several accounts per host; `gh auth switch` changes the active one, and its manual page says that with more than two accounts on a host, `--user` or a prompt disambiguates. `--json fields`, `--jq`, `--template`. | per-command override; `--json` with field selection |
| **kubectl** | Contexts (cluster + user + namespace) in kubeconfig; `--context` flag, else `current-context`; `KUBECONFIG` merges files, first wins. `use-context` edits the file, so it changes every shell at once. | a named bundle of where + who; flag first. **Rejected:** a global mutable "current" that changes under a running agent. |
| **aws** | Named profiles; `--profile` over `AWS_PROFILE` over the default; command line over env over files. | the precedence order |
| **gcloud** | Named configurations; `--configuration` per command; `CLOUDSDK_ACTIVE_CONFIG_NAME` per shell; Google's guide suggests setting it with direnv per project. | env per shell; direnv as the opt-in per-repo path |
| **1Password `op`** | Several accounts signed in at once; `--account` per command; `OP_ACCOUNT` sets the default; otherwise the account signed in most recently. Users report `op run` can't pick a non-default account. | `--account` per command and an env default. **Rejected:** "most recent sign-in" as a default. |
| **git** | `includeIf "gitdir:…"` applies config by path prefix (a trailing slash matches everything below); current versions match both the symlink and the real path (the first release matched only the real path); `gitdir/i` for case-insensitive file systems. Includes add up, so matching both forms is harmless there. | path prefixes in the user's own config. kelso picks **one** entry, so it matches the resolved path only and refuses when the two forms disagree |
| **direnv** | Per-directory env from `.envrc`, which runs only after `direnv allow`, again after every edit, because a cloned repository could otherwise run code. | no config read from repositories unless the user approved it; env as the escape hatch |
| **Atlassian ACLI** | A vendor CLI for Jira, `acli <command> <subcommand> {flags}`, input from a JSON file on stdin, with the vendor's coding agent as an extension of the CLI. | services as the first word; input from files |
| **Google Workspace CLI (`gws`)** | Builds its whole command tree at runtime from the vendor's discovery documents (service → resource → method), cached 24 h; hand-written helpers marked with `+`; JSON output and bundled agent skills. | commands generated from schemas, cached; a skill shipped with the CLI |
| **HTTPie** | Request items: `key=value` (string), `key:=json` (raw JSON), `key=@file` (string from a file), `key:=@file` (JSON from a file); backslash escapes a separator. | the item syntax, typed by the schema instead of by the separator; file reads moved to an explicit `@=`, so a value that starts with `@` (a mention) stays text |

### Agent-facing CLI practice

Guides from 2025–2026 (clig.dev, InfoQ, and several practitioner write-ups) agree on: no prompts, every input
settable by flags; machine-readable output on stdout and messages on stderr; documented, distinct exit codes;
layered help with runnable examples on every command; errors that name the exact command to run next; dry runs and
idempotency; field selection to save tokens. One argues that agent-first CLIs are about **reducing turns**, not about
JSON: each error should carry enough to fix the call in one more step.

## Design principles

1. **One rule for the effortless case.** With one profile and one account per service, nothing needs to be named:
   `kelso github issue get owner=acme name=api number=412`.
2. **Never silent, never guessed.** When more than one profile or account could apply and nothing chose one,
   kelso refuses with the list of choices and the exact commands that pick each. No "most recent", no "first".
   Every result names the profile and account it used.
3. **Explicit beats ambient, nearer beats farther.** Flag, then env, then the folder, then the profile, then "the only
   one". The same order everywhere: CLI, `kelso mcp`, generated skills.
4. **Central config, no repo config.** What a folder means lives in the user's config. A cloned repository can't
   change which gateway or account an agent uses.
5. **Soft is labelled soft.** Focus keeps agents on task and is documented as not a boundary. Hard limits are tokens
   the gateway enforces, and they hold only where the agent can't reach a wider credential
   ([What is a boundary](#what-is-and-isnt-a-boundary)).
6. **Discovery costs tokens only when used.** The agent catalog is compact; schemas come on demand.
7. **The gateway decides what it can.** "The only account" and "ambiguous" are computed by the gateway from what the
   token can see, so the CLI, MCP, SDKs and third-party apps behave the same. Clients add only their local choices.

## Command grammar

### Generated service commands

R1 already builds `kelso <connector> <noun>… <verb>` from the catalog at run time, with one flag per input property
([22](22-user-interfaces.md#the-cli)). This keeps that tree and changes how inputs and accounts are given
([ADR-0033](../adr/0033-cli-as-agent-interface.md)).

```
kelso <service>[@<account>] <noun>… <verb> [field…] [flags]
```

- **Fields as `key=value` items**, after the verb, in any order. The op's input schema types each value, so
  `number=412` is an integer and `draft=true` a boolean. An array takes repeated keys: `labels=bug labels=p1`. Items
  never split on commas, so `labels="needs, review"` is one label. No JSON quoting for scalars and lists. An array
  item whose text is a JSON list or object (`labels='["board"]'`) is a usage error, never one element of that text:
  the list goes as `labels:='["board"]'`. Text that isn't JSON, like `labels=[WIP]`, stays one element.

  | Item | Meaning |
  |---|---|
  | `key=value` | the text after the first `=`, typed by the schema (`body=a=b` is the string `a=b`). The value is **always literal**: `body=@octo please look` posts a mention, it never reads a file |
  | `key=` | the empty string; a usage error for a property that doesn't allow a string |
| `key=null` | JSON null for a nullable property; the string "null" there is `key:='"null"'` |
  | `key:=json` | a raw JSON value, for objects, arrays of objects, `oneOf` members, or to force a type: `fields:='{"priority":"P1"}'` |
  | `key@=path` | the text of a file; `key@=-` reads stdin |
  | `key:@=path` | the JSON in a file |
  | `a.b=value` | a nested object property, typed by the nested schema; elements of arrays of objects take `:=` |
  | `key\=x=y` | a literal `=` in a key (keys are `[a-z0-9_]` in kelso schemas, so this is rarely needed) |

  Typing rules, frozen with the grammar: if the property allows `string`, the text is a string (also for
  `integer|string` ids and leading zeros), except the bare word `null` for a nullable property, which is JSON null
  (the string "null" for such a property is `key:='"null"'`, and the skill says so); otherwise the text
  must parse as the one non-string type allowed (integers are kept exact, as `json.Number`, and checked against the
  schema's bounds), or the call is a usage error that names `:=`. `oneOf`/`anyOf` with object members take `:=`.

  Long text goes through a file or stdin (`body@=-`), which is also what agents handle most reliably: a heredoc
  instead of escaping quotes inside an argument. Files are read only with the explicit `@=` forms, so text that
  starts with `@` never needs an escape; a missing or unreadable file is a usage error, never a fallback to the
  literal text. Stdin is read at most once per command: two `@=-` items, or one with `--input -`, are a usage error.
- **What a file item may read.** `@=` and `--input @path` send a file's content to a service, so a prompt-injected
  argument must not be able to make kelso send its own secrets. The CLI resolves the path (symlinks followed) and
  refuses (`file_refused`, exit 2) anything inside the kelso config or state directory, any profile directory
  (including the one `KELSO_CONFIG_DIR` names) and any file that holds a kelso key. When stdin isn't a terminal (the
  agent case), it also refuses files outside the resolved working directory's subtree and the system temporary
  directory, unless the folder entry lists the directory in `read_roots`. An agent on the same OS user can still
  `cat` the file and paste it; the point is that kelso is not the one-command path for its own secrets. As a second
  line, the gateway's outbound checks ([10](10-content-pipeline.md#outbound-checks)) refuse any outgoing value that
  carries one of kelso's own tokens, whatever the source and the settings: the prefixes `kelso_rt_`, `kelso_pat_`,
  `kelso_join_` and `kelso_cdp_`, and an access token, a JWT known by its issuer, this gateway. Another issuer's JWT passes. The
  body of a raw request is checked as the bytes that are sent, and an approved call once more before it runs. A value
  that was compressed or encoded before kelso got it isn't recognised. Generic
  secret formats (`whsec_` webhook secrets, PEM private keys) are deliberately **not** refused there: ops that set CI
  or deploy secrets carry them legitimately, and kelso's own keys of those formats are covered by the file rule above.
  A deployment that wants a stop on them sets policy on those ops to ask ([08](08-approvals.md)); this broad
  choice is intended.
- **How the check is made.** `filegate` opens the file first and then compares the open file's identity (`fstat`)
  with the refused directories and allowed roots, resolving the path of the opened file, not a path checked before
  opening; so a symlink swapped between the check and the read can't slip through. The working directory counts as
  an allowed root only when it is not the home directory itself or an ancestor of it: an agent started in `$HOME`
  gets the temporary directory and `read_roots` only, and a person adds `read_roots = ["~"]` to the folder entry to
  allow more. Outside the refused directories the rule protects only kelso's own secrets, not other files a working
  directory may hold; that is its stated scope.
- **`--key value` flags stay** for people used to them (R1 behaviour; R1's comma-separated list flags keep their
  meaning as flags). An item and a flag for the same key is a usage error, not a silent override. Where an op input
  property shares a name with a global flag (`fields`, `json`, `help`), its flag form is `--in-<name>` (R1), while its
  item form stays `fields=standard`; the output flag `--fields a,b.c` keeps its R1 meaning.
- **`--input <json|@path|->` stays** for a whole object; items and flags override its fields (R1 behaviour).
- **Unknown keys** are a usage error that lists the valid keys and the closest match, before anything is sent.
- **Reserved first words.** The built-in command names (`call`, `catalog`, `search`, `describe`, `status`, `login`,
  `config`, `profile`, `account`, `accounts`, `folder`, `skill`, `mcp`, …) are reserved as connector ids
  ([09](09-connectors.md#catalog-conventions)), so a connector can never shadow a command.
- **Positional target (later, per op):** an op may declare one `x-kelso-positional` input that the connector's
  canonicaliser parses, e.g. `kelso github issue get acme/api#412`. This is sugar over the same schema and is listed
  with the op in the catalog; ops without it take only fields.

The service is the first word, and the account follows it after `@`, so the service is named once:
`kelso github@oss issue get …`. `--account oss` (or `--account github@oss`) does the same and may stand anywhere.
`--connection`/`-c` stays as an alias of `--account` for compatibility.

### The low-level form

`kelso call` stays for scripts and generated code that work from op ids:

```
kelso call <op>[@version] [field…] [--account <ref>] [--input …]
kelso call github.issue.get owner=acme name=api number=412
kelso call github.pull.merge --account github@work --input @merge.json --wait
```

The op id comes first and the account is optional, with the same selection rules as everywhere else. R1's form
`kelso call <connection> <op> --input …` is dropped: R1 isn't released, and connection labels may contain dots, so
the two forms couldn't be told apart reliably.

### Discovery

| Command | Prints | Size |
|---|---|---|
| `kelso status` | profile in use and why (flag, env, folder, default), gateway, signed-in state, folder entry and its note, focus, accounts per service with aliases, identity labels and defaults | ~15 lines |
| `kelso catalog` | the **agent catalog**: one line per op the caller can use under the focus, grouped by service (below) | ~26 tokens per op |
| `kelso <service> --help` | that service's part of the catalog, its accounts, and two examples | |
| `kelso <service> <noun> <verb> --help` | the op: summary, kind, risk, effects, fields with types, constraints and descriptions, outputs and `--fields` presets, examples | ~150–400 tokens |
| `kelso describe <op>` | the same as the line above, or with `--json` the JSON Schemas and annotations (R1's `kelso ops describe`, kept as an alias) | |
| `kelso search <words>` | the ops that best match, ranked locally (BM25 over ids, summaries and field names) | ≤ 10 lines |

The agent catalog line format, stable and documented:

```
# profile acme (folder ~/work/acme) · accounts: github@work (default), github@oss · jira@acme
github issue get       owner=<str> name=<str> number=<int> [fields=minimal|standard|full]   read
github issue comment create  owner=<str> name=<str> number=<int> body=<str>                write·ask
github pull merge      owner=<str> name=<str> number=<int> sha=<str> [method=merge|squash|rebase]  write·critical
jira issue transition  key=<str> to=<str>                                                   write
```

The last column is the op's class and the **policy outcome preview** the catalog already carries
([13](13-public-api-and-integrations.md#rest-resources)): `ask` tells the agent before calling that a person will have
to approve. Descriptions are left out of the catalog on purpose; `--help` on the op has them.

Help is generated from the catalog, so it can't drift. The catalog is cached per profile (by the catalog's ETag) so
`--help` and completion stay fast; the cache holds ids, schemas and outcome previews, never service content.

### Output

- **Op results are JSON**: the projected `data`, pretty on a terminal and compact otherwise. R1 already prints JSON
  when stdout is not a terminal (it keeps that and adds `--plain` for people piping into line tools).
- `--fields a,b.c` keeps only those paths (R1). `--envelope` prints the whole call response: `data`, `screening`,
  `decision`, and `account`.
- **People's output is not this.** Host and operator commands, and the CLI's device sign-in on a terminal, print for
  people through `pkg/termout` (sections, each value to copy alone on its line, colour only on a terminal;
  [16 Install](16-operations.md#one-line-installer-self-hosted-p1)). Off a terminal the sign-in keeps its one line
  (`To sign in, confirm code … at …`), and none of the JSON above changes.
- **Messages go to stderr**, one line each, and only when they say something: which account was used when the
  profile has more than one for that service (`via github@work (octo-work)`), the screening note when markers were
  inserted, the approval hint.
- **Errors** go to stderr, so stdout holds only data: the RFC 9457 problem as one JSON line (`{"error":{…}}`) when
  output is JSON (R1's form; the exit code says it failed), else one line, or the choices and `next` lines on a
  terminal ([13](13-public-api-and-integrations.md#errors)). The problem has two additions: `choices` (for
  ambiguity) and `next` (the exact commands that would fix or continue the call). `next` is an **array of argv arrays**
  (`[["kelso","github@work","issue","get","owner=acme",…]]`), so nothing needs shell quoting; the one-line stderr form
  quotes them for POSIX `sh`. It is built only from the caller's own arguments and kelso-generated references
  (account refs, profile names, kelso commands), never from service text, and never names a wider profile than the
  one in use.

### All pages

An op that gives its answer in pages takes **`--all`**. The CLI then follows `next` to the end, and it works the same
for a person and an agent, on a terminal or off it:

- **stdout holds only items,** one JSON object a line. `--fields` picks paths of the item. `--plain`, `--envelope`,
  `--dry-run`, `--idempotency-key` and `--out` don't go with it.
- **Every page is a call of its own,** with its decision and audit entry, on the account that the first page used.
- **It waits when it is told to:** after `rate_limited` or `app_limit_reached` for as long as `retry_after` says,
  however often. After an unavailable broker or service it tries a page five times, but not a page that a person
  approved. Each wait is a line on stderr, and so is how far the read is, every 100 pages.
- **At the end** stderr has what the pages say beside their items: `{"read":{"items","pages","complete","incomplete",
  "omitted","not_covered",…,"next"}}` when output is JSON, else a few lines. It is about every page of the read, also
  those before an interruption: what one page left out is named at the end, and `complete` is then false.

**An interrupted read goes on with `kelso continue <read>`.** The read is a short id. The command is named on stderr
after the first page, so also a read that is killed can go on, and it is in `next` of the error that ends one.

- **The position moves on only when a page has been written to stdout.** So items may come twice, but none is left out.
  What a program behind a pipe did with them, kelso can't know. Two cases need a look at the output file before going
  on: after a full disk its last line may be unfinished and has to be removed, and after a power cut it may lack items
  that kelso had written, because the position is synced to the disk and the output isn't.
- **After a [long read](39-long-reads.md) that reached its end,** the same command gives what came since, any number of
  times. Other reads are forgotten when they end.
- **A page that is held for approval** ends the read with exit 5. `next` is the command with `--wait`. It takes the
  approved call's own answer and goes on behind it, so nobody is asked twice. The gateway keeps that answer for ten
  minutes. After that, or if the approved call failed, going on asks again; stderr says so.
- **What is kept** is the caller's own arguments, the connection, the sealed cursor and what the pages said beside
  their items (counts, reasons, ids), in a file only the user can read, in the profile's directory. No items. A profile
  keeps its 50 newest reads for 30 days. One command at a time can go on with a read (`read_in_use`, exit 7),
  however long it runs; the lock ends with its process.

An input field of an op that is itself named `all` gets the flag `--in-all`; `all=true` works as before.

### Exit codes

R1's mapping stays ([13](13-public-api-and-integrations.md#errors)): 0 ok, 1 other, 2 invalid input or usage,
3 not found, 4 denied, 5 approval pending, 6 unknown outcome, 7 retry later. The new refusals map onto it, and the
stable `code` in the JSON tells them apart:

| Code | Exit | When |
|---|---|---|
| `profile_ambiguous` | 2 | several profiles apply and nothing chose one |
| `profile_not_allowed` | 2 | the chosen profile isn't allowed in this folder, or a child profile the folder used was removed and nobody confirmed what takes its place |
| `profile_workspace_changed` | 2 | a login would land in another workspace or account than the profile pinned ([29](29-workspaces-and-teams.md#cli-profiles)) |
| `account_ambiguous` | 2 | several accounts of the service are visible and nothing chose one |
| `account_unknown` | 3 | an explicit account or a configured default names no visible account (never falls back) |
| `actor_mismatch` | 2 | the named account is a bot and the op needs a person's account, or the other way round, or its sign-in lacks the scopes the op needs ([09](09-connectors.md#manifest), op actors and op scopes); `choices` lists the accounts that can |
| `outside_focus` | 2 | the op or account is outside the folder's focus |
| `person_token_shared` | 4 | the connection is shared but holds a person's token, which the workspace's `shared_person_accounts` setting doesn't allow; its calls and events are refused until it is the person's own connection, holds a bot's token, or the setting is on |
| `folder_ambiguous` | 2 | the working directory as given and as resolved select different folder entries |
| `file_refused` | 2 | a file item names a kelso secret or a path outside the allowed roots |
| `read_in_use` | 7 | another command goes on with this read of [all pages](#all-pages) now |
| `unauthenticated`, `reauth_required` | 4 | the profile's login has ended; `next` is the `kelso login` command for this profile |
| `session_required`, `session_ended` | 4 | a child profile has no login yet, or the work session of a lent one ended; a person starts one on a terminal |
| `change_set_failed` | 1 | a confirmed change set stopped at an item that failed: the set is printed on stdout, and the error names the item, its request and why, with the item's problem code as `detail` ([30](30-agent-permissions.md#agent-driven-setup)) |

## Profiles

([ADR-0034](../adr/0034-profiles-and-folder-map.md))

### What a profile is

A profile is a name for one sign-in and its local settings:

- `gateway` (URL) and the pinned gateway identity ([ADR-0025](../adr/0025-gateway-identity-key.md));
- `workspace` (a slug; the profile pins the workspace id) and `account` (pinned at first login): a profile acts in
  one workspace only, `kelso login --workspace <slug>` chooses it, a login that would land in another workspace or
  account is refused with `profile_workspace_changed`, and a child inherits its parent's workspace. An R1 or R2
  profile without `workspace` records it at its first refresh after the upgrade
  ([29 CLI profiles](29-workspaces-and-teams.md#cli-profiles));
- `kind`: `login` (a device login by `kelso login`, R1) or `child` (minted from a parent profile);
- for a child: `parent`, `connections`, `ops`, `ttl`, and its own DPoP key (the R1 `kelso agent token` constraints);
- `accounts`: local aliases and per-service defaults;
- optional `note` and `focus`, used when no folder entry applies.

The state of each profile (tokens, DPoP key reference, audit anchors, broker pins) moves from the config directory's
root into `profiles/<name>/`, with the R1 file formats and permission checks unchanged. A profile directory is
self-contained, so `KELSO_CONFIG_DIR=<dir>` still runs a single profile, as `kelso agent token --out` does today.

### The user config file

One hand-edited file, `$XDG_CONFIG_HOME/kelso/config.toml` (or the OS's user config dir), 0600 in a 0700 directory
like the rest of the state. TOML because people edit it and it has no implicit typing surprises. Machine state stays
JSON per profile.

```toml
# ~/.config/kelso/config.toml
default_profile = "home"          # used when no folder entry applies and several profiles exist

[profile.home]
gateway = "https://kelso.home.example"

[profile.home.accounts.github]
work = "con_7h2k…"                # alias → connection id (stable across server-side renames)
oss  = "con_3m9q…"

[profile.acme]
gateway = "https://kelso.acme.example"

[profile.acme-ro]                 # a hard limit: a child token minted from acme
kind = "child"
parent = "acme"
connections = ["jira-acme", "github-acme"]
ops = ["*.get", "*.list", "*.search"]
ttl = "8h"

[[folder]]
path = "~/work/acme/"
profiles = ["acme", "acme-ro"]
default = "acme-ro"
note = "ACME client work. Jira project ACME, repos under github.com/acme. Ask before writing to Jira."
focus = { services = ["atlassian", "github"] }

[[folder]]
path = "~/src/"
profiles = ["home"]
accounts = { github = "oss" }     # default account per service under this folder
note = "Open-source work: use the oss GitHub account unless told otherwise."
```

Rules:

- **An entry names a directory and covers it and everything below it**, with or without a trailing slash
  (`~/work/acme` covers `~/work/acme/api`, not `~/work/acme-old`). `~` and `$HOME` expand; nothing else does.
- **Matching is by file identity, on the resolved working directory only.** At load, each entry's directory is
  resolved once (symlinks followed) and its identity taken (device and inode on Unix, volume and file id on
  Windows); an entry whose directory doesn't exist is inactive and `kelso status` says so. To find the entry for a
  working directory, kelso resolves it and walks up its ancestors, comparing each with the entries' identities
  (`os.SameFile`); the nearest one wins. This handles symlinks, case-insensitive and normalising file systems, short
  names, junctions, mapped drives and UNC paths alike, without guessing per path whether a file system folds case.
- **A symlink can't choose the profile.** kelso picks one entry, unlike git's conditional includes, which add up. If
  the working directory as the process was given it (`$PWD`) differs from the resolved one and the two would
  select **different** entries (a symlink in a cloned repository pointing into another entry's tree, or the other
  way round), the command fails with `folder_ambiguous` and names both entries. The person can `cd` to the real
  directory or pass `--folder`. Where the process has no `$PWD`, or one that doesn't name its working directory
  (checked by identity), kelso has only the resolved directory and uses the entry of the real location, where the
  files actually are, without an error; `folder_ambiguous` is a check for shells and hosts that keep `$PWD`, not a
  guarantee in every launch mode. Either way the profile comes from an entry the person wrote, never from the
  repository.
- **Entries don't merge**: one entry applies, so what applies is easy to read off. Two entries with the same
  directory (by identity, so `~/work/acme`, `$HOME/work/acme/` and a symlink to it are the same) are a config error.
- **The working directory** is the process's, or `--folder <path>` / `KELSO_FOLDER`. `kelso mcp` takes `--folder`
  because MCP hosts don't all start servers in the project directory, and MCP roots are deprecated as of the
  2026-07-28 revision ([MCP](#mcp)).
- `note` is at most 500 characters, one paragraph, cleaned like any text shown to an agent (no control or bidi
  characters). It is the user's own text and shown as theirs: "Note from your kelso config for this folder: …".
- **Nothing is read from repositories.** A repository that wants a profile can't ask for one; the user maps the folder
  or, if they want a per-repo switch, sets `KELSO_PROFILE` in their own `.envrc`, which direnv runs only after they
  allow it.
- `kelso config edit` opens the file in `$EDITOR` and validates it on save;
  `kelso folder add <path> --profile … [--default …] [--note …]` and `kelso account alias github work con_…` edit it
  for people who prefer commands. Each checks the whole file before writing it, atomically.

### Choosing the profile

The first rule that gives an answer wins:

| # | Source | Result |
|---|---|---|
| 1 | `KELSO_CONFIG_DIR` | outside the user config's `profiles/` directory (a sandbox or an app's hand-off): that directory is the only profile and nothing else is read (R1 behaviour). Inside it: the same as `--profile <name>`, with the folder's allow check |
| 2 | `--profile <name>` | that profile |
| 3 | `KELSO_PROFILE` | that profile |
| 4 | the folder entry | its only profile, or its `default` |
| 5 | no folder entry | `default_profile`, or the only profile there is |
| 6 | otherwise | `profile_ambiguous`, listing the candidates and the commands that pick each |

`kelso login` that adds a second profile while no `default_profile` is set makes the one there was
`default_profile` and says so, so scripts and agents that relied on rule 5 keep working.

- A profile chosen by 2 or 3 must be in the folder entry's `profiles` when an entry applies, or the CLI refuses with
  `profile_not_allowed` and lists the allowed ones. This is focus, not security: running from another directory or
  editing the config gets around it, and the docs say so.
- A folder entry with several profiles and no `default` makes every command without `--profile` fail with
  `profile_ambiguous`. That is the owner's "error listing options when ambiguous", and it is the right default for a
  folder where the choice matters (a read-only child next to a full profile).
- A folder entry whose child profile was removed chooses none until a person confirms it on a terminal
  (`kelso folder confirm`), and rule 5 doesn't step in either
  ([34](34-project-setup-and-multi-profile-mcp.md#a-removed-child)).
- `kelso status`, the MCP instructions and `kelso_session_info` always say which rule chose the profile. When a flag
  or env variable overrides a folder's `default`, the CLI prints one stderr line (`profile acme from KELSO_PROFILE
  overrides this folder's default acme-ro`): an inherited `KELSO_PROFILE` in the shell an agent starts from gives
  the agent that profile, which the order allows on purpose.

### Soft and hard limits per folder

| | Soft: focus on one profile | Hard: a child profile |
|---|---|---|
| Configured by | `focus` on the folder entry (services, accounts, op globs) | a `child` profile (connections, ops, TTL) allowed in the folder |
| Enforced by | the gateway, from the [view](#the-view-local-choices-the-gateway-applies) the CLI and `kelso mcp` send (filtered catalog, `outside_focus`); a client that sends no view skips it | the gateway, on every call (token constraints, [05](05-identity-and-tokens.md#act-chains)) |
| Holds against | an agent that wanders | a process that holds only the child's key |
| Doesn't hold against | anything that runs `kelso` elsewhere or edits the config | an agent that can also reach the parent's key ([below](#what-is-and-isnt-a-boundary)) |
| Cost | none: same login, same tokens | one token exchange per renewal; an agent principal on the gateway |
| Use it for | keeping context small and agents on task | running agents you don't fully trust, in a sandbox or as another OS user |

A child profile's `connections` may be written as labels, but the CLI resolves them to connection ids when it
first mints, stores the ids in `profiles/<child>/profile.json` and sends ids in `kelso_constraints`. The gateway
would resolve a label too, but each time a login is made, so a label renamed or reused in between would change what
the child covers. A renewal re-resolves the labels; if one now names a different id, the renewal is refused with the
change printed, until a person confirms it on a terminal (`kelso profile init acme-ro`).

A child gets one of two logins:

- **Its own,** by default: `kelso profile init acme-ro` asks a person to confirm it once in a browser, as `kelso agent token`
  does ([05](05-identity-and-tokens.md#an-agents-own-access)), with the child's connections and ops as its limits. It goes on
  by itself, with its work session and its taint, also when the parent signs out: until a person ends it, or until the profile
  hasn't been used for 30 days or the time that whoever runs kelso has set. `--until-ended` and `--ttl` work as there. The
  profile records what was confirmed (`child.own`). When `connections` or `ops` in `config.toml` say something else, also something
  narrower, kelso refuses the child with `reauth_required` until a person runs the command again: otherwise a limit that
  somebody wrote there would not hold. A connection's name and its id are the same there, and so are `["*"]` and no `ops`.
  `kelso mcp` reads `config.toml` when it starts: one that runs already goes on with the limits confirmed before. A new login
  replaces the one before, which ends then; a denied one changes nothing. `kelso session new` makes a new login too, since the
  work session belongs to it.
- **Lent,** with `kelso profile init acme-ro --lent`, without a confirmation: `kelso` registers an agent
  under the parent's device and exchanges the parent's token for a narrowed family bound to the child's own key (the
  `kelso agent token --lent` path). It renews itself from the parent the same way while the parent is signed in, and takes a
  change of its limits from `config.toml` then. Narrowing needs no step-up
  ([05](05-identity-and-tokens.md#human-authentication)). `ttl` is the lifetime of these tokens and has no meaning for a login
  of its own. Where `config.toml` gives a `ttl`, the first use on a terminal lends without `profile init`; elsewhere it names
  the command, so that no child is lent by accident and then stops after a week.

Children that exist stay as they are until somebody runs `kelso profile init` for them.

**Work sessions of a lent child.** Each such child profile has one work session of its own, so taint and pseudonyms carry over from one
renewal to the next and are not shared with the person's own CLI or with other children
([05](05-identity-and-tokens.md#work-sessions)). How, under R1's lineage rule, which lets a family join a session
only when a family of the **subject's** chain created it (`inLineage` in `gateway/internal/tokens`):

1. **Creating the session.** The CLI creates it with `POST /v1/sessions` under the **parent's** family (a device
   family, which may create sessions), records its `wsid` in `profiles/<child>/profile.json` together with the
   parent's `login_id` (a random id the CLI writes into the parent's profile at every `kelso login`), and only then
   mints. The session's creator is the parent's family, which is in the subject chain of every later exchange.
2. **Minting and renewing** always send `kelso_session=<wsid>`. The exchange's subject is the parent's family, so the
   join is in the lineage with no gateway change. Neither the first mint nor a renewal ever sends `kelso_session=new`
   or omits the parameter (omitting it would inherit the **parent's** session and share its taint).
3. **A missing `wsid` record** (first use, or after someone deleted the profile directory) means a new, clean
   session. Creating one is a person's act: it happens only on an interactive terminal
   (`kelso profile init acme-ro`, or the first use from a terminal). Without one, the command fails with
   `session_required` (exit 4) and `next` names the command for the person.
4. **When the session ends** (24 h idle, 7 days at most, or closed), the exchange refuses the join with the problem
   `session_ended` (409), which X0 adds: the gateway checks the lineage first and answers `session_ended` only for a
   session in the caller's lineage, so the code reveals nothing about other lineages. The command fails with
   `session_ended` (exit 4); nothing creates a new session automatically, because a new session on a timer would
   reset taint (an app's session goes on by itself because it keeps its taint,
   [05](05-identity-and-tokens.md#an-apps-session-goes-on)). A renewal of the child's own tokens is refused as well, with
   `invalid_grant` and `code: session_ended`, and leads to the same message. The person runs
   `kelso session new --profile acme-ro` on a terminal. A weekly prompt for a
   child that runs every day is the accepted cost of a lent one; a child with a login of its own needs none
   ([ADR-0066](../adr/0066-every-access-has-a-life-of-its-own.md)).
5. **After the parent signs in again** the parent has a new device family, and the old session's creator is no
   longer in the chain, so the exchange refuses the join as outside the lineage (R1's `invalid_input`, unchanged).
   The child gets a new session, created as in 1, only when **both** hold: the refusal is outside the lineage (not
   `session_ended`), and the parent's current `login_id` differs from the one recorded with the `wsid`. Any other
   refusal, including an outside-lineage refusal with an unchanged `login_id`, fails with `session_ended` and waits
   for a person. A session that ended while the parent stayed signed in therefore never gets a new session
   automatically. (An agent on the same OS user can edit the recorded `login_id`; like every rule on one OS user,
   this one is soft, and the gateway's audit log shows each new session under its family.) That is allowed without a
   further prompt because a re-login is itself a person's act on a terminal and in the browser; `kelso login` says
   so (`child profiles acme-ro, … start new work sessions`), and the audit log shows the new session under the new
   family.

Whether R1's exchange accepts `kelso_session=<wsid>` for a session created this way is checked by a contract test in
X0; if it doesn't, the gateway change belongs to X0, not to the blocks after it.

### Signing in again

- `kelso login` signs in the profile chosen by the rules above, in the browser (device flow, or `--remote` across
  machines, [05](05-identity-and-tokens.md#authorization-server)). Only the tokens change; aliases, defaults, folder
  entries and pins stay. `kelso login --profile new --gateway <url>` creates a profile.
- Signing in again on a signed-in profile makes a new device sign-in and ends the previous one, which signs the old
  device out with the agents registered under it ([05](05-identity-and-tokens.md#act-chains)):
  their logins stop working, and `kelso agent token` gives them new ones. That follows from lent agents belonging to the
  device sign-in that made them (one with a login of its own goes on), but the person running `kelso login` to renew or change scopes doesn't expect it,
  so the CLI names those agents before the browser step and ends the previous sign-in only once the new one is
  confirmed: stopping there, or a denied code, keeps both.
- `kelso login` for a profile in the user config refuses without an interactive terminal (`terminal_required`), as
  `session new`, `profile init`, `profile remove` and `config edit` do. With `KELSO_CONFIG_DIR` outside `profiles/`
  (a sandbox, CI, an app's hand-off) it runs without one; that is the sandbox and CI path. The terminal rule is
  defence in depth, not the gate: the gate is the device code a person confirms in the browser with a passkey, which
  an agent can't do alone in either mode. An installer run as `curl … | sh` that signs in must read from `/dev/tty`,
  since its stdin is the script.
- A gateway that presents another identity than the pinned one is refused unless the new one is on a verified chain
  ([ADR-0025](../adr/0025-gateway-identity-key.md)); re-login never re-pins silently.
- When a profile's family has ended, every command fails with `reauth_required`, exit 4, and `next` holds the exact
  command (`kelso login --profile acme`). An agent can't sign in for the person (it needs a browser and a passkey), so
  the text says to ask the user.
- Lent child profiles need no re-login of their own, and those with a login of their own go on: after the parent signs in again the lent ones renew at their next use,
  in a new work session ([Work sessions](#soft-and-hard-limits-per-folder), point 5).
- `kelso logout --profile x` ends that family at the gateway and deletes its tokens; `kelso profile remove x` also
  deletes its directory and its folder references (after a confirmation on a terminal; an entry that used a removed child
  [waits for the person](34-project-setup-and-multi-profile-mcp.md#a-removed-child)). When the family is a
  device's own sign-in (not a child profile's or a top-level session's), the gateway signs the device out with it,
  its agents too, as Devices › Sign out does, so it no longer lists as active.

## Accounts inside a profile

([ADR-0035](../adr/0035-account-selection.md))

### How an account is named

An account reference is any of: a local alias (`work`), the server-side connection label (`github-work`), or the
connection id (`con_7h2k…`), optionally prefixed by the service (`github@work`). Local aliases are stored against the
connection **id**, so a server-side rename ([22](22-user-interfaces.md#screens), step-up) doesn't move them.

**`config.toml` names no account by its label.** A default or a focus there holds an alias, a connection id, `me` or `bot`. A
label can pass to another connection, and the file would then send calls to that one. `kelso account default` looks a label up
once and keeps the id; a label written by hand is refused, and the error gives the id to write. A label in a call or in
`KELSO_ACCOUNT_<S>` is looked up at that moment.

When a reference matches more than one connection (an alias of one is another's label), it is `account_ambiguous`,
not "aliases first": nothing ranks one namespace silently over the other.

**`me` and `bot`** are reserved references: `slack@me` names the only account of the service whose kind is `person`
(the identity probe says so, [06](06-broker-protocol-and-grants.md#identity-probe)), `slack@bot` the only `bot`.
None is `account_unknown`, several `account_ambiguous` with them as the choices; an account of unknown kind is
neither. They name a kind, never a connection label (a connection labelled `bot` is named by its id), and can't be
new aliases; an alias `me` made before they were reserved still names its connection. The CLI resolves them against
the accounts it lists, also in a default (`kelso account default slack me`); the gateway resolves them in rule 1 for
API and MCP callers, and the MCP account enum offers `slack@me` and `slack@bot` when each names exactly one account,
saying who it is ("slack@me: you (…); messages are sent as you").

`kelso accounts` lists the profile's accounts per service with id, label, alias, identity (the broker's account probe
label, e.g. the GitHub login, [06](06-broker-protocol-and-grants.md#identity-probe)), scope (shared or personal),
status, and which default applies here and why.

### Choosing the account for a call

For an op on service *S*:

| # | Source | Where |
|---|---|---|
| 1 | `--account`, `S@ref` on the command line, the `account` argument of an MCP tool, `connection` in the API | the call |
| 2 | `KELSO_ACCOUNT_<S>` (e.g. `KELSO_ACCOUNT_GITHUB=work`; the connector id upper-cased with `-` and `.` as `_`; two connector ids that map to one name make the variable an error) | local, sent in the [view](#the-view-local-choices-the-gateway-applies) |
| 3 | the folder entry's `accounts.<S>` | local, sent in the view |
| 4 | the profile's default for *S* (`[profile.x.accounts.<S>] default = "work"`; `default` is reserved and can't be an alias) | local, sent in the view |
| 5 | the only account of *S* the token can see for this op (after the view's focus) | gateway |
| 6 | otherwise `account_ambiguous` (409), with the choices | gateway |

The client turns aliases into connection ids before anything leaves the machine; the gateway applies the whole
order, so there is one implementation of it.

- **An explicit choice never falls back.** If 1–4 name an account that isn't visible, isn't allowed for this op, or is
  outside the focus, the call fails (`account_unknown` or `outside_focus`), even when another account would work.
- **Rule 5 counts accounts by visibility, never by policy.** An account counts when the token can see it, its
  constraints allow the op on it, its kind can run the op (an op's `actors`: a person-only op doesn't count a bot's
  account, so with a person and a bot `slack.search.messages` resolves to the person), its sign-in holds the op's
  scopes as far as they are known, and it is in the focus. When only accounts that can't run the op are left, or one is
  named, the call is `actor_mismatch`. Policy outcomes don't count: if they did, an admin who denied the op on one account and allowed it on another would move the same
  command to a different account with no error, and with rules that match on input the account would depend on the
  arguments. A second account that policy denies therefore makes the call `account_ambiguous`; the agent names one,
  and the denied one is refused visibly.
- **Every result says how its account was chosen**: `account.chosen_by` is `explicit`, `env`, `folder`, `profile` or
  `only`, so a host or the CLI can surface a change in how calls resolve.
- **Adding a second account turns a working call into an error**, not into a silent switch. The error says how to set
  the default here: `kelso account default github work --folder .`. Pinning "whatever was used first" was rejected: it
  makes behaviour depend on history the user can't see.
- **Every result names its account**: `account: {ref: "github@work", id, label, identity, kind, chosen_by}` (`kind`
  is `person` or `bot` when the identity probe says; choices carry it too) in the envelope, the MCP
  result's `structuredContent`, and the stderr line when the profile has more than one account of that service.
- **Approvals name the account** too: the approval statement already binds the connection
  ([08](08-approvals.md)); its summary shows `github@work (octo-work)`, so an approver can catch a wrong account.

Rules 5 and 6 move into the gateway: `POST /v1/ops/{op}` with an optional `connection` in the body, next to the R1
route `POST /v1/connections/{c}/ops/{op}`. The CLI, `kelso mcp`, SDKs and third-party apps then get the effortless
case and the ambiguity error from one implementation. The problem for 6:

```json
{
  "type": "https://kelso.example.org/errors/account_ambiguous",
  "title": "More than one account can run this op",
  "status": 409,
  "code": "account_ambiguous",
  "detail": "github.issue.get can run on 2 accounts; name one",
  "choices": [
    { "ref": "github@work", "id": "con_7h2k…", "label": "github-work", "identity": "octo-work" },
    { "ref": "github@oss",  "id": "con_3m9q…", "label": "github-oss",  "identity": "octo" }
  ],
  "next": ["kelso github@work issue get …", "kelso account default github work --folder ."]
}
```

The gateway fills `choices` from connections the token can see, so it reveals nothing a catalog read wouldn't. Local
aliases and `next` are added by the CLI.

### The view: local choices the gateway applies

R1's `kelso mcp` is a transparent relay, and the gateway builds the tool list
([13](13-public-api-and-integrations.md#mcp-surface)). The folder entry, the focus and the account defaults are
local. So the CLI and `kelso mcp` send them with each request as a **view**, and the gateway applies it:

```
Kelso-View: <base64url of JCS JSON>
{"v":1,"profile":"home","services":["atlassian","github"],"accounts":["con_7h2k…","con_3m9q…"],
 "ops":["*"],"defaults":{"github":"con_3m9q…"},"pin":["github.issue.get"],"budget":5000,
 "note":"Open-source work: use the oss GitHub account unless told otherwise."}
```

- A view **only narrows**: it filters the catalog and the tool list, and supplies defaults among accounts the token
  can already use. It can't add a connection, an op, a scope or a level, so a forged or tampered view can do nothing
  the token couldn't. A default that names an account the token can't use fails the call (`account_unknown`).
- It carries no paths: the gateway gets the note and the profile name, not the folder.
- The gateway caps its size (4 KiB) and cleans the note as it cleans connector text before it reaches tool metadata.
- It is not authority and is not logged as such; audit entries record the account used, as today.
- It is JCS-encoded (RFC 8785) not because it is signed (it isn't) but so equal views encode equally: the gateway
  uses the encoding as the cache key and fingerprint of the tool list it builds for a view.
- The gateway decodes it once, in HTTP middleware in front of `/v1` and `/mcp`, and hands the decoded view to the
  handlers and the MCP server through the request context.
- The same object, stored server-side under a name, is the **view** of remote MCP clients (R4, [below](#mcp)).

## MCP

([ADR-0036](../adr/0036-mcp-shape.md))

### Options

| Shape | Context cost | Configuration | Verdict |
|---|---|---|---|
| **One server, one tool per op** (R1 below 40 tools) | ~380 tokens per op; ~98k for the full catalog | one entry | fine for a dozen ops, not for a service |
| **One server per service** | the same per service; several servers add up | one entry per service and project: the per-project tedium this design avoids | an option, not the model |
| **Progressive disclosure** (search, describe, call; R1 above 40 tools) | 8 tools (search, describe, three call tools, wait, release, session info), about 1,500–2,000 tokens whatever the catalog size; one or two extra turns per new op | one entry | the usual mode for a whole service or more |
| **Code mode** (tools as a code API run in a sandbox) | smallest per task | needs a sandbox in the host | for agents with a shell, the CLI already is this |
| **Host-side tool search** (deferred loading in the client) | small, if the host supports it | one entry | complements the above; kelso can't rely on it |

### The shape

**One kelso server per profile**, `kelso mcp` (stdio, R1) resolving its profile, folder, focus and account defaults
exactly as the CLI does and sending them as the [view](#the-view-local-choices-the-gateway-applies), with the catalog
the gateway serves **sized by a token budget**:

- **Direct mode**: one tool per op (`github_issue_get`, R1 naming), when the serialised tool list fits the budget
  (default ~5,000 tokens, never more than 40 tools). Direct tools are **compact**: input schema with its field
  descriptions, annotations, no `outputSchema` (the output schema is one `kelso_op_describe` away, and
  `structuredContent` without an `outputSchema` is valid MCP). The gateway estimates size **conservatively at
  bytes/3**, so a compact tool counts about 330 tokens and the three always-present tools about 600: **5,000 tokens
  hold about a dozen direct ops.** That is a narrow focus (an op glob, or a small service such as slack's 4 R1 ops),
  not a whole service of 20–30 ops. Measured honestly, direct mode is the exception at this budget and discovery
  mode with pins is the usual case, on purpose: a small context first. A person who wants more direct tools raises
  `budget` on the folder or profile.
- **Discovery mode** when it doesn't fit (R1's tools and names): `kelso_ops_search` (query → op ids with their
  compact signature lines), `kelso_op_describe` (op id → schemas and annotations), and one call tool per class,
  `kelso_op_read`, `kelso_op_write`, `kelso_op_critical`, so a host that confirms by tool can still tell a read from a
  merge. Each call tool takes `{op, account?, input}`.
- **Pinned tools**: `pin = ["github.issue.get", …]` on a folder entry or profile keeps those ops as direct tools in
  discovery mode too (the "keep the 3–5 most used tools loaded" advice), within the same budget.
- **Always there** (filtered by scope): `kelso_approval_wait`, `kelso_content_release`, and `kelso_session_info`
  (R1), extended with the profile name, the note, the accounts per service with their defaults and the focus, as the
  view supplied them: the MCP counterpart of `kelso status`.
- `kelso mcp --services github,jira` narrows one server further, for people who want per-service servers; it is the
  same server with a narrower focus, not a separate product.
- The tool list stays stable within a conversation: it changes only when the catalog does
  (`notifications/tools/list_changed`, R1), because adding or removing tools invalidates the host's prompt cache. The
  gateway ends a client's `subscriptions/listen` stream with its access token
  ([13](13-public-api-and-integrations.md)). `kelso mcp` then opens the next one with a new token by itself and sends one
  `tools/list_changed`, because a change in between would be missed. It does the same after what passes: a lost
  connection, a 429, 502, 503 or 504, or `temporarily_unavailable` for the token. It then waits at least 5 seconds and
  as long as the gateway asks, plus a random part that grows to about a minute with each failure, so that the clients of
  a restarted gateway come back spread out. The stream ends when the client cancels it or closes the input, or with any
  other refusal of a new one (`app_stopped` too), which is the client's answer; so is any failure before the first
  acknowledgement. The gateway sends nothing while no tool changes: a connection that died is found by the system's TCP
  keep-alives, or at the latest after 11 minutes, because the gateway itself ends a stream after 10. With [several
  profiles](34-project-setup-and-multi-profile-mcp.md)
  `kelso mcp` doesn't serve the stream yet.

**Accounts in MCP.** A tool gets an `account` argument only when its service has more than one usable account. It
replaces R1's `connection` argument, and like it, it is renamed (`kelso_account`) when the op's input already has a
property of that name. Its schema is an enum of references, and its description lists them with identities and the
default that applies here:

```json
"account": {
  "type": "string",
  "enum": ["github@work", "github@oss"],
  "description": "GitHub account. Default here: github@oss (folder ~/src). github@work = octo-work, github@oss = octo."
}
```

Without a default it is **required** in the tool's schema, so a host refuses the call before a turn is spent; an
omitted `account` that still reaches the gateway returns `isError` with the choices, never a guess. The result's
`structuredContent` carries `account` (with `chosen_by`), and the result wrapper schema of R1 gains it where an
`outputSchema` is sent.

**Server instructions** are generated per profile and folder, at most ~400 tokens: profile and gateway host, the
folder note, the accounts per service with defaults, one line on approvals ("a held call is not an error; call
`kelso_approval_wait`"), one on markers ([10](10-content-pipeline.md#markers)), and in discovery mode one on how to
find ops. They hold no catalog.

**Profiles in MCP.** One server process serves one profile. (Amended by
[34](34-project-setup-and-multi-profile-mcp.md#kelso-mcp-with-several-profiles): a folder entry that allows several
profiles gets one server for all of them, tools named by profile only where they clash, and a child stands in for
its parent there, so a folder that allows a login profile and its child serves the child; the explanation-only
server below remains for a directory outside every folder entry with nothing to choose a profile.) A folder with two
allowed profiles and no default gets a server, answered by `kelso mcp` itself without calling the gateway, whose
only tool is `kelso_session_info`; it explains the ambiguity and how to fix the MCP entry (`--profile`); a person
who wants both configures two entries (`kelso mcp --profile acme`, `kelso mcp --profile acme-ro`). Agents never
switch profiles inside a conversation.

**Which folder an MCP server is in.** A server could learn the project directory from the host's roots, but roots
are deprecated as of 2026-07-28 (SEP-2577) and informational only, so `kelso mcp` doesn't read them. It uses
`--folder`, then its working directory. Many hosts start stdio servers in a fixed directory, and a **global** MCP
entry can't pass a per-project `--folder`. So per-folder behaviour in MCP (the folder's profile, note, focus and
account defaults) needs a host that starts servers in the project directory, or a per-project entry with
`--folder`. When no folder entry matches, `kelso mcp` says so in its instructions and in `kelso_session_info` ("no
folder entry matched the server's directory <dir>; using default_profile home") instead of passing the default off
as a folder decision. When folder entries exist, none matches, several profiles exist and nothing chose one, the
server is the `kelso_session_info`-only server above: it won't guess a gateway.

**Remote MCP clients** that connect to `/mcp` directly have no local config. Their token is their profile, and rules
5–6 still apply at the gateway. Folder-like narrowing for them is a **view**: a named, server-side focus and account
defaults owned by the user, selected by `/mcp?view=<name>`, narrowing only, never widening (R4). A constraint R4 has
to settle: MCP clients use the server URL as the RFC 8707 `resource`, which "SHOULD NOT include a query component",
and kelso binds a family to one resource ([05](05-identity-and-tokens.md#act-chains)). R4 either treats `/mcp?view=`
as the resource `/mcp` with the query ignored for audience checks, or moves views to a path (`/mcp/v/<name>`) with
explicit audience rules.

## What agents see about approvals and withheld content

Same facts as [08](08-approvals.md#agent-experience) and [10](10-content-pipeline.md#markers), worded for agents and
kept short.

| Situation | CLI | MCP |
|---|---|---|
| Held for approval | exit 5; stdout `{"status":"approval_required","approval":{"id","summary","expires_at"},"account",…}`; stderr: `held for approval apr_… "Merge PR acme/api#412" on github@work. Your user decides in kelso. Wait: kelso approvals wait apr_…` | `isError: false`, `status: approval_required`, text names `kelso_approval_wait` (R1) |
| `--wait` given | blocks until decided, then prints the result or the refusal with its exit code | `kelso_approval_wait` |
| Denied by policy | exit 4, `policy_denied` with the rule id; `next` is empty: retrying won't help, ask the user | `isError: true`, one line |
| Values removed or withheld | the data contains markers; stderr once per call: `2 values withheld by kelso (w_9f2k, w_3m1a): don't guess them. To ask your user: kelso content release w_9f2k` | the screening note once in the server instructions; the `screening` block in `structuredContent` |
| Session tainted, write now needs approval | the approval line names the reason (`untrusted content read in this session`) | same, in the text |
| Its own access ends soon, used or not ([05](05-identity-and-tokens.md#the-clock)) | stderr, once a day: when, and what the person can do | the same as a last text and as `notice` in `structuredContent`, once a day |
| Dry run | `--dry-run` prints the decision, approver spec and account, exit 0 | `_meta` dry run (R1) |

Approvals are never answered by the agent's own host prompt (elicitation): the approver is often not the person
running the agent, and the decision is bound to kelso's confirmation ([08](08-approvals.md#agent-experience)). The CLI
never offers "approve now" to a non-interactive caller.

## Skills and third-party apps

### An agent skill file

kelso ships **one static skill** with the CLI, in the open Agent Skills format (a folder with `SKILL.md`: a name and
a description that hosts load up front, the body only when relevant): `kelso skill install [--dir <skills dir>]`
writes it, versioned with the CLI.

- It doesn't list ops. It teaches the grammar, `kelso status` and `kelso catalog` as the first steps, the account and
  profile errors and how to read `choices` and `next`, exit codes, approvals and markers: about 1,500 tokens, loaded
  only when a task touches a service.
- Current facts come from the CLI at run time, so the skill never drifts from the catalog.
  `kelso skill install --with-catalog` adds a `references/catalog.md` snapshot for hosts without a shell
  (regenerated by running the command again).
- Hosts keep skills in different places, so `--dir` is required unless `KELSO_SKILLS_DIR` or `skills_dir` in
  `config.toml` names the directory; the command never writes inside a git work tree unless `--dir` says so
  explicitly, for the same reason as the config.

The skill plus the CLI is the "no MCP" path: one global skill, no per-project server configuration, and no tool
definitions in context until the agent asks for them.

### Third-party apps

A third-party app is an OAuth client that acts for a user
([13](13-public-api-and-integrations.md#third-party-app-integration),
[ADR-0031](../adr/0031-registered-app-clients.md)). It has no profiles or folders; its token is its profile.

- It calls `POST /v1/ops/{op}` and gets rules 5–6 from the gateway, so a user with one account per service needs no
  account picker, and a user with two gets `account_ambiguous` with `choices` the app can show.
- An app that **launches agents** mints them a child token (`agents:mint`, R2) and can hand them a **profile
  directory**: the same self-contained layout `kelso agent token --out` writes, a documented and versioned format.
  The agent runs `KELSO_CONFIG_DIR=<dir> kelso …` or `kelso mcp` in the app's sandbox and needs nothing else.
- Account aliases are local to the CLI. An app that wants names shows the connection labels and identities the
  catalog returns.

## Examples

### One account per service

One profile, one GitHub, one Jira. No config file is needed beyond what `kelso login` writes.

```console
$ kelso login --gateway https://kelso.home.example
… browser sign-in …
$ cd ~/src/api
$ kelso status
profile   home (only profile)          gateway kelso.home.example   signed in
accounts  github: github-main (octo)   jira: jira-main (octo@home.example)
$ kelso github issue get owner=acme name=api number=412
{"number":412,"title":"Sign-in fails after password reset","state":"open", …}
$ kelso atlassian jira issue comment create key=OPS-7 body@=- <<'EOF'
Fixed in acme/api#415; deploying today.
EOF
held for approval apr_5q… "Comment on OPS-7" on jira-main. Your user decides in kelso. Wait: kelso approvals wait apr_5q…
$ echo $?
5
```

MCP: `kelso mcp` with no arguments. Two services of ~20 ops each are far over the 5,000-token budget (about 40
compact tools, ~13,000 tokens), so the server is in discovery mode: the agent finds `github.issue.get` with
`kelso_ops_search` and calls it through `kelso_op_read`, none with an `account` argument. With
`pin = ["github.issue.get", "atlassian.jira.issue.comment.create"]` on the profile, those two are direct tools as well.

### Two GitHubs in one project

A person contributes to an organisation's repositories with a work account and maintains a fork with a personal one,
in the same checkout. Both accounts are connections in the profile `home`.

```toml
[profile.home.accounts.github]
work = "con_7h2k…"     # octo-work
oss  = "con_3m9q…"     # octo

[[folder]]
path = "~/src/api/"
profiles = ["home"]
note = "Upstream issues and PRs are github@work; the fork octo/api is github@oss."
# no accounts.github default: the agent must choose every time
```

```console
$ kelso github issue get owner=acme name=api number=412
error account_ambiguous: github.issue.get can run on 2 accounts; name one
  github@work  octo-work  (github-work, shared)
  github@oss   octo       (github-oss, personal)
next: kelso github@work issue get owner=acme name=api number=412
      kelso account default github work --folder ~/src/api
      (in JSON: "next": [["kelso","github@work","issue","get","owner=acme","name=api","number=412"], …])
$ echo $?
2
$ kelso github@work issue get owner=acme name=api number=412
via github@work (octo-work)
{"number":412, …}
$ kelso github@oss pull create owner=octo name=api head=fix-412 base=main title="Fix 412"
via github@oss (octo)
held for approval apr_8w… "Open PR octo/api: Fix 412" on github@oss (octo). …
```

With `accounts = { github = "work" }` on the folder, the first call would have gone to `github@work`, printed
`via github@work (octo-work)`, and the second would still need `github@oss` explicitly. In MCP, each GitHub tool has
`account: enum ["github@work","github@oss"]` and the folder note in the server instructions.

### Two profiles for one folder

Client work under `~/work/acme`: a full profile on the client's gateway for the person, and a read-only child profile
for agents. The agent's default is the child; the person chooses the full one explicitly.

```toml
[profile.acme]
gateway = "https://kelso.acme.example"

[profile.acme-ro]
kind = "child"
parent = "acme"
connections = ["jira-acme", "github-acme"]
ops = ["*.get", "*.list", "*.search"]
ttl = "8h"

[[folder]]
path = "~/work/acme/"
profiles = ["acme-ro", "acme"]
default = "acme-ro"
note = "ACME client work. Read freely; writes go through the person, with --profile acme."
```

```console
$ cd ~/work/acme/portal
$ kelso status
profile   acme-ro (folder default; allowed here: acme-ro, acme)   child of acme, expires in 7h12m
folder    ~/work/acme/  "ACME client work. Read freely; writes go through the person, with --profile acme."
accounts  github: github-acme   jira: jira-acme
$ kelso atlassian jira issue transition key=ACME-88 to=Done
error not_found: atlassian.jira.issue.transition is not available to profile acme-ro
hint: this profile can't write here; ask your user (folder note above)
$ kelso --profile home github issue list owner=octo name=api
error profile_not_allowed: profile home is not allowed in ~/work/acme/ (allowed: acme-ro, acme)
```

Without `default`, every command here would fail with `profile_ambiguous` until `--profile` or `KELSO_PROFILE` chose
one. The read-only limit is enforced by the gateway on `acme-ro`'s token; whether an agent could still reach `acme` is
the question of the next section. `next` never suggests a wider profile than the one in use: errors may point
sideways (another account, a default) or down, never up.

## What is and isn't a boundary

- **The OS user is the boundary on one machine.** An agent running as the person, with the person's shell, can run
  `kelso --profile acme` or `KELSO_PROFILE=acme kelso …` and edit `config.toml`. Folder rules, focus and
  `profile_not_allowed` keep agents on task; they don't stop one that tries. R1 already says this for
  `kelso agent token` ([22](22-user-interfaces.md#the-cli)).
- **A child profile is hard where the agent holds only the child.** Run the agent as another OS user, in a container,
  or in an app's sandbox, with `KELSO_CONFIG_DIR` set to the child's directory. Then the gateway's constraints are the
  limit. Revoking the parent revokes a lent child ([05](05-identity-and-tokens.md#act-chains)); one with a login of its own is
  ended by itself, on the Devices page or with `kelso profile remove`.
- **Keychain access prompts help, a little.** Where the OS keychain can require the user's presence for a key, the
  parent's DPoP key could be stored that way, so that an unattended agent can't use it. This is planned,
  platform-dependent and only defence in depth.
- **Commands only a person should run** (`login`, `session new`, `profile remove`, `config edit`) need an interactive
  terminal. Most agents run without one, so this stops accidents, not intent.
- **What a soft rule never does** is widen. Focus, folder defaults and notes only narrow what the CLI shows or picks;
  policy, approvals, taint and the floor are the gateway's and apply to every call ([07](07-policy-model.md)).
- **Config is not taken from repositories**, so cloning a repository can't point an agent at another gateway, which
  could otherwise collect tokens or serve misleading approval pages. A symlink in a repository can't pick the
  profile either ([folder matching](#the-user-config-file)). This covers kelso's own config: environment variables
  and `kelso mcp` arguments come from the agent host's configuration, which may itself be per project and checked
  in. A host configuration that sets `KELSO_PROFILE` or `--folder` chooses within what the folder allows, never
  outside it, and `KELSO_CONFIG_DIR` pointing into `profiles/` gets the allow check too.
- **An inherited environment counts.** `KELSO_PROFILE` exported in the person's shell reaches an agent started from
  it; the stderr line and `kelso status` show it.

## State of the parts

| Part | State |
|---|---|
| Command grammar, `call`, `catalog`, `search`, `status`, errors with `choices` and `next` | built |
| [All pages](#all-pages): `--all` and `kelso continue` | built |
| Profiles, `config.toml`, folder entries, focus, child profiles that renew themselves | built |
| Account aliases and defaults, `POST /v1/ops/{op}`, `account_ambiguous` at the gateway | built |
| MCP token budget, compact direct tools, pinned tools, generated instructions, `--services` | built |
| Skill (`kelso skill install`) | built |
| Positional targets (`x-kelso-positional`) | planned |
| Views for remote MCP clients | planned |

## Testing

- **Grammar:** a table of command lines → parsed input objects for every schema type, including `=` inside values,
  `@file`, `@-`, nested keys, repeated arrays, a field and a flag for the same key, unknown keys with suggestions.
  Fuzzing of the item parser.
- **Resolution:** property tests over generated configs and environments that the profile and account choice is
  deterministic, that an explicit choice never falls back, and that every ambiguity is an error whose `choices`
  equal the set of candidates. Golden tests for the three examples above.
- **Paths:** symlinked folders, `..`, trailing slashes, case-insensitive file systems, Windows drive letters and UNC
  paths; a repository with a symlink into another entry's tree changes nothing (`folder_ambiguous`); duplicate
  entries by identity.
- **Files:** `@=` and `--input @` into the config directory, a profile directory, a key file, and (non-interactive)
  outside the allowed roots are refused; a literal leading `@` is sent as text; a missing file is an error; the
  gateway refuses an outbound value with a kelso secret prefix.
- **Sessions:** a child renews into its own session, not the parent's; renewal after the session ended and after a
  parent re-login; a session that ended while the parent's `login_id` stayed the same never gets a new session
  automatically; a child with a login of its own works on after the parent signed out, and with other limits in
  `config.toml` or an ended login it gets nothing in its place; an outside-lineage refusal with an unchanged `login_id` gives `session_ended`; a deleted profile
  directory without a terminal; a child label reused by another connection.
- **Files (race):** a path swapped to a symlink into the config directory between resolution and read is refused;
  an agent started in `$HOME` can't read outside the temporary directory and `read_roots`.
- **Gateway rule:** `POST /v1/ops/{op}` with 0, 1 and 2 visible accounts; a second account that policy denies is
  `account_ambiguous`, and a policy change never moves a call to another account; an invisible personal connection
  of another user is never counted or listed.
- **MCP:** tool-list size against the budget for each connector's catalog, stable tool lists across calls, the
  ambiguity result, instructions under their size cap. The catalog snapshot test of
  [09](09-connectors.md#operation-definition) also snapshots the agent catalog lines.
- **Agent evaluation:** scripted tasks (read an issue, comment, handle an approval, pick between two accounts) run by
  a model against the fakes, through the CLI with the skill and through MCP in both modes, measuring turns, tokens
  and wrong-account calls. A wrong-account call fails the run.
