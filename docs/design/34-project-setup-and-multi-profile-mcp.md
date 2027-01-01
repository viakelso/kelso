# 34. Project setup (`kelso init`) and one MCP server for several profiles

> **State:** built. It amends [24](24-agent-interface.md) (folder entries,
> [Profiles in MCP](24-agent-interface.md#the-shape)) and adds to the config contract by addition only.

Setting a folder up by hand means editing `config.toml`: which profiles the folder may use, which accounts it sees,
the default account per service, aliases, an optional child profile and a note. Two things make that easier:

1. **`kelso init`**, a wizard run in a project folder that writes the folder entry (and, when asked, a child profile)
   from lists fetched from each gateway, shows what it will write, and checks the result with a read. Every choice
   is also a flag, so agents and scripts get the same result without a terminal.
2. **`kelso mcp` for several profiles at once.** 24 said one server serves one profile and a folder with two profiles
   needs two MCP entries. A folder that allows a work and a personal profile now gets one server whose tools are the
   union of both, each call routed to its own gateway with its own credentials.

Nothing here widens what a token can do: the folder entry stays a soft limit, the child profile stays the hard one
([24](24-agent-interface.md#soft-and-hard-limits-per-folder)), and the multi-profile server is a router in front of
the single-profile relays that exist today.

## `kelso init`

### The flow

`kelso init [path]` (default: the working directory). An existing entry for exactly that directory (by file identity,
as entries are matched) is edited: every question starts from what it says. A parent directory's entry is not edited;
the new entry is nested under it, and the summary says which entry applied before.

1. **Profiles** this folder may use: a multi-select over the profiles in `config.toml` (login and child), each with
   its gateway host and whether it is signed in. Preselected: the existing entry's profiles, else the profile that
   resolves here today.
2. **Per profile, the accounts this project sees**: a multi-select over the connections the gateway lists for that
   profile (`GET /v1/connections`), shown as `service@ref  identity  (label, scope)`. All are preselected for a new
   entry. Choosing all of them writes no focus (the profile sees everything, including accounts added later);
   a subset writes `focus.accounts` as connection ids.
3. **Per profile and service with two or more chosen accounts, the default account here**: a select whose last option
   is "none: name the account on every call". Preselected: the existing default, else none (24's rule: adding a
   second account turns a call into `account_ambiguous`, not into a guess).
4. **Aliases**: for each chosen account of a service with two or more accounts and no alias yet, an optional alias
   (enter skips). Aliases are profile settings (`[profile.<name>.accounts.<service>]`), as `kelso account alias`
   writes them.
5. **Child profile** (optional, off by default): a name (default `<parent>-<folder>`), the parent (one of the chosen
   login profiles), and the ops it may run (read only, everything, or globs). It gets a login of its own, which the person
   confirms in the browser ([24](24-agent-interface.md#soft-and-hard-limits-per-folder)); `--child-ttl` lends it a part of the
   parent's sign-in instead. Its connections are the chosen accounts of the parent, written as ids. The child
   is added to the folder's profiles.
6. **Default profile** when the folder allows two or more: preselected the child when one is made, else the
   existing default, else the first profile. "None" is offered and means every command names its profile
   ([24](24-agent-interface.md#choosing-the-profile), rule 6).
7. **Note for agents** (optional, one paragraph, at most 500 characters, the existing rule).
8. **Summary and confirmation**: the folder entry as it will be written, the child profile, the aliases, and which
   entry applied here before. Nothing is written before this step; `--dry-run` stops here.
9. **Write and test read**: `config.toml` is changed under its lock and checked whole before it is replaced, as
   every config edit is. Then, per profile, kelso resolves the folder as a command run there would and reads through
   it: the accounts it sees and how many ops its catalog shows under the folder's view. A child is minted here when
   the wizard runs on a terminal (its login is a person's act,
   [24](24-agent-interface.md#soft-and-hard-limits-per-folder)); without one the summary says that
   `kelso profile init <child>` does it.

Example on a terminal (the keyboard form: arrows move, space toggles, enter confirms, `/` filters, esc goes back):

```console
$ cd ~/work/acme && kelso init
kelso init · ~/work/acme · new folder entry (until now: no folder entry; default_profile home)

┃ Profiles this folder may use
┃ > [•] acme      kelso.acme.example    signed in
┃   [ ] home      kelso.home.example    signed in
┃   [ ] acme-ro   child of acme

┃ acme: accounts this project sees
┃ > [•] github@github-acme   octo-acme (shared)
┃   [•] github@oss           octo (personal)
┃   [•] jira@jira-acme       ana@acme.example (shared)

┃ acme: default github account in this folder
┃ > github@github-acme  octo-acme
┃   github@oss          octo
┃   none: name the account on every call

┃ Make a child profile with hard limits for agents? Yes
┃ Child profile name: acme-acme      Ops it may run: read only (34 ops)      Lifetime: 8h

┃ Default profile here
┃ > acme-acme (child of acme)
┃   acme
┃   none: every command names its profile

Summary
  folder    ~/work/acme (new)
  profiles  acme-acme (default), acme
  acme      sees github@github-acme, github@oss, jira@jira-acme; github defaults to github@github-acme
  child     acme-acme: parent acme, 3 connections, 34 read ops, lifetime 8h

  [[folder]]
  path = "~/work/acme"
  profiles = ["acme-acme", "acme"]
  default = "acme-acme"

  [folder.profile.acme]
  accounts = { github = "con_7h2k…" }

┃ Write this to ~/.config/kelso/config.toml? Yes

Saved ~/.config/kelso/config.toml.
Test read
  acme-acme  ok  3 accounts, 34 ops   (child minted, work session started)
  acme       ok  3 accounts, 71 ops
Next: add kelso to your agent's MCP servers, e.g. `claude mcp add kelso -- kelso mcp --folder ~/work/acme`.
```

### Terminals, plain prompts and no prompts

| Standard input | Standard output, `TERM` | Mode |
|---|---|---|
| a terminal | a terminal, `TERM` not `dumb` | the keyboard form ([huh](https://github.com/charmbracelet/huh) v2, the Charm form library: arrows, space, enter, filtering, esc to go back) |
| a terminal | not a terminal, or `TERM=dumb`, or `KELSO_PROMPTS=plain` | plain prompts: numbered lists, one answer per line (`1,3` or enter for the preselection); screen readers and logs read them |
| not a terminal, or `--yes` | any | no prompts: the flags, then the preselections above; a choice with no preselection is a usage error naming its flag |

The plain prompts are kelso's own, not huh's accessible mode: that mode reads standard input through a new buffer at
every question, so answers piped in ahead are lost, and at the end of input a refused answer asks again forever. Ours
read one line at a time and end with `cancelled` at the end of input.

### Flags

| Flag | Meaning |
|---|---|
| `[path]` | the folder (default: the working directory) |
| `--profile a,b` | the profiles this folder may use (the global flag, as `kelso folder add` takes it) |
| `--accounts <profile>=<ref>,<ref>` | the accounts a profile sees here (repeat per profile); `<profile>=all` sees all |
| `--default-account <profile>=<service>@<ref>` | the default account of a service for a profile here (repeat) |
| `--alias <profile>:<service>@<ref>=<alias>` | an alias in that profile (repeat) |
| `--default <profile>` / `--default none` | the folder's default profile |
| `--note <text>` | the note for agents |
| `--child <name>` | make (or update) a child profile and allow it here |
| `--child-parent <profile>` | its parent (default: the only login profile chosen) |
| `--child-ops read\|all\|<glob>,<glob>` | what it may run (default `read`) |
| `--child-ttl 8h` | lend it a part of the parent's sign-in, with tokens of this lifetime that renew by themselves (default: a login of its own; an existing child keeps the kind it has) |
| `--dry-run` | print the summary and the entry, write nothing |
| `--yes` | no prompts and no confirmation (implied without a terminal) |
| `--no-test` | skip the test read |

`--json` prints `{folder, entry, child, aliases, written, test}` (a failed test row has `error` and the `fix`
command); the summary goes to standard error, as every note does.

### Read-only children

A child's `ops` are globs matched against op ids, and the schema allows at most 64. "Read only" is computed from the
parent's catalog: every op of kind `read` on the child's connections, written as `<service>.*.<verb>` where every op
of that service ending in that verb is a read, and as exact ids otherwise. More than 64 entries is an error that asks
for globs (`--child-ops`). The glob form covers future reads with the same verb. A write can't take a read verb: the
manifest lint refuses it (`op_verb_kind`: a verb names ops of one kind in a connector), so `<service>.*.<verb>` never
covers a write in any manifest that passes it.

### Changing a child's limits

A lent child with a work session renews by itself from config.toml, without a person, while its parent is signed in. So
`kelso init` treats a change to an existing child's `connections`, `ops` or `ttl` by direction:

- **Wider** (an account it didn't have, an op glob no old glob covers, a longer lifetime; a child with no
  `connections` or `ops` has them all, so a list there narrows it) is a person's act: on a
  terminal it is confirmed ("Widen child profile acme-ro's limits (ops *)?"; `--yes` typed there confirms it), and
  without a terminal it is refused (`terminal_required`) with nothing written. A child never minted takes any limits
  without a terminal, since its first mint (`kelso profile init`) needs a person anyway.
- **Narrower** or wider, once written: the tokens minted with the previous limits are revoked at the gateway (every
  family, the per-resource ones too) and the child is minted again at once, which needs no terminal while its work
  session lives. A login of the child's own takes a person's confirmation instead: without a terminal the child stops until
  `kelso profile init` has run. If the gateway doesn't confirm the revocation, the tokens are deleted here and the output says they
  end with their family. A `kelso mcp` already running as the child needs no restart: the gateway refuses its cached
  token, and the SDK, on `invalid_token`, reads the token store again and finds the new one.
- The output says what happened: `child.change` (`new`, `unchanged`, `narrowed`, `widened`), `child.minted` (it
  holds tokens with the limits written) and `child.previous_revoked`.

## Config changes

One addition to `api/schemas/cli-config.v1.json`: **per-profile settings in a folder entry**.

```toml
[[folder]]
path = "~/work/acme"
profiles = ["acme", "home"]
default = "acme"
note = "ACME client work."

[folder.profile.acme]                 # what profile acme sees in this folder
focus = { accounts = ["con_7h2k…", "con_9a1b…"] }
accounts = { github = "con_7h2k…" }  # its default account per service here

[folder.profile.home]
focus = { services = ["github"] }
```

- A key of `folder.profile` must be one of the entry's `profiles` (checked on load, like `default`).
- For profile *P* in the folder, `folder.profile.P.focus` replaces the entry's `focus`, and
  `folder.profile.P.accounts` overrides the entry's `accounts` service by service. Without a `folder.profile.P`
  table, the entry's own `focus` and `accounts` apply to *P*, as before.
- Why: `focus` and `accounts` name accounts, and an account reference belongs to one profile (an alias of `acme` means
  nothing to `home`). With two profiles in a folder the entry-wide keys can't say "these accounts of acme and those of
  home"; a reference that resolves in one profile fails resolution in the other.

`kelso init` writes the per-profile tables and drops the entry-wide `focus` and `accounts` when it rewrites an entry
(their content moves into each profile's table that it applied to). It rewrites the whole `[[folder]]` block of the
entry it edits, so comments inside that block are not kept; comments above it, and every other line of the file, are.

`removed` is the one other key, and no person writes it ([A removed child](#a-removed-child)). Which profiles
`kelso mcp` serves is derived (below), not configured.

## `kelso mcp` with several profiles

### Which profiles a server serves

| Situation | Served |
|---|---|
| `--profile`, `KELSO_PROFILE` or `KELSO_CONFIG_DIR` names one | that profile (24, unchanged) |
| the folder entry allows one profile | that one (unchanged) |
| the folder entry allows several | all of them, **except a login profile whose child is also allowed there**: the child exists to limit that parent for agents (24's two-profile example), so its parent stays the person's, reached with `--profile` |
| that leaves one (a login profile and its child) | the child, whatever the folder's `default` says (rule `folder_child`): an agent never gets the parent's power by a folder default or by its absence |
| a child that the entry allowed was removed | nothing, until a person confirms the entry ([A removed child](#a-removed-child)): the explanation-only server |
| no folder entry, several profiles, nothing chose one | the explanation-only server of 24 (unchanged) |

When the folder's default is that child, the rule stays `folder_default`. A folder's `default` doesn't narrow the
set: it chooses for commands that need one profile, and an MCP server can serve several.

`kelso init` and `kelso folder add` say what follows from the entry in one sentence: "Agents here get acme and home through
`kelso mcp`.", or "Agents here get acme-ro through `kelso mcp`, not acme."

### A removed child

A child profile limits what agents get in a folder. When it is removed, the login that is left would take its place, and
the agents would have more than before without anybody having decided it. So `kelso profile remove` keeps the entry and
notes the child in its `removed` list, if without the child `kelso mcp` would serve, or a command would use, a login that it
doesn't now, or if no profile is left (then `default_profile` would apply). While `removed` is there:

- `kelso mcp` serves no tool of any profile, only `kelso_session_info`, which says why. It calls no gateway.
- A command that names no profile fails with `profile_not_allowed`, and `next` is `kelso folder confirm <path>`, with
  `--profile` where none is left. So does one that names the removed child. The refusal doesn't name the profiles that are
  left. `--profile` with one of them still works: it is a choice, not a fallback, and a folder entry is no boundary for
  whoever chooses ([24](24-agent-interface.md#choosing-the-profile)).
- A person ends it on a terminal: `kelso folder confirm` shows what agents will get, asks, and takes the profiles that are
  left or those named with `--profile`. `kelso init` does it too, and in such a folder needs a terminal.

Every other entry goes on, such as one with another child of the same login, and so does one that loses a login profile. Where
no folder entry applies nothing waits: the question of `kelso profile remove` says which login then applies by itself, if
the child was `default_profile` or one login is all that is left, and the answer decides it. Editing `config.toml` by
hand is the person's own decision.

### Naming

- A tool whose name exists in one served profile keeps its name.
- A name that two or more served profiles share (always the built-in `kelso_*` tools; also an op both gateways
  serve) becomes `<profile>_<name>` in each of them: `work_kelso_approval_wait`, `home_github_issue_get`. If that
  name is taken too (a profile named like a tool prefix), another `_` goes between them until it is unique.
- An exposed name belongs to the longest served profile whose `<profile>_` begins it, or to none, so a name never
  moves to another profile when a list changes: a tool `home_x` of profile `work` is `work_home_x`, and with profiles
  `a` and `a_b`, a shared `b_x` of `a` is `a__b_x`, not `a_b_x` (which reads as `a_b`'s). A profile name too long to
  prefix (within 8 characters of the limit) gets names of a hash alone.
- MCP clients accept tool names of at most 64 characters
  ([the gateway's rule](../../gateway/internal/mcpserver/tools.go), the strictest common client limit). A longer
  disambiguated name keeps its first 57 characters and ends with `_` and six hex digits of its SHA-256, so it stays
  unique and stable.
- Every tool's description starts with `(profile <name>)`, renamed or not, and carries `_meta["kelso/profile"]`.
- Prompts follow the same rule; resources are routed by URI: a `kelso-file:` handle belongs to the profile whose
  result first linked it (a `resource_link` or an embedded resource); a handle named in text or data moves nothing.
- The names are computed from the merged `tools/list` and recomputed when any profile's list changes
  (`notifications/tools/list_changed`, relayed as each profile sends it).

### Instructions, calls, approvals and errors

- **Instructions**: a paragraph naming the profiles and the folder and the naming rule (`kelso mcp: profiles
  acme-acme, home for folder ~/work/acme. A tool that several profiles serve is named <profile>_<tool>
  (kelso_approval_wait of profile acme-acme is acme-acme_kelso_approval_wait); …`), then each profile's own
  instructions (its relay's, with its notice) under `Profile <name>:`. A profile that can't start (not signed in,
  unreachable) is named with its error and the command that fixes it, and the others are served.
- **Calls** go to the profile the tool belongs to, under its original name, through that profile's relay: its token,
  its DPoP key, its view (the folder's settings for that profile) and its account aliases, exactly as a
  single-profile server sends them.
- **Results** name the profile: `structuredContent.profile` when the result has no such key, and `_meta`. A held call's
  text names `kelso_approval_wait`; the server rewrites the names of tools it renamed, in the text of that profile's
  results and instructions, so the text says `work_kelso_approval_wait`, the tool that exists.
- **Errors** name the profile: a tool error's text starts with `profile <name>: `, a JSON-RPC error's message too, and
  its `data.profile` is the name.
- **Cancellation** goes to the profile the request went to; `ping` is answered locally; requests the gateway sends
  to the client (none today) are relayed with ids the server maps back. `logging/setLevel` goes to every profile; a
  method the server doesn't route by name gets `-32601` and reaches no gateway.
- **Fixed at start**: the served profiles, each profile's view and its aliases are read when `kelso mcp` starts, as
  for a single profile. After editing the folder entry, or removing or renaming a profile, restart the server (the
  agent host's MCP restart).

## Choices

| Question | Built | Alternatives |
|---|---|---|
| Does `kelso mcp` in a folder with several profiles serve all of them? | yes, except a parent whose child is allowed there | a `mcp = [...]` key on the folder entry; serve only the default |
| How are clashing tool names told apart? | `<profile>_<name>`, only for names that clash | always prefix every tool; one tool with a `profile` argument for identical tools |
| Folder default when `kelso init` allows several profiles | the child if one is made, else the existing default, else the first chosen | none (every command names its profile, 24's strict default) |
| What "read only" writes for a child | read ops of the parent's catalog, as `<service>.*.<verb>` globs where exact, else ids; the manifest lint keeps read verbs off writes (`op_verb_kind`) | `*.get`, `*.list`, `*.search` (24's example); a gateway constraint by op kind (recommended for the gateway later: then a child says `kinds = ["read"]` and no glob can cover a future write) |
| Accounts selected for a new entry | all of the profile's accounts, written as no focus | none preselected |
| Does `kelso init` need a terminal? | no: it writes only the user's own config, as `kelso folder add` does; minting a child, starting its work session and widening a minted child's limits do ([Changing a child's limits](#changing-a-childs-limits)) | terminal only, as `config edit` |
| Where are aliases written? | the profile (as `kelso account alias`), so they hold in every folder | per folder |

## Testing

- **Config**: the schema accepts `folder.profile`, refuses an unknown profile key and unknown keys inside; the resolver
  applies the per-profile focus and defaults to its profile only; rewriting an entry keeps the rest of the file.
- **init**: no prompts with flags (a new entry, a re-run that edits, `--dry-run` writes nothing, a child with read
  ops from the catalog, aliases), plain prompts driven line by line, the end of input cancels, the test read.
- **mcp**: two profiles behind one fake gateway that answers per view: tools merged, shared names prefixed, a call
  routed with the right view and token, results and errors naming the profile, the approval text rewritten, a profile
  that fails at start named in the instructions, list changes relayed, cancellation routed.
