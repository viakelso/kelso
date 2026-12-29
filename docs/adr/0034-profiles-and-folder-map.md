# ADR-0034: Profiles and a central folder map in the user config, with one resolution order and no config from repositories

- Status: accepted
- Date: 2026-12-06
- Deciders: owner, maintainers
- Related: [24 Profiles](../design/24-agent-interface.md#profiles),
  [05 Act chains](../design/05-identity-and-tokens.md#act-chains),
  [05 Work sessions](../design/05-identity-and-tokens.md#work-sessions), [ADR-0025](0025-gateway-identity-key.md)

## Context

A person may use several gateways or tenants, and narrower tokens per project. R1's CLI has one login per config
directory (`KELSO_CONFIG_DIR`), and `kelso agent token --out` writes a separate directory for a narrowed agent.
What people need is one login, project folders mapped centrally, profiles defined apart from folders, per-folder allowed
profiles with a default and a note for agents, soft per-folder limits next to hard child tokens, easy re-login, and a
clear rule when several profiles apply.

Prior art: aws, gcloud and kubectl use named profiles, configurations or contexts with a flag over an env variable
over a default; kubectl's `use-context` changes a global current context under every shell; git's
`includeIf gitdir:` applies config by path prefix; direnv runs per-directory files only after the user allows them,
because a cloned repository could otherwise run code
([24](../design/24-agent-interface.md#mature-clis-with-several-accounts-and-contexts)).

## Decision

1. **A profile** is a named sign-in (gateway, pinned identity, credential) plus local settings. Kinds: `login`
   (device login) and `child` (minted from a parent profile by token exchange with connections, ops and TTL
   constraints, and its own key). Each profile's state lives in its own self-contained directory, which
   `KELSO_CONFIG_DIR` can point at. With workspaces ([ADR-0041](0041-workspaces-and-global-accounts.md)), a profile
   also names one **workspace** and pins it and the **account** at first login; a login that would change either is
   refused (`profile_workspace_changed`), and a child inherits its parent's workspace
   ([29 CLI profiles](../design/29-workspaces-and-teams.md#cli-profiles)).
2. **One user config file**, `config.toml` in the user config directory, 0600, holds profiles, aliases, account
   defaults and `[[folder]]` entries (path prefix, allowed profiles, optional default, account defaults, focus, pins,
   note). The nearest entry applies; entries don't merge. Matching is by file identity (device and inode, or volume
   and file id) between the **resolved** working directory's ancestors and each entry's resolved directory. When the
   working directory as given (`$PWD`) and as resolved select different entries (a symlink into another entry's
   tree), the command fails with `folder_ambiguous`, so a repository can't pick the profile through a symlink;
   without a usable `$PWD`, the real location's entry applies.
3. **Resolution order:** `KELSO_CONFIG_DIR` (outside `profiles/`: the only profile, for sandboxes and app hand-offs;
   inside it: the same as `--profile`, with the folder's allow check); `--profile`; `KELSO_PROFILE`; the folder
   entry's only profile or default; `default_profile` or the only profile; otherwise `profile_ambiguous` listing the
   candidates. A profile chosen explicitly must be allowed in the folder (`profile_not_allowed`). There is no global
   mutable "current profile".
4. **No config is read from repositories.** Per-repo switching is the user's own `KELSO_PROFILE` through direnv.
5. **Soft and hard:** focus is applied by the gateway from a narrowing-only view the client sends
   ([ADR-0035](0035-account-selection.md)) and is documented as not a boundary; child profiles are enforced by the
   gateway and are a boundary only where the agent can't reach the parent's key (another OS user, a container).
6. **Child profiles** are minted from the parent and renewed while it is signed in. Each has its own work session:
   the CLI creates it with `POST /v1/sessions` under the parent's family, records its id and the parent's `login_id`
   in the profile directory and always mints with `kelso_session=<id>`, which R1's lineage rule admits. Creating a
   session (first use, a lost record, after the session ended) needs an interactive terminal. The gateway answers an
   ended session in the caller's lineage with `session_ended`, distinct from a session outside the lineage; only an
   outside-lineage refusal after the parent's `login_id` changed (a parent re-login, itself a person's act) starts a
   new session without a terminal, and the CLI says so. A child's connections are pinned by id at mint.
7. **Re-login** (`kelso login [--profile x]`) replaces only tokens; settings stay; a changed gateway identity is refused
   unless on a verified chain. A dead family fails every command with `reauth_required` and the exact login command.

## Consequences

- One login serves many folders; a folder's meaning is visible in one file.
- R1's single-profile directory must migrate into `profiles/<name>/` (a one-time, automatic move on first run of the
  new CLI, keeping file formats).
- Agents on the same OS user can still choose another profile; the docs say so plainly, and hard isolation is a
  deployment choice.
- A folder with two profiles and no default makes every command name a profile; that is intended.

## Alternatives considered

- **A config file in each repository:** convenient to share, but a cloned repository could redirect an agent to
  another gateway or account, and config spreads across repositories, which this design avoids.
- **A global current profile (`kelso profile use`):** changes behaviour under running agents in other shells, as
  kubectl's `use-context` does. Rejected; `KELSO_PROFILE` per shell covers the need.
- **Merging folder entries along the path:** more expressive, harder to read off. Rejected for now.
- **Soft limits only, or hard only:** soft limits are free and keep context small; hard limits need an agent principal
  and isolation. Both have a place.
