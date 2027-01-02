# kelso

kelso is an open-source gateway that lets agents and apps use GitHub, GitLab, Atlassian (Jira and Confluence), Slack,
Google, Linear, Notion, Telegram, Mattermost and mail (IMAP and SMTP) while a separate broker keeps the service
credentials. Besides kelso's own calls, an agent can send other requests to these services' APIs (HTTP or GraphQL, not
for mail) and use the tools of the MCP servers that Atlassian, GitHub, Google, Linear, Notion and Slack run. Other
services and MCP servers of your own can't be connected yet. For a website without an API there is an early way, a
browser that kelso runs on a Linux machine with Docker; its images have to be built from a checkout
([Website accounts](docs/setup/browser.md)).

Run kelso, connect an account, and give your agent a login of its own.

## Run it

**No release is published yet.** Expect breaking changes. Don't put credentials you can't afford to rotate behind it yet.
Build from source using one of the two blocks below. You need Git, Go (any version
from 1.21; the toolchain fetches Go 1.27.5), GNU make 4+, Node 22+ and pnpm. Node brings pnpm along with corepack:
`sudo corepack enable`, or without root
`mkdir -p "$HOME/.local/bin" && corepack enable --install-directory "$HOME/.local/bin"` (a folder on your `PATH`). These
local releases are unsigned, so the installer needs `--insecure-skip-verify`.
[Contributing](CONTRIBUTING.md) explains the development setup.

### Docker Compose

You need Docker with its Compose plugin. `make local-release` builds the programs and, in this Docker, the images.
The clone goes to `kelso-source` because the installer puts kelso itself into `~/kelso`.

```sh
git clone https://github.com/viakelso/kelso kelso-source
cd kelso-source
make local-release
sh deploy/install.sh --mode compose --release-url "file://$PWD/dist/release" --insecure-skip-verify
```

### Binaries with systemd

On Linux, first prepare your own Postgres, its roles and the two system users as
[the binary deployment guide](deploy/README.md#modes) describes. Export `KELSO_DATABASE_URL` and
`KELSO_MIGRATE_DATABASE_URL` to those database connections, then run:

```sh
git clone https://github.com/viakelso/kelso kelso-source
cd kelso-source
make local-release
sh deploy/install.sh --mode binary --release-url "file://$PWD/dist/release" --insecure-skip-verify
```

A plain install stays on this computer at `https://localhost:8443`. If another program uses that port, the installer
says so before it writes anything and names an address that is free. `--origin` gives an address for others;
`--interactive` asks the configuration questions. The chosen address is kept: changing it today takes a fresh
installation, and passkeys belong to that address.

Without a certificate of your own the installer makes a local CA that can sign only for kelso's address. It shows the
exact trust commands and asks for one yes before using macOS's system keychain, or Linux's NSS database (Chrome and
Chromium) and system store (most other programs). Your system may ask for your password. `--no-prompts` or no terminal
prints the manual commands without changing trust; `--trust-ca` supplies consent in advance.
[Deployment](deploy/README.md#trusting-the-local-ca) explains the stores, manual import and removal. Passkeys cannot
work through a certificate error.

Open the printed address and enrol with its code. The installer starts and approves the broker on this host. For a
default local passkey install, the broker checks your confirmation of each new connection's exact record; you choose its
access on that connection's first page. Existing installations keep their limits. The CLI login command and other lines
for later come first; the last lines give the address and the next step. The CLI is beside the installation,
`~/kelso/kelso` with Docker Compose; the installer prints its path. Account always offers the recovery key; Home reminds
you once a connection works, until you save the key or put the reminder away. [Deployment](deploy/README.md) covers the
install folder, host commands and [how to remove an installation](deploy/README.md#removing-an-installation).

## Connect one account

On **Home**, choose **Connect an account for my agent**, then a service, and follow its guide. For GitHub you can
paste a token instead of setting up an OAuth app. Give the connection a label, such as `work-github`; commands use
that label, rather than the service's name. [Setup guides](docs/setup/README.md) list the service-specific
instructions.

That page also asks what your agent may do. **On your first connection Full access is already chosen**, and continuing
confirms it with your passkey. Full access means that agents read, change, send, delete and share with your account's
rights, without asking you; kelso can't undo that. Only the rights of the account or token you connect and the broker's
limits hold it back. It becomes the workspace's default, for later connections too.

For more caution choose **Ask for changes** on the same page: agents read, and every change or message waits for your
approval. **Choose stricter or custom settings** there leads to **Read only**, to **Balanced** (everyday changes run,
and agents ask before they reach people or do something risky) and to settings per service. Balanced also holds as long
as nobody has chosen, for example when you add connections without that page. Home says what is in force, and you can
change it at any time under **What agents may do**. With these settings the owner decides; approvers decide only where a
policy rule names them. [Permission settings](docs/design/30-agent-permissions.md) explains the choices.

An agent doesn't need your own CLI sign-in; go on with [Connect an agent](#connect-an-agent) if you only want that. For
your CLI, copy the complete login line from the installer's end or **Connect a CLI or agent**. The default local-CA
install needs `--tls-binding-only`; for example, the line has this shape (use your printed identity):

```sh
~/kelso/kelso login --gateway https://localhost:8443 --gateway-identity kelso-gw:... --tls-binding-only
~/kelso/kelso connections list
~/kelso/kelso call github.user.get
~/kelso/kelso ops list
```

`call github.user.get` is a first call, which shows whose GitHub account this is. `ops list` shows every call you can make.

Returned service text may be wrapped in `⟦untrusted:…⟧`, including your own comment when read back. The markers
identify service content and keep its words distinct from kelso's instructions.
[Content filtering](docs/design/10-content-pipeline.md) explains what is removed or marked.

## Connect an agent

On the agent's machine, pair it with kelso in a directory of its own. No personal CLI sign-in is needed. Compare the
name, machine and key fingerprint in your terminal with the pairing page, then confirm with your passkey. The default
reaches all of your own accounts, including later ones. Add `--connection ID` to offer **Only this account** on the
page; copy its id from the connection page. Workspace accounts and other people's accounts need a separate choice.
Permission settings and broker limits still apply.

Use the gateway address and identity printed by the installer. For the default local-CA install, include
`--tls-binding-only`, as below.

```sh
~/kelso/kelso agent pair my-agent --out "$HOME/.config/kelso-agent" \
  --gateway https://localhost:8443 --gateway-identity kelso-gw:… --tls-binding-only

# Claude Code
claude mcp add --scope user kelso --env KELSO_CONFIG_DIR="$HOME/.config/kelso-agent" --transport stdio -- "$HOME/kelso/kelso" mcp

# codex
codex mcp add kelso --env KELSO_CONFIG_DIR="$HOME/.config/kelso-agent" -- "$HOME/kelso/kelso" mcp
```

The command offers to add itself to installed Claude Code and codex clients after showing the exact commands. It asks
before replacing an entry named `kelso`; `--no-prompts` only prints the commands. Both clients then have kelso in every
folder of yours. For one project only, answer no and run the Claude Code command in the project's folder with `--scope
local` in place of `--scope user`, or put codex's entry into the project's `.codex/config.toml`. An entry that Claude
Code has for one folder alone counts there before yours: `claude mcp remove --scope local kelso`, run in that folder,
removes it. Rerun an interrupted pairing with the same arguments to keep its key and pending request. If you already
have a personal CLI sign-in, `kelso agent token` remains available for a login with named connections.

The login stays in that directory. **Connect a CLI or agent** can also make a login file: import it where the agent
runs, delete the file, and use the same imported directory in `KELSO_CONFIG_DIR`. An API-only login uses `kelso call`.

`KELSO_CONFIG_DIR` selects this agent's login. Run the agent as another OS user or in a sandbox if it must not read your
own login. [Claude Code's MCP guide](https://code.claude.com/docs/en/mcp) and
[codex's MCP guide](https://developers.openai.com/codex/mcp/) describe their client settings.

An agent that a person pairs or makes is theirs and ends when they leave the workspace. In a team, automation that has to
outlast a person is made as [an agent of the workspace](docs/setup/workspace-agents.md) from the start.

## Building a product on kelso

Your product can let its own customers connect their accounts through kelso, without giving them kelso accounts: it gets
a [managed workspace](docs/design/37-managed-workspaces.md) for each customer, and the people sign in at the service from
a page in the product's style. This works for GitHub, GitLab.com, Google, Linear, Notion and Slack. For Mattermost,
Telegram and any GitLab server they paste a token there, and for a mailbox they type its password or an app password.
**[Build a product on kelso](docs/setup/product.md)** goes step by step from a fake gateway on your computer to the first
customer's call on a gateway of your own, and says what is not there yet.

kelso destroys the credentials when a connection or a person is removed, and when a workspace's deletion is carried out.
By default that begins 7 days after the order and can take a week more. Only then does it also try to end some GitHub
tokens at GitHub.

For people who already use kelso there is the [registered app](docs/setup/product.md#the-other-kind-a-registered-app): an
administrator registers it, and each user approves its access to their own connections.

The TypeScript SDK is source in this repository, not a published package. `make sdk-ts-dev` runs its conformance tests
against the [fake gateway](conformance/managed/README.md).

## How it works

Agents never hold your service credentials. They hold short-lived, narrow kelso tokens. Each call goes through
the same steps: who is asking, what policy says, whether a human (or a reviewer you trust) must approve, what
the content filters remove or flag, and an entry in a tamper-evident audit log. The credentials live in a small
separate component, the **broker**. It runs wherever you want your keys to stay: your server, your laptop,
inside your company network. It makes the outbound call itself, and only for requests the gateway has
authorized and signed.

- **Credentials stay in the broker.** The broker never returns a secret, and it can run on another machine than the
  gateway.
- **Policy you can read.** Rules with CEL conditions. Four outcomes: allow, deny, ask a human, ask the judge.
- **Approvals with evidence.** An approval is signed with the approver's passkey, or confirmed by a fresh sign-in at
  the workspace's identity provider, and bound to the exact request. The gateway verifies it and logs it, so decisions
  can be re-checked.
- **A content pipeline built for agents.** Secrets, one-time codes and sign-in links that kelso recognises are removed with
  explicit markers (`[kelso:removed otp]`), or let through and marked where you say so, and data rules say what else to mask. Text from untrusted authors taints the session, and
  later writes can then need approval.
- **An audit log you can verify.** Entries are hash-chained, with signed Merkle checkpoints.
- **One architecture for every deployment.** The gateway and the broker are separate programs with a network boundary
  between them, on one host or on several.

## Status

**Not released yet.** The code runs end to end for one person and for a team, but there is no published release and no
stable API. Expect breaking changes. Don't put credentials you can't afford to rotate behind it yet.

What works today:

- the gateway and the broker, a CLI (`kelso`, with an MCP server `kelso mcp`), and the web admin embedded in the
  gateway;
- connectors for Atlassian, GitHub, GitLab, Google, Linear, mail over IMAP and SMTP, Mattermost, Microsoft (reading
  Outlook mail), Notion, Slack and Telegram: typed operations, files, and raw HTTP and GraphQL requests; a service's own
  MCP tools where it has them;
- passkeys, sign-in through an OpenID Connect provider, step-up, DPoP-bound tokens; agents with their own key and a
  narrowed login of their own from `kelso agent token` (run the agent as another OS user or in a sandbox if it must not
  read your own login);
- agent permissions by category, service and action, and a policy language for the rest;
- approvals in the web admin or the CLI, one by one or in groups, with notifications;
- content filters, data rules, taint, and releasing withheld content through an approval;
- events from services, for apps that registered with the gateway;
- workspaces with several people, roles, and shared and personal connections;
- a hash-chained, Merkle-checkpointed audit log that the CLI and the web admin verify;
- install with Docker Compose or as binaries with systemd.

The [changelog](CHANGELOG.md) has the details. Not there yet (see [the roadmap](docs/roadmap.md) and the
[gateway's limits](gateway/cmd/kelso-gateway/README.md#limits)): independent witnesses for the audit log, pseudonyms,
MCP servers in a sandbox, custom APIs, webhooks, and more than one gateway instance.

## Documentation

- [Setup guides](docs/setup/README.md)
- [Permission settings](docs/design/30-agent-permissions.md)
- [Development stack with fake services](conformance/cmd/kelso-dev/README.md): a test environment, not an installation
- [Design index](docs/design/README.md)
- [Vision and scope](docs/design/01-vision-and-scope.md)
- [Architecture and components](docs/design/02-architecture.md)
- [Deployment modes and multi-broker topology](docs/design/03-deployment-and-topology.md)
- [Threat model](docs/design/04-threat-model.md)
- [Architecture decision records](docs/adr/README.md)

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) says how to set up, run the checks and send a change; the
[code of conduct](CODE_OF_CONDUCT.md) applies everywhere in the project. Report a vulnerability privately, as
[SECURITY.md](SECURITY.md) describes, never in a public issue.

## License and governance

Apache License 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)); third-party code is listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Contributions are accepted under the Developer Certificate of Origin.
The project pledges never to relicense released code and never to make an open feature closed. See
[what is open](docs/design/15-open-vs-cloud.md) and
[engineering standards](docs/design/17-engineering-standards.md). "kelso" is a project name. A trademark policy will
cover the name and logo.
