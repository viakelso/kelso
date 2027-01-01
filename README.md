# kelso

**kelso is an open-source gateway between AI agents (and the apps that act for people) and the services they use**:
GitHub, GitLab, Atlassian (Jira and Confluence), Slack, Google, Linear, Notion, Telegram, Mattermost, any MCP server
and raw HTTP.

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
- connectors for Atlassian, GitHub, GitLab, Google, Linear, mail over IMAP and SMTP, Mattermost, Notion, Slack and
  Telegram: typed operations, files, and raw HTTP and GraphQL requests; a service's own MCP tools where it has them;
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

## Try it from source

You need Go (any version from 1.21; the `toolchain` lines fetch Go 1.27.5), Node 22+ with pnpm (`corepack enable`)
and, for the default install, Docker with the compose plugin. Everything runs locally; nothing is downloaded from a
kelso release site.

```sh
make build          # dist/bin/{kelso-gateway,kelso-broker,kelso} for this machine, the web admin embedded
make dist           # dist/release: a local, unsigned release for linux and darwin, with SHA256SUMS
```

`deploy/install.sh` installs a release and verifies its two signatures first (a Sigstore bundle from the release
workflow and an offline maintainer's SSH signature: [signing.md](scripts/release/signing.md)). No release is
published yet, so point it at the one `make dist` wrote. That one is unsigned, so the installer needs
`--insecure-skip-verify`:

```sh
# binaries and systemd units, with your own Postgres (deploy/README.md: roles, two system users as root)
KELSO_DATABASE_URL=… KELSO_MIGRATE_DATABASE_URL=… \
  sh deploy/install.sh --mode binary --release-url "file://$PWD/dist/release" --insecure-skip-verify

# Docker Compose: the images must be in a registry you run, so build them into it
KELSO_DIST_REGISTRY=localhost:5000 KELSO_DIST_PLATFORMS="linux/$(go env GOARCH)" make dist
sh deploy/install.sh --mode compose --release-url "file://$PWD/dist/release" --insecure-skip-verify
```

At a terminal the installer asks who will open kelso: only this computer, or others too, and then under which address
(`--origin` says it without the question). It prints an enrol code for `<origin>/enrol`, each value to copy on a line of
its own. After you enrol, it approves the broker that it started on the same host, and ends with the address to open and
the CLI's sign-in line. The admin's Home then asks you to save the gateway's recovery key: it is made in your browser and
shown once, to copy or download ([ADR-0045](docs/adr/0045-recovery-key-handover-in-the-web-admin.md)). Add your first
connection in the browser, under Connections. Without a certificate of your own the installer makes a local CA that can
sign only server certificates for the origin's host and names under it: trust that CA in your browser first
([deploy/README.md](deploy/README.md#trusting-the-local-ca)); passkeys don't work on a certificate error.

Then, from your machine:

```sh
kelso login --gateway https://localhost:8443 --gateway-identity kelso-gw:…   # the whole line is at the installer's end;
                                        # with its local CA it also has --tls-binding-only
kelso connections list
kelso login --admin                     # 15 minutes at the top level, for admin changes
                                        # (--remote when the browser is on another machine, e.g. over SSH)
kelso policy apply policy.yaml          # test, push and activate a policy (passkey step-up when it widens)
kelso agent token my-agent --connections github --out ~/.config/kelso-agent   # a login of its own; confirm the link once
KELSO_CONFIG_DIR=~/.config/kelso-agent kelso mcp   # the agent's MCP server, as the agent
```

## Documentation

- [Design index](docs/design/README.md): start here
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
