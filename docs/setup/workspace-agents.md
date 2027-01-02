# An agent of the workspace

An agent that you pair, or make a login for, is **yours**: it uses what you can use, and it ends when you leave the
workspace. A nightly report, a deploy bot or anything else that a team relies on should not end with one person. Make that
as an **agent of the workspace** from the start.

| | Your own agent | An agent of the workspace |
|---|---|---|
| Who makes it | you | an owner or admin |
| What it can use | your connections and the shared ones, as you choose | shared connections only, as chosen |
| Who decides where a rule asks | you, or those whom the rule names | those whom the rule names; it has no person of its own |
| When somebody leaves | it ends with you | it goes on |
| Who looks after it | you, on **Devices** | every owner and admin, on **Team → Agents of the workspace** |

## Make one

You need to be an owner or admin, and at least one connection that is shared.

**On the page:** open **Team → Agents of the workspace**, give it a name, tick its connections and choose **Make it with
passkey**. The page shows its login once, as a file. Download it, and where the agent runs:

```sh
kelso agent import kelso-agent-nightly.json --out ~/.config/kelso-agent-nightly
rm kelso-agent-nightly.json
```

The page shows this command with everything your gateway needs, such as `--tls-binding-only` for a local CA.

**Or in the CLI,** on the machine where the agent runs. On a machine that hasn't used this gateway yet, sign in first with the
`kelso login` command that the page **Connect** shows.

```sh
kelso login --admin
kelso team agent add --name nightly --connections github,jira --read-only jira \
  --out ~/.config/kelso-agent-nightly
```

`kelso login --admin` signs in you, not the agent. If you don't want your own sign-in on that machine, use the page.

## Run it

`KELSO_CONFIG_DIR` says whose login a command uses:

```sh
KELSO_CONFIG_DIR=~/.config/kelso-agent-nightly kelso call github.user.get
KELSO_CONFIG_DIR=~/.config/kelso-agent-nightly kelso mcp
```

The second is the MCP server for a client such as Claude Code or codex.

## Look after it

| To | On the page | In the CLI, after `kelso login --admin` |
|---|---|---|
| see them all, with their state | Team → Agents of the workspace | `kelso team agent list` |
| change what it may use (this replaces the earlier choice) | Connections | `kelso team agent connections nightly --connections github,jira` |
| say whom to ask about it | Change, beside "Ask about it" | `kelso team agent responsible nightly "Ada Lovelace"` |
| give it a new key, also to bring it back when its access has ended | New key | `kelso team agent key nightly` |
| end it for good | End | `kelso team agent end nightly` |

- **Its access ends when it isn't used** for 30 days, unless whoever runs the gateway or your workspace set another time, or you
  chose another end when you made it. Owners and admins are told before. Once it has ended, a new key brings it back.
- **A new key stops the agent at once.** You get a code, and within 10 minutes somebody has to enter it on the agent's machine with
  `kelso agent key`. A new key doesn't move an end that is still ahead: to go on past an end that you chose, take it off with
  **Take this end off** or `kelso devices keep agt_… --without-end`.
- **Whom to ask about it** is at first who made it. It is only a name for colleagues and gives no right. The person you
  name, and the one before, read it on Home. When that person leaves, the agent goes on and the page asks you to name somebody
  else.

## If it is somebody's agent already

Only its person can hand it over: with **Hand over** on their Devices page, or `kelso agent offer`. An owner or admin then accepts
it on the Team page. Nobody can do it in the person's place, also not for an agent that was made for the team, and not when the
person is removed: then the agent ends, and you make a new one. An agent can't pass from one person to another.

[Identity and tokens](../design/05-identity-and-tokens.md#agents-of-the-workspace) has the exact rules.
