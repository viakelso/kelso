# Slack as you and as a bot

kelso can use Slack in two roles:

- **as you**: a user token. Agents read your DMs and mentions, search, and post as you;
- **as a bot**: the app's bot token. Agents post as the bot and answer in the channels it's in.

Each role is its own connection: one connection holds one token and one account
([06](../design/06-broker-protocol-and-grants.md#identity-probe)). The identity probe tells them apart (Slack's
`auth.test` returns `bot_id` only for a bot token), so kelso shows "acts as you: alex in Acme" or "acts as the bot
kelso-bot in Acme", and `slack@me` and `slack@bot` name each one without an alias
([24](../design/24-agent-interface.md#how-an-account-is-named)).

## One Slack app for both

Use **one Slack app** for both connections. It is the recommended setup: one app to create, review and keep, one
set of redirect URLs, and one socket for events.

| Connection | Auth variant | Token | What it asks for |
| --- | --- | --- | --- |
| as a bot | `oauth_app` | bot (`xoxb-`) | the app's bot scopes: channels, history, `chat:write`, reactions (read and write), users, files |
| as you, read only | `oauth_user_read` | user (`xoxp-`) | user scopes: channels, DMs and group DMs, history, `search:read`, reactions, users, files |
| as you | `oauth_user` | user (`xoxp-`) | the read scopes and `chat:write`, `reactions:write`, `im:write`, `mpim:write` |
| as you, without search | `oauth_user_no_search` | user (`xoxp-`) | the scopes of `oauth_user` except `search:read` |

The manifest ([`api/manifests/slack/v1.yaml`](../../api/manifests/slack/v1.yaml)) is the list of record. Install the
app once for the bot and once more, as yourself, for the user token; both installs land in the same app.

**The two connections share one budget.** Slack limits an app per workspace, not a token, so the bot's and your
calls and polls draw from one rate budget, and the app has one Socket Mode connection for events
([23](../design/23-events-and-watches.md#near-real-time)). Once each connection's stream names the app, the broker
charges both to one shared bucket and the gateway admits watches against it. Two apps would double the budget,
but every setting, scope review and token would be kept twice; use a second app only when one role's traffic
starves the other's.

## Connecting each role

1. **The app.** Create the Slack app once and set it up as the admin's connection page shows (`kelso oauth-app
   setup slack` prints the same steps with this gateway's redirect URL): its OAuth app (client id and secret) is
   kept on the broker.
2. **The bot.** Create a connection (Connections, New connection, Slack), shared or personal, and sign in with
   **As a bot: sign in with your own Slack app** (`oauth_app`). Its card says "acts as the bot kelso-bot in Acme".
3. **You.** Create a second connection, **personal** and owned by you, and sign in with **As you: sign in as
   yourself** (`oauth_user`, or `oauth_user_read` to only read). Its card says "acts as you: alex in Acme"; an
   admin who isn't its owner sees "acts as Alex".
4. **Real time (optional).** Turn Socket Mode on, generate one app-level token (`xapp-`, `connections:write`) and
   subscribe the app to the bot events `message.channels` and `message.groups` (and, for your DMs, to `message.im` and
   `message.mpim` on behalf of users). For reactions, add `reaction_added` and `reaction_removed`. Set the app-level
   token on each connection's `stream` slot on the broker host; the connections share one socket.

**Without search.** With `oauth_user_no_search`, kelso can't search Slack as you. `slack.search.messages` isn't offered,
and the watches that stand on it are refused: `slack.message.mention_created`, `slack.message.account_changed` and
`slack.message.account_reacted`. A watch of your direct messages reads the conversations in turns only, about 13 minutes
for 100 of them, so set up real time for it. If you signed in to the same app with search before, or to Slack's MCP
server, Slack puts those scopes into every new token and the broker refuses it: remove the app's access in Slack first.

Agents then name the role: `slack@me` and `slack@bot` resolve to the person's and the bot's connection, and an op
only a person can run (`slack.search.messages`) picks the person by itself.

Connect each account before you allow changes on the broker's host (`kelso-broker ceiling apply … --allow-changes`): after
that the first sign-in in the browser is refused ([why, and the way out](google.md#signing-in-and-signing-in-again)).

## Mentions and direct messages

| Watch kind | Role | What it reports |
| --- | --- | --- |
| `slack.message.mentioned` | you or the bot | the messages in one channel that mention the connection's account (`<@U…>`) |
| `slack.message.mention_created` | you | the messages of any conversation that mention you (`<@U…>`), with no channel to name |
| `slack.dm.message.created` | you | every direct and group message of your account |
| `slack.message.created` | either | every new message in one channel |

Edits, deletions and reactions have [kinds of their own](#edits-deletions-and-reactions).

`slack.message.mentioned` takes the channel (`{"channel": "C…"}`) and reports the same events as
`slack.message.created` filtered to mentions of the connection's own user: a mention of the bot on the bot's
connection, of you on yours. It polls the channel's history (one channel watch of the shared budget) and takes the
socket's message events, and an `app_mention` event when the app subscribes to it (that needs the bot scope
`app_mentions:read`, which kelso's install doesn't ask for; the message events above are enough). Slack sends a
channel's message over the socket to one installation, usually the bot, so your connection's mentions arrive by its
poll, within 30 s. Channel-wide mentions (`@here`, `@channel`) and user groups are not the account's: watch
`slack.message.created` for those. Every service event names who its connection acts as in `source.as` (`person` or
`bot`), so an app tells a mention of you from one of its bot.

```sh
kelso watches create slack-bot slack.message.mentioned --subscription sub_… --args '{"channel":"C0123456"}'
```

`slack.message.mention_created` is your mentions everywhere: it takes no arguments (your workspace and user come from
the connection) and polls your search for `<@U…>`, newest first, so it needs your connection (search is a user
scope; on the bot it is refused with `actor_mismatch`, and the bot watches its channels with
`slack.message.mentioned`). A mention arrives within a poll or two (30–60 s) once Slack's search index has it, and
within about a second over the socket when the app subscribes to message events on behalf of users. Its poll draws on
Slack's search limit (about 20 requests a minute for the app), shared with `slack.dm.message.created`'s recency
search and with agents' `slack.search.messages` calls: three watches that search, mention and DM watches together,
fit in the poll share (kelso refuses a fourth with `poll_budget`). A DM watch whose search finds the share spent
skips its search for that poll and reads its conversations in turn.

```sh
kelso watches create slack-me slack.message.mention_created --subscription sub_…
```

Policy and these account-wide watches: `slack.dm.message.created` and `slack.message.mention_created` read every
direct conversation, or every conversation where you are mentioned, including ones that start after the watch, and
`slack.message.account_changed` and `slack.message.account_reacted` (below) every conversation of yours. Policy
decides such a watch on its read op's input, which names no channel (`slack.dm.message.list` with only `oldest`;
`slack.search.messages` with `mentions` set to your user, or with no input for the last two), so a policy rule on
channel ids never applies to them and doesn't keep them out of a channel. To keep agents away from some
conversations, deny those ops for them and give them per-channel watches (`slack.message.created`,
`slack.message.mentioned`, `slack.message.changed`, `slack.message.reacted`), whose channel policy does see.

## Edits, deletions and reactions

| Watch kind | Role | Arguments | Events |
| --- | --- | --- | --- |
| `slack.message.changed` | you or the bot | `{"channel": "C…"}` (or `G…`, `D…`) | `message.edited`, `message.deleted` |
| `slack.message.reacted` | you or the bot | the same | `message.reacted` |
| `slack.message.account_changed` | you | `{}`: every conversation of yours | `message.edited`, `message.deleted` |
| `slack.message.account_reacted` | you | `{}`: every conversation of yours | `message.reacted` |

```sh
kelso watches create slack-bot slack.message.changed --subscription sub_… --args '{"channel":"C0123456"}'
```

The events are Slack's own, and `subject.id` is the message's, the same as in its `message.created`:

- `message.edited` (Slack's `message_changed`): `item` is the message as it is now, `changes` names what differs
  (`text`, `blocks`, `attachments`, `files`), and `actor` is who edited it when Slack says. Slack also sends
  `message_changed` when nothing you can see changed; that is no event. An unfurled link is an edit (`attachments`).
- `message.deleted` (`message_deleted`): `item` has the message's `channel`, `ts`, author and `thread_ts`, never its
  text. Slack doesn't say who deleted it.
- `message.reacted` (`reaction_added`, `reaction_removed`): `item` has the message's `channel` and `ts`, and `reaction`
  with `emoji`, `user` and `action` (`added` or `removed`). `emoji` is empty in the rare case of a name kelso doesn't
  pass on (one with spaces or punctuation). Reactions to files are not reported.

### What they need

These events come over Socket Mode **only**. Slack has no listing of what changed, so there is no poll behind them:

1. the app-level token in the connection's `stream` slot (step 4 of [Connecting each role](#connecting-each-role));
2. the app's event subscriptions, as bot events for the bot, on behalf of users for you, and the scope Slack asks for
   each:

| Slack event | Scope | In kelso's sign-ins |
| --- | --- | --- |
| `message.channels` | `channels:history` | all |
| `message.groups` | `groups:history` | all |
| `message.im` | `im:history` | **As you** only |
| `message.mpim` | `mpim:history` | **As you** only |
| `reaction_added`, `reaction_removed` | `reactions:read` | all; a bot installed before Slack 1.26.0 lacks it: add the scope and sign in again |

kelso can't see whether the app subscribes: if it doesn't, the watch looks healthy and nothing arrives. Make a change
once to check.

### What arrives, and what doesn't

| Situation | Bot token | Your user token |
| --- | --- | --- |
| Socket up, Slack names this connection | every edit, deletion and reaction in the conversations the bot is in, within about a second | the same for the conversations you are in |
| Socket up, Slack names another connection of the app | nothing: `degraded`, `stream_shared` | nothing: `degraded`, `stream_shared` |
| Socket down or reconnecting | lost, unless Slack's own retry (at once, after 1 and 5 minutes) finds the socket back: `degraded`, `stream_down` once a reconnect fails, and a gap at the reconnect | the same |
| No token in the `stream` slot | nothing: `failing`, `stream_unavailable` | the same |
| Before the watch existed | not reported | not reported |

**Slack names one connection per event.** An app with both a bot and your sign-in gets each event once, for one of
them: in a channel the bot is in, usually the bot. So watch channels the bot is in on the bot's connection, and your
direct messages (and channels without the bot) on yours. With two people signed in to one app, a change in a
conversation both are in reaches one of them. A separate Slack app per connection avoids it.

**Nothing is backfilled.** `slack.message.created` catches up by polling after an outage; these kinds can't. Slack
closes and refreshes a socket every few hours, and every reconnect is reported as a gap even if nothing was lost. Slack
also stops sending events to an app past 30,000 an hour in a workspace, which kelso doesn't notice.

**How an app notices.** The subscription gets a `subscription.gap` event naming the source, its kind and the time range
(`data.sources[]`), and the watch shows `source_status`, `source_reason` and `last_gap_at` (`GET /v1/watches`). After a
gap, read the messages you show again (`slack.message.list`, `slack.thread.get`): a message missing from a range you
read in full was deleted, and the others have their current text. No typed op returns a message's reactions; a raw read
of `reactions.get` or `conversations.history` does (scope `http:raw`). Delivery is at least once: drop an event whose
`id` you have seen.

A watch whose source keeps failing, as one without the stream credential does, is paused after 24 hours
(`paused_reason: source_failing`): set the token, then resume it.

## What changes when an agent speaks as you

- **Ops for a person only.** `slack.search.messages` needs a user token; on the bot connection it isn't listed, and
  naming the bot for it is refused with `actor_mismatch`, before anything reaches Slack.
- **Send as you.** A message or an edit an agent sends from your account follows the permission
  [Send as you](../design/30-agent-permissions.md#send-as-you): **Ask me** by default (Allowed under Full access),
  whatever Outward says, so you can let the bot post freely and still be asked before an agent posts as you.
  Reactions don't count. A message sent as you is yours to approve: a reviewer agent can't confirm it.
- **Keep your token yours.** A user token reads your DMs: create the "as you" connection as a personal one, owned by
  you. A shared connection that holds a person's token is refused (`person_token_shared`: its calls and events stop,
  and its card says why) unless the workspace setting **Shared connections with a person's account** allows it, on
  the Connections page or with `kelso workspace set --shared-person-accounts true` (a passkey). Allow it only for a
  team account that happens to be a user: everyone the connection is shared with acts as that person.

## Direct messages to a user

A post names a conversation, never a user. To write to someone by their user id (`U…`, as `slack.user.list` and
messages name them):

| Op | What it does |
| --- | --- |
| `slack.dm.get` | finds your direct conversation with the user (`D…`) without opening one; `channel` is empty when there is none |
| `slack.dm.open` | opens (or resumes) it; nothing is sent to the user, and it may show in your sidebar |
| `slack.dm.message.post` | posts to the user: it reads the conversation first, then posts there; with none yet it is refused (`not_found`) and says to open one |

`slack.dm.message.post` is held like any post (and asks **Send as you** on your connection); the approval names the
user and the conversation, and the approver signs the exact post. A policy that denies `slack.message.post` closes it
too. Rules can name the user (`targets.user`). Opening and posting are two calls, each decided on its own: an
approval pays for one request. `slack.dm.get` lists your direct conversations (`im:read`, which both **As you**
sign-ins have); opening and posting need the `im:write` scope, which the **As you** sign-in has and the bot's install
(`oauth_app`) doesn't. A bot needs a pasted token of an app with `im:read`, `im:history`, `im:write`, `mpim:read`
and `mpim:history` to write to users this way and read its direct conversations (the post finds the conversation
with `slack.dm.get` first; `slack.dm.message.list` lists direct and group conversations alike, so it needs the
`mpim:` scopes too). Only
`slack.dm.open`, a write, opens a conversation: the read never can.

## Drafts

An agent can leave a message in your Slack drafts instead of sending it. There are two ways
([how kelso keeps a scheduled draft](../design/09-connectors.md#items-kelso-keeps-alive)).

**Slack's own drafts, through Slack's MCP server** (recommended). The draft lands in your **Drafts & Sent** and is
never sent by kelso; you send, edit or drop it in Slack. kelso signs in to Slack's MCP server (`mcp.slack.com`) as
you, with the connection's own Slack app, and keeps that sign-in in the connection's `mcp` slot:

1. The app must be **internal** to your workspace (or in the Slack Marketplace): Slack doesn't let unlisted
   distributed apps use its MCP server.
2. In the app's settings, under **Agents**, turn on **Slack Model Context Protocol (MCP) Server**.
3. Under **OAuth & Permissions**, the gateway's redirect URL (as for every sign-in) and these **user token
   scopes**: `search:read.public`, `search:read.private`, `search:read.mpim`, `search:read.im`,
   `search:read.files`, `search:read.users`, `channels:history`, `groups:history`, `mpim:history`, `im:history`,
   `channels:read`, `groups:read`, `im:read`, `mpim:read`, `users:read`, `files:read`, `reactions:read`,
   `canvases:read` and `chat:write`. If the workspace requires app approval, an admin approves the app.
4. `kelso connections refresh <connection>` for a connection made before Slack 1.23.0, raise the connection
   ceiling's MCP tier, then `kelso connections oauth <connection> --slot mcp` (or the connection's page) and sign
   in as yourself. The connection must be your own (a user token): kelso refuses a sign-in as another Slack user or
   in another workspace than the connection's account, and a bot connection can't use Slack's MCP server. A token
   pasted into the `mcp` slot is refused: nothing in it says whose it is, so only the sign-in fills that slot.
5. `kelso mcp tools <connection>` lists Slack's tools; pin them (`kelso mcp pin <connection> --all`).

The draft tool (`slack_send_message_draft`) runs without asking (nothing is sent) and is in the audit log. Tools that
send or schedule (`slack_send_*`, `slack_schedule_*`) ask, as **Send as you**: they post as you. The read and search
tools kelso knows by name are reads; any other tool is unknown and follows your unknown-requests setting. Slack has no tool to read a draft back, so kelso can't tell whether you sent it.

**Scheduled drafts, on any connection that may post** (the fallback, without Slack's MCP server):
`slack.draft.create` schedules the message `draft_days` days ahead (119 by default; Slack schedules at most 120;
up to 15 minutes earlier, so kelso can tell its drafts apart by their exact time), where it waits among the
account's scheduled messages. It **doesn't post by itself**: from `draft_renew_days` (7 by
default) before its time, kelso replaces it with a copy scheduled `draft_days` ahead again (a new id), so it waits as
long as you leave it. If a renewal fails (Slack or the broker down, a revoked token), kelso retries, ever later up
to an hour apart, and tells you on your notification channel at once and then daily (when an app or a service made
the draft, or the member who made it has left, the connection's owner or the workspace's owners and admins are told); if it fails until the post time, Slack
posts it. If you move a kept draft in Slack to post sooner, kelso stops keeping it and tells you once: it posts at the
time you chose. If you send or delete it in Slack, kelso stops keeping it. Renewing is kelso's own: agents don't see or call
`slack.draft.renew`. `slack.draft.list` and `slack.draft.get` show each draft and when it would post, `slack.draft.send` posts it
now (it asks, as a post does) and `slack.draft.delete` removes it (it asks, as a deletion does). These ops leave a
message you scheduled sooner yourself alone, and kelso keeps only the drafts made through it. Raw requests to
`chat.scheduleMessage` and `chat.deleteScheduledMessage` (GET or POST) are refused: use the draft ops.

Because a renewal gives a draft a new id, take the id from `slack.draft.list` when you send or delete one later. An
approval of `slack.draft.send` that waited while the draft was renewed fails with `not_found`: ask again with the new
id. Sending deletes the draft first and posts after, so a send that fails says the draft is gone; it never posts twice.
A reply draft needs `thread_ts` again when it is sent, since Slack doesn't return a scheduled message's thread.
**When you remove the connection, or a member leaves,** kelso deletes the drafts it made with it, because nothing would
hold them back any more. What it can't delete (Slack refuses the token, the broker is away for good) is named with the
time it posts: delete it in Slack, among the account's scheduled messages. **Disabling deletes nothing,** since you may
enable the connection again; it says how many drafts wait and when the first one posts. If you don't mean to enable it
again, remove it instead of disabling it: a broker that has disabled a connection can't delete its drafts any more. **If you
suspect the token, disable the connection,** also one you have just removed: the broker stops it at once, while removing
first uses the token to delete the drafts. The drafts are then yours to delete in Slack.

`draft_days` (1 to 120) and `draft_renew_days` (1 to 119, fewer than `draft_days`) are settings of the connection.

## When something is refused

| Code | What it means | What to do |
| --- | --- | --- |
| `actor_mismatch` | the op needs a person's token and the call named the bot, or the other way round; or the sign-in lacks the scope the message names (a read-only sign-in and a write) | name `slack@me`, or leave the account out; for a scope, sign in again with one that has it |
| `person_token_shared` | a shared connection holds a person's token | make it the person's own connection, use a bot, or allow the workspace setting |
| `account_mismatch` | the MCP sign-in was another Slack user or workspace than the connection's | sign in as the connection's account |
| `account_probe_failed` (MCP sign-in) | the connection has no account yet, is a bot's, or a token was pasted into the `mcp` slot | connect your own account first, then sign in |
| `definition_changed` | Slack changed a tool since you pinned it | review and pin it again |
| `limit_exceeded` with `poll_budget` or `poll_budget_shared` | the poll budget of the connection, or of all connections of its app, is full | remove watches, or accept a looser latency with `--max-latency` |
| `missing_scope` | the app wasn't granted the scope the error names | add it to the app and sign in again |

If token rotation is on in the Slack app, tokens expire and the broker renews them; with it off they don't expire. If the
app has an IP allow list, it applies to the MCP server too: add the broker's address.
