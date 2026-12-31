# Mattermost as you and as a bot

kelso can use Mattermost in two roles:

- **as you**: your personal access token. Agents read the channels and direct messages you're in and post as you;
- **as a bot**: a bot account's token. Agents post as the bot in the channels it's a member of.

Each role is its own connection: one connection holds one token and one account
([06](../design/06-broker-protocol-and-grants.md#identity-probe)). Mattermost has no OAuth variant in kelso (an OAuth
app is registered on one server), so both roles use the `token` variant of the `mattermost` connector
([manifest](../../api/manifests/mattermost/v1.yaml)). The identity probe (`GET /users/me`) tells them apart by
`is_bot`: kelso shows "acts as you: alex" or "acts as the bot kelso-bot", and `mattermost@me` and `mattermost@bot`
name each one without an alias ([24](../design/24-agent-interface.md#how-an-account-is-named)).

## Before you start

- The connection names the server's host as its TLS certificate names it (`chat.example.com`). The API is reached
  over HTTPS on port 443 only; a server below a path (`https://host/chat/`) isn't supported.
- A server on a private network needs its host allowed on the broker (`kelso-broker join --allow-private-host
  chat.example.internal`, or `outbound_allow_private` in the broker's config).
- The server's admin enables personal access tokens (System Console, Integrations, Integration Management) and, for
  a person, gives the user the permission to create one.

Connect the account before you allow changes on the broker's host (`kelso-broker ceiling apply … --allow-changes`). After
that the first token can't be pasted in the browser any more (`widening_requires_local`): set it on the broker's host, as
step 3 below shows.

## As a bot

1. In the System Console, Integrations, Bot Accounts, create a bot. Don't give it the system admin role.
2. Create a token for it and add the bot to the teams and channels it should read and post in.
3. Create the connection in the admin (Connections, New connection, Mattermost, the host) and paste the token, or
   set it on the broker host, which is safer (the token on standard input):

   ```sh
   kelso-broker credential set --connection con_… --slot default
   ```

4. The connection's card says "acts as the bot kelso-bot". Bot posts follow **Outward** in the permission settings
   ([30](../design/30-agent-permissions.md)).

## As you

1. In Mattermost, Profile, Security, Personal Access Tokens, create a token.
2. Create the connection as a **personal** one, owned by you: the token reads your direct messages, and approvals of
   a personal connection go to its owner only. Paste the token or set it on the broker host as above.
3. The card says "acts as you: alex"; an admin who isn't its owner sees "acts as Alex".

What changes when an agent speaks as you is the same as for Slack ([slack.md](slack.md#what-changes-when-an-agent-speaks-as-you)):
a post or an edit sent from your account asks you first (**Send as you**, Allowed under Full access), reactions
don't count, and a reviewer agent can't confirm it.
As for Slack, a shared connection holding a person's token is refused (`person_token_shared`) unless the workspace
setting **Shared connections with a person's account** allows it.

### Direct messages to a user

`mattermost.dm.get` finds your direct channel with a user (by their 26-character id) without creating it
(`channel_id` is empty when there is none), `mattermost.dm.open` opens it (nothing is sent), and
`mattermost.dm.post.create` posts to the user: it reads the channel first and posts there, held like any post, the
approval naming the user and the channel. With no channel yet it is refused (`not_found`) and says to open one. A
policy that denies `mattermost.post.create` closes it too.

### Users by id

Posts, channels and reactions name users by their 26-character ids. `mattermost.user.list ids=…` reads up to 100
of them in one request (`POST /users/ids`, a read) and answers each user's username, names and whether it is a bot
or deactivated; an id the server answers no user for (no such user, or one your account may not see) is named in
`missing`. `mattermost.user.get` still reads only the connection's own account, so a policy that allows it doesn't
reach other users.

## An admin's token

A personal access token has every permission of its user. A system admin's reads every channel on the server,
public, private and direct, and may edit anyone's post. kelso doesn't refuse such a token,
but the probe reads `/roles` of `/users/me` and marks the connection: the admin shows a warning on its card and page,
and `kelso connections list`, `show` and `check` print one on stderr. Prefer an account that isn't an admin, and
narrow what the connection may do with policies on channel ids and the broker's ceiling. Policies on channel ids
don't narrow the account-wide watches below (they read every channel or direct message the account is in); deny
those by op where it matters, see [Policy and account-wide watches](#policy-and-account-wide-watches).

## Events

| Watch kind | What it reports | Arguments |
| --- | --- | --- |
| `mattermost.post.created` | every new post in one channel, thread replies included | `{"channel_id": "…"}` |
| `mattermost.post.mentioned` | the posts in one channel that mention the account by its username (`@alex`) | `{"channel_id": "…"}` |
| `mattermost.post.dm_created` | every direct and group message of the account, across its teams | `{}` |
| `mattermost.post.mention_created` | the posts of any of the account's channels, in every team, that mention it by its username | `{}` |
| `mattermost.post.changed` | edits, deletions and reactions in one channel | `{"channel_id": "…"}` |
| `mattermost.post.account_changed` | the same in every channel of the account, across its teams | `{}` |

All run over the server's WebSocket (about a second) and are reconciled by a `since` poll of the channel (within 30 s
while the socket is down). A new post that several kinds report has one event id. A mention is `@` and the account's
username, not channel-wide mentions (`@channel`, `@all`, `@here`): watch `mattermost.post.created` for those. Every
service event names who its connection acts as in `source.as` (`person` or `bot`), so an app tells a mention of you
from one of its bot.

```sh
kelso watches create mattermost-me mattermost.post.mentioned --subscription sub_… --args '{"channel_id":"…"}'
```

The account-wide kinds take no arguments: a new conversation or channel joins by itself. They take the same
WebSocket (about a second) and, while it is down, poll the account's channel list and read up to 4 channels a poll,
those with a newer last post first, so a post arrives within a poll or two (20–45 s) however many channels the
account is in. Each such poll is 5 requests, which counts when the server's admin turns on Mattermost's rate limit
(below). The channel-wide `@channel`, `@all` and `@here` are not mentions of the account here either.

```sh
kelso watches create mattermost-me mattermost.post.dm_created --subscription sub_…
```

A single direct-message channel can still be watched by its id like any channel (`mattermost.channel.list` shows
it).

### Edits, deletions and reactions

`mattermost.post.changed` and `mattermost.post.account_changed` report three event types, the same for a person's and a
bot's token. `subject.id` is the post's id, as in its `message.created`:

- `message.edited` (Mattermost's `post_edited`): `item` is the post as it is now. Mattermost doesn't say who edited it.
  Pinning a post is no edit.
- `message.deleted` (`post_deleted`): `item` has the post's `id`, `channel_id`, author and `root_id`, never its text.
  Mattermost doesn't say who deleted it.
- `message.reacted` (`reaction_added`, `reaction_removed`): `item` has the post's `id` and `channel_id`, and `reaction`
  with `emoji_name`, `user_id` and `action` (`added` or `removed`); `actor` is who reacted. A data rule that hides user
  ids needs both paths, `items[*].user_id` (a post's author) and `items[*].reaction.user_id`; hiding the second also
  leaves out `actor`.

```sh
kelso watches create mattermost-me mattermost.post.changed --subscription sub_… --args '{"channel_id":"…"}'
```

No scope or setting is needed: a token sees what its account sees. The WebSocket carries only the channels the account
is a **member** of; the poll of `mattermost.post.changed` also reads a public channel it hasn't joined, so there changes
arrive as in the last column.

| Change | WebSocket up | WebSocket down, or missed by it (found by the poll) |
| --- | --- | --- |
| edit | about a second | within 30 s, if the post isn't changed again more than 5 minutes after the edit before a poll reads it. Of several edits between two polls, the last |
| deletion | about a second | within 30 s. The replies of a deleted thread too, which the WebSocket doesn't name: they always come with a poll. **Lost** if the post was deleted permanently: the server no longer has it to list |
| reaction added | about a second | within 30 s, if it is still there and the post isn't changed again more than 5 minutes later before a poll reads it |
| reaction removed | about a second | **lost**: the server lists the reactions a post has, not those taken back |

`mattermost.post.account_changed` polls up to 4 channels at a time, those with a newer post or edit first. A deletion or
a reaction doesn't move a channel up, so while the socket is down it waits for its channel's turn: about n / 4 polls for
n channels. The poll beside a working socket runs every 5 minutes.

**After an outage** the polls go on from where they stopped, so edits, deletions and added reactions are backfilled as
in the table however long it was. Mattermost answers at most 1,000 changed posts of a channel in one read: more than
that between two polls are lost without a sign. Changes made more than 5 minutes before the watch existed are not
reported.

**How an app notices a loss.** Every reconnect of the WebSocket gives the subscription a `subscription.gap` event naming
the source, its kind and the time range (`data.sources[]`), and the watch shows `last_gap_at`, `source_status` and
`source_reason` (`GET /v1/watches`). After a gap, read the posts you show again: one deleted permanently is gone
(`not_found`), and a reaction may have been removed. No typed op returns a post's reactions; a raw read of
`/posts/{id}/reactions` does (scope `http:raw`). Delivery is at least once: drop an event whose `id` you have seen.

### Policy and account-wide watches

`mattermost.post.dm_created`, `mattermost.post.mention_created` and `mattermost.post.account_changed` read every
direct message or every channel of the account, across its teams, including channels it joins later. Policy decides
such a watch on the input of its read op, `mattermost.account.post.list`, which is only `channels: direct` (the DM
kind) or `channels: all` (the other two): no channel id. A policy rule on `channel_id` targets never applies to
them, so it doesn't keep these watches out of a channel. To keep agents away from some channels, deny
`mattermost.account.post.list` (or its `channels: all` input) for them and give them per-channel watches
(`mattermost.post.created`, `mattermost.post.mentioned`, `mattermost.post.changed`), whose channel id policy does
see.

## One server, two connections

The person's and the bot's connections each hold their own WebSocket. When the server's admin turns Mattermost's
rate limit on, it counts per client address, so connections held by one broker share it (the manifest's
`rate_groups` assume 10 requests a second).

## When something is refused

| Code | What it means | What to do |
| --- | --- | --- |
| `person_token_shared` | a shared connection holds a person's token | make it the person's own connection, use a bot account, or allow the workspace setting |
| `account_probe_failed` | the server refused the token, or didn't answer as Mattermost does | check the token and that the host is the server's own, without a path |
| `endpoint_unreachable` | the broker couldn't reach the host | check the name, port 443 and `--allow-private-host` for a private address |
| `not_found` from `mattermost.dm.post.create` | there is no direct channel with the user yet | run `mattermost.dm.open` first |
| `limit_exceeded` with `poll_budget` | the connection's poll budget is full; an account-wide watch counts five requests a poll | remove watches, or accept a looser latency with `--max-latency` |
