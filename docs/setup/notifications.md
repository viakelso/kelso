# Approval notifications on your phone

When an agent's request waits for your approval, kelso can tell you within seconds, through a channel you own:
your own **Telegram bot**, an **ntfy** topic, or a **webhook** signed per
[Standard Webhooks](https://www.standardwebhooks.com/) ([ADR-0054](../adr/0054-approval-notifications.md)).

What a notification says, by default:

```
kelso: 2 requests wait for you
https://kelso.example.org/approvals
```

- A burst of requests is one message, and you never get two within a minute. Optionally, one reminder after a time
  you choose while they still wait, and a follow-up when nothing waits any more. On Telegram the follow-up quietly
  edits the last message kelso sent (the reminder, if there was one) to say the requests were handled or expired:
  no new alert, since there is nothing to do, and the chat no longer shows requests that don't wait. ntfy and a
  webhook get one short message (`kelso.approvals.resolved`).
- The same channel tells you when agents, apps or devices of yours stop working soon, at most 7 days ahead and
  in at most one message a day, unless an end comes before the next one: `kelso: 1 of your agents, apps or devices stops working soon`, when, and a link to the home page, where you can keep
  what you still need.
- With the **names** level (opt-in), each request also gets a line with who asked and the kind of action, e.g.
  `• builder: write, outward (github)`, and a message about ends names what ends.
- Never sent, at any level: previews, arguments, summaries, targets, or any text that came from your services.
  Telegram or the ntfy server, and your lock screen, see only what is above.
- A notification can't approve anything. Tap the link, sign in, and approve on the request's page with your
  passkey, as always.

Each person sets their own notifications; they go only to that person, for the requests they may decide.

## Before you start

- The gateway host must reach the channel over HTTPS: `api.telegram.org:443` for Telegram, your ntfy server, or your
  webhook receiver. kelso refuses private and loopback addresses unless the operator lists the host name with
  `kelso-gateway serve --notify-private-hosts ntfy.lan` (repeatable; or `KELSO_NOTIFY_PRIVATE_HOSTS=ntfy.lan,hooks.lan`),
  for example a self-hosted ntfy on the local network. The list is the gateway's, not a user's: once a host is on it,
  every user's ntfy server or webhook may name it, so list only hosts that expect posts from anyone in the workspace.
- Changing the settings takes your passkey. In the CLI, sign in to the top level first: `kelso login --admin`.
  The token you enter is sent once, to be sealed on the gateway, before the passkey prompt; the passkey prompt
  shows only its hint ("Telegram chat …4821"), never the token.

## Telegram

1. In Telegram, open **@BotFather**, send `/newbot`, choose a name and a username, and copy the token it gives you
   (`123456789:AA…`). This bot is yours alone; kelso only sends messages with it.
2. Open a chat with your new bot and send it any message (for example `/start`). A bot can't write to you first.
3. Find the chat id: open `https://api.telegram.org/bot<token>/getUpdates` in a browser and copy
   `result[0].message.chat.id` (a number such as `123456789`). To post in a group or a channel instead, add the bot
   there and use that chat's id (negative for groups) or `@channelname`.
4. Set it up, in the web admin or the CLI:
   - **Web admin:** Account → **Approval notifications** → Channel **Telegram (your own bot)** → paste the bot token
     and the chat id → choose the content and the reminder → **Save with passkey** → **Send a test notification**.
   - **CLI:**

     ```sh
     kelso login --admin
     kelso notify set telegram --chat-id 123456789   # the bot token is asked for without echo, or read from stdin
     kelso notify test
     kelso notify show
     ```

     Optional: `kelso notify set --reminder 30m --follow-up`, `kelso notify set --detail names`.

The token is sealed on the gateway under the workspace data key and never shown again; the settings show
"Telegram chat …6789". To change it, set it again; to stop, `kelso notify off` (or **Turn off and forget**).

The card (and `kelso notify show`) shows **Last sent**, the last approval notification, **Last test**, the last test
notification, and **Last delivered**, the last delivery that succeeded, either kind; a test doesn't count as sent, so
it never delays a real notification by the 60 s minimum interval.

If the test fails, `kelso notify show` (or the card) gives the reason as a code: `unauthorized` (the token is
wrong or revoked), `not_found` or `rejected` (the chat id is wrong, or you didn't message the bot first),
`blocked` (a private address not listed in `--notify-private-hosts`), `unreachable` or `timeout` (the gateway host
can't reach Telegram).

## ntfy

```sh
kelso notify set ntfy [--server https://ntfy.example.org] [--with-token]
kelso notify test
```

Subscribe to the same topic in the ntfy app. On the public `ntfy.sh`, anyone who knows the topic can read it: make it
long and random, or use a protected topic with an access token. That is why the topic is never a flag (it would stay in
the shell's history): kelso asks for it without echo, then, with `--with-token`, for the token. From a script, give
the topic on standard input, and the token on the next line: `printf '%s\n%s\n' "$TOPIC" "$TOKEN" | kelso notify set
ntfy --with-token`.

## Webhook

```sh
kelso notify set webhook          # asks for the https URL without echo
```

The URL is a secret: a Slack-style webhook URL is all it takes to post to the channel. So it is never a flag (it would
stay in the shell's history), kelso asks for it without echo, and a step-up's hand-off shows its digest, never the
URL. From a script, give it on standard input: `printf '%s\n' "$WEBHOOK_URL" | kelso notify set webhook`.

kelso makes a signing secret (`whsec_…`) and shows it once. Every request carries `webhook-id`, `webhook-timestamp`
and `webhook-signature`; verify them with any Standard Webhooks library before trusting the body. The body:

```json
{
  "type": "kelso.approvals.pending",
  "timestamp": "2026-12-09T10:00:05Z",
  "data": { "count": 2, "url": "https://kelso.example.org/approvals", "text": "kelso: 2 requests wait for you\nhttps://kelso.example.org/approvals" }
}
```

Types: `kelso.approvals.pending`, `.reminder`, `.resolved` (with `data.replaces`, the `webhook-id` it follows up) and
`.test`; and `kelso.accesses.ending`, where `data.ends_at` is when the first of the `data.count` accesses ends. This one may come twice, with the
same `webhook-id`. At the names level, `data.items` lists `{who, categories, service}`, or `{who, ends_at}` for
accesses, and `data.others` counts the rest.
