# kelso-dev

A test-only kelso for developing an app that isn't written in Go: the gateway, a broker and every service fake,
on fixed loopback ports, with a signed-in test owner, every first-party connector connected to its fake, and
your apps registered. It exists only with the `kelso_e2e` build tag and is never part of a release.

Each connector has one connection, labelled with the connector's id, except Slack, which has two: `slack` holds a
bot token, and `slack-user` holds the test user's own token (`U0KELSOUSR`, with the user-view scopes). Use
`slack-user` for direct messages, search, reactions and read state (`slack.dm.message.list`,
`slack.search.messages`, `slack.reaction.list`, `slack.conversation.mark`, the watch `slack.dm.message.created`),
because a bot token can't reach them. `--connectors slack` makes both connections.

```sh
scripts/pg.sh up                     # a throwaway Postgres; prints its DSN
go run -tags kelso_e2e ./conformance/cmd/kelso-dev \
  --database-url "$(scripts/pg.sh url)" --apps apps.json --info-file dev.json
```

`apps.json` lists the apps to register:

```json
[{"name": "Example app (test)", "redirect_uris": ["https://localhost:4901/callback"],
  "jwks_file": "jwks.json", "scopes": ["ops:read", "ops:write", "events:read", "approvals:read"],
  "automation": "interactive"},
 {"name": "Approver (test)", "redirect_uris": ["https://localhost:4901/callback"], "jwks_file": "jwks.json",
  "scopes": ["ops:read", "approvals:read", "approvals:decide", "approvals:read_all"], "automation": "interactive",
  "signed_approval_decisions": true, "approval_max_age": 120}]
```

An entry takes every setting of the admin API's app registration (`POST /v1/admin/apps`), with the same names and
values, and the stack registers it with `kelso-gateway admin apps add`, whose registry checks it as it checks the
API's: a setting the API refuses stops the start with the registry's reason.

| Field | Value |
| --- | --- |
| `name`, `redirect_uris`, `scopes`, `automation` | required, as in the API |
| `jwks_file`, `jwks` or `jwks_url` | the app's public keys: a file (relative to the apps file), the key set inline, or an https URL. The gateway fetches a URL through its SSRF guard, which refuses loopback and private hosts, and trusts only the stack's CA, so an app on this machine gives `jwks_file` or `jwks` |
| `grants` | default every grant open to apps: `authorization_code`, `refresh_token`, `token-exchange` (or its URN) |
| `level` | `standard`, the default and the only ceiling an app may have |
| `mint_taint_floor` | `none`, `base` or `high`; required with `agents:mint` |
| `signed_approval_decisions` | `true`: the app approves and rejects held calls of the person it acts for with decisions signed by its registered key ([35](../../../docs/design/35-client-approvals.md)); `approvals:decide` needs it, and `approvals:read_all` needs it and `approvals:decide` |
| `approval_max_age` | seconds a signed decision and its step-up stay valid; default the gateway's (5 minutes) |

The info file lists each app with its `client_id`, and `signed_approval_decisions` and `approval_max_age` when set.

`--policy-rules rules.yaml` adds admin policy rules to the workspace's policy once the connections exist. Some ops
are explicit: no preset allows them, only a rule the admin writes (`github.search.issues` is one), so a suite
that calls one needs such a rule. The file is a YAML (or JSON) list of rules in the policy document's format
([07](../../../docs/design/07-policy-model.md)):

```yaml
- id: dev-search
  match: { op: { id: [github.search.issues] } }
  outcome: allow
```

The stack appends them to the active policy's workspace-wide rules and activates the result as the owner would
(with a passkey step-up when it widens the policy). A rule the gateway refuses stops the start. This exists only
in the dev stack; it changes no preset, so in a real install the op still needs a rule its admin writes.

The info file (also printed) names the gateway (`https://localhost:4902`), the control (`http://127.0.0.1:4915`),
the CA file, the connections and each app's `client_id`. Trust the CA in the app's test process only
(`NODE_EXTRA_CA_CERTS=<ca_file>` for Node), not in your shell profile: it vouches for the service hosts the fakes
stand in for. X.509 name constraints limit it to localhost, loopback addresses and those hosts, its key is in
memory only, and it and its certificates are valid for 30 days. Ctrl-C stops everything and removes the stack's
files and database schema.

The stack can run for days: the gateway keeps the owner's web session for up to 8 h idle and 72 h in all, and the
control signs the owner in again with the virtual passkey when the session has ended anyway.

## The control

Loopback only, JSON bodies, refuses browser requests. It plays the owner and the outside world:

| Route | What it does |
| --- | --- |
| `GET /status` | the stack's info: gateway, connections, apps, the fakes' clock, and each process and whether it runs |
| `POST /consent` `{authorize_url, verdict?, untick?}` | the owner signs in and decides the consent page for an authorization URL; returns `redirect_uri` (with the code) |
| `GET /approvals`, `POST /approvals/{id}` `{verdict, op?}` | pending approvals; decide one as the owner |
| `GET /clock`, `POST /clock/advance` `{seconds}` | the dev clock (below) |
| `POST /scripts/{service}/changes` `{changes: [...]}` | changes a fake applies on its clock (for watches) |
| `GET /scripts/{service}/applied` | what was applied |
| `POST /scripts/{service}/faults`, `/expire-sync`, `/drop-sockets` | service faults |
| `POST /apps/{app}/revoke` | the owner revokes the app's consent |
| `POST /policy/rules` `{rules: [...]}` | the owner adds admin policy rules, as `--policy-rules` does; returns the active `version` |
| `POST /front/drop`, `/broker/restart`, `/gateway/restart` | connection loss and restarts |

## The dev clock

The fakes stamp their items with one clock, and the broker's watches poll on the same one: it follows wall time,
and `POST /clock/advance` moves it ahead (it stays ahead until wall time catches up; it never goes back). After an
advance, every poll that came due runs at once, and its since values match the fakes' timestamps, so a change
scripted ahead of now (`after_s`) arrives as an event without forcing a read. The fixtures keep their January
2026 timestamps, so a new watch doesn't report them as new.

## What an app meets

- The token endpoint and every API call need a `Kelso-Client: <name>` header.
- The token endpoint first answers `401 {"error":"use_dpop_nonce"}` with a `DPoP-Nonce`; retry with the nonce
  and a new client assertion (each assertion's `jti` is spent).
- The session in the token response (`kelso_session`) is a `ws_…` work session.
- An app acts for the user, so a write it holds for approval is the user's own request: the owner can't approve
  it (`own request`) under the shipped presets, and neither can `POST /approvals/{id}`. Approving an app's held
  write needs a rule that allows self-approval; no preset has one yet (an open item).
- `@kelso/sdk-ts/app` does all of the above; `web/packages/sdk-ts/test/app/devstack.test.ts` is a worked example.
  The package isn't published or built yet: an app in another repository uses it from source (a git dependency on
  this repository plus a TypeScript loader such as tsx, or vendored `web/packages/sdk-ts/src`).
- The Gmail fake searches (`google.message.search`, `q`) with Gmail's basic operators: words and `"phrases"`
  (whole words, any script), `from:` `to:` `cc:` `bcc:` (`me` too), `subject:`, `in:`/`label:` (id or name;
  `in:anywhere`), `rfc822msgid:`, `is:unread` `is:read` `is:starred` `is:important`, `newer_than:`/`older_than:`
  (`d`, `h`, `m` months, `y`) on the dev clock, `after:`/`before:` (`newer:`/`older:`; dates at midnight America/Los_Angeles,
  PST or PDT as the date falls, or Unix seconds), `a AROUND n b`, `-`, `OR`, `{ }` and `( )`. A documented
  operator it doesn't implement (`has:`, `category:`, `size:` ...) matches every message, negated or inside an
  `OR` too; any other word with a colon (`re:lunch`) is searched as text. Spam and trash are left out unless
  `include_spam_trash` is set or the query has `in:spam`, `in:trash` or `in:anywhere` as a term of its own (not
  negated, not inside `OR` or a group). Scripted mail is received at its change's time, so `in:inbox
  newer_than:1d` finds it; the fixtures stay in January 2026.
- The Confluence fake's search (`atlassian.confluence.page.search`) serves the CQL the connector builds:
  `mention`, `creator` and `contributor` with `currentUser()` (a mention is the account id in a page's storage
  markup, `<ri:user ri:account-id="…"/>`; contributors are the creator and everyone who saved a version), and
  `lastmodified >= "yyyy-MM-dd HH:mm"` read in the account's time zone (`/user/current` answers it: the connected
  account's is UTC-5). The connected account created the OPS runbook, made the current
  version of "Release process" and is mentioned on ENG's homepage.
- A `mail.received` event names the message (ids, thread id, labels), as it does with real Gmail: read it with
  `google.message.get`.
- Gmail messages carry the headers a reply needs, as Gmail's do: `google.message.get` gives `message_id`, and
  `in_reply_to` and `references` on a reply; pass `thread_id`, `message_id` (as `in_reply_to`) and `references` to
  `google.message.send` to answer. Every fixture has a Message-ID (`<id@sender's domain>`). A message the app sends
  (or a draft it sends) lands in the mailbox with the `SENT` label in its thread, with the Message-ID, Date and From
  Gmail would add, so a `SENT` watch reports it and `rfc822msgid:` finds it.
- A scripted message (`POST /scripts/gmail/changes`, kind `message`) with `thread_id` answers that thread's latest
  message, the app's own replies included: `In-Reply-To` its Message-ID, `References` the thread's ids root first,
  and subject `Re: <its subject>` unless `subject` is given. `in_reply_to` instead names the message answered (and
  joins its thread); `message_id`, `references`, `to`, `cc` and `reply_to` set those headers as given.
- One SSE reader per subscription: a second stream replaces the first, and the SDK's consumer then stops with
  `StreamReplacedError` rather than taking the stream back.
- Several processes sharing one token store must serialise refreshes (see `TokenStore`): a refresh token presented
  twice ends the whole token family.
