# Connecting Google (Gmail, Calendar and Drive)

This guide connects a Google account through your own Google OAuth client, with one of the `google` connector's
[three sign-ins](#three-sign-ins) (manifest
[`api/manifests/google/v1.yaml`](../../api/manifests/google/v1.yaml)). The web admin's setup wizard on the connection's page and `kelso oauth-app setup google` show the same steps from the connector's setup
guide ([`setup.yaml`](../../api/manifests/google/setup.yaml)), with this gateway's exact callback URL filled in. This
page adds why each setting is what it is. Google's console and rules were checked in 2026-12.

## What the connection can do, and the scopes it asks for

The full sign-in (`oauth_app`) asks for these scopes, and no wider ones (no `https://mail.google.com/`, no full `calendar`):

| Scope | Google's category | Used by |
| --- | --- | --- |
| `gmail.readonly` | restricted | reading mail: `google.message.list`, `search`, `get`, `google.thread.get`, `google.label.list`, `google.history.list`, attachments, the mail watches |
| `gmail.send` | sensitive | `google.message.send`, `google.message.attach.send` (mail with staged attachments) |
| `gmail.modify` | restricted | `google.message.labels.update` (archive, mark read, label), `google.message.trash` and `untrash`, the drafts: `google.draft.list`, `get`, `create`, `attach.create`, `update`, `delete`, `send`; it also covers reading and sending |
| `calendar.events` | sensitive | `google.calendar.event.list`, `get`, `create`, `update`, `respond`, `delete`, the calendar watch |
| `calendar.calendarlist.readonly` | sensitive | `google.calendar.list` |
| `drive.readonly` | restricted | `google.drive.file.search`, `get`, `google.drive.file.text.get`, and raw requests to Drive that read (`kelso http <connection> GET /drive/v3/files ...`) |
| `drive` | restricted | raw requests to Drive that write (create, update, copy, upload, delete, share); each needs the raw tier and, unless a pattern classifies it, a person |
| `openid`, `email` | basic | the account's address for a credential without a mail read scope (the identity probe's fallback) |

Agents find files in Drive and read the text of documents (google 1.22.0). Everything else in Drive, such as a file's bytes, sharing
and changes, takes raw requests under the connection ceiling's raw tier
([09 Raw tiers per connector](../design/09-connectors.md#raw-tiers-per-connector)). Enable the Google Drive API in the
project and tick the Drive permissions you want at sign-in (leaving them unticked makes the sign-in report
`scopes_missing`, which only Drive requests feel). A connection created before 1.7.0 lacks Drive's fence
entries: an owner updates it (the connection's page, Connector updates, or `kelso connections refresh <connection>`)
and signs in again with the Drive permissions.

`gmail.modify` covers `gmail.readonly` and `gmail.send`. The narrower scopes are still asked for because Google's
consent screen has a box for each permission: someone who unticks "label mail" keeps reading and sending, and the
sign-in reports `scopes_missing` for the label op only.

### Three sign-ins

The scopes above are the full sign-in's. Two narrower ones ask for a part of them. Choose one in the setup wizard, or
with `kelso connections oauth <connection> --variant <variant>`:

| Variant | Scopes | Can't do | Google's demands on an app offered to the public |
| --- | --- | --- | --- |
| `oauth_app` | all of the above | | verification and a yearly security assessment |
| `oauth_calendar_send` | `gmail.send`, `calendar.events`, `calendar.calendarlist.readonly`, `openid`, `email` | read, label or draft mail, Drive | verification |
| `oauth_mail_files` | `gmail.readonly`, `gmail.modify`, `drive.readonly`, `drive`, `openid`, `email` | the calendar | verification and a yearly security assessment |

One restricted scope puts the whole Google app under the assessment, so give `oauth_calendar_send` an app (a Google
Cloud project) of its own whose Data Access lists only its scopes. An app that only you and people you know use needs
neither, and `oauth_app` is the simplest there. kelso doesn't offer agents an operation the sign-in has no scope for, and
refuses a call that names one (`actor_mismatch`); a raw request outside the scopes fails with Google's 403
(`source_forbidden`). A sign-in that names no variant runs the full one.

**Both parts through two apps** take two connections to one Google account. A broker lets only one of its connections
hold an account and refuses the second sign-in with `account_pinned_elsewhere`. Its operator can allow the second one,
on the broker host and before that sign-in, with the second connection's id (`con_…`, from
`kelso-broker connection list`) in place of `SECOND_ID`:

```sh
kelso-broker connection set SECOND_ID --allow-shared-account=true
```

This gives up a protection for that connection: the refusal keeps a gateway from binding an account you already
connected to another connection with a wider ceiling. With the setting on, the account can be used within the ceilings
of both connections, so give each ceiling only what its part needs
([06 Account pin and the account index](../design/06-broker-protocol-and-grants.md#account-pin-and-the-account-index)).
If you don't need two apps, the full sign-in on one connection avoids it.

**What an app that shows mail and calendars needs.** It reads them and acts through approvals:

- *Read:* every read op above, under `gmail.readonly` and `calendar.events` / `calendar.calendarlist.readonly`.
- *Draft and send through approvals:* the agent or app writes the message, and `google.message.send` (risk 3)
  holds it for an approval that shows the request the broker will send. Nothing is sent before the approval. The
  same goes for calendar writes (`create`, `update`, `respond`: risk 3, and `respond` mails the organizer).
- *Gmail drafts* (`users.drafts`, under `gmail.modify`): `google.draft.create` and `google.draft.update` save a
  draft in the mailbox without sending it (risk 2, so `trusted-writes` runs them at once); the owner can finish and
  send it in Gmail. `google.draft.send` sends a draft at the risk of `google.message.send` (risk 3, outward): its
  input names the draft's version (`version`, from `google.draft.get` or the save) and every recipient, the approval
  shows the recipients, subject and text, and the send is refused (`conflict`) if the draft changed since or its
  recipients differ. The send reads the draft's raw message (`google.draft.raw.get`), checks it, and sends exactly
  those bytes, so a change saved after the check is replaced by the approved version, never sent. While a
  `google.draft.send` is approved and hasn't run, `google.draft.update` and `google.draft.delete` of that draft are
  refused (`conflict`). `google.draft.update` replaces only a draft as kelso writes one (plain text, no
  attachments): a draft with attachments or HTML, such as one composed in Gmail, is refused (`conflict`) rather than
  replaced, since the replacement would drop them. `google.draft.delete` deletes a draft for good (Gmail keeps no
  deleted draft), so it is a floor op that a person approves.
- *Attachments are staged files.* `google.message.attach.send` and `google.draft.attach.create` take the mail's
  fields and `files`, a list of staged files (`kelso call google.message.attach.send to=… subject=… body=…
  files@=report.pdf files@=chart.png`). The approval lists every file with its name, size and hash, and the broker
  sends the staged bytes it verified. Gmail takes at most 35 MB a request, after base64 (about 26 MB of files): it
  refuses a larger mail, which fails with `file_too_large`. The connection's ceiling must allow files.
- *A recipient rule on `google.message.send` holds for every way of sending,* `google.draft.send` and
  `google.message.attach.send` included ([covered ops](../design/07-policy-model.md#covered-ops)). It doesn't hold for
  saving a draft. Every op that saves or sends mail names all its recipients (to, cc and bcc) in the rule field
  `recipient`, so scope one rule to all of them if drafts count too:

  ```yaml
  rules:
    - id: no-outside-mail
      match: { op: { id: ["google.message.send", "google.message.attach.send", "google.draft.*"] }, targets: { recipient: ["partner@outside.example.net"] } }
      outcome: deny
  ```

  Keep the op scope: a call without the target counts as every value, so an unscoped recipient deny would refuse
  every Google op that names no recipient (`google.draft.list`, the reads).
- *Trash, never delete:* `google.message.trash` and `google.message.untrash` (risk 3, like a label change) move a
  message to the trash and back; Gmail deletes mail in the trash after 30 days. No op deletes mail permanently
  (that would need the full `https://mail.google.com/` scope).
- *Deleting events:* `google.calendar.event.delete` is a floor op (a person approves it, seeing the event's title
  and time). It mails nobody by default (`send_updates` `none`); to mail a cancellation, set `send_updates` and
  name every attendee in `attendees`, which policy decides on and the delete checks against the event. `none`
  only skips the mail: an event this account organizes is still cancelled, and removed from the guests'
  calendars. With `external_only` Google mails only the guests who don't use Google Calendar; the approval lists
  the attendees who may get it (not Gmail addresses or the account's own domain).

## The mailbox lock in your policy

When the connection is added, kelso writes one line into the workspace policy, from the connector's defaults:

```yaml
masking:
  locks:
    - { connection: <label>, scope: { mailbox: "*" }, never_pass: [otp, auth_link, auth_mail] }
```

Under it, sign-in codes, sign-in and reset links and whole sign-in mails that kelso recognises don't reach an agent,
whatever other rule would keep them; what the filter can't read there (an attachment's bytes, a message read without its sender or
subject) is withheld too (`[kelso:withheld unreadable]`, `[kelso:withheld unclassified]`). It is an ordinary entry:
`kelso policy show` and the admin's policy page show it, and you may remove it (a loosening, confirmed with a passkey).
Letting such text through (*Sign-in codes, links and keys*, part of *Full access*) removes it as well.
A connection added before this release gets the line once, when the upgraded gateway first starts.

## The Google Cloud project and its consent screen

1. **Project and APIs.** Create a project (or pick one) and enable the **Gmail API** and the **Google Calendar
   API** in it. Without the Calendar API every calendar op fails; without the Gmail API the sign-in ends with
   `account_probe_failed`.
2. **Audience.** Open Google Auth Platform and choose Get started.
   - **Internal**, if the account belongs to your Google Workspace organization: no test users, no verification
     and no 7-day limit. An account outside the organization is refused (`app_blocked`).
   - **External**, for a personal Gmail account or another organization's account. The app starts with publishing
     status **Testing**: add the account to connect under Audience > Test users. Anyone else gets "Access blocked"
     (`access_denied`).
   - **Personal**, if Google offers it and the account to connect is the one that created the app: only that
     account can sign in (any other gets `client_user_mismatch`), with no verification, no unverified-app warning
     and no 7-day limit. The choice is final: a Personal app can't become Internal or External, nor the reverse
     ([Manage App Audience](https://support.google.com/cloud/answer/15549945)).
3. **Data access.** Add the scopes above (the wizard lists them exactly). Google marks the Gmail scopes as
   restricted and the Calendar scopes as sensitive. An app that only you and people you know use doesn't need
   Google's verification for them. Google shows its "Google hasn't verified this app" warning at sign-in instead:
   choose Advanced, then Go to the app. Until the project's brand is verified, the consent screen names the app by
   its domain, not by the app name you gave it
   ([support.google.com/cloud/answer/15549049](https://support.google.com/cloud/answer/15549049)). That is the
   Google Cloud project's configuration, not something kelso sets.
4. **The 7-day limit in Testing.** While an External app's publishing status is Testing, Google ends every sign-in
   7 days after it began: the refresh token stops working, whatever the access token's age. To avoid it, open
   Audience and choose **Publish app** (In production). The app stays unverified. The warning stays, and at most 100
   people can ever sign in with it over the project's lifetime. Google's verification requests for the Gmail scopes
   concern apps offered to the public. Staying in Testing works too, if you sign in again each week.

## An app for Google's MCP servers

**From 1 February 2027 on, agents need this.** Google's terms let an outside AI agent use Gmail, Calendar and Drive only by Google's own MCP
servers from that day, not by its API. That is [Google's rule](https://workspace.google.com/terms/ai-tools/), and kelso has no setting to
ignore it.

**Google makes an exception for internal use**, where an administrator of the Google Workspace has certified it
([Google's terms](https://workspace.google.com/terms/ai-tools/), section 1). kelso doesn't support that exception yet and applies the
rule to every agent. So if your organization meets it, what agents lose below is kelso's limit and not Google's.

The servers let only an OAuth app in that is marked for AI agents. As soon as a connection has the sign-in for them, agents'
calls go there, before that day too; until then they go by the API.

| | What changes |
| --- | --- |
| An agent, the CLI, `kelso mcp`, and every login or app of which nobody said otherwise | needs one of the two ways below; from that day on it reads mail, calendars and files by Google's MCP servers |
| A login or app whose person or an admin stated that no AI agent or model is behind it | nothing: it stays with Google's API. kelso can't check the statement. Don't state it of a program that collects data systematically for an index or for questions to an AI model: Google's terms cover that too |
| A click in kelso's own pages | nothing |

Agents lose that day what kelso has only by the API, though Google's servers have tools for some of it: sending, drafts, labels, the trash, changes of events, attachments of a
mail, the mailbox history, watches for new mail and changed events, and raw requests. The connection's page and `kelso connections show` list it, and
say what is still to do. There are two ways to get the connection ready:

**One app for everything** is the simplest start if you run kelso for yourself and your AI agents are what uses it. Enable the MCP APIs (step 1 below) and tick **Use this
client for an AI-powered agent** when you create [the OAuth client](#the-oauth-client-and-its-redirect-uri). When you add
the connection, tick the setting `one_app`. kelso then uses the one sign-in for Google's API and for its MCP servers. Tick it only if the
client is marked: kelso can't see that, and Google's servers refuse another one.

A connection that you have already gets it on the broker's host (google 1.26.0 or later; update the connection first). Name its
other settings too if you changed them, because this replaces them all. Then sign in again: a sign-in from before isn't used for
the MCP servers.

```sh
kelso-broker credential delete --connection ID
kelso-broker connection set ID --config one_app=yes
```

To take the statement back, run `kelso-broker connection set ID --config one_app=` there: with an empty value a setting is left out. The sign-in
then serves Google's API alone again.

**A second app** keeps the two kinds of use apart, if other programs use the connection too. Add it to the same connection:

1. Enable the MCP APIs you want in the project, beside the APIs themselves: Gmail's (`gmailmcp.googleapis.com`), Calendar's
   (`calendarmcp.googleapis.com`) and Drive's (`drivemcp.googleapis.com`).
2. Create another client under Clients: Application type **Web application**, with **Use this client for an AI-powered agent**
   ticked and the same redirect URI as the first. Leave the first client unmarked: Google asks for a client of its own for each
   kind of use.
3. On the connection's page, set this client under the app for the MCP servers, then sign in there with the **same account**.
   Another account is refused (`account_mismatch`). A connection made before google 1.25.0 is updated first (Connector
   updates, or `kelso connections refresh <connection>`).

**If Google's servers refuse the sign-in**, the call says so, and kelso doesn't use the API instead. Check three things: the client is marked
for AI agents, the MCP APIs are enabled in its project, and every box was ticked at the sign-in. Then sign in again with the command that
the refusal and the connection's health name. An app in Testing loses this sign-in after 7 days like the other one.

Until you have signed in there, calls of Google's MCP servers are refused, and so is every call of an agent from that day on. Without `one_app`, kelso never uses the first sign-in for them.

**Accounts that a product's customers connect** ([managed workspaces](../design/37-managed-workspaces.md#oauth-apps)) use the app that the
broker pool has. Mark it for AI agents at Google, state that once with `kelso-broker pool oauth-app for-agents google --client-id ID`, and every
account connected afterwards works at the MCP servers. Do it before the first customer connects: without it no account can be connected from
1 February 2027 on. An account from before follows when its person connects it again, and in the same way back after `not-for-agents`.

Google counts 5,000 calls a day for each project and server, a search of mail as ten, and the connection's health shows about how many are used.
While kelso holds sign-in codes and links back on the connection, the Gmail server's own tools stay closed, because they don't say what
kelso recognises such mail by; kelso's operations go on.

## The OAuth client and its redirect URI

Create the client under Clients: Application type **Web application**. Under Authorized redirect URIs, add this
gateway's callback URL **exactly as the wizard shows it**: its public origin (`KELSO_ORIGIN`, the issuer in
discovery) followed by `/oauth/callback`. The URL keeps the port when the origin has one, and has no trailing slash:

| Gateway origin | Redirect URI to register |
| --- | --- |
| `https://kelso.example.org` | `https://kelso.example.org/oauth/callback` |
| `https://kelso.example.org:443` (same origin) | `https://kelso.example.org/oauth/callback` |
| `https://kelso.example.org:8443` | `https://kelso.example.org:8443/oauth/callback` |
| `https://gw.tailnet-name.ts.net` | `https://gw.tailnet-name.ts.net/oauth/callback` |

Google accepts https addresses on a public domain name (or `localhost`) only. An IP address or a `.local` name is
refused when the client is saved.

**Brokers that dial their own tunnel origin.** With `kelso-gateway serve --tunnel-listen … --tunnel-origin
https://kelso.example.org:8444`, brokers reach the gateway at the tunnel origin, but Google must send the browser to
the public origin. The gateway names its callback to every broker when the tunnel opens (`Welcome.oauth_callback`).
The broker sends that URL as `redirect_uri` and keeps it in `broker.json` (`oauth_callback`). Register the public
callback only. A broker older than this change sends its tunnel origin's callback instead, and Google answers
`redirect_uri_mismatch`: upgrade the broker.

Then give the broker the client ID and secret, as the wizard's step 2 says: sealed from the web admin, or
`kelso-broker credential set --connection <id> --slot app --client-id <client id>` on the broker host.

## Signing in, and signing in again

Sign in from the connection's page (Test the sign-in), or from a terminal with `kelso connections oauth
<connection>` (it prints the address and a QR code to open on any device). Google lists each permission with its own
box: tick every one. A sign-in with some unticked still connects, with the warning `scopes_missing`, and the ops
that need the missing scopes fail.

**Connect the account first, then allow changes on the broker's host.** The connection's page shows the command for that
once an account is connected. If `kelso-broker ceiling apply --connection <id> --allow-changes` ran first, the first
sign-in in the browser or with `kelso connections oauth` is refused with `widening_requires_local`, unless the broker allows
new connections that much. Then sign in from the broker's host: `kelso-broker oauth start --connection <id>` prints the
address to open. Or make a new connection and connect its account before you allow more. Making the opened connection read
only on its page doesn't help: that narrows its access and leaves the rest of what was opened.

The broker insists on this because the account of a connection is chosen at the first sign-in, which runs through the
gateway. Whoever broke into the gateway could otherwise put another account into a connection you opened.

**Incremental scopes.** kelso asks for the full set it needs on every sign-in (`prompt=consent`, so Google shows
every box and issues a new refresh token), and doesn't use Google's `include_granted_scopes`. So:

- to add a permission you left out, sign in again and tick it. The new credential replaces the old one, and the
  account stays the same (the connection is pinned to it);
- `--scopes` narrows a sign-in for real: the token holds only what was asked and granted, not what an earlier
  sign-in granted. With `include_granted_scopes`, Google would add back every scope the account ever granted to the
  client, and a narrowed connection would quietly widen again.

## When the sign-in stops working

The broker renews the hour-long access token with the refresh token before a call, and before **Check now**. When
Google refuses the renewal (`invalid_grant`), the broker refuses calls and checks with `oauth_refresh_rejected`
without sending them. The connection's health shows **`sign_in_expired`**, with the fix `kelso connections oauth
<connection>` and this explanation from the setup guide:

- the app's publishing status is Testing, and 7 days have passed since the sign-in: sign in again, and publish the
  app to stop it recurring (see above);
- the access was removed at myaccount.google.com/connections;
- the account's password changed (Google ends sign-ins holding Gmail scopes then);
- the sign-in went unused for 6 months.

A renewal refused for the client (`invalid_client`: the client secret was reset or deleted) shows as
`credential_rejected`, and the fix is to give the broker the client's current secret.

### Questions from Google's MCP servers

Google manifest 1.27.0 declares confirmation choice lifetimes for Drive, Gmail and Calendar. The service's question
appears in kelso's approvals, with the exact ordered choices as plain text. Kelso's own policy approval comes first
only when its policy asks. A lasting or unknown-lifetime choice requires permission to change the connection's settings;
others can still choose an offered one-time response or decline. Kelso does not remember a Google permission.

The manifest's seven-day question lifetime and saved-choice coverage come from
[Google's public confirmation guide](https://developers.google.com/workspace/guides/mcp-elicitation).
The page shows that documented coverage; Google's policies may still require another question. An expired answer is
refused without starting a replacement call. Pending questions and results survive a gateway restart within their
retention, but an outcome the broker did not record remains unknown and must not be repeated automatically.

This path supports finite-choice confirmations. Data-entry forms, URL interactions,
file transfers, keeper callbacks and pre-decision lookups are explicitly unsupported. See
[service approvals](../design/08-approvals.md#the-services-own-question) for retention, limits and result access.
