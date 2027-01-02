# 32. Mail beyond Google: IMAP and SMTP, Microsoft, Proton Mail Bridge, forwarding-only intake

> **State:** the mail connector over IMAP and SMTP, forwarding-only intake and reading mail at Microsoft are built.
> Changing and sending mail at Microsoft, sign-in with OAuth over IMAP and [JMAP](#later-connectors) are not
> ([Build state](#build-state)). The broker's mail transport is
> [ADR-0060](../adr/0060-mail-transport-in-the-broker.md).

The Google connector reads and sends mail through Gmail's REST API. This document covers mail for everyone else:

1. a **generic mail connector** (`mail`) over IMAP and SMTP, for any provider that offers them;
2. **Proton Mail** through Proton Mail Bridge, with the broker on the machine where Bridge runs;
3. **forwarding-only intake**: the user forwards only the mail they choose, and kelso sees nothing else;
4. **Outlook.com and Microsoft 365** through Microsoft Graph, with a connector of its own (`microsoft`);
5. a later connector (JMAP).

The rules of the rest of the design hold unchanged: the gateway never holds a credential
([02](02-architecture.md#design-rules-that-hold-everywhere)), the broker runs only signed grants against its own
broker-local state ([06](06-broker-protocol-and-grants.md)), every op is classified and decided by the same policy
([07](07-policy-model.md), [30](30-agent-permissions.md), [31](31-rules-and-reach.md)), and everything received is
untrusted content for the pipeline ([10](10-content-pipeline.md)).

## Design rules

- **Few general settings with plain defaults.** A mail connection has the settings below
  ([Settings](#settings)); each has a default that works for most servers.
- **No hard-coded caps and no per-vendor transport special cases** beyond what a protocol requires.
  A small sourced table beside the manifest supplies editable form defaults and password/setup help, without
  external address lookup; it does not change transport rules or admit servers. Limits come from the
  server where the protocol advertises them (SMTP `SIZE`, RFC 1870; IMAP `APPENDLIMIT`, RFC 7889) and from the
  existing workspace and broker settings ([25](25-files.md), [06 Ceiling](06-broker-protocol-and-grants.md#ceiling)).
  Folder roles come from IMAP `SPECIAL-USE` (RFC 6154), not from known folder names. Provider hosts are settings,
  not a list in the manifest.

## Words

| Word | Meaning |
|---|---|
| **Mail connector** | The connector `mail`: one IMAP account and, optionally, the SMTP submission server that sends as it. |
| **Mail action** | A grant action of kind `mail` (new): one IMAP or SMTP verb from a fixed set the broker implements once. |
| **Verb** | One of the broker's mail requests (`imap.fetch_meta`, `smtp.submit`, …), with a fixed classification. The gateway never sends IMAP or SMTP text; it sends a verb and its arguments. |
| **Message ref** | `{folder, uidvalidity, uid}`: the only stable name of a message in IMAP. A message under one ref never changes its bytes (IMAP messages are immutable; flags aside). |
| **Intake connection** | A mail connection used only to receive forwarded mail: read-only ceiling, limited to its intake folder, no SMTP. |
| **Forwarder** | The service that forwards the user's chosen mail into an intake mailbox (Gmail, Outlook, Proton, Fastmail, …). |

## Why the broker needs a mail transport

Every connector so far speaks HTTP: grants carry an `http-action` with a request hash over method, URL, headers and
body ([06 Request hash](06-broker-protocol-and-grants.md#request-hash)), the fence is a list of URL prefixes, and the
broker's verification order checks routes. IMAP and SMTP are stateful line protocols over a long-lived TLS
connection. Three options were weighed:

| Option | Verdict |
|---|---|
| A sidecar that turns IMAP into HTTP (an IMAP-to-REST bridge) and an ordinary HTTP connector over it | rejected: the sidecar would hold the credential outside the broker, and the broker's route checks would check the sidecar's API, not what reaches the mail server |
| Raw IMAP commands in the grant, hashed as text | rejected: an IMAP command line is easy to smuggle into (literals, quoting, `BODY[]` vs `BODY.PEEK[]` setting `\Seen`), and classifying free command text is the problem the raw HTTP tier had to solve with patterns |
| **A fixed set of mail verbs implemented in the broker**, each with a fixed classification, the gateway sending structured arguments only | **chosen**: the same shape as the poll specs' cursor kinds ("a fixed set the broker implements once", [23](23-events-and-watches.md#poll-specs)); the broker builds every command itself, so quoting, literals and read-only access are its own |

The verbs are protocol-level, not per provider. A later JMAP connector is plain HTTP and needs none of this
([Later connectors](#later-connectors)).

## The broker's mail transport

### Fence entries and TLS

The fence gains two schemes, filled from connection settings like any `{config.*}` fence
([09](09-connectors.md#manifest), [26](26-owner-confirmed-connections.md)):

```yaml
# api/manifests/mail/v1.yaml (excerpt, proposal)
config:
  - { name: imap_host, pattern: "<dns name or IP literal>", description: "IMAP server" }
  - { name: imap_port, pattern: "<1-65535>", default: "993" }
  - { name: imap_tls, pattern: "implicit|starttls", default: implicit }
  - { name: smtp_host, pattern: "<dns name or IP literal>", optional: true }
  - { name: smtp_port, pattern: "<1-65535>", default: "465" }
  - { name: smtp_tls, pattern: "implicit|starttls", default: implicit }
  - { name: tls_pin, pattern: "sha256/<base64 SPKI hash>", optional: true }
fence:
  default:
    - "imap://{config.imap_host}:{config.imap_port}"       # the slot's IMAP server
    - "submission://{config.smtp_host}:{config.smtp_port}" # only when smtp_host is set
```

- **TLS is always on.** Implicit TLS (993, 465) is the default, as RFC 8314 recommends. `starttls` is allowed for
  servers that offer only that, and then the upgrade is required: a server that doesn't announce `STARTTLS`, or
  refuses it, fails the connection (`tls_required`); there is never a plaintext fallback. After `STARTTLS` the broker
  discards anything the server sent before the handshake and asks for capabilities again (the STARTTLS command
  injection class of bugs).
- **TLS 1.2 or later**, certificates checked against the system roots and the configured host name (RFC 7817's
  rules for mail).
- **Pinning.** With `tls_pin` set, the server's leaf SPKI hash must equal it, and the system roots are not consulted.
  This is for servers with their own certificate (Proton Mail Bridge, a home server). A pin is fence-shaping state:
  set at creation, changed only by the local operator or with an owner confirmation
  ([26](26-owner-confirmed-connections.md)), like a host.
- **SSRF guard as for HTTP** ([06 Outbound](06-broker-protocol-and-grants.md#outbound)): resolve, check, connect to
  the checked address. Loopback and private addresses only when the local operator allowed the host
  (`--allow-private-host`) and the fence names it: Bridge's `127.0.0.1` is exactly that case.
- **Plain settings, owner-confirmed.** A mail host is config the fence uses, so a connection created from the admin
  carries an owner confirmation ([26](26-owner-confirmed-connections.md#2-owner-confirmations-for-other-hosts)); the
  manifest declares no well-known hosts. Setup may prefill the hosts from the domain's DNS SRV records (RFC 6186) as
  a suggestion the owner confirms; nothing is looked up per vendor.

### Credentials and sign-in

| Variant | Slots | On the wire |
|---|---|---|
| `password` | `login`, `password` (an account password, an app password or a Bridge password) | SASL `PLAIN` (RFC 4616) after TLS; `LOGIN` only when the server offers no `AUTH=PLAIN`, and never before TLS |
| `oauth2` | the OAuth token, refreshed by the broker | SASL `OAUTHBEARER` (RFC 7628) where the server announces it, else `XOAUTH2` |

- **OAuth without a vendor list.** The `oauth2` variant's authorize URL, token URL and scopes are connection
  settings, prefilled from the provider's OAuth server metadata (RFC 8414) when the owner names the issuer, and
  confirmed by the owner like a host (the token URL goes into the fence's `oauth` slot). The existing broker OAuth
  machinery runs the flow ([06 OAuth apps](06-broker-protocol-and-grants.md#oauth-apps-and-callback-routing)); the
  owner brings their own OAuth client, as for every connector in the open build. Gmail (scope
  `https://mail.google.com/`) and Microsoft (Exchange Online and Outlook.com, where basic authentication for IMAP
  was
  [retired](https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/deprecation-of-basic-authentication-exchange-online))
  are reached this way; nothing in kelso names them.
- **Passwords are ordinary credentials** ([31](31-rules-and-reach.md#decisions)): set with
  `kelso-broker credential set` or sealed from the admin, with the form's plain warning that an app password is
  better than the account password.
- **One credential for IMAP and SMTP by default.** A server that wants other SMTP credentials gets a second slot
  (`smtp`); lint keeps each slot to its own fence entry.
- **Account pin.** The identity probe is a successful IMAP authentication; the account id is
  `lower(login)@imap_host` (the server is part of the account, since a login means nothing without it). With an SMTP
  slot, the probe also authenticates to the submission server and stores nothing until both succeed. A server the
  broker can't reach is refused `endpoint_unreachable`, naming it
  (`submission://smtp.example.com:465: connect timeout (no answer in 8s)`), not `account_probe_failed`: a connect
  takes at most `connect_timeout` (8 s by default) and each server's sign-in at most `sign_in_timeout` (12 s), so
  with the defaults `kelso-broker credential set` answers inside its control socket's minute and Check now inside
  the gateway's `--check-timeout` (25 s) ([06](06-broker-protocol-and-grants.md#identity-probe)). An owner who
  raises them for a slow server raises `--check-timeout` with them, above two sign-ins. Some networks drop outbound
  465 and 25 and pass 587: the connection then uses `smtp_port=587`, `smtp_tls=starttls`.
- **Sender addresses** (`from`): the addresses the connection may send as, set at creation and part of the
  connection record. They decide as whom mail leaves, so they are fence-shaping: widened only by the local operator or
  an owner confirmation. The broker refuses an SMTP envelope sender or a `From:` header outside the list
  (`sender_not_allowed`); the server's own sender checks still apply after that.

### Verbs

The grant gets a new action kind:

```cddl
action = http-action / mcp-action / credential-action / stream-action / mail-action

mail-action = {
  k: "mail",
  op: tstr,                      ; "mail.message.get@1"
  slot: tstr,                    ; "default" or "smtp"
  verb: tstr,                    ; one of the verbs below
  rh: bstr .size 32,             ; SHA-256(dCBOR(["kelso-mail-v1", verb, args, body]))
  ? dh: bstr .size 32,
  ? xfer: "upload" / "mime_part", ; 25 Files: an upload body, a downloaded attachment part
  ? up: upload
}
```

`args` is the verb's canonical argument map (folders as UTF-8 names, refs, flag lists, search criteria as a tree);
`body` is the SHA-256 of an APPEND or DATA body, or the upload digest of [25](25-files.md#grant-and-broker).

| Verb | IMAP or SMTP the broker sends | Class |
|---|---|---|
| `imap.list` | `LIST "" "*" RETURN (SPECIAL-USE STATUS (MESSAGES UIDNEXT UIDVALIDITY))` (plain `LIST` and `STATUS` where the server lacks the extensions) | read |
| `imap.status` | `STATUS` of one folder | read |
| `imap.search` | `EXAMINE`, then `UID SEARCH` built from a criteria tree (from, to, subject, text, since, before, flags, header, uid range) | read |
| `imap.fetch_meta` | `EXAMINE`, `UID FETCH` of `FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODYSTRUCTURE BODY.PEEK[HEADER]` | read |
| `imap.fetch_text` | `EXAMINE`, `UID FETCH BODY.PEEK[<section>]<0.n>` of the text parts the gateway names | read |
| `imap.fetch_raw` | `EXAMINE`, `UID FETCH BODY.PEEK[]` (the whole message) | read |
| `imap.fetch_part` | `EXAMINE`, `UID FETCH BODY.PEEK[<section>]`, decoded from its transfer encoding as it streams (`xfer: mime_part`) | read |
| `imap.changes` | `EXAMINE`, `UID SEARCH UID <n>:*` (and `CHANGEDSINCE` with CONDSTORE, RFC 7162, where offered) | read |
| `imap.store_flags` | `SELECT`, `UID STORE ±FLAGS.SILENT` | write |
| `imap.move` | `SELECT`, `UID MOVE` (RFC 6851); without MOVE, `UID COPY`, `UID STORE +FLAGS (\Deleted)`, `UID EXPUNGE` | write |
| `imap.append` | `APPEND` with flags and the body as a literal | write |
| `imap.expunge` | `SELECT`, `UID STORE +FLAGS (\Deleted)`, `UID EXPUNGE` (RFC 4315) of the named UIDs only, then `UID SEARCH UID` of them: the answer lists only the UIDs gone | write, destructive |
| `smtp.submit` | `MAIL FROM`, `RCPT TO` per recipient, `DATA` (or `BDAT`) with the body | write, outward |

- **Reads can't change the mailbox.** Every read verb opens its folder with `EXAMINE` and fetches with
  `BODY.PEEK`, so reading never sets `\Seen`. A connection with `access: read` accepts read verbs only (step 8).
- **No verb expunges what it didn't name.** Plain `EXPUNGE` removes every `\Deleted` message in a folder, including
  ones the user marked elsewhere, so the broker uses `UID EXPUNGE` only. A server without UIDPLUS gets no
  `imap.expunge` and no `imap.move` fallback: ops that need them answer `unsupported` with the missing capability
  (protocol-required, not a vendor case).
- **Step 8** checks that the verb is one of the op's declared verbs (the manifest lists them as the op's `routes`,
  `{ verb: imap.fetch_meta }`) and that its class is not weaker than the grant's `cls`; a destructive verb
  (`imap.expunge`) under a grant without the destructive effect removes drafts only (flagged `\Draft`, which
  `imap.store_flags` can't set).
- **Folder limit** (setting `folders`, default every folder): a comma-separated list of folder names, each optionally
  ending in `/*` for its subfolders (`INBOX, Archive/*`), limits every folder a verb names; an intake connection gets
  its intake folder only. It is connection config, so widening it takes the local operator or an owner confirmation,
  like a host.
- **What the broker returns** is the verb's result in a fixed JSON shape (`pkg/mailwire`), built from what the IMAP
  and SMTP libraries parsed ([ADR-0060](../adr/0060-mail-transport-in-the-broker.md)), with the tagged status
  (`ok`, `no`, `bad`) and the server's response code, never its free text. The gateway never parses IMAP. Results pass
  the leak scan for every secret of the connection, as HTTP responses do.
- **Receipts** keep their shape; `st` carries the SMTP reply code of the last command, or 0 for IMAP; the tagged
  status is part of the result, whose hash the receipt carries (`respd`).

### Sessions

- The broker keeps a small pool of authenticated IMAP sessions per connection, reused across grants, with `NOOP`
  to keep them alive. A verb runs on one session from `EXAMINE`/`SELECT` to its last response; sessions are never
  shared between connections.
- **`max_sessions`** (setting, default 4) bounds the sessions a connection holds, IDLE sessions included. Servers
  limit concurrent sessions per account; 4 leaves room for the user's own clients on every server we know of, and the
  owner can raise or lower it.
- SMTP sessions are opened per submission and closed after it.

### Unreachable servers

Every verb, not only the identity probe, connects through the same dial: the netguard dialer, within the
connection's `connect_timeout` (8 s by default). A server the broker can't reach (the host name doesn't resolve, the
connection is refused, no route, no answer in time, or the request's deadline passed first) ends the verb with
`endpoint_unreachable` before any byte of it left, `ExecResult.refusal_detail` naming the endpoint as the fence has
it and how the connect failed (`submission://smtp.example.com:465: connect timeout (no answer in 8s); check the
host, the port and the broker host's network`). The broker builds that text from the connection's config and its own
dial, never from a server's answer, the login or the password. The caller gets `broker_refused` with that refusal
and a detail that says nothing was sent.

The refusal is signed like any other (the receipt's `out` is `refused`, its `ref` `endpoint_unreachable`), and a
refused verb ran nothing, so an approved run's grant for it goes back to the statement, as for `rate_limited`
([06 Held requests](06-broker-protocol-and-grants.md#held-requests)), once that signed receipt verifies and names
the grant and its request (a frame without it keeps the grant counted): the statement's `n` counts only the verbs a
server may have seen (the run's reads before it stay counted). The run still ends at the refusal and the approval is
`failed` with it, as for any refused verb, so a send is asked for again once the server is back. Only the connect
counts: a failure after it (a session cut off during `DATA` or `APPEND`, a server that stops answering) is
`upstream_error` or an unknown outcome, never `endpoint_unreachable`, and its grant stays counted, since bytes may
have reached the server. A watch's poll that can't reach its server backs off as for any transport error
([23](23-events-and-watches.md#cadence-budgets-and-backoff)); its source isn't marked failing.

## The mail connector

### Ops

Op names follow Google's, so policies, the [30](30-agent-permissions.md) categories and the agent interface read
the same (`google.message.get` ↔ `mail.message.get`). Risks, effects, `bind`, `covers`, `reads` and `locks` are
Google's wherever the op exists in both.

| Op | Google counterpart | Kind, risk, effects | Verbs |
|---|---|---|---|
| `mail.folder.list` | `google.label.list` | read 1 | `imap.list` |
| `mail.message.list` | `google.message.list` | read 1 | `imap.search`, `imap.fetch_meta` |
| `mail.message.search` | `google.message.search` | read 1 | `imap.search`, `imap.fetch_meta` |
| `mail.message.get` | `google.message.get` | read 1 | `imap.fetch_meta`, `imap.fetch_text` |
| `mail.thread.get` | `google.thread.get` | read 1 | `imap.search` (by `Message-ID`, `References` and `In-Reply-To` headers, or `THREAD=REFERENCES`, RFC 5256, where offered), `imap.fetch_meta` |
| `mail.changes.list` | `google.history.list` | read 1 | `imap.status`, `imap.changes` |
| `mail.attachment.download` | `google.mail.attachment.download` | read 1, `transfer: download` | `imap.fetch_meta` (declared read of `mail.message.get`), `imap.fetch_part` |
| `mail.draft.list`, `mail.draft.get`, `mail.draft.raw.get` | the same `google.draft.*` | read 1 | in the drafts folder: `imap.search`, `imap.fetch_meta`, `imap.fetch_text`; raw: `imap.fetch_raw` |
| `mail.message.flags.update` | `google.message.labels.update` | write 3 | `imap.store_flags` |
| `mail.message.move` | (labels) | write 3 | `imap.move` |
| `mail.message.trash`, `mail.message.untrash` | the same | write 3 | `imap.move` to or from the `\Trash` folder |
| `mail.draft.create`, `mail.draft.attach.create` | the same | write 2 (`attach`: outward, as Google's) | `imap.append` to the `\Drafts` folder with `\Draft` |
| `mail.draft.update` | the same | write 2 | `imap.append`, `imap.expunge` of the old UID |
| `mail.draft.delete` | the same | write 3, destructive, irreversible | `imap.expunge` |
| `mail.message.send`, `mail.message.attach.send` | the same | write 3, outward | `smtp.submit`, then `imap.append` to `\Sent` |
| `mail.draft.send` | the same | write 3, outward | `imap.fetch_raw` (declared read), `smtp.submit`, `imap.append` to `\Sent`, `imap.expunge` of the draft |

- **A write reads the message it changes first.** Flags, move, trash, untrash, draft update and delete read the
  message (`mail.message.get`, or `mail.draft.get` for a draft) as a declared read before any verb of their own, with
  the body a read returns (`max_body_chars`), and the gateway screens every write's declared reads as a download's: a
  message the content filter withholds whole (an `auth_mail` one under a never-pass lock) refuses the call
  `withheld_by_filter` and nothing is changed. A message an agent may not read is one it can't touch either; a
  guessed ref gets no further than a read would. So a sign-in message can't be moved into the drafts folder and sent
  from there: the draft send's read of its bytes (`mail.draft.raw.get`, whose `From` and `Subject` the filter reads)
  is screened the same way. A reply names only the answered message's `Message-ID` and reads nothing of it.
- **A reply carries the thread's chain** (manifest 1.6.0, Google's 1.12.0). The send and draft writes take
  `references` beside `in_reply_to`: the answered message's `references` as `mail.message.get` lists them, root
  first. The reply's `In-Reply-To` is `in_reply_to`, and its `References` those ids then `in_reply_to`, each once,
  as RFC 5322 3.6.4 builds it; without `references` it is `in_reply_to` alone (a reply before 1.6.0 had only
  that, so a mailer that threads by `References` started a new conversation under the root). Each id must be a
  msg-id (`<id@host>`, 900 octets at most, no spaces, controls or brackets inside), so none can carry a header; there
  are at most `max_items` of them (the same setting that bounds the `references` a summary lists, so a summary's
  list always fits), refused without `in_reply_to`, and the header writes one id a line, each line inside RFC 5322's
  998 octets. The ids are input, not reads: the write reads nothing of the messages they name, so a reply reaches no
  content the never-pass lock or an intake connection's check withholds; it can only repeat ids the agent already
  has, which a read screened as free text (the sender's claim, [Ops](#ops)). Both connectors build the chain with
  the same kit code (`kit.MailReplyReferences`).
- **No permanent delete op**, as for Google: trash moves to the `\Trash` folder. A server without a `\Trash`
  special-use folder needs the `trash_folder` setting, else trash answers `unsupported`.
- **Message refs are the ids.** An op's id field is the ref `folder/uidvalidity/uid`, canonicalised by the
  connector; a ref whose `uidvalidity` no longer matches is `not_found` (the folder was rebuilt), never another
  message.
- **Folders and keywords as labels.** Output carries `labels`: the folder, plus `\Flagged`, `\Seen` and keywords, so
  label-scoped data rules and the default never-pass lock
  (`{ scope: { mailbox: "*" }, never_pass: [otp, auth_link, auth_mail] }`) apply unchanged.
- **Field maps** are Google's: every text the sender wrote is free text, addresses are `pii: email`, `from.address`
  is the only author. The From header is still the sender's claim; see [sender authenticity](#sender-authenticity).
- **Thread identity in every summary** (manifest 1.5.0, Google's 1.11.0): message list, search, get and thread
  reads (and this connector's draft reads; Google's drafts keep their own `in_reply_to`) carry `message_id`,
  `in_reply_to` and `references`, the msg-ids (`<id@host>`, 900 octets at most) the `Message-ID`, `In-Reply-To` and
  `References` headers name, in order and each once; comments and quoted strings, with any id inside them, and other
  text (an old mailer's phrase) are dropped, in time linear in the header. **They are claims, never identity:**
  any sender writes any id, so a message can name a real conversation's ids to join it, or copy another message's
  `message_id`. They are screened as free text and authored by `from.address` (untrusted like the subject), and a
  consumer that groups by them (an app's thread view) shows the grouping as the sender's claim: it never lets a
  message borrow a conversation's trust, sender or approvals because it names that conversation, and never takes
  an id to be unique. `references` lists at most `max_items` ids: the root and the nearest ancestors, as RFC 5322
  3.6.4 trims it. Both connectors read them with the same kit code (`kit.MailMessageIDs`, `kit.MailReferences`), so
  a message reads alike through either; `mail.thread.get` reads them the same way to search the conversation (its
  own id, the root and the nearest, 50 at most).
- **Cuts say so** (manifest 1.7.0, Google's 1.13.0; [09 Cut lists](09-connectors.md#cut-lists)).
  `mail.thread.get` pages as `google.thread.get` does: `limit` (default and at most `max_items`) and `cursor`, the
  newest messages first and oldest first within a page, `next` back to older ones by UID. Whatever else a bound
  cuts is named in `truncated` with how many there are: addresses past `max_recipients`, `references` past
  `max_items`, attachments and links past 100, a body or hidden text past `max_body_chars` (`null` when the server
  cut a part at the bytes asked for or the message has more than 8 text parts, so the length isn't known), and a
  subject, display name or signal header value past `max_body_chars` (fixed 500, 200 and 1000 characters before,
  cut without a sign), each on the object that holds it.
- **The spoofing flag reads alike on both connectors.** Every address of a summary (`from`, `to`, `cc`,
  `reply_to`) carries `name_shows_other_address` when its display name holds another address than its own, an "@"
  look-alike, or an "@" with a bidirectional control (`"ceo@corp.example" <x@evil.example>`); "." look-alikes
  (`ceo@corp．example`) read as ".". It is checked on the decoded name before the name is cut at `max_body_chars`
  (`kit.MailNameShowsOtherAddress`, the Google connector's check; every address in the name counts). A
  mailbox whose address isn't valid has an empty `address` and no flag, on both. On an intake connection the summary
  also carries `forwarded` and `sender_auth` ([sender authenticity](#sender-authenticity)); a direct mailbox has no
  forwarder's record to report, on either connector.
- **Raw tier**: none at first.

### Drafts and draft send: what is approved is what is sent

`google.draft.send` sends exactly the bytes its declared read checked and its preview showed
([google 1.6.0 and 1.9.0](../../api/manifests/google/v1.yaml)). The IMAP version keeps the same guarantee and is
simpler, because an IMAP message never changes under its ref:

1. **Preview and decision.** `mail.draft.send {id: ref, to, cc, bcc}` reads `mail.draft.raw.get` as a declared read
   (screened as that op's output). The card shows the parsed bytes; the statement binds the ref, the recipients
   and the draft's `sha256`. That value, which `mail.draft.raw.get`, `mail.draft.create` and `mail.draft.update` give,
   is keyed: HMAC-SHA-256 over the connection, the draft's ref and the SHA-256 of the raw bytes, under a key derived
   from the workspace's MAC key (`kit.ContentTag`). It names exactly that draft with those bytes, and only the
   gateway can compute it: the `raw` beside it is screened, so a plain digest wouldn't be of what the caller sees. A
   plain digest is refused, and so is the value of another draft. A draft saved on a server that doesn't say its id
   (no UIDPLUS) has no value until `mail.draft.raw.get` reads it.
2. **Run.** The op reads the draft again by the same ref (`imap.fetch_raw`) and checks its bytes against the approved
   `sha256`; any difference is `conflict`, nothing is sent. After a rotation of the MAC key the value still checks for
   the key's overlap ([ADR-0053](../adr/0053-mac-and-data-key-rotation.md)); then it is a `conflict` too, and the
   caller reads the draft again. A changed draft is a new UID in any case (a client saves a
   new message and expunges the old), so the ref no longer reads.
3. **The bytes sent** are a fixed function of the checked bytes: the `Bcc:` header removed (its addresses go only
   into `RCPT TO`) and the `Message-ID` replaced by a new one at the sender's domain, derived from the approved
   `sha256` (in the old field's place, or added at the end of the header when the draft has none; an id derived from
   the bytes themselves would let a recipient, who holds every byte but the `Bcc:` field, confirm a guess of who else
   got it), nothing else touched. A send repeated with the same approved `sha256` has the same `Message-ID`; a draft
   read again after a rotation of the MAC key has another `sha256`, so a send approved then has another `Message-ID`.
   The copy saved to Sent is the draft's bytes with the same new `Message-ID` (its `Bcc:` kept). The new id keeps the sent message apart from the draft on a server that keeps one message per
   `Message-ID` ([Gmail](#draft-send-on-gmail)); most mail clients give a message a new id on sending too. The
   statement binds both hashes, and the card's note says "The Bcc field is removed before sending and the message
   gets a new Message-ID"; the result's `message_id` is the new one. The recipients in `RCPT TO` are the parsed
   `To`, `Cc` and `Bcc` of the checked bytes and must equal the bound ones.
4. **The SMTP grant** hashes the envelope and the body: `args` holds the envelope sender and the sorted recipients,
   `body` the SHA-256 of the DATA bytes. The broker checks the whole body against that hash before it connects (as
   built; with attachments it will stream the body and hold back the final `CRLF.CRLF` until the hash and size
   match, the upload rule of [25](25-files.md#grant-and-broker)); on a mismatch it drops the connection without
   ending DATA, so the server never accepts a partial message.
5. **Exactly once.** `smtp.submit` is `at_most_once`. A connection lost after the end of DATA but before the reply is
   `unknown` in the receipt and the call; it is never retried.
6. **After sending**, the message is appended to the `\Sent` folder (setting `save_sent`, default on; some servers
   file submitted mail themselves, and the owner turns it off there) and the draft is expunged by UID. Both are
   separate, audited steps; a failure there leaves the mail sent and says so. The op doesn't take the server's `OK`
   for the expunge: the broker searches the folder for the UID again after `UID EXPUNGE` and `imap.expunge` lists only
   the UIDs that are gone, so a draft the server kept reads as kept, and the result's `notes` say the draft is still
   in the drafts folder (the mail is sent either way). `mail.draft.update` answers `old_removed: false` and
   `mail.draft.delete` answers `deleted: false` with a note in the same case.
7. **Locks** as Google's: an approved or executing send holds `mail.draft` on the ref, so update and delete are
   refused meanwhile.
8. **Grants.** The draft's read is a declared read (not counted), made and checked before any verb of the op's own,
   so a refused read or a changed draft sends nothing; every other step is a verb under the call's approval. The
   statement's `n` is the number of verbs the op declares (four: `imap.list`, `smtp.submit`, `imap.append`,
   `imap.expunge`), an upper bound: the run sends each at most once, finds the drafts and sent folders with one
   `imap.list` when neither is a setting, and sends none where both are. `mail.message.send` (three),
   `mail.draft.create`, `mail.draft.update`, `trash` and `untrash` count their verbs the same way; `move`,
   `flags.update` and `draft.delete` are `wire: single`, one grant. The gateway refuses a verb a mail write's run
   sent already, before signing a grant.
9. **An approved run waits for its rate.** The broker holds each verb of an approved run until its connection rate
   and `imap` group have a token, within the verb's deadline, instead of refusing it `rate_limited`; the verbs after
   it wait behind it, calls and polls alike ([06 Held requests](06-broker-protocol-and-grants.md#held-requests)). So
   on a busy connection a send's submission and its sent copy each wait their turn, and the send ends with its copy
   saved. A verb the broker refuses all the same (busy, a wait longer than its 20 s hold, the broker stopping) ran
   nothing: its grant goes back to the statement and the run sends it again under a fresh grant when the wait is
   short, as any run's pacing does. Only a wait past the hold still ends that step: refused before the submission,
   the call fails with nothing sent (`rate_limited`, with `retry_after`); refused after it, the mail is sent and the
   result's notes say the sent copy wasn't saved or the draft wasn't removed. The call's entry then names the
   refused grant's outcome (`last`, [12](12-audit-log.md#reconciliation)), so it reconciles with that verb's receipt.
   (Until this change the broker held nothing and the statement counted every grant, so such a run was never
   paced.)

#### Draft send on Gmail

Gmail's IMAP shows labels as folders ([IMAP extensions](https://developers.google.com/gmail/imap/imap-extensions)):
a message in Drafts is one message with the `DRAFT` label, and `[Gmail]/Drafts` (localized names, marked `\Drafts`
by SPECIAL-USE) is that label. Expunging a message from a label folder removes the label; what happens to a message
expunged from its last visible folder is the account's "When a message is marked as deleted and expunged from the
last visible IMAP folder" setting (archive by default), and "Auto-Expunge" (on by default) expunges as soon as a
message is flagged `\Deleted`
([IMAP settings](https://developers.google.com/workspace/gmail/api/reference/rest/v1/ImapSettings),
[client settings](https://support.google.com/mail/answer/78892)). The broker's `UID EXPUNGE` removes the named UID
with either setting.

Gmail also keeps one message for copies with the same `Message-ID` (and headers): the copy it files in Sent for mail
submitted through `smtp.gmail.com`, a copy delivered to the sender, and an `APPEND` of the same bytes all become the
one message, with one more label
([a Gmail engineer on duplicate detection](https://bugzilla.gnome.org/show_bug.cgi?id=599230)). That is why
`mail.message.send`'s Sent copy and its submission read back as one message, and why, in a test against Gmail, a
draft sent with its own `Message-ID` became one message labelled `DRAFT` and `SENT`: Gmail answered the draft's
`UID EXPUNGE` OK and kept it in Drafts, flagged `\Deleted`, a plain IMAP client's `UID EXPUNGE` too, and the copy
delivered to the sender never showed in INBOX. Gmail does not delete a draft by itself when mail with its
`Message-ID` is sent over SMTP: only its own web and API send do. So the sent message gets a new `Message-ID` (step
3 above) and stays a separate message; the draft, then only in Drafts, expunges like any other (as
`mail.draft.update` and `mail.draft.delete` did in the same run), and the check after the expunge catches any server
that still keeps it. With `save_sent` on, Gmail's own Sent copy and kelso's merge into one message, as for
`mail.message.send`; turning `save_sent` off on Gmail saves the `APPEND`. The Dovecot tests model a server that
answers `UID EXPUNGE` OK and keeps the message (`conformance/fakes` `KeepExpunged`); no test server dedupes by
`Message-ID`, so that half rests on the live run and Gmail's documented behaviour.

`mail.draft.update` appends the new draft, then expunges the old UID: two steps, with the new ref in the output. A
server without UIDPLUS refuses update and delete (`unsupported`) rather than leave or remove the wrong message.

### Attachments

- **Incoming attachments are handles.** `mail.message.get` lists parts with their section number, name, type and
  size from `BODYSTRUCTURE`, each with a download handle ([25 Handles](25-files.md#handles)).
  `mail.attachment.download` binds the message ref and the section; the broker fetches the part with
  `BODY.PEEK[<section>]`, decodes base64 or quoted-printable as it streams, and caps it at the workspace's
  `files.max_bytes`. A ref under one `uidvalidity` can't change, so the binding is route-like, as Gmail's.
  Screening, types, taint and delivery are the download rules of [25](25-files.md), unchanged.
- **Outgoing attachments use the upload seam.** `mail.message.attach.send` and `mail.draft.attach.create` take
  `files: [{stage}, …]` like Google's. The gateway builds the MIME message (prefix, gaps, suffix) and the broker
  encodes each staged file `base64_mime` as it streams, verifying hashes before the end
  ([25 Grant and broker](25-files.md#grant-and-broker)). For `imap.append` the literal's size must be known first;
  the broker computes it from the grant (`psz + Σ encoded sizes + gaps + ssz`), since base64 MIME lines have a fixed
  length. The limit is the server's: SMTP `SIZE` and IMAP `APPENDLIMIT` when advertised (refused before the decision
  as `file_too_large`), otherwise the server's own refusal.

Built (manifest 1.4.0):

- **Reading.** `mail.message.get` lists each attachment part with its section, name, type and size, and a download
  reference (`download: {op: mail.attachment.download, args: {id, part}}`). The download op reads the message as
  `mail.message.get` first (a declared read, decided and screened as any read: a message the intake check holds is
  refused `withheld_by_filter` there), takes only a part that read lists as an attachment, and runs the file step as
  a grant with `xfer: "mime_part"` on `imap.fetch_part` ([25 Grant and broker](25-files.md#grant-and-verification)).
  The broker opens the folder read-only (`EXAMINE`), checks the part's transfer encoding in `BODYSTRUCTURE`, fetches
  `BODY.PEEK[<part>]` (never `\Seen`) and decodes base64 or quoted-printable as it streams, through the same
  verification as an HTTP file step: the cap (`lim.maxb`, from the manifest's `files.max_bytes`, 25 MiB, and the
  workspace's files policy), the secret scan, and a receipt v3 naming the IMAP server. A message or part that is
  gone answers `not_found`; a message an intake connection's check holds, `withheld_by_filter`. The broker announces
  `file_protocol: 5` for mail file steps; the gateway sends them only to such brokers (`broker_upgrade_needed`).
- **A small part stays inline** (manifest 1.6.0). The decoded size of a part is unknown until it is decoded, but the
  size the server lists (`BODYSTRUCTURE`, the octets of the part in its transfer encoding) bounds it: base64 decodes
  4 characters to 3 bytes (line ends and spaces only lower it), and quoted-printable, 7bit, 8bit, binary and any
  other encoding (the broker passes one it doesn't know as it is) never decode to more bytes than they hold. The
  download hands that bound to the file step (`kit.FileMeta.SizeAtMost`), so an inline request for a text part whose
  bound is up to 256 KiB is fetched under a `maxb` of the bound instead of falling back for `size`
  ([25 Output](25-files.md#output)); before 1.6.0 every inline request fell back. Attachments list the `encoding`
  (one of the five above, else none, and the bound is then the encoded size). A server that lists a part smaller
  than it is (one that computes `BODYSTRUCTURE` sizes rather than counting stored octets) has the step refused at
  the bound, never read past it, and the inline call falls back to a handle for `size`, which reads the part under
  the cap. The Dovecot test checks the bound against the decoded bytes of a real server's base64 and
  quoted-printable parts.
- **Names and types are the sender's.** The name is screened like any file name
  ([25 Types](25-files.md#types-and-the-allowlist)), the declared type is only a hint beside the sniffed one, and
  nothing is ever opened: the file is delivered as metadata, inline text or a handle, as the caller asks, under the
  files policy.
- **Writing.** `mail.message.attach.send`, `mail.draft.attach.create` and `mail.draft.attach.update` take
  `files: [{stage}, …]` beside the usual message fields. The message is `multipart/mixed`: the header and the text
  part in the prefix, each file after its part's header (the gap), and the closing boundary in the suffix; each
  file is `enc: base64_mime`, encoded by the broker. The part's file name is the stage's last path element with
  control characters dropped. The approval card lists each file with its name, type, size and SHA-256
  ([25 Approvals](25-files.md#approvals)), and the grant pins every file's hash and size and the envelope's digests,
  so the bytes approved are the bytes sent. A send uploads twice (the submission, then the sent copy with its `Bcc`
  field), each its own grant: grants are counted per verb the op declares, as for every mail write.
- **Streaming into the literal or DATA.** The broker reads the prefix whole (at most the manifest's request limit,
  10 MiB, as a message without files) and checks it as it checks a submission (`From` and `Bcc` rules), then
  streams the rest. `imap.append` announces the literal's size from the grant before the first byte; `smtp.submit`
  checks it against `SIZE`. The last 64 KiB are held back until every size and digest matches the grant; on a
  mismatch or a cut, the broker closes the session without ending the literal or the `DATA`, so the server stores
  or sends nothing, and the call fails `upload_mismatch`. A bare CR is refused as for every submission.
- **Forwarding** (`mail.message.forward`) reads the message as `mail.message.get` first (a withheld message is never
  forwarded: the gateway screens the declared reads of every write, as a download's, so a message the content filter
  withholds whole, an `auth_mail` one under a never-pass lock, refuses the call `withheld_by_filter` before its
  bytes are fetched), then its exact bytes (`imap.fetch_raw`), and sends it whole as a `message/rfc822` part after
  the text part, its own attachments inside it unchanged (`7bit` or `8bit` when its lines allow, base64 otherwise).
  An IMAP message never changes under its ref, so the message approved is the message sent, less its `Bcc` and
  `Resent-Bcc` fields (a sent copy or a draft keeps its blind recipients there), which are found after any line end:
  CRLF, LF or a bare CR, as a server may store a message it got that way. The subject defaults to the forwarded
  one's with `Fwd: ` in front.
- **A draft with attachments** is sent by `mail.draft.send` as any draft, whole, up to the request limit (10 MiB);
  a larger message is sent with `mail.message.attach.send` instead.

### Events: new mail

One watch kind, as Google's:

```yaml
watches:
  mail.message.received:
    op: mail.changes.list@1
    args: { folder: INBOX }               # any folder; the \Sent folder reports mail.sent
    cursor: { kind: token }               # uidvalidity.next_uid
    stream: { kind: imap_idle }           # as planned; built in the broker without a manifest kind (below)
    cadence: { min_s: 30, default_s: 30, max_s: 50 }
    events: { mail.received: mail, mail.sent: mail }
```

- **The cursor** is a token holding `uidvalidity` and the next UID. A poll is `UID SEARCH UID <next>:*`;
  a new source starts from `UIDNEXT` (no history); a changed `uidvalidity` restarts from the current `UIDNEXT` with a
  gap event, as an expired token does.
- **IDLE** (RFC 2177) as a stream: the broker holds one session per watched folder in `IDLE`, and an `EXISTS`
  response triggers an immediate poll of the source (the push names nothing, so it is a poke, as webhook pokes are
  in [23](23-events-and-watches.md#webhook-ingress-later)). IDLE is renewed before 29 minutes. A reconcile poll runs
  at the mail cap (60 s) while IDLE works, and polling at the cap takes over when it doesn't. (The plan; what is
  built differs in its details: the bullets after it.) When the watched folders need more sessions than
  `max_sessions` leaves, the extra folders are polled at the cap and the source says so (`source.degraded`, reason
  `sessions`); nothing slows down silently.

Built (manifest 1.4.0) as follows; the watch kind keeps its poll cadence, and IDLE only makes the poll come early:

- **One IDLE session per watched folder** (connection, slot, folder), for every live source whose poll verb is
  `imap.changes`. It `EXAMINE`s the folder and IDLEs. An `EXISTS`, and every (re)connect, asks the scheduler to poll
  that folder's sources now; a poke during a running poll makes the next one come right after it.
- **No loss, no duplicates.** The poll reads from the source's committed cursor (`uidvalidity.next_uid`), as every
  poll does: a missed, doubled or late `EXISTS`, a dropped session or a reconnect changes only when the poll comes,
  never what it reports. A changed `uidvalidity` is the poll's gap event, as before.
- **Renewal.** The IDLE is ended and sent again every `idle_renew` minutes (connection setting, default 25), below
  the 30 minutes after which RFC 2177 lets a server drop an idle client; a NAT that drops quiet connections sooner
  needs a lower value. The IMAP library also renews on its own every 28 minutes, so a larger value acts as 28.
- **Reconnect** after a dropped session with full-jitter backoff from 1 s, doubling up to 5 min; a session that
  IDLEd for a minute resets it, so a server that takes IDLE and drops it at once isn't reconnected every second, and
  a reconnect's poll never pulls forward a source in failure backoff. A changed credential, server or
  `max_sessions` makes the connection a new pool of sessions as soon as a verb reads it, and the IDLE session of the
  old pool ends then, so it never sits beside the new pool; a change no verb has read yet, or a disabled connection,
  ends the session within a minute (the idler checks each minute). A disabled or removed connection, or a source
  being removed, holds no IDLE session. At shutdown the broker waits for the IDLE sessions to end (they end as the
  broker stops, each closing its connection) for at most 5 s before it closes its store.
- **Sessions.** IDLE sessions count in `max_sessions`, and together hold at most `max_sessions` − 1 of them, so a
  verb always has one. A folder that gets none is polled at its cadence and its sources are `degraded`, reason
  `sessions`, until it gets one (tried every 30 s).
- **Logs.** The broker logs, at info, with the connection and source ids only (no folder, address or credential):
  `mail: IDLE session started`, `mail: IDLE renewed`, `mail: IDLE: the server reported new mail; polling the watched
  folder now`, and once when a folder gets no session (`no session left for IDLE`, a warning, with the source
  degraded `sessions`) or the server has no IDLE. A session that ends logs `IDLE session ended; reconnecting`.
  Nothing is to refresh: a connection made before manifest 1.4.0 gets IDLE sessions for its watches with the
  settings' defaults.
- **The server decides how soon IDLE says so.** Dovecot reports new mail within about half a second. Gmail reports
  it 10–41 s after delivery (an `EXAMINE`d and a `SELECT`ed session alike, while a second
  session's `UID SEARCH` saw the message after 3–5 s). Gmail's push is therefore no faster than the 30 s poll; the
  poll that finds the message is whichever comes first, and an `IDLE` wake after it finds nothing new.
- **Servers without IDLE** (neither `IDLE` nor `IMAP4rev2` announced) are polled at the cadence, as before, not
  degraded; they are asked again every 30 min.
- **A pooled session the server dropped** (a restart, an admin's kick) is noticed before reuse and replaced, so the
  first verb after a server restart doesn't fail on it.
- **Events carry refs and labels**, content through `mail.message.get` and the pipeline, exactly as Google's: no
  summary rides in an event, so thread identity and the spoofing flag come with the read.
- **Rate.** IMAP servers publish no request rate. The connector declares one rate group `imap` that runs at the
  connection's ceiling rate (`ceiling_rate`: the ceiling's `rate.rps` and `rate.burst`, default 5 verbs a second
  with a burst of 20, [06 Ceiling](06-broker-protocol-and-grants.md#ceiling)), so the one per-connection rate every
  connector has is also the mail server's. The manifest's `rps: 5` and `burst: 20` are the assumption its lint
  arithmetic uses, and what the gateway's watch admission uses until the connection's broker has reported its
  ceiling.

### Settings

Per mail connection, with defaults:

| Setting | Default | Note |
|---|---|---|
| `imap_host`, `imap_port`, `imap_tls` | —, 993, `implicit` | fence-shaping |
| `smtp_host`, `smtp_port`, `smtp_tls` | none (read-only connection), 465, `implicit` | fence-shaping |
| `tls_pin` | none | fence-shaping |
| `login` and the credential variant | `password` | |
| `from` | the login when it is an address | fence-shaping |
| `drafts_folder`, `sent_folder`, `trash_folder` | from `SPECIAL-USE` | needed only where the server has none |
| `save_sent` | on | |
| `folders` | every folder | fence-shaping; the folder limit |
| `max_sessions` | 4 | |
| `connect_timeout` | 8 | seconds for one TCP connect to the IMAP or submission server; one that doesn't answer is [unreachable](#unreachable-servers) |
| `sign_in_timeout` | 12 | seconds for one server's sign-in during a credential check, connect included |
| `max_items` | 100 | the most messages one list, search, draft list or conversation page returns, and the message ids a summary's `references` lists; a list page asks for 25 unless it says, a conversation page for `max_items` |
| `max_body_chars` | 200000 | the longest body (and hidden text) one read returns, and the longest body one message written may have, in characters; a read asks for 20000 unless it says. Also the longest subject, display name and signal header value a summary carries (1.7.0) |
| `max_recipients` | 100 | the most recipients of one message, `to`, `cc` and `bcc` together; reads list as many addresses per header, so a draft's recipients read back whole for `mail.draft.send` |
| `idle_renew` | 25 | minutes between IDLE renewals of a watched folder's session ([Events](#events-new-mail)): below RFC 2177's 30; the IMAP library renews every 28 minutes on its own, so a larger value acts as 28 |
| request rate | 5 verbs a second, burst 20 | the connection's ceiling rate, not a setting of its own ([Events](#events-new-mail)) |

The counts (`max_sessions`, `max_items`, `max_body_chars`, `max_recipients`) and the timeouts (`connect_timeout`,
`sign_in_timeout`, in seconds; `idle_renew`, in minutes) are whole numbers from 1 up, with no upper bound: the owner
chooses. The gateway refuses anything else (0, a negative number, a fraction, text) when the connection is created
or changed, and a connector that meets such a count anyway (a record written past the gateway) refuses the op with
`conflict` naming the setting rather than guessing (a read that only lists addresses uses the default instead). A
count too large for the machine reads as the largest it holds. Larger counts make larger answers, and an answer
larger than the response size ([06](06-broker-protocol-and-grants.md), `KELSO_MAX_RESPONSE_MIB`) fails rather than
being cut: that size, not the count, is then what the owner raises. A large page is fetched in batches of 1000
messages, so its arguments never meet the tunnel's framing. A read fetches a text part up to 4 bytes for each
character the read asks for, and never less than 800000 bytes, in the part's transfer encoding and with its markup,
then cuts the decoded text to those characters: raising `max_body_chars` lets a read ask for more, but never makes a
short read of a large message fetch more. The admin's form shows each setting's default in the empty field and sends
only what the owner filled in.

The timeouts bound waits on the network, not what the mailbox can do. Their defaults fit the waits around a
credential check: two sign-ins of 12 s fit Check now's 25 s (the gateway's `--check-timeout`, `KELSO_CHECK_TIMEOUT`,
a gateway setting since it applies to every connector's check, at most 2 min, the longest a broker runs a request),
a credential change's 30 s (or `--check-timeout` when that is longer; the credential grant carries the wait as its
`lim.tmo`, since the broker otherwise ends a request at 30 s) and the broker's control socket's minute. A larger
`sign_in_timeout` for a slow server (a Bridge on a busy desktop) needs a `--check-timeout` above twice it (so Check
now can wait for at most a minute each), or Check now reports the broker offline before the probe answers (the admin
page waits for Check now as long as the gateway's `--check-timeout`, which the workspace settings show as
`check_timeout_ms`, plus 15 s for the answer's way back; an admin's check that outlasts that is still recorded and
shows on reload); past half a minute each, `kelso-broker credential set` on the broker host outlasts its control
socket's minute, and the admin's sealed credential change is the way to set it. The probe's connect is part of its
sign-in, so a `connect_timeout` above `sign_in_timeout` ends there as no sign-in answer. A verb's own connect is
also bounded by the request's deadline. A stored timeout that isn't a whole number from 1 up (a record written past
the gateway) reads as the default, as `max_sessions` does, rather than refusing the op.

Every setting is connection config, so changing one follows the rule for config no fence template uses: any change
is a widening, whichever way the number moves, made by the local operator (`kelso-broker connection set --config`;
[26 Editing config](26-owner-confirmed-connections.md#editing-config): config doesn't change over the tunnel, with
or without a confirmation). The record the broker then reports carries the new value to the gateway. The request
rate is the ceiling's, where raising it is a widening and lowering it a narrowing, as for every connector.

Intake connections add four ([below](#forwarder-check)).

#### Response size

The bodies and headers a verb reads count against the verb's result, which the response size setting bounds
([06](06-broker-protocol-and-grants.md), `KELSO_MAX_RESPONSE_MIB`). What else a server can make the broker hold is
bounded by three settings of the broker (flags of `kelso-broker run`, or its environment), since the mail libraries
keep all of an answer, in up to thirty times its size on the wire. Past one of them the session is closed and the verb
fails with `response_too_large`.

| Setting | Default | What it bounds |
|---|---|---|
| `--mail-max-answer-mib`, `KELSO_BROKER_MAIL_MAX_ANSWER_MIB` (1 or more) | 8 | everything but bodies in an IMAP server's answer (folder names, envelopes, body structures, flags, UID sets), on the wire, for each fetch, and for the commands between fetches together. A search that finds a million messages takes about 8 MiB. Never more than the response size |
| `--mail-max-nesting`, `KELSO_BROKER_MAIL_MAX_NESTING` (1 or more) | 100 | how deep the parts of a message nest in a body structure. The library reads each level inside the one around it: 5,000 levels take about 300 MiB, 20,000 more than 4 GiB, and a million end the broker. The depth is checked as the answer is read, each time as many brackets as the setting have come, so an answer is refused at the latest at twice the setting |
| `--mail-max-reply-kib`, `KELSO_BROKER_MAIL_MAX_REPLY_KIB` (16 or more) | 64 | a submission server's reply to one command; the replies up to the sign-in share one allowance, in which the TLS handshake with the server's certificate counts too. A reply is a few lines of at most 512 octets (RFC 5321 4.5.3.1.5). Past the setting in the reply to the end of a message, the outcome is unknown, as for a reply that never came |

A UID set is measured as the UIDs it names (4 bytes each) before it is expanded,
since a range of a few bytes can name four billion; a search with a limit takes only the newest UIDs of it. An
attachment streams, so it counts towards none of this.

#### Fixed bounds, and why they are not settings

What stays in code is a protocol limit, a bound that keeps the broker or the reader safe from a hostile sender or
server, or a bound derived from another one. None of them limits what the owner can do with the mailbox. The
connect and sign-in bounds and Check now's wait are not among them: they are settings ([above](#settings)).

| Bound | Where | Why it is fixed |
|---|---|---|
| local part 64, domain 253, label 63 octets | `connectors/mail/address.go` | RFC 5321 4.5.3.1 and RFC 1035: a longer address is not one |
| subject 500 characters, `Message-ID` 900 octets (a written one, each id a reply names in `in_reply_to` and `references`, and each id a summary reads into `message_id`, `in_reply_to` and `references`), encoded words of 45 bytes | `connectors/mail/address.go` | RFC 5322's 998-octet line and RFC 2047's 75-character encoded word |
| a thread search names at most 50 message ids | `connectors/mail/read.go` | two criteria each stay inside the verb gate's 256 criteria nodes (`mailwire.MaxCriteriaNodes`), which bounds what one command makes the server do |
| 64 `Authentication-Results`, `ARC-Seal` and `ARC-Authentication-Results` headers, 32 results per header | `pkg/mailwire/intake.go` | parser bounds on headers a sender controls; ARC allows instances 1 to 50 (RFC 8617 4.2.1), so no valid chain is cut, and the trusted header is the topmost, so a flood below it changes nothing |
| a forwarding mailbox's envelope is its subaddress `local+tag@domain` | `pkg/mailwire/intake.go` | RFC 5233's subaddress separator, the form Gmail's and Microsoft's forwards take ([What marks a forward](#what-marks-a-forward)); the mailbox itself is the owner's setting |
| part depth 32, 8 text parts, 100 attachments listed per message, 100 links of 2048 characters, 512 open HTML elements | `connectors/mail/project.go`, `mime.go`, `address.go` | how much of one message's structure a projection carries: a hostile message can't flood the agent or the broker, and nothing is lost to the owner, who reads the message itself in a client. More attachments or links are counted in `truncated`, more text parts name `body` there. Subjects, display names and header values a read returns follow `max_body_chars` instead (named in `truncated` past it); a display name one writes is at most 200 characters (`address.go`) |
| argument objects of 1 MiB, criteria 16 deep and 256 nodes | `pkg/mailwire/args.go` | the tunnel's framing and the verb gate's bound on one command |
| folder names of 1024 bytes, keywords of 128 characters, search text of 200 characters | `connectors/mail/read.go`, `write.go`, `pkg/mailwire/args.go` | the verb gate's bounds on one name or string of a command; 200 characters of search text are at most 800 bytes, inside its 1024 |
| IDLE reconnect backoff 1 s to 5 min with full jitter, reset by a session that held a minute; the idler checks each minute that a session's credential and settings are current; at shutdown the broker waits at most 5 s for the IDLE sessions to end; a folder without a session tried again every 30 s, a server without IDLE every 30 min; the watched folders listed every minute | `broker/internal/mail/idle.go` | how often the broker knocks on a server that dropped it or can't serve it: a protocol bound that keeps a failing server from being hammered, not a limit on mail. The renewal itself is a setting (`idle_renew`) |
| the held mail list asks for 1 to 200 messages, 50 unless it says | the gateway's admin API | one page of the owner's view; a folder larger than that is read by asking again with fewer, never cut silently |
| the plain text shown of a held message follows 8 levels of MIME nesting | `gateway/internal/admin/held_mail.go` | the parser's bound on a structure a sender controls; the message's source is shown whole beside it |
| a search limit and a part's byte limit are 32-bit | `pkg/mailwire` | the width of the verb gate's fields, as wide as a UID (RFC 9051's `nz-number`, which is what a search limit counts); a setting larger than that asks for 4 Gi, more than a response can carry |

These follow the repository's pattern for projection bounds
([the Google connector's](09-connectors.md#google-settings-and-fixed-bounds) are the same), so they are constants
beside the code they protect, not settings. The settings themselves follow the repository's rule for connection
settings ([09](09-connectors.md#connection-settings)); `kit.CountSetting` reads them for both connectors.

## Proton Mail through Proton Mail Bridge

Proton Mail encrypts mail end to end and offers no IMAP on the internet. **Proton Mail Bridge**, a desktop
program from Proton for paid plans, decrypts mail locally and serves IMAP and SMTP on `127.0.0.1` (ports 1143 and
1025 by default), with a self-signed certificate it can export and a generated password per account
([Bridge settings](https://proton.me/support/comprehensive-guide-to-bridge-settings)). To kelso it is an IMAP and
SMTP server with its own certificate on loopback, so the mail connector reaches it with no Proton-specific code.

### Where it runs: a hybrid broker

Bridge answers only on the machine where it runs, so **a broker runs on that machine** (a broker group of its own,
e.g. `laptop-mail`), and the mail connection is bound to it. The gateway can be anywhere, your own or one that someone
else runs (P1 or P3, [03](03-deployment-and-topology.md#placements)).

### Setup

1. Install and sign in to Bridge; set its IMAP and SMTP connection mode (STARTTLS or SSL) in its advanced settings.
   On a machine without a desktop, Bridge's command-line mode does the same.
2. Export Bridge's TLS certificate (Settings → Advanced → export TLS certificates) and take its SPKI hash: `sha256/`
   followed by the output of `openssl x509 -in cert.pem -noout -pubkey | openssl pkey -pubin -outform der | openssl
   dgst -sha256 -binary | base64`.
3. Join a broker on the same machine (`kelso-broker join`), allowing the loopback host:
   `--allow-private-host 127.0.0.1`.
4. Create the connection **on the broker host**: `kelso-broker connection add --connector mail --config
   imap_host=127.0.0.1,imap_port=1143,imap_tls=starttls,smtp_host=127.0.0.1,smtp_port=1025,smtp_tls=starttls --config
   tls_pin=sha256/… --config from=user@proton.me`. Creating it from the admin is possible too, with an owner
   confirmation (a loopback host is never well-known), but the host path is the plain one.
5. Put Bridge's generated password in locally: `kelso-broker credential set --connection <id>` (it prompts; the
   password never crosses the tunnel).
6. Check: `kelso connections check <id>` runs the probe (IMAP and SMTP authentication through the pinned TLS).

If Bridge regenerates its certificate (a reinstall, a reset), the pin no longer matches: calls fail with
`tls_pin_mismatch` and the connection's health says so; the local operator pins the new certificate. While Bridge
or the machine is off, calls fail with `upstream_unavailable` and watches report `source.failing`.

### What never leaves that machine

- The Proton account password and keys: kelso never sees them; only Bridge holds them.
- Bridge's generated password: in the broker's local store, entered on the host, injected only into the loopback
  IMAP and SMTP sessions, leak-scanned in every response.
- Bridge's certificate key: kelso keeps only the hash of the public key.
- Mail that no op or watch reads: the broker sends nothing on its own, and the folder limit can keep folders
  out of reach entirely.

What does leave is what the user's ops and watches read, through the gateway, exactly as for mail of any other
server: there is no Proton-specific rule. Whatever applies to mail passing a gateway
([03 Data visibility](03-deployment-and-topology.md#data-visibility)) applies to all mail equally.

## Forwarding-only intake

Some users want kelso to see **only** the mail they choose: invoices, one sender's alerts, a project's list, and
never the rest of the mailbox. A read connection to the whole mailbox can be narrowed by policy and folder
ceilings, but the credential still reaches everything. Forwarding inverts that: the user's mail provider filters and
forwards chosen mail to an address kelso reads, and kelso holds no credential to the real mailbox.

### A dedicated mailbox, read-only

No new infrastructure:

1. The user creates a mailbox they own for this purpose only (a second account at any provider, or an address on
   their own domain).
2. In the main mailbox they add filters that forward the chosen mail to it (the provider table below).
3. kelso connects the dedicated mailbox with the mail connector as an **intake connection**: `access: read`, folder
   limit `INBOX`, no SMTP host, only `mail.message.received`, the reads and `mail.attachment.download`.

The dedicated mailbox's credential reaches only what was forwarded. A leaked or misused kelso can read the
forwarded mail and nothing else of the user's.

**Intake is settings on a mail connection, not a connection of its own.** The intake settings
([below](#forwarder-check)) make any mail connection an intake connection; the steps above are the usual case. A
mailbox that already has a connection (one that reads and sends as the user) can't get a second, read-only intake
connection beside it: the broker pins one account to one connection, and a second credential for the same account is
refused `account_pinned_elsewhere` ([06 Uniqueness](06-broker-protocol-and-grants.md)) unless the broker host's operator
allows a shared account for it (`--allow-shared-account`). Without that, intake for that mailbox is the intake
settings on its existing connection (`kelso-broker connection set --config` on the broker host, as any config change).
The check then gates **every folder** of the connection, Sent and Drafts included: mail the mailbox wrote itself
carries no receiving server's results, so under `hold` the connection's own sent mail and drafts are withheld too, and
`mail.draft.send` can't read a draft. That is why a dedicated mailbox, or a second connection the operator allowed,
is the setup this design recommends; `unverified: mark` keeps a send-capable connection usable and flags instead.

### Verifying the forwarding address

Providers make the user prove they own the forwarding target before forwarding starts: Gmail sends a confirmation
message with a link and a code to the new address ([Gmail help](https://support.google.com/mail/answer/10957));
Proton sends an invitation the target accepts ([Proton help](https://proton.me/support/email-forwarding)).

These messages are sign-in mail in kelso's terms (a code and an auth link), so the default never-pass lock withholds
them from agents and events. Neither Gmail's links (`mail-settings.google.com/mail/vf-…` to confirm, `uf-…` to
cancel) nor its text name a sign-in, so the classifier reads them by general rules, not by a provider's format: a
call to action to confirm, verify or activate a request, a verification, an e-mail address, an account or a
forwarding, or to cancel a verification or a forwarding, through the mail's link ("click the link below to confirm
the request", "подтвердите запрос, нажав на ссылку ниже") makes the mail's link a sign-in grade link, as "click the
button below to log in" does; the same phrase right before a URL labels the URL an auth link; and a subject naming a
forwarding or address confirmation or verification, or an account activation, classifies the mail by itself. An
order, booking, meeting or delivery-address confirmation, an unsubscribe link and an approval at work are none of
these. A `mail.message.received` event carries only the message's ref, never its subject or links
([Events](#events-new-mail)), so what reaches an agent of such a mail is that ref, and a `mail.message.get` of it
answers with the auth-mail marker. The owner still needs to read them. They can sign in to the dedicated mailbox's
own webmail, or use the intake connection's [held mail](#held-mail) view in the admin: it shows the messages the
never-pass lock or the forwarder check held back to the owner, after a passkey step-up, never to an agent or an app.

### Forwarder check

Anyone who learns an intake address can send to it directly, and that mail would look like forwarded mail. So an
intake connection takes only mail that provably came through the user's forwarder:

- **Trusted results only.** The receiving server of the intake mailbox records SPF, DKIM, DMARC and ARC results in
  `Authentication-Results` (RFC 8601). Only the topmost headers carrying the server's own `authserv-id` (setting
  `trusted_authserv_id`, proposed at setup from the first message and confirmed by the owner) are read; every other
  `Authentication-Results`, `ARC-*` or `X-*` header is untrusted text.
- **Proof of forwarding names the forwarder.** The setting `forwarders` lists, comma-separated, what may forward to
  the intake:
  - **A mailbox address** (`owner@gmail.com`): the mailbox whose forwarding the user set up. A message passes when
    the trusted results show `spf=pass` for an envelope sender (`smtp.mailfrom`) that is that mailbox's subaddress,
    `owner+<tag>@gmail.com` (RFC 5233), local part and domain exact. Providers send a forward from such an address
    (the evidence per provider is [below](#what-marks-a-forward)), while the mailbox's own mail leaves from the bare
    address and no other account of the provider is given that envelope. This is the proof that names one mailbox:
    mail the forwarding mailbox wrote itself, and mail any other account of the same provider sends, don't pass.
  - **A domain** (`example.org`): every server of that domain is the owner's (their own mail server, their own domain
    at a host that signs and seals with the customer's key). A message passes when the trusted results show
    `arc=pass` and the newest ARC set below the trusted header was sealed by that domain **and records an inbound
    verdict** (its `ARC-Authentication-Results` hold a `dkim`, `spf` or `dmarc` result: what the forwarder saw when
    the message reached it), or `dkim=pass` for that domain with `spf=pass` for an envelope sender at it. A domain
    matches exactly; `*.example.org` takes the domain and its subdomains, only when the owner writes it. A shared
    provider's domain (`google.com`, `gmail.com`, `microsoft.com`, `messagingengine.com`) is never a forwarder entry:
    Gmail seals every web-sent message as `google.com` and signs every Gmail user's mail as `gmail.com`, so
    such an entry accepts anyone at that provider.

  The trusted header's position decides which seal is the newest: an ARC set whose `ARC-Seal` stands above it is the
  receiving server's own (sealed after its verdict) and is skipped; the newest set below it is the one that counts.
  Nothing written below the trusted header can move the check to another set: a sender can copy a forwarder's sealed
  set from another message (a seal signs only its own set) and add a set of its own on top claiming the receiver's
  `authserv-id`, and the newest set is then the sender's. A receiving server that seals below its own header is read
  as a sender's set, and its mail is held. `X-Forwarded-For`, `X-Forwarded-To`, `Delivered-To` and `Return-Path` are
  text the sender can write and decide nothing; the envelope counts only as the receiver recorded and verified it.
  kelso ships no list of forwarders, and refuses no domain: the owner's entry decides. A wildcard needs a domain of
  two labels at least (`*.com` is ignored). The owner reads the forwarding mailbox off the first forwarded message
  (its verified envelope sender without the tag); a setup step that proposes it ("mail forwarded by
  owner@gmail.com: accept forwards from this mailbox?") is not built yet.
- **Whose ARC results are the forwarder's.** On a forward proven by its mailbox's envelope, the newest ARC set below
  the trusted header is the forwarder's only when the forwarder seals; a forwarder that doesn't leaves an upstream
  set newest, which anyone may have sealed with any results. The setting `forwarder_sealers` (comma-separated
  domains, exact or `*.`) names the domains that seal the forwarding provider's forwards (`google.com` for Gmail,
  `microsoft.com` for Microsoft); [sender authenticity](#sender-authenticity) is read from the newest set only when
  one of them sealed it. It proves no forward: a message passes by `forwarders` alone.
- **Unverified mail** follows the setting `unverified` (default `hold`): held for the owner as above, not delivered
  to events or reads; `mark` delivers it flagged `forwarded: unverified`; `drop` discards it with a count.
- **An unguessable address** lowers the noise: setup suggests a random local part or tag for the dedicated mailbox.

#### What marks a forward

What each provider's automatic forwarding leaves that the receiving server verifies, checked in 2026-12 (Gmail live;
the others from the vendors' documentation, to check live):

| Provider | Envelope sender of a forward (verified by SPF at the receiver) | ARC | Other marks (sender-writable, not evidence) | `forwarders` entry |
|---|---|---|---|---|
| Gmail (account forwarding and filter "Forward it") | `<mailbox>+caf_=<target local>=<target domain>@gmail.com` | sealed `d=google.com`; the set records the inbound `dkim`, `spf`, `dmarc` | `X-Forwarded-To`, `X-Forwarded-For: <mailbox> <target>` ([Google](https://support.google.com/mail/answer/175365)) | the mailbox address; `forwarder_sealers=google.com` |
| Gmail web mail sent directly (not a forward) | the sender's bare address | sealed `d=google.com` at send, results `arc=none` only | — | passes no entry |
| Microsoft 365 and Outlook.com (mailbox forwarding) | Sender Rewriting Scheme: `<mailbox>+SRS=<hash>=<time>=<original domain>=<original local part>@<mailbox domain>` ([Microsoft Learn](https://learn.microsoft.com/microsoft-365/troubleshoot/antispam/sender-rewriting-scheme)) | sealed `d=microsoft.com` | — | the mailbox address; `forwarder_sealers=microsoft.com` |
| Fastmail (rule "send a copy to", Sieve `redirect`) | SRS on Fastmail's domain, `SRS0+<hash>=<time>=<original domain>=<original local part>@srs.messagingengine.com` ([Fastmail](https://www.fastmail.com/help/receive/aliases.html)): it names the original sender, not the forwarding mailbox | sealed `d=messagingengine.com` for forwards ([Fastmail](https://www.fastmail.com/blog/what-is-arc/)) | `X-Delivered-to`, `X-Mail-from` | **none proves one mailbox**: a forward from Fastmail can't be told from any Fastmail user's; use `unverified: mark`, or forward from a provider above |
| Own server or own domain | as the server is set up | as the server is set up | — | the domain (`example.org`) |

Where the proof fails closed (the forward is held, never another message passed): a receiver that records only
the envelope's domain (`smtp.mailfrom=contoso.example`; Microsoft's own receiving servers are reported to, not checked
live), so an intake mailbox hosted where its server records that can't use a mailbox entry; Microsoft's SRS fallback
`bounces+SRS=…@<default domain>` when the rewritten local part would pass 64 octets; spellings the provider treats as
one mailbox (Gmail's dots, `googlemail.com`, an internationalised domain in the other form). The owner's own mail
from a subaddress alias ("send as" `owner+x@gmail.com`) passes as a forward: only the owner can add such an alias.

The rule the check applies is general: the forwarding mailbox's subaddress as a verified envelope, or a domain the
owner says is wholly theirs. The `+` separator is RFC 5233's subaddress form, which both providers that name the
mailbox use; it is fixed with the other protocol bounds, not a provider rule. What the check trusts in the envelope
is the provider: SPF for `gmail.com` proves Google's servers sent it, and the local part proves the mailbox only as
far as the provider gives that envelope to that mailbox alone. A mailbox at a domain whose SPF names a platform many
customers send through (a custom domain at Microsoft 365, whose SPF includes every tenant's servers) is proven only
as far as that platform refuses one customer another's envelope; that is the platform's guarantee, not one kelso
checks.

### Held mail

An intake connection that withholds mail (`unverified: hold` or `drop`) has the owner's **held mail** view in the
admin, on the connection's page. It is the one place a person reads what agents never see on that connection: mail
the forwarder check holds, and sign-in mail (a forwarding confirmation's code or link) that passes the check but that
the never-pass lock withholds from agents and events.

- **Who.** Whoever may change a shared connection (an admin or the owner), and only its owner for a personal one
  (the broker runs an owner verb on a personal connection for its owner alone), from their own web session, never an
  agent or an app token. Each request takes a passkey step-up bound to it: the list, reading one message, a release
  and a drop.
- **The list** shows the folder's newest messages (50 unless the owner asks for up to 200), oldest first, each with
  its sender, subject, date and size, the forwarder check's verdict (`no_trusted_results`: the receiving server's
  own results are missing; `not_forwarded`: none of the check's proofs that it came through a configured forwarder;
  or passed) and the owner's decision. Messages the owner dropped are left out.
- **Reading one** shows its plain-text part, decoded, and its source, as text: nothing in it is rendered, no link
  is followed and no attachment is opened. The owner copies a code or opens a link themselves.
- **Release** (only a message the check holds) lets it through: reads, searches and downloads pass it from then on,
  and a watch's next poll reports it if the watch hasn't gone past its UID. **Drop** (likewise) dismisses it: it
  stays withheld and leaves the list.
- **How.** Each request is one grant of an owner verb (`intake.held`, `intake.release`, `intake.drop`) under the
  reserved op `kelso.mail.held@1`, which no manifest may declare (manifest lint), so no agent or app call reaches
  it. The broker runs one only on an intake connection that withholds, with the verb's own class and the folder
  limit; the connection's ops and access don't bound it, since its decisions change nothing on the server. Decisions
  are the broker's own state (by connection, folder, `uidvalidity` and UID, with `INBOX` in any case as one folder;
  a rebuilt folder starts with none). The admin audit records each request (`connection.held_mail_read`,
  `connection.held_mail_release`, `connection.held_mail_drop`) with the grant, so reconcile pairs it with the
  broker's receipt.
- **Residuals.** The gateway signs these grants, so a compromised gateway could release held mail to agents, as it
  could sign any read; the decision is in the audit log and the broker's receipts. A release emits no event of its
  own: the watch reports the message only if it hasn't passed it yet.

### Sender authenticity

Forwarding breaks SPF for the original sender (the forwarder's servers send it), and DKIM survives only while the
forwarder leaves the signed parts alone. ARC exists for this: the forwarder records what it saw when the mail
reached it (its `ARC-Authentication-Results`) and seals it.

- For a message that passed the forwarder check by a domain's seal, or by a mailbox's envelope with the newest set
  sealed by one of `forwarder_sealers`, with `arc=pass`, the connector reads the ARC results of the forwarder's own
  set (the newest set the receiving server verified) and reports `sender_auth: {dkim, spf, dmarc}` for the original
  sender, as the forwarder saw them, with the domain each one is for. An older set is never read: it may have been
  copied from another message. A message without ARC from the forwarder reports `sender_auth` with
  `source: unknown`.
- **Content stays untrusted** whatever these say: a DKIM pass proves which domain sent it, not that its text is
  safe. Forwarded mail goes through injection screening and taints the reader exactly as any received mail does
  ([10](10-content-pipeline.md), [23 Taint](23-events-and-watches.md#taint-who-read-what)). Policy may use
  `sender_auth` (for instance, allow an automation only on `dmarc: pass` from one domain); the From header alone
  decides nothing.

### Limits

- **Only new incoming mail.** Filters act on mail as it arrives; nothing that arrived before the filter is seen,
  and kelso has no history beyond what was forwarded.
- **No sent mail.** The user's own replies stay in their mailbox; a `mail.sent` watch is impossible on intake.
- **Replies need a send-capable connection.** An intake connection can't send. Replying as the user needs a mail or
  Google connection with SMTP or send rights, decided and approved as usual; the forwarded message's
  `Message-ID` lets that reply thread correctly.
- **Forwarded copies may differ** from the original: some forwarders rewrite headers or wrap the message; the
  connector reads the forwarded message as it arrives.
- **Provider limits apply.** Microsoft 365 blocks automatic forwarding to external addresses by default (the
  outbound spam policy's "Automatic - System-controlled" now behaves as off, and the sender gets an NDR); an admin
  of the organization has to allow it for the user ([Microsoft
  Learn](https://learn.microsoft.com/en-us/defender-office-365/outbound-spam-policies-external-email-forwarding)).
  Outlook.com asks for two-step verification before forwarding. Proton's automatic forwarding needs a paid plan, and
  forwarding to a non-Proton address turns off end-to-end encryption for the forwarded mail.

### How much each provider can filter

Checked against the vendors' help pages in 2026-12.

| Provider | Forward chosen mail by | Conditions | Target verification | Notes |
|---|---|---|---|---|
| Gmail | filter with the action "Forward it" ([forwarding](https://support.google.com/mail/answer/10957), [filters](https://support.google.com/mail/answer/6579)) | Gmail search: from, to, subject, words, has attachment, size, labels | confirmation message with a link and code to the target; forwarding waits for it | Workspace admins can turn off forwarding |
| Outlook.com | inbox rule "Forward to" or "Redirect to" ([rules](https://support.microsoft.com/office/45aa9664-4911-4f96-9663-ece42816d746), [forwarding](https://support.microsoft.com/en-us/outlook/turn-on-or-off-automatic-forwarding-in-outlook-com)) | sender, recipient, subject and body words, importance, attachments | two-step verification on the account; no target confirmation | redirect keeps the original sender; rules act on the inbox |
| Microsoft 365 | the same rules in Outlook | the same | none at the target | **external auto-forwarding blocked by default**; an admin must allow it ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-office-365/outbound-spam-policies-external-email-forwarding)); this is the case for Microsoft Graph instead ([later](#later-connectors)) |
| Proton Mail | forwarding rules with conditions in Auto-reply and forward ([forwarding](https://proton.me/support/email-forwarding)); Sieve filters sort and label ([Sieve](https://proton.me/support/sieve-advanced-custom-filters)) | sender and subject conditions on the forwarding rule; full Sieve for sorting | the target accepts an invitation | paid plans; external targets lose end-to-end encryption; a Bridge connection is the alternative |
| Fastmail | rule action "send a copy to", or Sieve `redirect :copy` in custom Sieve code ([rules](https://fastmail.com/help/receive/rules.html), [Sieve](https://www.fastmail.help/hc/en-us/articles/360060591373)) | any rule condition, or anything Sieve (RFC 5228) can test | to check live | Sieve runs on incoming mail only |

## Microsoft Graph

One connector, `microsoft`, reads mail of Outlook.com and of Microsoft 365 over Microsoft's HTTP API. It is not the
`mail` connector with another sign-in: at Microsoft the only IMAP permission reads and writes, `Mail.Read` of Graph only
reads. Graph's message ids can also stay when a message moves, where an IMAP UID changes.

### Ways to sign in

The owner of the installation registers an app at Microsoft. One app serves every way, and both kinds of account.

| Way | Permissions | State |
|---|---|---|
| `oauth_read`, only to read | `Mail.Read` | built |
| only to send | `Mail.Send` | planned, with the operation |
| read, change and send | `Mail.ReadWrite`, `Mail.Send` | planned, with the operations |

Each also asks for `User.Read` (whose account it is) and `offline_access` (the refresh token).

- **Each later way gets an id of its own.** So a person who signed in only to read never finds that the same way asks for
  more.
- **Delegated permissions only.** Application permissions reach every mailbox of an organization, so kelso asks for none.
- **Only the account's own mailbox.** Every route and the fence are below `/v1.0/me`. Mailboxes that others shared with
  the account would need permissions of their own (`Mail.Read.Shared`).
- **The sign-in page is Microsoft's common one** (`/common`), which takes private accounts and those of any organization.
  An app registered for one organization only is refused there.
- **Scopes have two names.** Microsoft answers `https://graph.microsoft.com/mail.read` for `Mail.Read`. The manifest names
  the prefix (`scope_prefix`, [09](09-connectors.md#manifest)). `offline_access` can be missing from the answer, which says
  nothing.

### What people learn before they sign in

- **AI agents will read the mail.** [Microsoft's terms](https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use)
  (3c) ask for a person's express and specific permission for what an app does with their data. Microsoft's own page only
  says that the app reads mail. So kelso's page says the rest first, whether or not a product let the person choose a way.
- **An administrator may have to approve.** With [Microsoft's default for new
  organizations](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-app-consent-policies) people can't
  approve an app that reads mail. They see "Need admin approval" and may never come back to kelso. A private account needs
  no approval. kelso can't tell beforehand how an organization has set this, so it says that it can happen.

Both stand on kelso's page before the sign-in and in the setup guide. Programs read them too: `before` and
`admin_may_have_to_approve` of each way to sign in, in the list of connectors (`GET /v1/catalog/connectors`, which an
agent's login may read) and in a product's list ([37](37-managed-workspaces.md#choosing-how-a-person-signs-in)).

### Operations

| Op | What it reads |
|---|---|
| `microsoft.message.list` | messages of a folder, newest first; `unread` for those not read yet |
| `microsoft.message.search` | messages that match Outlook's search words, in one folder or all |
| `microsoft.message.get` | one message with its text, hidden text, links and the list of its attachments |
| `microsoft.thread.get` | the messages of a conversation, in every folder |
| `microsoft.folder.list` | folders, one level at a time |
| `microsoft.mail.attachment.download` | one attached file |

- **Ids stay.** The manifest fixes the header `Prefer: IdType="ImmutableId"`, so an id lives as long as the message is in
  the mailbox, also after a move. The broker sends the header with every request.
- **Field maps** and message summaries are those of Google and `mail`: text that the sender wrote is free text, addresses
  come from a strict parse, and sign-in mail is withheld by default. Mail without headers, such as a draft, says so
  (`headers_missing`), and the filter then goes by sender and subject.
- **An address that isn't one.** Exchange can give an internal name (`/O=…`) in place of a mail address. `address` is then
  empty and `name` has it.
- **The next page is Microsoft's.** Its address comes whole from Graph. kelso keeps only the query, in the sealed cursor,
  and sends it to the same route again. An answer can't lead a call elsewhere.
- **A search ends at 1,000 results**, which is Microsoft's limit. The answer then says `service_cap`.
- **A conversation is sorted within a page.** Graph refuses to sort by date while it filters by conversation.
- **Attachments** are files, attached Outlook items or links to files in the cloud; only files can be downloaded.
  Microsoft counts more than the file in `size`, so a download isn't checked against it.
- **A folder isn't a boundary.** A rule can't name one: a folder has an id and for some also a well-known name, and moving
  a message takes it out. Whoever may read the mailbox may read all its folders. For a limit that holds, forward the
  chosen mail to a mailbox of its own ([Forwarding-only intake](#forwarding-only-intake)).
- **Raw tier**: none at first, as for `mail`.
- **Settings**: `max_items`, `max_body_chars`, `max_recipients`, with the defaults of `mail`.
- **Rate.** Microsoft allows [10,000 requests in 10 minutes and 4 at a time](https://learn.microsoft.com/en-us/graph/throttling-limits)
  for an app and a mailbox. kelso sends up to 10 a second and waits as long as Microsoft says after a refusal. It doesn't
  count requests under way.

### Next

Changing, drafts and sending come with their two ways to sign in, attachments to send through an upload session, and new
mail by polling `delta` for each folder.

## Later connectors

**JMAP** (RFC 8620, RFC 8621; Fastmail with an API token, and any JMAP server): one generic connector with the
session URL as a setting. `Email/query`, `Email/get`, `Email/set`, `EmailSubmission/set` with
`onSuccessUpdateEmail` (draft send with `ifInState` as the version check), blob upload for attachments,
`Email/changes` with `state` as the token cursor, and the event-source push as a stream. Plain HTTP. Its ops get names of
their own (`jmap.message.get`) with the same categories, so a policy written for one reads the same for the others.

## Threats

| Threat | Control | What remains |
|---|---|---|
| A compromised gateway points a mail credential at its own server | hosts, ports, TLS mode and pin are fence-shaping broker-local state; widening needs the local operator or an owner confirmation ([26](26-owner-confirmed-connections.md)) | as for HTTP connectors |
| A compromised gateway sends mail as the user | send ops are outward writes; the ceiling's `access` and `ops`; sender addresses are broker-local | within the ceiling, the broker runs what the gateway signs (v1, [06](06-broker-protocol-and-grants.md#ceiling)) |
| Command injection through a folder name, a search string or a flag | the broker builds every command from structured arguments, quoting or sending literals itself; no verb takes command text | parser bugs: the broker's IMAP framing is fuzzed |
| A read marks mail as seen or changes the mailbox | reads use `EXAMINE` and `BODY.PEEK`; a read connection accepts read verbs only | — |
| An expunge removes more than named | `UID EXPUNGE` only; no UIDPLUS, no expunge | — |
| A draft changes between approval and send | the ref is immutable; Run re-reads and compares the hash; the broker checks the DATA hash before submitting | — |
| A downgrade to plaintext (STARTTLS stripping, injection) | TLS required; responses before the handshake discarded; implicit TLS by default | — |
| Someone mails the intake address directly to steer an agent | forwarder check on trusted results, naming the forwarding mailbox by its verified envelope; a domain matches exactly; a seal counts only with an inbound verdict; unverified mail held; all content screened and tainting | a forwarder that forwards attacker mail the user's filter chose (the user's filter decides) |
| Forged `Authentication-Results` in a message | only the receiving server's own `authserv-id`, topmost; others are text. The sender's envelope inside that header can't add a result: a quoted local part is read whole even inside the receiver's comment, a header with a property where a result belongs is read as broken (held), and a header naming two envelope senders proves no envelope | a receiving server that doesn't strip forged headers with its id (RFC 8601 §5 asks it to), or that writes a sender's envelope or `HELO` into its results without quoting it (RFC 8601 2.2 asks it to quote) |
| A forwarder's ARC set or DKIM signature copied into other mail | only the newest ARC set below the trusted header counts, and the sender's results come from it; the DKIM path needs `spf=pass` for the forwarder's envelope sender | a whole message the forwarder once sealed, replayed unchanged to the intake address (ARC can't tell a replay; the content is what the forwarder passed then) |
| A Bridge certificate swapped by local malware | the SPKI pin | malware on the Bridge machine can read the mail anyway |

## Build state

| Part | State |
|---|---|
| Mail verbs at the broker, TLS rules, pins, sessions, the probe, password sign-in | built |
| Reads, attachments, watches by polling and IDLE | built |
| Writes, send and draft send, uploads | built |
| Intake: folder limit, forwarder check, sender authenticity, held mail | built |
| `oauth2` sign-in (`OAUTHBEARER`, `XOAUTH2`) | planned |
| Proton Mail Bridge | no code of its own; the setup above is not yet checked against a real account |
| Microsoft Graph: reading | built against a fake Graph server; not yet tried with a real account |
| Microsoft Graph: changing, sending, new mail; JMAP | planned |
| A count of dropped mail (`drop` withholds exactly as `hold` does); a setup step that proposes the forwarding mailbox | planned |

CI runs unit tests, fuzzing, fake IMAP and SMTP servers and a Dovecot container.

### As built

Where the build differs from the text above, or adds to it:

- **Draft send checks the whole body before connecting.** Instead of holding back the end of DATA, the broker hashes
  the complete body it received at step 7 and compares it with the grant's `rh` before it dials the server, so a
  mismatch never opens a submission. The body is at most the request limit (10 MiB), so streaming isn't needed;
  a message with staged files streams ([Attachments](#attachments)).
- **The watch cursor is the existing `token` kind**, whose value is `uidvalidity.next_uid`; no new cursor kind.
  The first build polled only; IDLE now makes the poll come as soon as the server reports new mail (about half a
  second on Dovecot, 10–41 s on Gmail) where the server supports it ([Events](#events-new-mail)), and the poll at
  the cadence stays for servers without it.
- **`mail.sent` needs the `sent_folder` setting**: an event's normalisation can't ask the server which folder is
  `\Sent`, so a watch reports `mail.sent` only for the folder named there.
- **Intake is enforced by the broker.** On an intake connection (`unverified: hold` or `drop`), the broker checks
  every message a verb names or returns against the [forwarder check](#forwarder-check) and withholds the ones that
  fail: searches and changes leave them out, and a verb that names one (a fetch, a flags update, a move, a part
  download) is refused with the broker's code `held`, before anything is read or changed. The caller gets
  `withheld_by_filter`, as for a sign-in message under a never-pass lock, so an agent holding the id learns the
  message is held rather than gone, and a write on it (forward, flags, move, trash) is refused at its preview,
  before an approval is made. The batch read behind a list or a thread (`imap.fetch_meta` of up to 1000 UIDs) is the
  exception: it reads the messages that pass and leaves out the withheld ones as it leaves out ones gone since the
  search, so a message held meanwhile costs the page that message, not the whole batch; only a batch naming no
  message that passes is refused `held`. `mark` passes them, and the connector reports `forwarded: verified` or
  `unverified` with `sender_auth` (`{source, dkim, spf, dmarc}`, each with its result and domain; `source: unknown`
  when the forwarder left no ARC results). Folder and message counts (`imap.list`, `imap.status`) are not filtered,
  so they still count held mail.
- **Forwarders name the mailbox** (manifest 1.3.0). A provider's domain as an entry would let direct Gmail web mail
  and Google's own notices pass, since Gmail seals its web mail as `google.com`. An entry is a mailbox address
  proven by its forwarding envelope, or a domain matched exactly whose seal must record an inbound verdict
  ([Forwarder check](#forwarder-check)). A connection set up with a provider's domain (`google.com`) still passes
  real forwards through the seal, and also mail any other account of that provider re-delivers with an inbound
  verdict (a Google Group, a Workspace routing rule): the owner replaces the entry with the mailbox address and puts
  the domain in `forwarder_sealers`. kelso doesn't refuse such a domain, since it ships no list of providers.
- **A move answers with the target's `uidvalidity`**, so the connector returns the moved message's new ref.
- **The broker refuses a bare CR in submitted mail** (a CR not followed by LF, which RFC 5322 doesn't allow): the
  DATA writer passes one through, so `<CR>.<CR><LF>` could end DATA early at a lenient server, and a header line
  split by one reads as two fields to a lenient reader. `mail.draft.send` refuses such a draft before it submits.
- **A server without UIDNEXT** in its `EXAMINE` answer gets the start of a watch from its newest message's UID.
- **Sizes are settings, the rate is the ceiling's** (manifest 1.1.0). The fixed caps of the first build (100
  messages a page or conversation, 200000 body characters, 100 recipients) are the defaults of `max_items`,
  `max_body_chars` and `max_recipients` ([Settings](#settings)); `max_sessions` gets the same pattern. The planned
  `rate` setting is not one: the `imap` rate group runs at the connection's ceiling rate (`ceiling_rate`), in the
  broker's budgets and in the gateway's watch admission, so there is one rate per connection, not two. What stays
  fixed, and why, is listed under [Fixed bounds](#fixed-bounds-and-why-they-are-not-settings).
- **Attachments, IDLE and held mail** came with manifest 1.4.0: [Attachments](#attachments),
  [Events](#events-new-mail) and [Held mail](#held-mail) say how. Their CI tests run against the fakes and the
  Dovecot container (an attachment round trip with a real MIME structure, IDLE latency and a reconnect after the
  server drops every session).
- **Summaries carry thread identity** (manifest 1.5.0): `message_id`, `in_reply_to` and `references` on every
  message summary, `message_id` moved there from `mail.message.get`'s message, and the display-name check is the
  Google connector's ([Ops](#ops)). Before, a name with an "@" look-alike, an address in brackets, or one past the
  200-character cut went unflagged here.
- **Replies carry the thread's chain** (manifest 1.6.0, Google's 1.12.0): `references` on the send and draft
  writes ([Ops](#ops)). Before, `References` held only the answered message's `Message-ID`.
- **Cuts say so** (manifest 1.7.0): `mail.thread.get` pages from the newest message back, and every other cut is
  named in `truncated` ([Ops](#ops)). Before, a conversation past `max_items` said only `complete: false`, with no
  way to the older messages, and a cut address list, attachment list or body said nothing.

## Decisions

| Question | Decision |
|---|---|
| IMAP and SMTP code in the broker | **Proven libraries**: `emersion/go-imap` v2 and `go-smtp`, with `pkg/mailwire` as the verb gate over them ([ADR-0060](../adr/0060-mail-transport-in-the-broker.md)) |
| Hosts from the admin | **The owner confirms every mail host**; sourced local provider defaults are editable hints, never permission; no external address lookup |
| A raw IMAP tier | **None**: the verbs cover what the ops do |
| Intake mail that fails the forwarder check | **Held for the owner** by default (`unverified: hold`), with `mark` and `drop` as the setting's other values |
| Copy sent mail to Sent | **A setting, on by default** (`save_sent`) |
| Proton Mail | **No Proton-specific rule**: Bridge is an IMAP and SMTP server like any other |
| Draft update and delete on servers without UIDPLUS | **Refused** (`unsupported`) |

## Sources

- IMAP: RFC 9051 (IMAP4rev2), RFC 3501, RFC 2177 (IDLE), RFC 4315 (UIDPLUS), RFC 6851 (MOVE), RFC 6154
  (SPECIAL-USE), RFC 7162 (CONDSTORE, QRESYNC), RFC 5256 (THREAD), RFC 7889 (APPENDLIMIT).
- SMTP and mail: RFC 5321, RFC 6409 (submission), RFC 8314 (implicit TLS), RFC 7817 (TLS server identity for mail),
  RFC 1870 (SIZE), RFC 5322, RFC 2045, RFC 6186 (SRV records for mail).
- Sign-in: RFC 4616 (PLAIN), RFC 7628 (OAUTHBEARER), RFC 8414 (OAuth server metadata).
- Authenticity: RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC), RFC 8617 (ARC), RFC 8601
  (Authentication-Results); RFC 5228 (Sieve).
- JMAP: RFC 8620, RFC 8621.
- Vendor pages as linked in the text and the provider table.

## Ending access

IMAP and SMTP have no universal page or request that revokes a password. For a provider-issued app password, open the
provider's Account security or App passwords settings and revoke that password. For an ordinary account password,
change it in the provider's account settings; this also affects other clients using it. For Proton Mail Bridge,
change the mailbox's Bridge password in the Bridge app. Deleting the connection's credential in kelso does not perform
any of these acts. The manifest's manual page links these instructions because the mail provider is chosen by the owner.
