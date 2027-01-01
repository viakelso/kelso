# 10. Content pipeline

> **State:** the rule-based part is built and runs in the gateway: field maps, data rules and locks, the detectors,
> withholding and release, taint, and the rule-based injection layer, for calls and for events. Planned: the separate
> screening service, the model interfaces, pseudonyms and their vault, confidentiality labels, the copied-span index and
> URL entropy checks ([roadmap](../roadmap.md)).

What comes back from services is written by people kelso doesn't know. What goes out may carry data that shouldn't
leave. The content pipeline handles both directions. It **filters** (secrets, one-time codes, personal data), **marks**
what it changed so the agent knows, **screens** for injection, and keeps **taint** on the work session so that
policy can gate later writes ([ADR-0014](../adr/0014-content-pipeline-and-taint.md)).

## Principles

1. **Provenance gates, detectors inform.** No detector stops prompt injection under adaptive attack ("The Attacker
   Moves Second", 2025; EchoLeak, CVE-2025-32711). Reading untrusted content taints the session whatever the score.
   Scores only add friction.
2. **Paths first, detectors as a net.** Most personal data sits in known structured fields (`from`, `assignee`,
   `attendees`). Connectors declare them. Detectors catch what free text carries.
3. **Never silent.** Every removal leaves a marker in place and an entry in the machine-readable `screening` block.
   Agents fabricate when results are silently empty.
4. **Detection in the screening service, decisions and secrets in the gateway.** The service is stateless apart from
   a cache of context-free facts. The pseudonym vault, policy and keys stay in the gateway.
5. **Screen what the agent will see.** The pipeline runs after projection and masking, on exactly the bytes returned.
6. **Fail closed for filters, tainted for screening.** If filtering can't run, free text is withheld. If injection
   screening can't run, the field counts as unscreened, which means `taint: high`.

## Stages

```mermaid
flowchart TB
  subgraph GW[Gateway]
    P[Projected op output] --> FM[Field map:<br/>structured PII paths → path rules<br/>free-text fields + unmapped strings ≥ 64 chars → screening]
    FM --> REQ[Screen request]
    RES[Findings] --> DEC[Decide per finding:<br/>DataRule resolution]
    DEC --> TR[Transform:<br/>drop / mask / hash / pseudonymise / withhold]
    TR --> ESC[Escape marker look-alikes in source text]
    ESC --> MK[Insert markers + screening block]
    MK --> TT[Taint and confidentiality update]
    TT --> WR[Wrap free text in random-keyed delimiters]
    WR --> LG[Audit: same transforms, sink=log]
  end
  subgraph SS[Screening service]
    N[1 normalise] --> C[2 chunk + cache lookup]
    C --> IC[3 item classes: auth_mail, …]
    IC --> DT[4 deterministic detectors]
    DT --> NER[5 NER, only if a rule needs it]
    NER --> INJ[6 injection: rules → classifier → judge escalation]
  end
  REQ --> N
  INJ --> RES
```

Stages run **lazily**: a stage runs only if some rule on this connection, for this principal's profile, needs its
output. A connection with no PII rules never runs NER.

## Screening service protocol

`kelso-screen` exposes one RPC over a unix socket (or localhost gRPC with mTLS when remote):

```proto
service Screen {
  rpc Screen(ScreenRequest) returns (ScreenResponse);
}
message ScreenRequest {
  string workspace = 1;                       // per-workspace budgets and model selection; prefixes every cache key
  repeated Field fields = 2;
  repeated string stages = 3;              // e.g. ["normalize","items","detect:secret,otp,email","inject"]
  uint32 budget_ms = 4;                    // synchronous budget (default 300)
}
message Field { string path = 1; string text = 2; string content_type = 3; string item = 4; } // item groups fields of one message
message ScreenResponse {
  repeated Finding findings = 1;
  repeated ItemClass items = 2;
  repeated Verdict injection = 3;
  repeated string unscreened_paths = 4;    // budget exceeded or a stage failed
  string pipeline = 5;                     // "norm@3 det@12 items@2 inj-rules@5 inj-model@pg2-86m-onnx-int8@<sha>"
}
message Finding  { string path = 1; uint32 start = 2; uint32 end = 3; string kind = 4; float score = 5;
                   string detector = 6; string detector_version = 7; }   // offsets into the original text; never values
message ItemClass { string item = 1; string class = 2; float score = 3; }
message Verdict  { string path = 1; float score = 2; repeated string rule_hits = 3; bool hidden_text = 4; string model = 5; }
```

The service never returns values, only offsets and kinds. It keeps no text after answering.

### Normalisation

A detection copy with an offset map back to the original:

- NFKC, then confusable folding (Unicode TR39 skeletons) for look-alike scripts, then decimal digits of other
  scripts (Arabic-Indic, Devanagari, …) folded to ASCII, which NFKC leaves as they are.
- Strip and **flag**: zero-width characters, Unicode tag characters (U+E0000–E007F), BiDi controls, ANSI escapes.
- HTML → text. Comments, hidden elements (`display:none`, zero-size, same-colour text), `alt` and `title` text are
  extracted into their own sub-paths so they are screened and visible. A URL or mail address in angle brackets, as
  Markdown and plain-text mail write links, is text, not a tag. An HTML reader skips it as a tag it doesn't know, so
  such a text is read a second time without these links: a value they split is found in one piece.
- Decode quoted-printable and base64 MIME parts. Long base64/hex blobs are flagged. Text that starts with a MIME or
  HTTP header block may be a message or may only look like one, so detectors read it both decoded and as it is, and
  what follows the headers is never left out. Of HTML, a decoded part's too, secrets are also looked for in the raw
  markup, and one-time codes and sign-in links in what the tags say (their names, attribute names and values). A
  part that isn't text is decoded and its printable runs are read; the field then can't be screened whole, and is
  withheld as `[kelso:withheld unreadable]` where a `never_pass` lock covers it, else listed in `unscreened`. A
  part in an encoding other than base64 and quoted-printable can't be read, nor can parts nested deeper than 8
  levels, and the field is withheld as `[kelso:withheld filter-unavailable]` and listed in `unscreened`. The depth
  is a fixed bound on a structure the sender controls, not a limit on size.
- Hidden text is a **deterministic rule hit** (`hidden_text`), whatever any model says.

### Chunking and cache

- Paragraph-aligned chunks, ≤ 512 model tokens, small overlap.
- Cache key: `workspace ‖ SHA-256(normalised chunk) ‖ normaliser version ‖ detector set version ‖ ruleset version ‖
  model id @ revision hash ‖ window config`. The workspace prefix applies in every deployment, not only hosted ones.
- The cached value is **detector output only**: offsets, kinds, scores, rule hits. Source trust, per-project
  overrides, policy and session state are applied fresh by the gateway on every request and never cached. This
  avoids the shared-cache bug class seen elsewhere.
- Caches are therefore per workspace. Within a workspace, an attacker who can send text learns at most that a chunk was
  seen before. Policy and session state are never part of the cached value, so they don't need to be in the key.
- A model or ruleset version change triggers background re-screening of hot entries in idle time.

### Budgets and fail modes

| Situation | Behaviour |
|---|---|
| Rules and deterministic detectors | always run inline (sub-ms per field) |
| Classifier on a cache miss | runs within the budget; fields beyond it are `unscreened` |
| Screening service down | filters: fail **closed** for free-text fields on connections with filter rules (`[kelso:withheld filter-unavailable]`); injection: fields count as `unscreened` → `taint: high`; structured path rules still apply in the gateway |
| Judge escalation | asynchronous; never blocks a read. A later `high` verdict raises the session's taint from then on. A write the agent made before the verdict arrived was decided at the taint level of that moment. The audit log links the verdict to the earlier calls, so a reviewer can see them |

## Filters

### Field maps

Connectors declare, per op output: free-text fields, their **author** field, structured PII fields, and how to
derive a **confidentiality label** ([09](09-connectors.md#manifest)). Any string in the output that the map doesn't
cover and that is longer than 64 characters is treated as free text, so nesting can't dodge screening, unless it has
a SHA-256's shape, exactly 64 hex digits (`mail.draft.create`'s `sha256`, which `mail.draft.send` takes back): it
spells no words and its 32 bytes are fewer than a string just under 64 characters carries already, so it gets no
delimiters; it still goes through the secret detectors (`filter.LongUnmapped`). Any other hex string, 128 digits (64
bytes) included, is free text. Values the gateway issues itself are never free text: a page's sealed `next` cursor
and a download result's `content.handle`, `content.url`, `content.expires_at` and `content.sha256` (which the
gateway sets again when screening changes the text), each recognised by its path and its exact shape
(`pkg/issued`). A cursor must also have been minted in the same call: base64url can
spell words, so the kit records each cursor it seals on the call's context and only a recorded one is exempt; a
cursor-shaped string the gateway didn't seal is screened as text. A [sealed value](09-connectors.md#catalog-conventions)
counts the same way, at any path. No detector, injection rule, marker or delimiter
touches these values, so the caller gets them back byte for byte (a wrapped cursor would come back as
`cursor_invalid`). The arguments of a file reference (`{"op": "<the connector's download op>", "args": {…}}`,
[25](25-files.md)) are not free text by their length either: they are the download op's input, which the caller
passes back as it is (a Telegram `file_id` is longer than 64 characters and its input schema refuses anything but
base64url). They count only by provenance, like a cursor: the kit records each file reference connector code builds
(an op's output, a watch normaliser's events) and only an object of exactly that op and those arguments is one. They
are screened like a short unmapped string, by rules only, and carry a level and delimiters only on a rule hit
(`pkg/issued` FileRefArgs). That holds only for an argument that reads as a token (no whitespace, no control
character): provenance says connector code built the reference, not that each argument is an id, so an argument with
spaces is screened by its length like any other string. A file name a reference carries (Telegram's `file_name`,
carried only when shorter than 64 characters) is screened as free text where it is content, in the download result's
`file.name`.

Raw responses ([31](31-rules-and-reach.md), [09 Tier 3](09-connectors.md#tier-3-raw-http-and-graphql)) have no op's
map. The gateway screens them with one built per request: every string of the response goes through the detectors
whatever its length (a code in a short snippet is removed as in a typed op's body), without counting as free text, so
ids keep their bytes and get no delimiters; strings longer than 64 characters are free text as above. A manifest adds
two things for its raw tier: **encoded fields** (`raw.encoded`: a key, at any depth, whose string values a service
sends encoded, such as Gmail's base64url message parts, raw messages and attachments) and **field maps per request**
(`raw.content`: Gmail's message, thread and draft are items, so `auth_mail` drops a sign-in mail whole). The filter
decodes an encoded value in place before anything else, so detectors, echoes and item classes read the text (a raw
message's MIME and an HTML part go through normalisation like any text), then gives the screened text back encoded the
same way, markers inside. A value that decodes to bytes that aren't UTF-8 text (a part in another charset, an
attachment, a thumbnail) first goes through the files tier's binary check, as a raw binary body does
([25](25-files.md); `FilePolicy.CheckBinary`): text it decodes (a byte order mark) is screened as text; what the
files rules refuse (type, size, binary not allowed, a code or link in its printable runs) is emptied and named in the
output's `withheld_fields`. What is left that can't be screened (binary the rules let through, a string that isn't the
encoding) is withheld as `[kelso:withheld unreadable]` where a `never_pass` lock covers it, and elsewhere
passes as it came, listed in `unscreened` (which taints the session high). A typed op's map may declare encoded keys too
(`encoded` in its content map).

### Detectors (v1, deterministic)

| Kind | Method |
|---|---|
| `secret` | rules derived from gitleaks' default set (RE2 regex + keywords + entropy); provider token prefixes; private-key blocks. **Never verified against providers**: verification would itself leak the secret |
| `otp`, `auth_link` | a 4–8 digit or 6–8 alphanumeric code within ~40 characters of code keywords (multilingual keyword lists); URLs whose path/query contains `reset`, `verify`, `confirm`, `magic`, `login`, `token`, `signin` with a long high-entropy parameter |
| `email`, `phone` | regex + libphonenumber-style validation |
| `card` | Luhn; `iban` mod-97; national ids with checksums where defined (pluggable per country) |
| `ip`, `url_token` | address patterns; bearer-like tokens in URLs |

Names and addresses need NER. That comes later (v2), only behind path rules, and evaluated per language before
being enabled. Earlier evaluation found off-the-shelf NER misses most non-English documents
([21](21-references.md)).

### Item classes

One-time codes are best handled as **message classification**, not span detection: the code may sit in the subject,
the snippet, the body, a link or an image. `auth_mail` (any two signals, or one strong signal alone: a sender on the
connection's list, a subject that names a sign-in code or link, in English, Russian, German, Spanish, Portuguese,
French, Italian or CJK — "Your temporary Notion login code", "Код для входа", "Ihr Anmeldecode" — or that is only a
sign-in phrase and a service's name ("Login for Linear", "Sign in to Acme Cloud"), or a sign-in link in any of the
item's text fields, whether the detector found it there or it recurs from another field: an auth link whose path or
parameter names an auth action, a code parameter, a sign-in label next to it, a redirect wrapper (Outlook safelinks,
`google.com/url?q=`) around one, or any link of an item whose text asks to sign in through a button or link ("Click
the button below to log in", which catches a tracking redirect); the other signals are `noreply` + security keywords
in the subject, automation headers, code near keywords, a weaker auth link (a token under another parameter name, an
invite). An unsubscribe or preferences link (GitHub's `…/unsubscribe-auth/<token>`) is no signal, though its token
is still removed) drops the whole item's subject, snippet, body, links and attachments. Without a mail's headers kelso
recognises less; where sign-in mail is held back, such a mail with a code or a password-reset subject counts as an
automated one, and its marker says so (the item map's `no_headers`). Recall comes first: a
sign-in code that reaches an agent can't be taken back, so a password reset or a sign-in alert from a person is the
only security subject that still needs a second signal. Codes are found next to keywords and also standing alone on
their own line next to sign-in words ("Enter this code to sign in:" / "QmZtRw"): digits, letters of any case,
letters and digits, dashed groups ("KQX-RTW"); a name ("Alice", "GitHub") or a lower-case word ("thanks") alone on a
line is not a code. A code spread one character per line (an HTML mail's table cells) or spaced apart ("Q m Z t R
w", "QMZ TRW") counts as on one line, and a mixed-case code ("QmZtRw") counts inline next to a strong keyword. A
code found in one field of an item is removed wherever it recurs in the item's other fields, its spacing ignored: a
snippet flattens the body's lines, so the line rule can't see the code there. A link labelled as a sign-in link
("Sign in with Magic Link: <url>") is an auth link even when the URL is a tracking redirect, and so is one with a
bare sign-in word right before or after it ("Log in: <url>", "<url> to sign in", "Log in to Linear: <url>"). A URL
whose path names an auth action is an auth link with its token anywhere in the path
("https://linear.app/auth/email/<address>/<token>"), a token of one letter case included, or a code-shaped path
segment; a title slug ("…/issue/ENG-123/fix-the-login-button") isn't. An auth link found in one field is removed
wherever it recurs in the item's other fields (snippet, the HTML part's `links`, `hidden_text`), also cut off at the
end of a field as a snippet cuts it. Sender, date and labels are kept. The agent sees
`[kelso:removed auth-mail: sign-in code from accounts.example.com]`. Search ops on such connections still list those
items, as markers, and `raw`/attachment ops on them are refused (`withheld_by_filter`).

### Sensitive text

kelso must not keep people from their own data for good. So what becomes of the text the four built-in rules find
(one-time codes, sign-in links, sign-in mail and secrets such as keys and passwords) is a setting, `sensitive`, for the
workspace and for one connection ([30](30-agent-permissions.md#how-far-allow-reaches)):

| Value | In the answer | In the log, in previews and in notifications |
|---|---|---|
| `hold` (default) | taken out, with a marker | taken out |
| `mark` | left in place; `screening` names each finding with the action `flag` | taken out; the mark stays |

- `mark` is for whoever trusts the agent with it: **whoever tricks this agent can use such a code.** *Full access* sets
  it; every other shortcut sets `hold`.
- **kelso marks what it recognises; it can miss some.** Neither value is a promise that an answer holds no code or key.
- Under `mark` the attachment of a sign-in mail and a file with a code are delivered too, and the answer says so
  ([25](25-files.md#text-like-files-go-through-the-pipeline)).
- A person who approves something with such text in it doesn't see the text. The preview of a content release says that
  something is hidden there and that the agent will get it.
- `mark` also opens a service's own tools where the connector keeps them closed because the filter knows less about what they
  return ([31](31-rules-and-reach.md#operations-through-a-tool)). They stay closed while a lock or a data rule still holds
  such text back on the connection.
- The setting changes the built-in rules only. A data rule or a lock that a person wrote holds under `mark` as well, and
  the settings page, the API and the CLI name the connections where one does. Text held back because it looks like an
  attack, and the masking of personal data, are not part of it.
- **Kelso's own secrets are something else, and no setting reaches them.** The broker takes a connection's credential out
  of every answer before the gateway sees it ([06](06-broker-protocol-and-grants.md)). Kelso's own refresh, access, join
  and invitation tokens are removed wherever they are found (`[kelso:removed kelso-token]`), in files too. The opaque ones
  are known by their whole form, so text that only names the format stays. An access token is a JWT and is known by its
  issuer, this gateway, read without checking the signature; another issuer's JWT is a key like any other. Where the
  gateway's issuer isn't known, every JWT of type `at+jwt` or `kelso-app+jwt`, or with a header that can't be read, counts as kelso's.
  Whatever kelso recognises never passes; it can't look into archives, unknown encodings or parts beyond the limit.
- **Limits from outside stay limits.** Where a provider's terms forbid passing something on, or the operator of a broker
  holds back codes on a connection for incoming mail ([32](32-mail.md)), the setting doesn't lift it.

### Data rules

```yaml
DataRule:
  name: string
  match:
    op: glob | [glob]
    path: string                      # output path; absent = every free-text field of the map
    scope: { <partition>: glob }      # partitions of a connection: mailbox, project, channel, space, repo, labels,
                                      #   team, chat_id, database, or any partition an installed manifest's field
                                      #   map declares (scope)
    from: [glob]                      # author/sender globs
    value: { equals: string } | { glob: string } | { regex: string }   # matches the field's value (RE2)
    item: auth_mail | …               # auth_mail signals: sender list, headers (List-Id, Auto-Submitted,
                                      #   X-Auto-Response-Suppress), subject keywords, code near keywords, auth links
    detector: secret | otp | auth_link | email | phone | card | iban | national_id | person | address | org | {regex, name}
    min_score: number
    principal: { kinds, roles, apps, of }
  action: drop | mask | hash | pseudonymize | withhold | keep | flag
  unit: span | field | item           # default: span for detectors, field for paths, item for item classes
  marker: full | kind                 # 'kind' hides counts and partial values; there is no silent mode
  sinks: [response, log]              # default both; log-only rules may be silent
  detokenize: deny | ask | same_origin | allow    # for pseudonymize; default ask
  ttl: duration                       # pseudonyms and withheld items; default 30d
```

A scope names a partition by its name in the connectors' field maps (`content.scope`). The policy accepts the
documented ones above and every partition an installed manifest declares; a name neither knows is refused at save,
and so is a scope whose partition no op the rule applies to declares, since it would never match.

Resolution per finding: the most restrictive action wins, `drop` > `withhold` > `hash` > `pseudonymize` > `mask` >
`flag`. `keep` applies only from a rule with a narrower match. Only admin-written rules may `keep` a secret or
an OTP; presets can't, but for the setting for [sensitive text](#sensitive-text). The log is never more revealing than the response.

A `keep` has nothing of its own to put in a span. A keep matched by a detector acts on its finding. A keep matched by
anything else (value, path, scope or sender) acts on the whole field it matches: there it cancels the less specific
rules. It does this even when a value keep's pattern matches only part of the field. Such a keep therefore takes no
`unit: span`, and a save refuses it.

**Never-pass-OTP locks.** A connection can mark partitions as locked:

```yaml
locks:
  - { connection: work-mail, scope: { mailbox: "*" }, never_pass: [otp, auth_link, auth_mail] }
```

Inside a locked scope, no `keep`, `flag` or `mask` rule and no `sensitive: mark` applies to those classes: OTPs and auth links are dropped,
and auth mail is dropped as a whole item. A restricting rule whose unit is wider than the locked span still applies:
a mask, hash, pseudonymize, withhold or drop of the field or the item that holds the value drops that field or item,
so a lock never shows more than the rules without it would. Removing a lock is a policy widening (step-up). Locks
come only from the policy document: none is added behind it. A connector may suggest locks in its manifest
(`defaults.locks`); they are written into the document as ordinary `masking.locks` entries naming the connection
when it is added, shown in the admin and `kelso policy show`, and removed like any other. The Google connector
suggests `{ scope: { mailbox: "*" }, never_pass: [otp, auth_link, auth_mail] }`, so a new Gmail connection starts
with every mailbox locked. A default added to a connector later doesn't reach connections that exist already.

A suggested lock follows the [setting for sensitive text](#sensitive-text), or the setting would do nothing on the
connections it matters for. Setting a shared connection to `mark` removes the lock that equals its connector's
suggestion from the document, and setting it back to `hold` writes it again; a new shared connection that lets such text
through starts without it. The text alone doesn't show whether a person put that lock there on purpose, so the
confirmation names it before it goes. On a personal connection the document keeps the lock, and it is set aside while its
owner's entry says `mark`; an admin who wants to rule that out sets `sensitive: hold` for the connection. Any other lock
holds under both values.

**Value rules** match a field's value, for example `{ path: "payload.headers[name=From].value", value: { glob:
"*@accounts.example.com" }, action: drop, unit: item }`. They run on the projected output before detectors, and
their matches get the same markers as detector findings (`[kelso:removed rule:<name>]`).

**Names in markers.** Markers name the rule or pattern that acted, and the agent sees these names:
- A value rule's name appears in its removed marker (`[kelso:removed rule:bank-mail]`) and in its withheld marker
  (`[kelso:withheld bank-mail w_3m1a]`).
- An admin pattern (`detector: {regex, name}`) shows its `name` the same way (`[kelso:withheld ticket w_3m1a]`),
  unless the rule has `marker: kind`.

A rule or pattern name is policy text, not output, so it must not hold anything secret.

## Markers

| Case | Inline form | Can the agent get it? |
|---|---|---|
| removed span | `[kelso:removed otp]`, `[kelso:removed secret github-token]` | no |
| masked span | `[kelso:masked card ****1234]` | no |
| pseudonym | `[PERSON_1]`, `[EMAIL_2]`, `[PHONE_1]` | write back only ([below](#pseudonyms)) |
| keyed hash | `[kelso:hash email h_7kq2…]` | no (joins only) |
| withheld | `[kelso:withheld injection w_9f2k]`, `[kelso:withheld reset-link w_3m1a]` | by approval: `kelso content release w_9f2k` |
| whole item | `[kelso:removed auth-mail: sign-in code from accounts.example.com]` | no |
| whole item, only because its headers are unknown | `[kelso:removed auth-mail: possible sign-in code read without mail headers from accounts.example.com]` | no; a person reads it in the mailbox, or lets [sensitive text](#sensitive-text) through |
| filter unavailable | `[kelso:withheld filter-unavailable]` | retry later |
| unreadable under a lock | `[kelso:withheld unreadable]` (binary a `never_pass` lock covers) | no; read it with a download op |
| unclassified under a lock | `[kelso:withheld unclassified]` (an item an `auth_mail` lock covers, read without sender or subject) | read it with its headers |
| the content a write answers with, when reading it isn't allowed | `[kelso:withheld read-not-allowed]` | no; the call has run, and the read has its own rule ([07](07-policy-model.md#covered-ops)) |

- **Forgery:** before markers are inserted, any substring of the *original* text that matches the marker grammar
  (`\[kelso:[^\]]*\]`, `\[[A-Z][A-Z_]*_\d+\]`) gets its `[` replaced by U+FF3B `［`, and the count goes into
  `screening.escaped_markers`. Every ASCII marker an agent sees was put there by kelso. The detokeniser accepts only
  labels issued to this work session.
- **Untrusted delimiters:** free-text fields are wrapped as `⟦untrusted:k7Qm2⟧ … ⟦/untrusted:k7Qm2⟧` with a
  random key per response. The key's occurrences inside the text are escaped. An explanation sits outside the
  delimiters in the same response. These delimiters are model hygiene, **not a control**. Base64 encoding
  ("spotlighting by encoding") is not used because of its token and utility costs.

### The `screening` block

Returned in REST/SDK responses and as MCP `structuredContent` next to the data:

```json
{
  "data": { "...": "the op output, transformed" },
  "screening": {
    "pipeline": "norm@3 det@12 items@2 inj-rules@5 inj-model@pg2-86m@3f9c",
    "session": { "id": "ws_9q…", "taint": "base", "conf_max": "private" },
    "fields": [
      { "path": "items[0].body", "actions": [
          { "kind": "otp", "action": "drop", "count": 1, "rule": "otp-spans" },
          { "kind": "person", "action": "pseudonymize", "count": 2, "labels": ["PERSON_1", "PERSON_2"] } ] },
      { "path": "items[3]", "item": "auth_mail", "action": "drop", "kept": ["from", "date", "labels"] },
      { "path": "items[5].body", "injection": { "level": "high", "reasons": ["hidden_text", "rule:ignore-previous"] },
        "action": "withhold", "id": "w_9f2k", "release": "kelso content release w_9f2k" }
    ],
    "unscreened": [],
    "escaped_markers": 0,
    "note": "Values in [kelso:…] markers were removed by the gateway on purpose; do not guess or reconstruct them. [TYPE_n] labels are stable for this work session and can be used in writes on the same connection."
  }
}
```

A field that a write's answer leaves out because the policy doesn't allow reading the item has the action `withhold`,
the kind `read_not_allowed` and the rule, and `note` says so in a sentence, also when a GraphQL response reported errors
in the part left out. Nothing is stored for a release. The command line names the fields and the rule in a line of its
own.

Counts are always present, so "2 persons hidden" is distinguishable from "nothing found".

## Pseudonyms

- **Scope:** a work session ([05](05-identity-and-tokens.md#work-sessions)) within a **mask domain** (a connection,
  or connections an admin groups). Same normalised value → same label for the whole session. A new session gets new
  labels, which limits linkage across tasks.
- **Normalisation for equality:** emails lower-cased, phones E.164, ids digits-only, names by token (lemma-based
  matching per language when NER lands). Partial forms join an existing label when unambiguous within the session.
- **Vault** (gateway, encrypted under the workspace key): `pseudonyms(workspace_id, domain, session_id, type, n,
  value_mac, value_enc, first_seen, expires_at)`. `value_mac` is an HMAC (workspace key, `KeyWrapper.MAC`) for
  lookup without a plaintext index. `value_enc` is AEAD for reversal. Rows are deleted at `expires_at` (session end +
  TTL, default 30 days). Every reversal is an audit entry.
- **Reversal:**

  | Path | Default |
  |---|---|
  | a user views real values (UI, approval preview) | allowed with a session (step-up per setting) |
  | label in a **read** argument (search `from:[EMAIL_2]`) | detokenised toward the same connection it came from; logged |
  | label in a **write** to the same thread/object/recipient it came from | rule decision; preset `ask`, `same_origin` may be set to `allow` for trusted principals |
  | label in a write to anything else | `ask` (floor) with real values highlighted in the preview |
  | label not issued to this session, or outside the mask domain | refused, `unknown_pseudonym` |
  | write carrying unresolved labels when detokenisation is denied | refused, unless the rule says `labels: pass` |

- **Honesty in copy:** the UI says "hidden from agents", never "anonymised". Pseudonymised data is still personal
  data, and context can identify people.

## Injection screening and taint

### Layers

1. **Rules** (deterministic): hidden text, marker forgery, known instruction patterns, tool-call syntax in content,
   exfiltration-shaped URLs (data in query strings to unknown hosts). Rule hits are strong signals.
2. **Small local classifier** (behind the `Classifier` interface): an ONNX model served by a model backend
   process. Candidates are evaluated, not picked: multilingual coverage and false-positive rate on benign
   work text (security discussions, imperative tickets) decide. The open build ships the interface, the backend
   protocol and a reference backend. Model weights are pinned by hash, `trust_remote_code` models are refused, and int8
   quantisation must pass a decision-agreement check against fp32 on the benchmark set before shipping.
3. **LLM judge escalation** (behind `Judge`): only for high scores or samples, asynchronous for reads. A remote
   judge sees text only if the workspace enabled it, and that data flow is shown
   ([03](03-deployment-and-topology.md#data-visibility)).

The layers read what the agent reads once it decodes a value: an encoded field (`raw.encoded`, a content map's
`encoded`; [Field maps](#field-maps)) is screened decoded, as the content filter screens it, a raw message through
its MIME parts too, and counts as free text whatever its length. A blocked one is withheld whole (the marker stands
where the encoded value was); the delimiters of a `base` or `high` one wrap the encoded value as it is returned.

### Levels per field

| Level | When | Effect on the field | Effect on the session |
|---|---|---|---|
| `none` | trusted author, no hits | returned | — |
| `base` | untrusted author, no hits | returned, wrapped | `taint ≥ base` |
| `high` | a rule hit, hidden text, score ≥ threshold, or unscreened | returned, marked | `taint = high` |
| `blocked` | marker forgery, hidden instructions, or score ≥ block threshold, on connections in `enforce` mode | **withheld** (`w_…`); releasable by approval | `taint = high` |

Withholding replaces only the affected field. The call is refused as a whole only when the op's main purpose is
the withheld text and the rule says so (e.g. `gmail.message.get` body blocked).

### Source trust

Trust is per **author**, not per connection. Connectors name the author field of each free-text field, and the
workspace defines what "trusted" means per connector: members of the org, the user's own domains, repository
collaborators with push access, the user's own chats and channels. Untrusted authors include mail senders outside
the trusted domains, external Jira reporters, GitHub users without push access, Slack guests and unknown Telegram
chats.

**On the shared connections only** (`trust: { connectors: { google: { shared: { domains: [partner.example] } } } }`). What a
connector's entry lists holds for every connection of the service, personal ones included; what it lists under `shared`
holds for the shared connections alone, and only when kelso knows that the connection is shared. An owner or admin who
trusts more authors for a whole service needs this form when another member has a personal connection there
([14](14-team-mode.md#kept-settings)).

**GitHub collaborators with push access** (`trust: { collaborators: true, orgs: [acme] }`). GitHub's
`author_association` says only that an author is the repository's owner (`OWNER`), an invited collaborator
(`COLLABORATOR`) or a member of the owning organisation (`MEMBER`), not with which permission. It is a fact about
the item's own repository, and anyone can own a repository and add collaborators to it: in a result across
repositories (a search, notifications, a watch), an attacker's issue on their own repository says `OWNER`.

- **Only listed owners' repositories.** An association counts only on a repository whose owner the trust section
  lists in `orgs`: an organisation, or a user's login for that user's own repositories. On any other repository, or
  an item whose repository is unknown, every association is untrusted and nothing is looked up. `collaborators: true`
  without `orgs` therefore trusts nobody by association, and the policy lint says so
  (`trust_collaborators_without_orgs`, [07 Lint](07-policy-model.md#lint)). The owner is the item's own repository
  (`scope.repo`), not the call's: in a search across repositories each item is decided by its own. `orgs`
  names owners by login, compared without case: an owner's rename needs the new name listed, and the old name, which
  GitHub lets anyone register, removed. The broker follows no redirects, so an old repository name reads nothing.
- **On a listed owner's repository**, the owner and a member of the owning organisation count on their association
  (`orgs`). With `collaborators: true`, a collaborator counts only when GitHub's collaborator permission API
  (`GET /repos/{owner}/{name}/collaborators/{username}/permission`, the op `github.repo.collaborator.permission`)
  gives them `write`, `maintain` or `admin`. A `read` or `triage` collaborator doesn't count. Every other association
  never counts, without a lookup.

- **Who asks.** The content filter looks an author up only when its verdict depends on the answer: the policy trusts
  collaborators, the repository's owner is listed, the association is `COLLABORATOR` or `MEMBER`, and no other rule
  (authors, orgs) trusts the author already. The repository is the item's own: the field map's `scope.repo`
  ([09](09-connectors.md#manifest)). It runs once per repository and author per result, and goes to the broker,
  whose ceiling must allow the op.
  - On a call, the lookup is the caller's own audited read (`call.read`, purpose `trust`). Policy decides it as the
    caller's read of `github.repo.collaborator.permission`, with `ops:read` and token constraints applied, and it
    counts against the caller's declared-read rate limit.
  - At watch intake there is no caller: one screening is shared by the subscribers of a batch. The lookup is the
    gateway's read for the batch's watch source (`call.read`, purpose `trust`, `actor: system`, the `source`, and
    `authorized_by: watch_source`). Its grant's chain is the source's root, the user whose standing authority the
    source is, which is the root the broker's ceiling checks for the source's own polls. No person's policy or token
    decides it, since the source already reads the connection's items for that user. Every subscriber gets the same
    answer. These lookups have their own declared-read rate bucket per root, so a busy watch doesn't spend that
    user's own calls' reads.
- **Cache.** Answers are kept for the gateway setting `--trust-permission-ttl` (`KELSO_TRUST_PERMISSION_TTL`,
  default 10 minutes). They are kept per workspace, connection, asker, repository and author. The asker is the
  principal that asked on a call (two agents of one person may differ in policy or token), or the watch source's
  root at intake, kept apart from that person's own calls. A permission removed on GitHub reaches screening within
  that time.
- **Fails closed.** A lookup that fails, is refused (policy, scope, constraints, rate limit, broker ceiling) or
  can't run is not cached, and it leaves the author untrusted. When the broker's ceiling refuses it (the ceiling's
  ops leave out `github.repo.collaborator.permission`, or its root principals leave out the root), the result's
  screening note says so and the gateway logs a warning, at most once per connection per TTL. Allowing it is a
  change on the broker host.

### Taint

- `taint: base` after reading any field from an untrusted author. `high` after any `high` or `blocked` field.
- Taint never decreases within a work session, and child sessions inherit it. So does the session an app's goes on in when
  it ends by time ([05](05-identity-and-tokens.md#an-apps-session-goes-on)). Agents can't start fresh sessions,
  and families can start tainted ([05](05-identity-and-tokens.md#work-sessions)).
- The **taint gate** is in the policy engine ([07](07-policy-model.md#taint-gate)): outward (`public_sink`) writes
  in tainted sessions need approval; raw and tier-2 writes are denied. It applies where the protection against
  steering is on, which is off by default ([30](30-agent-permissions.md#protection-against-steering)).
- **Confidentiality:** each returned field carries a label (`public < org < private < restricted`) from the
  connector's mapping (private repo, DM, personal mailbox). The session tracks the maximum. An approval preview flags
  a write whose audience is wider than that label ("this session read private mail; this comment goes to a public
  repo").

### Modes

Per connection and per scope (project, channel): `audit` (screen, record, mark; never withhold), `enforce`, and
`permissive` (mark only; for projects that legitimately discuss injections or OTPs). For injection screening, new
connections start in `audit` with taint **on**: taint costs nothing new for writes that already need approval, and it
is the part that protects.

The data filter (detectors, data rules, locks) defaults to `enforce`: a connection the modes section gives no mode
(no entry and no `modes.default`) keeps the strictest behaviour, and the filter fails
closed. Moving a connection's mode away from `enforce` is a widening (step-up), and the widening check ranks an unset
mode as `enforce` too.

## Outbound checks

Before a write's decision ([02](02-architecture.md#the-call-path), step 4):

1. **Pseudonym resolution** per the reversal table.
2. **Normalisation of outbound content.** The normaliser also runs on write bodies and on every target or `bind`
   value an approval preview shows. Hidden characters (zero-width, BiDi, tags) are flagged and shown as visible
   escapes. Mixed scripts and confusables in targets (`acme/apі` with a Cyrillic `і`, look-alike recipients) are
   flagged against the targets this session has used before and the connection's known targets. The preview never
   truncates a field covered by `rh` or `bh` without a visible "truncated, show all" control
   ([04](04-threat-model.md#approver-deception)).
3. **URL policy in tainted sessions:** Markdown images and links in write bodies whose host isn't on the workspace's
   allow-list, or whose query/fragment is long or high-entropy, are flagged in the preview (`ask`) or refused
   (`deny`, per setting). Auto-fetched images are the documented zero-click exfiltration channel.
4. **Copied spans:** substrings of the write body that match text the session read from *other* sources are
   highlighted in the approval preview. The match runs against a short-lived per-session index of hashed shingles,
   not stored text.

## Model plugins

Model-based features are plugins behind open interfaces ([15](15-open-vs-cloud.md#interfaces)). The open build has
deterministic implementations; the interfaces are planned.

```go
// Classifier scores text chunks for injection (and, optionally, other classes).
type Classifier interface {
	Classify(ctx context.Context, chunks []Chunk) ([]Score, error)
	ModelID() string // id@revision-hash; part of cache keys and audit entries
}

// Judge resolves ask_judge outcomes and escalations. It sees the descriptor, the
// summary, the masked preview and the session context, never secrets.
type Judge interface {
	Judge(ctx context.Context, in JudgeInput) (JudgeVerdict, error) // allow | escalate | deny + rationale
	// Learn receives final human decisions on cases the judge saw or escalated.
	// Open default: no-op. A judge may use it to improve per workspace.
	Learn(ctx context.Context, outcome DecisionOutcome) error
}

// Masker finds spans that deterministic detectors miss (names, addresses, orgs).
type Masker interface {
	Find(ctx context.Context, fields []Field, kinds []string) ([]Finding, error)
}

// Processor runs ready-made LLM processing on content inside the gateway's trust
// boundary (e.g. "summarise this thread", "extract action items"), returning typed
// values to the agent instead of raw text.
type Processor interface {
	Describe() ProcessorSpec // id, input/output schemas, data-flow declaration
	Process(ctx context.Context, in ProcessInput) (ProcessOutput, error)
}
```

A `Judge` may learn from a workspace's human decisions: approvals, denials and edits of rules. Constraints, enforced by
the gateway whatever the plugin does:

- It sees only `ask_judge` cases and escalations, never floor cases.
- Its verdicts are audit entries with model id and rationale.
- A workspace can disable it, and then `ask_judge` becomes `ask`.
- Its training data stays per workspace unless the workspace opts into sharing it.

## LLM processing

A **quarantined reader** pattern (Dual LLM / Map-Reduce from the injection-defence literature): a `Processor` reads
untrusted text inside kelso and returns **typed values** (a summary string capped in length, labels from a fixed
set, extracted ids and links checked against the source). The agent then works on these values, which carry the
source's taint and confidentiality, without having read the raw text. Processors are exposed as ops
(`kelso.process.summarise`, `kelso.process.triage`) and go through the same policy. The open build ships the
interface and a local-model reference processor.

## Evaluation

- A **benchmark harness** in the repo: public datasets (injection corpora, benign hard negatives such as security
  discussions, imperative work text) plus a synthetic set in the shapes of the connectors' outputs (mail, chat,
  tickets, MRs). It reports per-detector recall, false-positive rate at fixed recall, documents-with-leak rate for
  filters, over-masking, and p95 latency on a reference CPU box.
- The benchmark is a **regression suite**: it runs on every change to the normaliser, rules, detectors or models.
  A real false positive or miss reported by users is added to the private part of the set.
- Model cards and benchmark reports are versioned next to the model hash.

## Budgets

| Path | p95 target |
|---|---|
| Rules + deterministic detectors, 10 KB of text | < 5 ms |
| Cache hit, any size | < 2 ms per field |
| Classifier per 512-token chunk on 4 CPU cores (ONNX int8) | measured per model; the sync budget (300 ms) bounds the wait |
| Full pipeline added to a typical read op (cache warm) | < 20 ms |
