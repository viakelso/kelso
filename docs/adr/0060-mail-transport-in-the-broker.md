# ADR-0060: Reach IMAP and SMTP from the broker through a fixed set of mail verbs, built on go-imap and go-smtp

- Status: accepted
- Date: 2026-12-11
- Deciders: owner, maintainers
- Related: [32 Mail beyond Google](../design/32-mail.md),
  [06 Verification order](../design/06-broker-protocol-and-grants.md#verification-order-at-the-broker),
  [17 Broker dependency budget](../design/17-engineering-standards.md), [ADR-0006](0006-grant-format.md),
  [ADR-0018](0018-connectors-code-plus-manifest.md)

## Context

Every connector so far speaks HTTP, and the broker's grant, fence and route checks are written for HTTP requests.
Mail for anyone outside Google needs IMAP (RFC 9051, RFC 3501) and SMTP submission (RFC 6409): stateful line
protocols over long-lived TLS connections. [32](../design/32-mail.md#why-the-broker-needs-a-mail-transport) weighed
a sidecar, raw command text in the grant, and a fixed verb set, and chose the verb set. This record also decides
whether the broker carries its own IMAP and SMTP client or uses existing libraries.

Adding a module to the broker needs this record ([17](../design/17-engineering-standards.md)).

## Decision

1. **A grant action of kind `mail`**: `{k: "mail", op, slot, verb, rh, ? dh}`, where

   `rh = SHA-256(dCBOR(["kelso-mail-v1", verb, JCS(args), SHA-256(body)]))`

   `args` is the verb's argument object as JSON (canonicalised with JCS, as the MCP `ah` is), `body` the APPEND
   literal or the SMTP DATA bytes (empty for every other verb). The tunnel carries it as `ExecRequest.mail`
   (`MailRequest {verb, args, body_size, credential_slot}`, the body in `ExecBody` frames) and answers with
   `ExecResult.mail` (`MailResponse {status, code, smtp_code, body_size}`) and the verb's result as JSON in
   `ExecBody` frames. No other action kind may carry a verb, and a mail action carries no `xfer`.
2. **The verb gate is `pkg/mailwire`**, shared by the gateway and the broker: the fixed verb names, each verb's class
   (read; write; write and destructive; write and outward), the argument types and their validation (folder names,
   flags and keywords, the search criteria tree, UID sets, addresses), the result shapes and the request hash. Both
   sides validate with the same code; the broker refuses a request whose arguments don't validate
   (`request_mismatch`), and no verb takes command text.
3. **IMAP and SMTP through `github.com/emersion/go-imap/v2` (`imapclient`) and `github.com/emersion/go-smtp`**,
   with their dependencies `github.com/emersion/go-sasl` and `github.com/emersion/go-message`, added to
   `broker/ALLOWED_DEPS`. The broker's wrapper (`broker/internal/mail`) builds every command from validated
   arguments with the libraries' typed API: reads open folders with `EXAMINE` and fetch with `BODY.PEEK`, expunges
   are `UID EXPUNGE` of the named UIDs only. The broker returns the libraries' parsed answer in the result shape of
   `pkg/mailwire`, not the server's response text, and leak-scans it for every secret of the connection as any
   response. The conformance fakes use the same libraries' servers (`imapserver/imapmemserver`, `go-smtp`'s
   server).
4. **Fence entries `imap://host:port` and `submission://host:port`**, filled from connection config like any
   `{config.*}` entry; they hold no path, always name their port, and never hold an `https` URL (nor an `https`
   entry a mail address). A config field may be `optional` (an entry whose placeholder has no value is left out: a
   connection without `smtp_host` has no submission entry) and carry a `default`. A config value that no fence
   template uses may be any printable text up to 1024 bytes (sender addresses, a pin, a folder list); values in a
   template keep the URL-safe grammar.
5. **TLS always**: TLS 1.2 or later; implicit TLS by default; `starttls` only as a required upgrade (a server that
   doesn't offer it fails with `tls_required`, never plaintext), capabilities asked again after it. With `tls_pin`
   (`sha256/<base64 of the SHA-256 of the leaf's SubjectPublicKeyInfo>`) the leaf must match and the system roots are
   not consulted; otherwise the certificate is checked against the system roots and the configured host name. Every
   connection goes through the netguard dialer (resolve, check, connect to the checked address).
6. **Step 8 for mail**: the verb is one the op declares (`routes: [{verb: imap.fetch_meta}]`), its class is not
   stronger than the grant's (a write verb needs a write grant; `imap.expunge`, destructive, under a grant without
   the destructive effect removes only messages flagged `\Draft`, which only `imap.append` sets: a draft update or
   send removes its draft and nothing else), a connection whose ceiling access is `read` runs read verbs only, every
   folder a verb names is inside the connection's folder limit (config `folders`, default every folder), and an SMTP
   envelope sender or `From:` outside the connection's sender addresses (config `from`) is refused
   (`sender_not_allowed`). Hosts, ports, TLS mode, pin, folder limit and sender addresses are connection config:
   fence-shaping, changed only by the local operator or with an owner confirmation
   ([26](../design/26-owner-confirmed-connections.md)).
7. **Receipts keep their shape.** `st` is the SMTP reply code of the last command, or 0 for IMAP; the IMAP tagged
   status is part of the result, whose hash the receipt carries (`respd`). An SMTP submission that may have reached
   the server's end of DATA without a reply is `unknown`, never retried.
8. **Sessions**: the broker keeps a pool of authenticated IMAP sessions per connection, at most `max_sessions`
   (config, default 4), never shared between connections; a session that failed is dropped, not reused. SMTP
   sessions live for one submission.
9. **Identity probe**: a successful IMAP authentication (and SMTP authentication when the connection has a submission
   entry); the account id is `lower(login)@imap_host`.

## Consequences

- The broker gains four modules. go-imap v2 is a beta: the version is pinned, `govulncheck` covers it, and the
  wrapper is the only package that imports it, so a change of library touches one package.
- The verb set is the whole surface: a new IMAP feature is a new verb (an ADR amendment), not a manifest change.
- The gateway never parses IMAP; the broker parses only through the libraries, whose response parsers are fuzzed by
  their authors and by our fuzz target over the wrapper's result shaping.
- Mail connections are created like any connection with config; no host is well known, so creating one from
  the admin takes an owner confirmation.

## As built

- **Intake withholding** sits in the broker (`pkg/mailwire` `CheckIntake`, applied in `broker/internal/mail`): on an
  intake connection that holds or drops unverified mail, verbs that name UIDs are checked first (any withheld UID
  answers the broker's code `held`, which callers get as `withheld_by_filter`), and search and changes results are
  filtered. The check reads only the `Authentication-Results`, `ARC-Seal` and `ARC-Authentication-Results` fields,
  with `BODY.PEEK`.
- **`imap.move` returns `appended`** with the target folder's `uidvalidity` (UID 0), so the new ref is known.
- **The SMTP body is checked whole at step 7**, against the grant's request hash, before the server is dialled;
  the held-back end of DATA is not needed while bodies carry no attachments.
- **Header checks of a submission** refuse a field name with whitespace (`From :`, `Bcc :`) and check
  `Resent-From` and `Resent-Sender` against the sender addresses too.
- **Approved writes get one grant per verb** the op declares (`manifest.MailWrites`), and a run sends each verb at
  most once: an approved `mail.message.send` covers its submission and its sent copy, `mail.draft.send` its folder
  lookup, submission, sent copy and draft expunge
  ([32](../design/32-mail.md#drafts-and-draft-send-what-is-approved-is-what-is-sent)). A mail call that fails after
  the server answered its last verb is logged `answered`, so it reconciles with that verb's receipt
  ([12](../design/12-audit-log.md)). A Dovecot end-to-end test (`conformance/e2e`, `KELSO_TEST_DOVECOT=1`) runs
  every write through the real approval path.
- **`imap.append`** may still put a message in any folder inside the limit under any write op that declares it
  (`mail.message.send` and the draft ops); the folder limit and the ceiling's `ops` bound it.
- **Fuzz targets**: the intake check, the connector's projection and Bcc removal, and the wrapper's result shaping
  over a fake server.
- **Tests**: fake IMAP and SMTP servers from the libraries, and a Dovecot container (implicit TLS, STARTTLS, and a
  profile without UIDPLUS and MOVE) run in CI with `KELSO_TEST_DOVECOT=1`.

## Alternatives considered

- **An own IMAP and SMTP subset in `pkg/mailwire`**: a smaller dependency budget, but a second
  implementation of literals, quoting, STARTTLS and response parsing to keep correct. Rejected for proven libraries.
- **Returning the server's untagged responses raw** for the gateway to parse: needs an IMAP parser in the gateway
  too; the library's parsed answer in a fixed shape is smaller to screen and to hash.
- **A sidecar or raw command text**: rejected in [32](../design/32-mail.md#why-the-broker-needs-a-mail-transport).
