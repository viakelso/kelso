# ADR-0037: Download files through typed two-step ops bound to their targets, file hosts the broker host accepts, and a streamed, capped transfer that delivers bytes only on request

- Status: accepted; amended below (an absent `files` is read)
- Date: 2026-12-07
- Deciders: owner, maintainers
- Related: [25 Files](../design/25-files.md), [06 Outbound](../design/06-broker-protocol-and-grants.md#outbound),
  [06 Ceiling](../design/06-broker-protocol-and-grants.md#ceiling),
  [06 Approval statement](../design/06-broker-protocol-and-grants.md#approval-statement),
  [09 Manifest](../design/09-connectors.md#manifest),
  [09 Declared reads](../design/09-connectors.md#declared-reads),
  [10 Content pipeline](../design/10-content-pipeline.md), [ADR-0014](0014-content-pipeline-and-taint.md),
  [ADR-0018](0018-connectors-code-plus-manifest.md), [ADR-0030](0030-event-ingestion.md),
  [ADR-0036](0036-mcp-shape.md)

## Context

Items on every R2 connector carry files (ticket attachments, chat files, mail attachments, release assets,
repository files), and no connector can fetch one. The broker reads whole responses (at most 20 MiB), follows no
redirect to another host, and has no notion of a file host. The services serve file bytes through a redirect to a
storage host (GitHub release assets, Jira and Confluence attachments), a file host that needs the credential and is
the **first** request (Slack's `files.slack.com`, Linear's `uploads.linear.app`), a signed URL from an earlier answer
(Notion, valid one hour), a URL with the credential in its path (Telegram), or base64 inside JSON (Gmail). Many
services address files by ids that are global to the account (Jira attachments, Slack and Mattermost files), so the
id alone doesn't prove the file belongs to the project or channel a policy allows. HTTP libraries' redirect handling
has leaked credentials across hosts more than once (curl CVE-2018-1000007, requests CVE-2018-18074, Go
CVE-2024-45336). Comparable tool platforms copy files into their own storage and hand out signed links; kelso stores
no service content beyond a call. Broker-signed formats are decoded strictly (unknown keys refused), so a new field
in a frozen signed structure isn't additive.

## Decision

1. **Two-step download ops bound to their targets.** Each connector gets typed read ops with `transfer: download`.
   Every one has a **metadata step**, made of **declared reads** of a read op it lists in `reads` (sent in Describe
   and again before every file step, each decided by policy as the requester's own read), and a **file step**, its
   only own route (one `file: true` route). The metadata step gives name, size, type, author and a version **fingerprint**,
   and proves the file belongs to the target the policy decided on (`binding: route | metadata`); an op that can't
   prove it (Telegram) declares `binding: connection` and has no target fields, so target-scoped rules deny it. A
   mismatch is `file_not_in_target`.
2. **File hosts in the manifest, enabled on the broker host.** The manifest lists `files.hosts` by id, each with a
   slot and `cred: none | inject`; an `inject` host must share the registrable domain of its slot's fence. A
   `file: true` route may name a `host`, so the **first** hop can go to a file host (Slack, Linear, Notion). Downloads
   need the ceiling field `files: read` (absent = read since the amendment below; `deny` turns them off), with
   `max_file_bytes` and local-only `cred: none` redirect hosts. Adding or widening an `inject` host, or adding `host`
   to a route, is a new manifest major.
3. **The broker follows redirects itself.** At most `lim.redir` hops, `https` only, `GET`/`HEAD` only, the
   `Location` leak-scanned before it is used, then placed in the fence or declared hosts, each hop through the SSRF
   guard. The credential is injected only on hops in the fence or an `inject` host of the slot, from hop 0, and **never
   again after a hop left them**; path credentials refuse every redirect. Every bearer link (a signed URL, and every
   hop after the first) is a **file secret**: never logged, audited, receipted or forwarded, at the broker and the
   gateway, and item projections replace file URLs with file references.
4. **Streaming with a cap and its own limits.** A grant with the marker `xfer` makes the broker stream the body in
   `ExecBody` chunks under per-execution credit (implicit 1 MiB window, then `BodyCredit`), stop at `lim.maxb` (always
   the decoded file size), leak-scan across chunks and fail on a hit (`secret_in_file`), and end with an
   `ExecTrailer` carrying a **receipt v3** (v2 plus `hosts`) for file steps only; v2 stays frozen. Streaming
   executions have their own concurrency sub-limits and a minimum throughput; the gateway has a memory budget.
5. **Metadata by default; bytes only on request.** `deliver` is `metadata` (default), `inline` (text files up to
   256 KiB by declared type and size; images up to 1 MiB on the MCP surface), or `handle`: a 10-minute, single-use,
   chain-bound gateway URL that is a **deferred fetch**, fully re-decided and fingerprint-checked at every fetch, never
   a stored copy. The CLI and `kelso mcp` write handles to local paths under `write_roots` without races (open, then
   check; `O_EXCL`; `RENAME_NOREPLACE`); Windows local paths are out of scope.
6. **Content controls.** Types are decided from the declared type and a sniff (zip told apart from OOXML and ODF),
   against a policy allowlist. Text-like files (including UTF-16/32 with a BOM and text behind a binary magic) go
   through the content pipeline as free text authored by the uploader, up to 2 MiB; larger, or disguised text that the
   filters would change, is withheld. Binary content is delivered unscreened and marked. **Taint is committed before
   the first content byte reaches the requester**, `high` for binary from an untrusted author.
7. **Policy and audit.** The descriptor gains `op.transfer` and `file.deliver`; policy gains a `files` section (types,
   size, `binary: allow | ask | deny`, decided before the fetch on the declared type). Under 06's statement rules an
   approval covers the file step only: `dh`, `bind` on the file route's path parameters, `n = 3` (one file step per
   handle attempt) and no `rh`; it is consumed when the handle is created and carried until the handle expires, never
   past the statement's `exp`. Where the metadata gives the exact size, the file step must return exactly that many
   bytes (`file_changed`). Audit records sizes, types, hashes, hosts and binding, the file name only as length and keyed
   hash; `file.handle`, `file.fetched` and `file.refused` cover handles.
8. **Uploads are out of scope.** `files: allow` and `transfer: upload` are reserved for them.

## Consequences

- Agents and apps can open attachments on every R2 connector without a credential, without a new store of content,
  and only inside the targets their policy allows.
- Every download costs at least two service requests, and a handle's fetch repeats the metadata step: the price of
  binding, fresh signed URLs and the fingerprint check.
- ~~Every existing connection refuses downloads until its broker host sets `files: read`~~ (amended: an absent
  `files` is read, see below).
- The broker gains route matching on file hosts, a redirect loop, a streaming path, a streaming leak scanner, two
  frames, receipt v3 and two ceiling fields. It runs no connector code and no content parser.
- Receipt logs that hold download receipts need a verifier that knows receipt v3, and downloads stay hidden until
  every gateway instance supports them.
- A rule that holds a metadata read op refuses the downloads that read through it; holding downloads is done on the
  download op.
- Binary files reach requesters unscreened; agents that read them with their own models can be steered, and their
  outward writes then ask. Any plaintext inside a file classed binary escapes the data filters until text extraction
  exists; `files.binary` lets admins ask or deny per connection.

## Alternatives considered

- **Let the HTTP library follow redirects and rely on its header stripping.** Its rule is "same host or subdomain",
  not "the hosts this connector declared", and it has regressed before. Rejected.
- **Put file hosts into the fence.** Every fence host may receive the credential; storage hosts must never. Rejected.
- **Trust the service to check ids against targets.** True only where the id is scoped by the URL; Jira, Slack and
  Mattermost ids are account-wide. Rejected for a per-op binding.
- **Add `hosts` to receipt v2.** Breaks every strict verifier that knows only v2. Rejected for v3.
- **Separate size and hop limits in `xfer`.** Duplicates the grant's `lim` with no rule for which wins. Rejected.
- **Spool files at the gateway and serve copies.** A new store of service content. Rejected.
- **Return signed service URLs to the caller.** A bearer link outside every control, and none exists without the
  credential for Slack, Linear and Telegram. Rejected.
- **Base64 every file inline.** Costs a third more, fills agents' contexts. Kept only for small images on MCP.
- **Rewrite secrets found in files, as for JSON.** Corrupts files silently. Rejected; the download fails instead.
- **Bind the approval to the metadata step's `rh`.** The file step then has no grant under the approval, and 06
  allows one grant for `wire: single`. Rejected for declared reads plus `bind` on the file route.
- **Raise taint when a transfer completes.** A client could read almost all of a file and drop the connection
  untainted. Rejected; taint is committed before the first byte.

## Amendment: an absent `files` is read (2026-12-09)

Downloads were unusable out of the box: the installer leaves `files` out when the tunnel
isn't connected yet, older connections have no field, and with absent meaning deny the download ops issued
handles the broker then refused with a bare `ceiling_denied`. A download is a read of the account the connection
already reads, bounded by the op's decision and target binding, the ceiling's `access` and `ops`, the manifest's
reviewed file hosts (credential only within the fence's registrable domain), the size cap, the stream sub-limits, the
leak scan, receipt v3 and screening or taint. So an absent `files` now ranks as `read` (in enforcement, narrowing and
clipping); `deny` turns downloads off, and uploads (`allow`), extra file hosts and turning downloads back on stay
local widenings. Locks (the frozen ones written at the upgrade too) are ceilings and follow the same default. A
refused file step names `ceiling.files`, `ceiling.rate.concurrency` and `ceiling.max_file_bytes` and
`kelso-broker ceiling apply --connection <id>`. [25](../design/25-files.md#broker-local-state-downloads-are-reads)
gives the reasoning.
