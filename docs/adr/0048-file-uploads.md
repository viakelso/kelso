# ADR-0048: Upload files by staging them on kelso first, deciding on what kelso computed from the staged bytes, and sending exactly those bytes under a grant that pins the stage and its hash

- Status: accepted
- Date: 2026-12-09
- Deciders: owner, maintainers
- Related: [25 Uploads](../design/25-files.md#uploads), [ADR-0037](0037-file-downloads.md),
  [06 Grant format](../design/06-broker-protocol-and-grants.md), [08 Approvals](../design/08-approvals.md),
  [10 Outbound checks](../design/10-content-pipeline.md#outbound-checks),
  [24 What a file item may read](../design/24-agent-interface.md),
  [ADR-0022](0022-broker-verified-approvals-later.md)

## Context

Agents and people want to send files through kelso: attachments to Jira issues, files to Slack, Mattermost and
Telegram chats, files into Notion pages, and later GitLab uploads, Linear files, GitHub release assets and mail
attachments. An upload is an outward write whose payload is the caller's bytes, often large. The services use
multi-step flows: Slack and Linear hand out a signed upload URL and then attach the file; Notion creates an upload
object, takes the bytes, then references it from a block; Mattermost stores the file and then posts it; Jira and
Telegram take one multipart request. The broker today buffers request bodies up to 10 MiB and signs grants over the
SHA-256 of the whole body.

The approver must be able to trust that what they approved is what leaves. A design where the caller declares a hash
and size, the decision and approval rest on that declaration, and the bytes are sent later has three weaknesses: the
caller (an agent that may be steered) can send different bytes after the approval (a time-of-check to time-of-use
gap); the card can only show what the caller claimed, not what kelso saw; and bytes stream to the service before the
gateway or broker can finish checking them, so a mismatched or partial upload may already have reached it.

## Decision

1. **Stage, then decide.** The client sends the bytes to kelso first (`POST /v1/stages`, streamed). The gateway
   spools them as sealed 256 KiB chunks in Postgres under a per-stage data key wrapped by the workspace's file KEK,
   computes the size and SHA-256, sniffs the type, scans text and binary bytes for kelso's own tokens and other
   secrets, and builds a screened preview (a text excerpt, an image thumbnail). Only then does a call name the stage
   (`file: {"stage": "stg_…"}`) and get decided. Allowed calls take the same path without waiting.
2. **The approval and the grant pin the staged bytes.** The gateway fills the stage's own SHA-256 into the input
   before `dh`; the approval's `bind` carries the stage id and hash; the upload step's grant carries `xfer: "upload"`
   and `up = {stg, fh, fsz, enc, ph, psz, sh, ssz}`, and its `rh` covers them. A stage is single-use, owned by the
   chain (and DPoP key) that created it, has no read or write endpoint, and is deleted when the call or approval
   ends, on deny or cancel, and at a 30-minute TTL while unused.
3. **Verified streaming at every hop.** Bounded-memory, chunked transfer from the client to the stage, from the
   stage to the broker (request-side credit: an implicit 1 MiB window, then `BodyCredit` from the broker) and from
   the broker to the service. The broker hashes prefix, file and suffix as they pass and holds back the last chunk
   until they match the grant; on a mismatch or a cut it resets the upstream connection, so the service never gets a
   complete request (`upload_mismatch`, `FAILED`).
4. **Off until the host says so.** Uploads need `files: allow` on the broker host and `fsz ≤ max_file_bytes`;
   brokers announce `file_protocol: 2`. Caps per connector (`files.max_upload_bytes`), per workspace
   (`files.upload.max_bytes`, default 25 MiB) and on the host; staging quotas per workspace and chain.
5. **Typed upload ops.** `transfer: upload` write ops with effect `outward`, one `upload: true` route (which may sit
   on a declared file host such as Slack's upload host, with `cred: none`), multi-step vendor flows inside the op;
   op code never sees the bytes.
6. **Local files through the existing guard.** The CLI's `key@=path` on a stage field and `kelso mcp`'s `{"path": …}`
   stage the file through `filegate` (no kelso config, state, profile or key files, no `/proc` or `/sys`, roots
   without a terminal); `key@=-` streams stdin. Remote MCP clients get a stage tool with base64 content up to 8 MiB.
7. **Content checks.** kelso's own tokens refuse the stage; other secret findings in text, text too large to scan,
   and binary content where policy says so make the call `ask`, with the findings on the card (kinds and lines, never
   values).

## Consequences

- The approver sees facts kelso derived from the actual bytes, and the bytes can't change after approval: the
  gateway re-hashes them as it reads the chunks and the broker as it forwards them.
- Nothing reaches the service before verification is complete.
- **Cost: temporary storage.** kelso now keeps a copy of content that is on its way out: ciphertext in Postgres for up
  to the stage's TTL or the approval's lifetime, counted against quotas, and a write and a read of every uploaded
  byte. A database snapshot taken within that window holds the ciphertext; the per-stage key is destroyed with the
  stage. Large deployments may want an object-store adapter later (25 U1).
- Two requests for the client instead of one, which the CLI, `kelso mcp` and the SDKs hide.
- A broker and gateway protocol change (`file_protocol: 2`, the `up` grant field, broker-side `BodyCredit`) with the
  same rollout rules as downloads.
- The residual of a service that acts on a partial request body; the conformance fakes check that the services we
  support don't.

## Alternatives considered

- **Declare a hash, decide, then upload.** Fewer bytes stored, but the decision rests on the caller's claim, the
  bytes can change after approval, and verification can finish only after the service has seen most of the body.
  Rejected for the reasons above.
- **Send the bytes inline in the call.** Simple for small text, but bodies would sit in memory and in the sealed held
  input, and the 10 MiB request limit would cap uploads. Rejected; remote MCP's stage tool is the bounded exception.
- **Spool on the gateway's local disk.** No database growth, but an approval may execute on another instance, and
  disk spools need their own sealing and cleanup. Rejected for now; an object store behind the same sealing is the
  scaling path.
- **Let the broker fetch the stage from the gateway.** Keeps the push model out of the tunnel but makes the broker a
  client of the gateway's API, against ADR-0005's direction of dialling. Rejected.
