// Package content releases withheld content (docs/design/08-approvals.md, Withheld-
// content release; docs/design/10-content-pipeline.md, Markers).
//
// When a data rule (or the injection layer in enforce mode) withholds a value, the agent sees a marker
// "[kelso:withheld <reason> w_…]" and the value goes to the Service, the core.WithheldStore:
//
//   - Put seals each value under the workspace's data key (a fresh DEK per value, AES-256-GCM through pkg/aead), with
//     associated data that binds the workspace, the withheld id, the connection, what the value was withheld from (the
//     work session and call, or the subscription and event) and the output path. A ciphertext copied to another row
//     doesn't open. The value expires after the ttl of the rule that withheld it, carried out of the screening
//     (screen.WithheldValue.TTL; default 30 days). Everything runs in the caller's transaction, keys included.
//   - Request (POST /v1/content/releases, kelso_content_release on /mcp) checks that the asking session may have
//     the value, then holds an approval of kelso.content.release@1 (the policy floor always asks) that only a person
//     may decide, alone. It records the requester's screening profile and the connection's rules with the link.
//   - What leaves is screened as any read is, with only the decision to withhold lifted: the detectors (secrets,
//     codes, sign-in links), locks and drop and mask rules still apply, so a secret is never released this way.
//     Each value is sealed with its reading context (screen.WithheldContext: of the op output only the path to it,
//     its item and the scope and author fields, with the op, the field map and the partitions) and is screened
//     again in it, so rules scoped by path, op, scope or author hold; the withhold rules are removed, nothing is
//     turned into a keep. A value without a context (over the output's budget) is not stored.
//     The rules are the stricter of those the request recorded and the current ones (re-checked at release).
//     The approver's preview is that screening for the approver's own profile, rendered when they look
//     (ViewPreview, approvals.PreviewSource) from the sealed row: the approval stores no content, and the preview
//     goes when the value goes.
//   - On approval the pipeline runs the op inside the gateway (core.InternalOp): Execute opens the value, screens
//     it for the requester, wraps every string in untrusted delimiters, raises the receiving session, deletes the
//     value and records content.released, all in the approval's transaction, and the value reaches the requesting
//     session once, through the approval's wait result. Concurrent waits or a second execution find nothing: a
//     value is released at most once (a crash between the commit and the wait loses it).
//   - A deny deletes the value in the deny's own transaction (the approvals_release_denied trigger). The
//     sweep crypto-shreds expired values (the ciphertext and wrapped DEK go) and keeps a tombstone for a week, so a
//     late request gets withheld_expired, then not_found.
//
// Who may ask. A value withheld from a call belongs to the call's work session and its descendants (child sessions
// start at least as tainted as their parent). A value withheld from an event belongs to the chain that owns the
// subscription (core.ChainOwner), to the subscription's reader session, and to an agent's child session that named
// the event in kelso_taint_from (HandedEvents records those). Anyone else gets not_found, never a hint that the id
// exists.
//
// Taint. The session that receives a value is raised to base, or to high for a value the injection layer withheld:
// released content is service content, and the session stays at least as tainted as before (08).
//
// Audit. content.withheld (ids, reasons, the connection and the owner) and content.released (ids, the approval,
// the session) carry metadata only: never a value, a path or a preview.
package content
