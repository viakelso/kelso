package opruntime

import (
	"context"
	"encoding/json"
	"slices"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// Item classes in a download's metadata step (25 Taint: "attachments of an auth_mail item stay refused
// (withheld_by_filter): the mail op's metadata step computes the item class from the message before any byte is
// fetched"). Every declared op read (kit.ReadOp) of a download op, and of a write (which acts on what it read:
// mail.message.forward sends the message whole, mail.message.move files it where mail.draft.send could send it,
// mail.message.flags.update changes it), is handed to Config.FileItems with the read op's output; when the content
// filter would withhold or drop an item of it as a whole (an item class such as auth_mail), the read fails with
// withheld_by_filter and the op stops before any file step or verb of its own. A message an agent may not read is one
// it may not download, send on or touch. Op code still sees the read's output unscreened, as for any lookup or check
// read.

// FileItemScreen refuses a download's metadata read whose output holds an item the content filter withholds as a
// whole (*pipeline.Pipeline implements it).
type FileItemScreen interface {
	RefuseFilteredItem(ctx context.Context, p core.Principal, con core.ConnectionID, op string, version int,
		out json.RawMessage) error
}

// FileItemScreenFunc adapts a function to FileItemScreen.
type FileItemScreenFunc func(ctx context.Context, p core.Principal, con core.ConnectionID, op string, version int,
	out json.RawMessage) error

// RefuseFilteredItem implements FileItemScreen.
func (f FileItemScreenFunc) RefuseFilteredItem(ctx context.Context, p core.Principal, con core.ConnectionID, op string,
	version int, out json.RawMessage) error {
	return f(ctx, p, con, op, version, out)
}

// fileItems runs Config.FileItems on a declared op read of a download op or of a write; other ops' reads pass.
func (rd *reader) fileItems(ctx context.Context, ro manifest.Op, out json.RawMessage) error {
	if !screensItems(rd.op) || rd.rt.cfg.FileItems == nil {
		return nil
	}
	return rd.rt.cfg.FileItems.RefuseFilteredItem(ctx, rd.p, rd.conn.Ref.ID, ro.ID, ro.Version, out)
}

// Declared reads of a download op are decided by the download decision, not as calls of their read op: a page-scoped
// allow of a block download covers the block lookup its metadata step makes without allowing the read op
// workspace-wide. Direct calls of the read op are unchanged.
//
//   - At Run (purpose check) the reads are covered by the Run's own decision: Run is reached only with the download
//     op allowed or approved on this input (reader.decided).
//   - In Describe (purpose lookup) the metadata step runs before the decision, which needs what it reads. Its reads
//     are decided by a pre-decision of the download op (DownloadReadAuthorizer) on the same principal and input with
//     deliver forced to metadata, whose own Describe skips the metadata step (WithPreDecision), so there is no
//     recursion. A deny refuses the read; allow or ask permits it. What it reads only builds the descriptor (and is
//     screened by FileItems); the full decision follows on that descriptor before anything reaches the caller.
//   - Canonicaliser reads (kit.Targets) are still decided as calls of their read op.
//
// Each such read is audited under the read op id, with read.authorized_by naming the decision that covered it.

// Values of read.authorized_by on a declared read's audit entry.
const (
	AuthorizedByDownload            = "download_decision"
	AuthorizedByDownloadPreDecision = "download_pre_decision"
	// AuthorizedByWatchSource: an author permission lookup at watch intake, the gateway's read for the watch source
	// (IntakeAuthorPush), decided by no person's policy.
	AuthorizedByWatchSource = "watch_source"
)

// screensItems reports whether op's declared reads are screened for items the content filter withholds as a whole:
// a download op's (its file belongs to the item) and a write's (an outward op may send on what it read, and any
// write changes the item it read: moved into the drafts folder, an auth_mail message could be sent as a draft). An
// op of an unknown kind is screened as a write. Only a plain read's lookups pass unscreened here: its output is
// screened whole as the read's own.
func screensItems(op manifest.Op) bool {
	return op.Transfer != nil || op.Kind != manifest.KindRead || slices.Contains(op.Effects, manifest.EffectOutward)
}

// DownloadReadAuthorizer decides the metadata-step reads a download op makes in Describe: by a pre-decision of the
// download op opID@version on connection con by p with input (deliver forced to metadata, the metadata step
// skipped). It returns nil when that decision allows or asks. *pipeline.Pipeline implements it
// (AuthorizeDownloadRead).
type DownloadReadAuthorizer interface {
	AuthorizeDownloadRead(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int, input json.RawMessage) error
}

// DownloadReadAuthorizerFunc adapts a function to DownloadReadAuthorizer.
type DownloadReadAuthorizerFunc func(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int, input json.RawMessage) error

// AuthorizeDownloadRead implements DownloadReadAuthorizer.
func (f DownloadReadAuthorizerFunc) AuthorizeDownloadRead(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int, input json.RawMessage) error {
	return f(ctx, p, con, opID, version, input)
}

type preDecisionKey struct{}

// WithPreDecision marks ctx as a download pre-decision's: a Describe of a download op under it fills op.transfer and
// file.deliver only and skips the metadata step (no declared read is made for it).
func WithPreDecision(ctx context.Context) context.Context {
	return context.WithValue(ctx, preDecisionKey{}, true)
}

// PreDecision reports whether ctx is a download pre-decision's (WithPreDecision).
func PreDecision(ctx context.Context) bool {
	v, _ := ctx.Value(preDecisionKey{}).(bool)
	return v
}

// authorizedBy is the decision that covers rd's declared reads when it is not the read op's own: "" otherwise.
func (rd *reader) authorizedBy() string {
	switch {
	case rd.source != nil:
		return AuthorizedByWatchSource
	case rd.decided:
		return AuthorizedByDownload
	case rd.pre != nil:
		return AuthorizedByDownloadPreDecision
	}
	return ""
}
