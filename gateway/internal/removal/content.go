package removal

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Contents are contents to be taken out of a sealed workspace's log: those of the entries of Connection, or of the entries
// with the numbers Entries.
type Contents struct {
	Workspace  core.WorkspaceID
	Connection core.ConnectionID
	Entries    []int64
	// By is who asked for it, and Reason why. Both stay in the home workspace's log, so they should name nobody the contents
	// are about.
	By, Reason string
}

// maxReason is the most bytes of By and of Reason.
const maxReason = 500

// RemoveContents takes them, with their salts, and returns how many there were. What the entries prove stays: who did what,
// when and with which outcome, their commitments, the chain and the tree. Each batch is recorded in the home workspace's log
// before it goes, so a content is never missing without a record, and a call that failed can be repeated: it goes on with the
// contents that are still there. A record can so name one that is there for a while longer.
//
// It reaches the log alone: not the workspace's other rows, which go by themselves after the seal, nor exports, sinks or
// backups. Of a batch of approvals it takes, by connection, only the copies in the entries of that connection.
func (r *Remover) RemoveContents(ctx context.Context, c Contents) (removed int, err error) {
	if (c.Connection == "") == (len(c.Entries) == 0) {
		return 0, kelso.New(problem.InvalidInput, "name a connection or the numbers of entries")
	}
	for _, s := range []string{c.By, c.Reason} {
		if strings.TrimSpace(s) == "" || len(s) > maxReason || !utf8.ValidString(s) {
			return 0, kelso.New(problem.InvalidInput, fmt.Sprintf("say who asks and why, in at most %d bytes each", maxReason))
		}
	}
	is, err := r.cfg.Identity.Removing(ctx, c.Workspace)
	if err != nil {
		return 0, err
	}
	if is.State != "sealed" {
		return 0, kelso.New(problem.Conflict, "the workspace isn't sealed")
	}
	for after := int64(0); ; { // a sealed log gets no entry, so what one batch has passed needs no second look
		var seqs []int64
		if err := r.cfg.Store.WithWorkspace(ctx, c.Workspace, func(q *store.Queries) error {
			// The identity side is sealed first, and until this side is too the log can still grow.
			if sealed, err := q.FenceSealedAt(ctx, string(c.Workspace), is.Generation); err != nil {
				return err
			} else if !sealed {
				return kelso.New(problem.Conflict, "the workspace isn't sealed")
			}
			seqs, err = q.ListAuditContentSeqs(ctx, store.ListAuditContentSeqsParams{WorkspaceID: string(c.Workspace), AfterSeq: after,
				Connection: string(c.Connection), Seqs: c.Entries, MaxRows: store.RemovalBatch})
			return err
		}); err != nil || len(seqs) == 0 {
			return removed, err
		}
		fields := map[string]any{"by": c.By, "reason": c.Reason}
		if c.Connection != "" {
			fields["connection"] = string(c.Connection)
		}
		if err := r.cfg.Audit.RecordSealedContent(ctx, r.cfg.Home, c.Workspace, seqs, fields); err != nil {
			return removed, err
		}
		n, err := r.cfg.Store.RemoveLogContent(ctx, c.Workspace, is.Generation, seqs)
		if err != nil {
			return removed, err
		}
		removed += int(n)
		after = seqs[len(seqs)-1]
	}
}
