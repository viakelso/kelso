package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
)

// EventSealedContentDeleted says, in the home workspace's log, which entries of a sealed workspace's log lose their content:
// workspace, connection if it was all of one, seqs, by, reason. It is written before they do. An entry with this event stays
// whole and can't be erased, or the content would be missing without a record.
const EventSealedContentDeleted = "audit.sealed_content_deleted"

// memberSeqs lists the numbers, in the other workspace's log, that such an entry records.
const memberSeqs = "seqs"

// RecordSealedContent records in the log of home that the entries seqs of the sealed workspace wsp lose their content, and
// returns once the record has its number there.
func (l *Log) RecordSealedContent(ctx context.Context, home, wsp core.WorkspaceID, seqs []int64, fields map[string]any) error {
	fields["workspace"], fields[memberSeqs] = string(wsp), seqs
	if err := l.st.WithWorkspace(ctx, home, func(q *store.Queries) error {
		return l.Append(ctx, q, core.AuditEntry{Workspace: home, Kind: core.AuditAdmin, Event: EventSealedContentDeleted, Time: time.Now().UTC(), Fields: fields})
	}); err != nil {
		return err
	}
	// Sequencing goes by the order of insertion, so the record has its number once nothing is left.
	for {
		if n, err := l.Sequence(ctx, home); err != nil {
			return fmt.Errorf("audit: record of deleted contents: %w", err)
		} else if n == 0 {
			return nil
		}
	}
}

// SealedContentDeleted reads from the log of home which entries of the sealed workspace wsp lost their content, for
// VerifyOptions. Only a record that matches its own commitment counts; whether the log of home holds together is for its own
// verification.
func (l *Log) SealedContentDeleted(ctx context.Context, home, wsp core.WorkspaceID) (func(seq uint64) bool, error) {
	gone := map[uint64]bool{}
	for after := int64(0); ; {
		var rows []store.AuditEntry
		if err := l.st.WithWorkspace(ctx, home, func(q *store.Queries) (err error) {
			rows, err = q.ListAuditEntriesAbout(ctx, store.ListAuditEntriesAboutParams{WorkspaceID: string(home), Event: EventSealedContentDeleted,
				About: string(wsp), AfterSeq: &after, MaxRows: pageSize})
			return err
		}); err != nil {
			return nil, fmt.Errorf("audit: records of deleted contents: %w", err)
		}
		for _, row := range rows {
			after = *row.Seq
			rec := tlogRecord(toRecord(row))
			// The row's filters read a copy of the entry, so what counts is read from the committed one.
			var e struct {
				Event     string   `json:"event"`
				Tenant    string   `json:"tenant"`
				Workspace string   `json:"workspace"`
				Seqs      []uint64 `json:"seqs"`
			}
			if tlog.CheckRecord(rec) != nil || json.Unmarshal(rec.Entry, &e) != nil ||
				e.Event != EventSealedContentDeleted || e.Tenant != string(home) || e.Workspace != string(wsp) {
				continue
			}
			for _, s := range e.Seqs {
				gone[s] = true
			}
		}
		if len(rows) < pageSize {
			return func(seq uint64) bool { return gone[seq] }, nil
		}
	}
}
