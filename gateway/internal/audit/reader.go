package audit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
)

// List limits.
const (
	DefaultListLimit = 100
	MaxListLimit     = 1000
	MaxEraseReason   = 500
)

// committed returns the committed bytes of a stored entry: the canonical body, or for rows written before the
// body column, the jsonb copy re-canonicalised. Nil once pruned or erased.
func committed(r store.AuditEntry) []byte {
	if r.Salt == nil {
		return nil
	}
	if r.Body != nil {
		return r.Body
	}
	if r.Entry != nil {
		if c, err := tlog.Canonical(r.Entry); err == nil {
			return c
		}
		return r.Entry
	}
	return nil
}

// toRecord converts a stored entry to the served form: the entry exactly as committed.
func toRecord(r store.AuditEntry) core.AuditRecord {
	rec := core.AuditRecord{
		Kind: core.AuditKind(r.Kind), Time: r.CreatedAt.UTC(), Entry: committed(r), Salt: r.Salt,
		Content: r.Content, ContentSalt: r.ContentSalt,
		Commit: r.CommitHash, Leaf: r.LeafHash, Prev: r.PrevHash, State: string(tlog.StatePresent),
	}
	if r.Seq != nil && *r.Seq > 0 {
		rec.Seq = u64(*r.Seq)
	}
	switch {
	case r.ErasedAt != nil:
		rec.State = string(tlog.StateErased)
	case r.PrunedAt != nil:
		rec.State = string(tlog.StatePruned)
	}
	if rec.Entry != nil {
		if tm, err := time.Parse(time.RFC3339Nano, tlog.EntryField(rec.Entry, "time")); err == nil {
			rec.Time = tm.UTC()
		}
	}
	return rec
}

// tlogRecord converts a served record to pkg/tlog's.
func tlogRecord(r core.AuditRecord) tlog.Record {
	return tlog.Record{
		Seq: r.Seq, Kind: string(r.Kind), Time: r.Time, Entry: r.Entry, Salt: r.Salt,
		Content: r.Content, ContentSalt: r.ContentSalt,
		Commit: r.Commit, Leaf: r.Leaf, Prev: r.Prev, State: tlog.State(r.State),
	}
}

// Body returns the members of both parts of a record as one object, as Append was given them; nil for a record without a
// body, or whose parts contradict each other.
func Body(r core.AuditRecord) json.RawMessage {
	b, err := tlogRecord(r).Body()
	if err != nil {
		return nil
	}
	return b
}

// cutNote splits a signed note into its text and signature block.
func cutNote(signed string) (text, sigs string, ok bool) {
	i := strings.LastIndex(signed, "\n\n")
	if i < 0 {
		return "", "", false
	}
	return signed[:i+1], signed[i+2:], true
}

// List implements core.AuditReader.
func (l *Log) List(ctx context.Context, wsp core.WorkspaceID, q core.AuditQuery) (core.AuditPage, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultListLimit
	}
	if limit > MaxListLimit {
		limit = MaxListLimit
	}
	if q.Kind != "" && !kinds[q.Kind] {
		return core.AuditPage{}, kelso.New(problem.InvalidInput, "kind")
	}
	p := store.ListAuditEntriesParams{WorkspaceID: string(wsp), AfterSeq: i64p(q.SinceSeq), MaxRows: int32(limit + 1)} // #nosec G115 -- bounded
	if q.Kind != "" {
		p.Kind = ptr(string(q.Kind))
	}
	if q.Connection != "" {
		p.Connection = ptr(string(q.Connection))
	}
	if q.Principal != "" {
		p.Principal = ptr(string(q.Principal))
	}
	if !q.Since.IsZero() {
		p.Since = ptr(q.Since)
	}
	if !q.Until.IsZero() {
		p.Until = ptr(q.Until)
	}
	if p.Since != nil && p.Until != nil && !p.Since.Before(*p.Until) {
		return core.AuditPage{}, kelso.New(problem.InvalidInput, "until")
	}
	page := core.AuditPage{Items: []core.AuditRecord{}}
	err := l.st.WithWorkspace(ctx, wsp, func(qs *store.Queries) error {
		rows, err := qs.ListAuditEntries(ctx, p)
		if err != nil {
			return fmt.Errorf("audit: list: %w", err)
		}
		pending, err := qs.CountUnsequencedAuditEntries(ctx, string(wsp))
		if err != nil {
			return fmt.Errorf("audit: pending: %w", err)
		}
		page.Pending = u64(pending)
		page.Complete = len(rows) <= limit
		if !page.Complete {
			rows = rows[:limit]
		}
		for _, r := range rows {
			page.Items = append(page.Items, toRecord(r))
		}
		if !page.Complete && len(page.Items) > 0 {
			page.NextSeq = page.Items[len(page.Items)-1].Seq
		}
		return nil
	})
	return page, err
}

// Erase implements core.AuditReader (12 Erasure): the body and salt go, with the content and its salt, the commitment stays, and an admin entry
// records the erased sequence number, the erasing principal and the reason, in the same transaction. Audit records
// (audit.*: erasures, prunes) and the entries approval evidence rests on can't be erased: that would hide who
// erased what, or make an approval unverifiable for good. Scope and step-up are the caller's. The record is
// sequenced and checkpointed right away (best effort), so an export soon covers it.
func (l *Log) Erase(ctx context.Context, wsp core.WorkspaceID, seq uint64, by core.PrincipalID, reason string) error {
	if seq == 0 || seq > tlog.MaxTreeSize {
		return kelso.New(problem.InvalidInput, "seq")
	}
	if by == "" || reason == "" || utf8.RuneCountInString(reason) > MaxEraseReason || !utf8.ValidString(reason) {
		return kelso.New(problem.InvalidInput, "reason")
	}
	now := l.now()
	err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		e, err := q.GetAuditEntryBySeq(ctx, string(wsp), i64p(seq))
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "audit entry")
		}
		if err != nil {
			return fmt.Errorf("audit: erase: %w", err)
		}
		body := committed(e)
		if body == nil {
			return kelso.New(problem.Conflict, "already erased or pruned")
		}
		if !erasable(body) {
			return kelso.New(problem.Conflict, "audit records and approval evidence can't be erased")
		}
		n, err := q.EraseAuditEntry(ctx, store.EraseAuditEntryParams{
			ErasedAt: &now, ErasedBy: ptr(string(by)), EraseReason: &reason, WorkspaceID: string(wsp), Seq: i64p(seq),
		})
		if err != nil {
			return fmt.Errorf("audit: erase: %w", err)
		}
		if n != 1 {
			return kelso.New(problem.Conflict, "already erased or pruned")
		}
		return l.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: EventErased, Time: now,
			Fields: map[string]any{tlog.MemberErasedSeq: seq, "by": string(by), "reason": reason}})
	})
	if err != nil {
		return err
	}
	if _, err := l.Sequence(ctx, wsp); err == nil {
		if _, err := l.CheckpointNow(ctx, wsp); err != nil {
			l.cfg.OnError(err)
		}
	}
	return nil
}

// erasable reports whether an entry may be erased.
func erasable(body []byte) bool {
	event := tlog.EntryField(body, "event")
	switch {
	case strings.HasPrefix(event, "audit."):
		return false
	case event == EventApprovalDecided, event == EventPasskeyRegistered, event == EventAppKeysSeen:
		return false
	}
	return true
}

// Retention of an entry's body in days (12 Retention). An approval may wait for 30 days, the longest a policy allows, and
// whoever decides it, and whoever checks the decision, needs the entries that led to it. The other five are for the call
// that follows and for clocks that differ.
const (
	DefaultRetentionDays = 400
	MinRetentionDays     = 35
)

// pruneBatch is how many entries one transaction prunes, so that a log pruned for the first time doesn't hold its rows
// for long, and what is done stays done when the round's time is over.
var pruneBatch int32 = 5000

// PruneBefore is the cut-off of now: the start of the day (UTC) that is so many days ago. So a log is pruned once a day, with
// one record for it, by however many gateways. A gateway whose clock is ahead of the database's prunes nothing early.
func (l *Log) PruneBefore(ctx context.Context, wsp core.WorkspaceID, days int) (time.Time, error) {
	var at time.Time
	err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		at, err = q.EarlierClock(ctx, l.now(), string(wsp))
		return err
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("audit: prune: %w", err)
	}
	return at.UTC().Truncate(24*time.Hour).AddDate(0, 0, -days), nil
}

// Prune drops the bodies and salts of entries created before the retention cut-off that a signed checkpoint
// covers (12 Retention): commitments, leaves and the chain stay, so every checkpoint still verifies. What a decision
// within retention may rest on is kept: every passkey.registered entry, and an app's app.keys_seen entry until another
// set of the app was logged AppKeysGrace before the cut-off (35 Audit); the app's newest entry always stays. Each batch
// records a system entry (audit.pruned, with up_to_seq) in its transaction. It returns the count, also with an error.
// The caller enforces the retention: Prune trusts before.
func (l *Log) Prune(ctx context.Context, wsp core.WorkspaceID, before time.Time) (int64, error) {
	var all int64
	for {
		n, err := l.pruneSome(ctx, wsp, before)
		if err != nil {
			return all, err
		}
		if n == 0 {
			return all, nil
		}
		all += n
	}
}

func (l *Log) pruneSome(ctx context.Context, wsp core.WorkspaceID, before time.Time) (int64, error) {
	var n int64
	now := l.now()
	err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		last, err := q.GetLatestAuditCheckpoint(ctx, string(wsp))
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("audit: prune: %w", err)
		}
		size := last.TreeSize
		n, err = q.PruneAuditEntries(ctx, store.PruneAuditEntriesParams{PrunedAt: &now, WorkspaceID: string(wsp),
			MaxSeq: &size, Before: before, KeysBefore: before.Add(-l.cfg.AppKeysGrace), Lim: pruneBatch})
		if err != nil {
			return fmt.Errorf("audit: prune: %w", err)
		}
		if n == 0 {
			return nil
		}
		return l.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditSystem, Event: EventPruned, Time: now,
			Fields: map[string]any{"pruned": n, "before": before.UTC().Format(time.RFC3339Nano), tlog.MemberUpToSeq: size}})
	})
	if err != nil {
		return 0, err // rolled back
	}
	return n, nil
}

// InclusionProof implements core.AuditReader.
func (l *Log) InclusionProof(ctx context.Context, wsp core.WorkspaceID, seq, size uint64) (core.AuditProof, error) {
	var out core.AuditProof
	err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := l.checkSize(ctx, q, wsp, size); err != nil {
			return err
		}
		if seq == 0 || seq > size {
			return kelso.New(problem.InvalidInput, "seq")
		}
		p, err := tlog.ProveInclusion(seq, size, newHashReader(ctx, q, wsp))
		if err != nil {
			return fmt.Errorf("audit: inclusion proof: %w", err)
		}
		out = core.AuditProof{LeafIndex: seq - 1, TreeSize: size, Hashes: proofBytes(p)}
		return nil
	})
	return out, err
}

// ConsistencyProof implements core.AuditReader.
func (l *Log) ConsistencyProof(ctx context.Context, wsp core.WorkspaceID, from, to uint64) (core.AuditProof, error) {
	var out core.AuditProof
	err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := l.checkSize(ctx, q, wsp, to); err != nil {
			return err
		}
		if from == 0 || from > to {
			return kelso.New(problem.InvalidInput, "from")
		}
		p, err := tlog.ProveConsistency(from, to, newHashReader(ctx, q, wsp))
		if err != nil {
			return fmt.Errorf("audit: consistency proof: %w", err)
		}
		out = core.AuditProof{From: from, To: to, Hashes: proofBytes(p)}
		return nil
	})
	return out, err
}

// checkSize refuses tree sizes beyond the sequenced log.
func (l *Log) checkSize(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, size uint64) error {
	head, err := q.GetAuditHead(ctx, string(wsp))
	if store.IsNotFound(err) || (err == nil && (size == 0 || head.TreeSize < 0 || size > u64(head.TreeSize))) {
		return kelso.New(problem.InvalidInput, "size")
	}
	if err != nil {
		return fmt.Errorf("audit: head: %w", err)
	}
	return nil
}

func proofBytes(p []tlog.Hash) [][]byte {
	out := make([][]byte, len(p))
	for i := range p {
		out[i] = append([]byte(nil), p[i][:]...)
	}
	return out
}

// ApprovalEvidence implements core.AuditReader: the approval.decided entries of an approval, each with its
// statement, evidence, credential and the entry itself, the passkey.registered entries of those credentials, and
// inclusion proofs of every one of them against the latest checkpoint, read in one transaction. A client checks
// the whole chain with tlog.VerifyApprovalBundle. Entries the latest checkpoint doesn't cover yet carry no proof.
func (l *Log) ApprovalEvidence(ctx context.Context, wsp core.WorkspaceID, apr core.ApprovalID) (core.ApprovalEvidence, error) {
	out := core.ApprovalEvidence{Approval: apr, Decisions: []core.ApprovalDecisionEvidence{}, Passkeys: []core.AuditRecord{},
		AppKeys: []core.AuditRecord{}}
	if ids.Check(ids.PrefixApproval, string(apr)) != nil {
		return out, kelso.New(problem.InvalidInput, "approval")
	}
	err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ListApprovalAuditEntries(ctx, string(wsp), string(apr))
		if err != nil {
			return fmt.Errorf("audit: approval entries: %w", err)
		}
		size := uint64(0)
		if c, err := q.GetLatestAuditCheckpoint(ctx, string(wsp)); err == nil {
			cc, err := toCheckpoint(ctx, q, l.Origin(wsp), c)
			if err != nil {
				return err
			}
			out.Checkpoint, size = &cc, cc.TreeSize
		} else if !store.IsNotFound(err) {
			return fmt.Errorf("audit: latest checkpoint: %w", err)
		}
		hr := newHashReader(ctx, q, wsp)
		withProof := func(r store.AuditEntry) (core.AuditRecord, error) {
			rec := toRecord(r)
			if size > 0 && rec.Seq >= 1 && rec.Seq <= size {
				p, err := tlog.ProveInclusion(rec.Seq, size, hr)
				if err != nil {
					return rec, fmt.Errorf("audit: inclusion proof: %w", err)
				}
				rec.Inclusion = &core.AuditProof{LeafIndex: rec.Seq - 1, TreeSize: size, Hashes: proofBytes(p)}
			}
			return rec, nil
		}
		creds, apps := map[string]bool{}, map[string]bool{}
		for _, r := range rows {
			if tlog.EntryField(committed(r), "event") != EventApprovalDecided {
				continue
			}
			var f struct {
				Statement    []byte `json:"statement"`
				Evidence     []byte `json:"evidence"`
				CredentialID string `json:"credential_id"`
				Via          string `json:"via"`
				App          string `json:"app"`
			}
			if err := json.Unmarshal(Body(toRecord(r)), &f); err != nil {
				continue
			}
			if len(f.Statement) == 0 {
				if set, err := evidence.DecodeDecisionEvidence(f.Evidence); err == nil {
					f.Statement = set.Statement()
				}
			}
			cred, err := base64.RawURLEncoding.DecodeString(f.CredentialID)
			if err != nil {
				continue
			}
			rec, err := withProof(r)
			if err != nil {
				return err
			}
			out.Decisions = append(out.Decisions, core.ApprovalDecisionEvidence{Seq: rec.Seq, Statement: f.Statement,
				Evidence: f.Evidence, CredentialID: cred, Inclusion: rec.Inclusion, Entry: rec})
			if f.Via == "client" {
				// A client decision: the app's logged key sets, which its key must be among.
				if f.App == "" || apps[f.App] {
					continue
				}
				apps[f.App] = true
				keys, err := q.ListAppKeysAuditEntries(ctx, string(wsp), f.App)
				if err != nil {
					return fmt.Errorf("audit: app key entries: %w", err)
				}
				for _, k := range keys {
					rec, err := withProof(k)
					if err != nil {
						return err
					}
					out.AppKeys = append(out.AppKeys, rec)
				}
				continue
			}
			if creds[f.CredentialID] {
				continue
			}
			creds[f.CredentialID] = true
			pks, err := q.ListPasskeyAuditEntries(ctx, string(wsp), f.CredentialID)
			if err != nil {
				return fmt.Errorf("audit: passkey entries: %w", err)
			}
			for _, pk := range pks {
				rec, err := withProof(pk)
				if err != nil {
					return err
				}
				out.Passkeys = append(out.Passkeys, rec)
			}
		}
		if len(out.Decisions) == 0 {
			return kelso.New(problem.NotFound, "approval evidence")
		}
		return nil
	})
	return out, err
}

// ApprovalBundle converts approval evidence to the form tlog.VerifyApprovalBundle checks (what a client builds from
// the REST response).
func ApprovalBundle(wsp core.WorkspaceID, ev core.ApprovalEvidence) tlog.ApprovalBundle {
	b := tlog.ApprovalBundle{Approval: string(ev.Approval), Workspace: string(wsp)}
	if ev.Checkpoint != nil {
		b.Checkpoint = ev.Checkpoint.SignedNote
	}
	included := func(r core.AuditRecord) tlog.IncludedRecord {
		ir := tlog.IncludedRecord{Record: tlogRecord(r)}
		if r.Inclusion != nil {
			for _, h := range r.Inclusion.Hashes {
				x, _ := tlog.HashFrom(h)
				ir.Proof = append(ir.Proof, x)
			}
		}
		return ir
	}
	for _, d := range ev.Decisions {
		b.Decisions = append(b.Decisions, included(d.Entry))
	}
	for _, p := range ev.Passkeys {
		b.Passkeys = append(b.Passkeys, included(p))
	}
	for _, k := range ev.AppKeys {
		b.AppKeys = append(b.AppKeys, included(k))
	}
	return b
}

// ErrRemovalUncovered is returned by Export when entries were pruned or erased and no checkpoint covers the record of it yet.
var ErrRemovalUncovered = errors.New("audit: entries were pruned or erased a moment ago, and no signed checkpoint covers the record of it yet; the running gateway signs one within a minute or two, so try again then")

// exportWait is how long an export goes on for that checkpoint, two checkpoint intervals, and exportPoll how often it looks.
var (
	exportWait = 2 * DefaultCheckpointInterval
	exportPoll = time.Second
)

// catchUp bounds how long a reader of the log goes on past the end it had at first, to find the records of what was removed
// meanwhile. The time it took to read up to there doesn't count. What it reads then may show more removals, so a log that
// keeps changing would otherwise never let it end.
type catchUp struct{ until time.Time }

func (c *catchUp) next() error {
	if c.until.IsZero() {
		c.until = time.Now().Add(exportWait)
	} else if time.Now().After(c.until) {
		return ErrRemovalUncovered
	}
	return nil
}

// Export writes the log from fromSeq (0 = the first entry) to the latest checkpoint in the export format of
// pkg/tlog (12 Export), each checkpoint right after the entry it covers, so the export ends with the checkpoint
// covering its last entry. It returns the last sequence number written (0 when nothing is covered yet).
//
// Entries may be pruned or erased just before it runs or while it does. The record of it is then after that checkpoint, and
// without the record the export looks like a log somebody removed entries from. So it goes on to a checkpoint that covers
// the record, for a limited time; if none comes it fails with ErrRemovalUncovered.
func (l *Log) Export(ctx context.Context, wsp core.WorkspaceID, w io.Writer, fromSeq uint64) (uint64, error) {
	from := max(fromSeq, 1)
	ew := tlog.NewExportWriter(w)
	var last uint64
	err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		c, err := q.GetLatestAuditCheckpoint(ctx, string(wsp))
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("audit: export: %w", err)
		}
		last = u64(c.TreeSize)
		if from > 1 && from <= last {
			prev, err := q.GetAuditEntryBySeq(ctx, string(wsp), i64p(from-1))
			if err != nil {
				return fmt.Errorf("audit: export start: %w", err)
			}
			chain, err := tlog.HashFrom(prev.PrevHash)
			if err != nil {
				return ErrCorruptHead
			}
			r, err := tlog.RangeAt(from-1, newHashReader(ctx, q, wsp))
			if err != nil {
				return fmt.Errorf("audit: export start: %w", err)
			}
			return ew.Start(from, chain, r.Frontier())
		}
		return nil
	})
	if err != nil || last < from {
		return 0, err
	}
	var removals tlog.Removals
	var late catchUp
	for next := from; next <= last || removals.Unresolved(); {
		if next > last {
			if err := late.next(); err != nil {
				return 0, err
			}
			c, err := l.Checkpoint(ctx, wsp)
			if err != nil {
				return 0, err
			}
			if c.TreeSize > last {
				last = c.TreeSize
				continue
			}
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-time.After(exportPoll):
			}
			continue
		}
		end := min(last, next+pageSize-1)
		err := l.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			rows, err := q.ListAuditEntryRange(ctx, string(wsp), i64p(next), i64p(end), pageSize)
			if err != nil {
				return fmt.Errorf("audit: export: %w", err)
			}
			cps, err := q.ListAuditCheckpoints(ctx, string(wsp), int64(next), int64(end), pageSize) // #nosec G115 -- bounded
			if err != nil {
				return fmt.Errorf("audit: export: %w", err)
			}
			bySize := map[int64][]store.AuditCheckpoint{}
			for _, c := range cps {
				bySize[c.TreeSize] = append(bySize[c.TreeSize], c)
			}
			for _, r := range rows {
				rec := tlogRecord(toRecord(r))
				if err := ew.Entry(rec); err != nil {
					return err
				}
				removals.Note(rec)
				for _, c := range bySize[*r.Seq] {
					cc, err := toCheckpoint(ctx, q, l.Origin(wsp), c)
					if err != nil {
						return err
					}
					if err := ew.Checkpoint(tlog.CheckpointLine{SignedNote: cc.SignedNote, Cosignatures: cc.Cosignatures}); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
		next = end + 1
	}
	return last, nil
}

func ptr[T any](v T) *T { return &v }
