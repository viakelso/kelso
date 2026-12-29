package attribution

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// target is one watch kind's subject an op addresses: the item type and the subject's field names.
type target struct {
	item   string
	fields []string
}

// Index maps a connector's ops to the subjects they address (manifest.WatchSubject.Ops), so a write can be keyed
// like the events of its item. It is immutable once built and safe for concurrent use.
type Index struct {
	byOp map[string][]target // connector id \x00 op id, or \x00 op id@version for a subject naming one version
	// aliases maps connector id \x00 op id@version to the op's input aliases (alias -> the field it names): the
	// descriptor carries the canonical input, so a subject field that is an alias is read under the field it names.
	aliases map[string]map[string]string
}

// WithAliases records ops' input aliases (kit.InputCanonicalizer.InputAliases), keyed by connector id, op id and
// version, and returns ix. Call it while building the index, before it is shared.
func (ix *Index) WithAliases(connector, op string, version int, aliases map[string]string) *Index {
	if len(aliases) == 0 {
		return ix
	}
	if ix.aliases == nil {
		ix.aliases = map[string]map[string]string{}
	}
	ix.aliases[connector+"\x00"+op+"@"+strconv.Itoa(version)] = aliases
	return ix
}

// NewIndex builds the index from the gateway's manifests. Ops of several majors of one connector share an entry.
func NewIndex(ms ...*manifest.Manifest) *Index {
	ix := &Index{byOp: map[string][]target{}}
	for _, m := range ms {
		if m == nil {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(m.Watches)) {
			s := m.Watches[name].Subject
			if s == nil || len(s.Args) == 0 {
				continue
			}
			t := target{item: manifest.ItemType(name), fields: slices.Sorted(maps.Keys(s.Args))}
			for _, ref := range s.Ops {
				// "<id>@<version>" keys only calls of that version; a bare id keys every version.
				op, version, ok := manifest.SubjectOp(ref)
				if !ok {
					continue
				}
				k := m.ID + "\x00" + op
				if version > 0 {
					k += "@" + strconv.Itoa(version)
				}
				if !slices.ContainsFunc(ix.byOp[k], func(x target) bool {
					return x.item == t.item && slices.Equal(x.fields, t.fields)
				}) {
					ix.byOp[k] = append(ix.byOp[k], t)
				}
			}
		}
	}
	return ix
}

// WriteKeys returns the subject keys a call of an op addresses: for every subject that names the op, the key over
// the call's values of the subject's fields. A field's value is its canonical target when the descriptor has
// exactly one for it, else the validated input value; a subject with a field the call lacks gives no key.
func (ix *Index) WriteKeys(d core.Descriptor) [][32]byte {
	if ix == nil || d.Op == nil {
		return nil
	}
	var out [][32]byte
	k := d.Connection.Connector + "\x00" + d.Op.ID
	ts := ix.byOp[k]
	if d.Op.Version > 0 {
		ts = append(slices.Clip(ts), ix.byOp[k+"@"+strconv.Itoa(d.Op.Version)]...)
	}
	aliases := ix.aliases[k+"@"+strconv.Itoa(d.Op.Version)]
	for _, t := range ts {
		fields := make(map[string]string, len(t.fields))
		for _, f := range t.fields {
			name := f
			if c, ok := aliases[f]; ok {
				name = c
			}
			var s string
			var ok bool
			if ts := d.Targets[name]; len(ts) == 1 {
				s, ok = Scalar(ts[0])
			} else if v, has := d.Args[name]; has {
				s, ok = Scalar(v)
			}
			if !ok {
				fields = nil
				break
			}
			fields[f] = s
		}
		if fields != nil {
			k := Key(d.Connection.ID, t.item, fields)
			if !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	return out
}

// Mark is one recorded write as an event's attribution reads it.
type Mark struct {
	Key    [32]byte
	Call   string
	Client string // the writing chain's top client (core.OwnerKey.Client)
	Via    Via
	At     time.Time
}

// Log records and finds write marks. It implements the pipeline's write hook and the intake's lookup.
type Log struct {
	ix    *Index
	clock core.Clock
}

// NewLog returns a Log over an index; a nil clock is the system clock.
func NewLog(ix *Index, clock core.Clock) *Log {
	if clock == nil {
		clock = core.SystemClock{}
	}
	return &Log{ix: ix, clock: clock}
}

// RecordWrite records the marks of an executed write in the call's transaction: one per subject the op addresses,
// when the writer is a client with a via kind (ViaOf). Reads, internal ops and a user's own writes record nothing.
func (l *Log) RecordWrite(ctx context.Context, q *store.Queries, call core.CallID, d core.Descriptor) error {
	if l == nil || d.Op == nil || d.Op.Kind != manifest.KindWrite {
		return nil
	}
	via, ok := ViaOf(d.Principal)
	if !ok {
		return nil
	}
	keys := l.ix.WriteKeys(d)
	if len(keys) == 0 {
		return nil
	}
	owner := core.OwnerOf(d.Principal)
	now := l.clock.Now()
	var app *string
	if via.App != "" {
		a := via.App
		app = &a
	}
	for _, k := range keys {
		if err := q.WriteMarkInsert(ctx, store.WriteMarkInsertParams{WorkspaceID: string(d.Principal.Workspace),
			ConnectionID: string(d.Connection.ID), SubjectKey: k[:], CallID: string(call), RootPrincipalID: string(owner.Root),
			Client: owner.Client, ViaKind: via.Kind, AppID: app, ExecutedAt: now, ExpiresAt: now.Add(Retention)}); err != nil {
			return err
		}
	}
	return nil
}

// Marks returns the live marks of a connection's items among keys, written by chains rooted at root, executed in
// [from, to], newest first.
func (l *Log) Marks(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, root core.PrincipalID,
	keys [][32]byte, from, to time.Time) ([]Mark, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	ks := make([][]byte, len(keys))
	for i := range keys {
		ks[i] = keys[i][:]
	}
	var out []Mark
	after, afterCall := to.Add(time.Second), ""
	for {
		rows, err := q.WriteMarksFor(ctx, store.WriteMarksForParams{WorkspaceID: string(wsp), ConnectionID: string(con),
			Keys: ks, RootPrincipalID: string(root), FromTime: from, ToTime: to, Now: l.clock.Now(),
			AfterTime: after, AfterCall: afterCall, PageSize: marksPage})
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r.SubjectKey) != 32 {
				return nil, errors.New("attribution: a write mark with a malformed key")
			}
			m := Mark{Key: [32]byte(r.SubjectKey), Call: r.CallID, Client: r.Client, Via: Via{Kind: r.ViaKind}, At: r.ExecutedAt}
			if r.AppID != nil {
				m.Via.App = *r.AppID
			}
			out = append(out, m)
		}
		if len(rows) < marksPage {
			return out, nil
		}
		last := rows[len(rows)-1]
		after, afterCall = last.ExecutedAt, last.CallID
	}
}

// marksPage is the page size of Marks' query. Marks reads every page: the rows are bounded by Retention and by
// the writes of one user's chains on the batch's items within the batch's time range.
const marksPage = 500

// Sweep deletes expired marks.
func (l *Log) Sweep(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (int64, error) {
	return q.WriteMarksSweep(ctx, string(wsp), l.clock.Now())
}

// Pick returns the via of the newest mark of key executed within Window of at by a chain other than the
// subscriber's (its top client ownClient; marks are already of the subscriber's root).
func Pick(marks []Mark, key [32]byte, at time.Time, ownClient string) (Via, bool) {
	var best *Mark
	for i := range marks {
		m := &marks[i]
		if m.Key != key || m.Client == ownClient || m.At.Before(at.Add(-Window)) || m.At.After(at.Add(Window)) {
			continue
		}
		if best == nil || m.At.After(best.At) {
			best = m
		}
	}
	if best == nil {
		return Via{}, false
	}
	return best.Via, true
}
