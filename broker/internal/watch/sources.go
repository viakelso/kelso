package watch

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/pollspec"
)

// Refusal codes of a SOURCE proposal beyond brokerlocal's (ChangeOutcome.code). They name the check, never the
// proposal's content.
const (
	// CodeWatchKindUnknown: the kind is not a watch kind of the connection's manifest.
	CodeWatchKindUnknown = "watch_kind_unknown"
	// CodeSourceExists: another source already has the same connection, kind, arguments, root and consumer.
	CodeSourceExists = "source_exists"
	// CodeSourceLimit: the broker holds MaxSources sources.
	CodeSourceLimit = "source_limit"
)

// MaxSources bounds the sources one broker keeps (the gateway's limits are far lower: 50 per connection).
const MaxSources = 4096

// Keys of the source state in the store's metadata. They are part of the on-disk format.
const (
	metaEpoch   = "watch/epoch"
	metaIndex   = "watch/index"
	metaSource  = "watch/src/"
	metaCursor  = "watch/cur/"
	metaSeen    = "watch/seen/"
	metaUnnamed = "watch/unn/"   // the delivered items without a usable id (pollspec.Unnamed), as of the cursor
	metaOwed    = "watch/owed/"  // set while a gap for items left out (pollspec.Unnamed.Owed) hasn't been acked: Full, 8 bytes, big-endian
	metaGap     = "watch/gap/"   // set while a rejected batch's gap hasn't reached the gateway in a later batch
	metaBorn    = "watch/born/"  // the unix second a source was created, on the watch clock (8 bytes, big-endian)
	metaState   = "watch/state/" // the state a source's polls gave it (PollState, JSON), unless it is ok
	metaSum     = "watch/sum/"   // a source's open and unsent poll summaries (PollSummaries)
	metaSumIdx  = "watch/sumix"  // the ids with a metaSum entry
	maxSeenSize = 4 << 20
)

// Sources keeps source records in the broker's store (state.SourceStore; 23 Source records), with each source's
// committed cursor and seen-set, and the batch epoch. It checks what a source record's shape can't: the
// connection exists, its ceiling allows the kind's read op for the source's root, the kind is a watch kind of the
// connection's manifest, the cadence and cap fit the poll spec and the latency classes, the arguments fill the
// spec's request, and no other source has the same key.
//
// A source whose exp passed is lapsed: it stays stored (so the state digest doesn't move without a change log
// entry) and is never polled again until a new SOURCE proposal with a later exp, or a removal, replaces it.
type Sources struct {
	ms  *state.Manifests
	clk clock.Clock // the watch clock: a new source's creation time (Born)

	mu     sync.Mutex
	notify func(changed []brokerlocal.SourceRecord)
}

// NewSources returns the source store over the broker's manifests. clk is the watch scheduler's clock (nil: the
// wall clock): a new source's creation time is read from it, as the polls that count from it are.
func NewSources(ms *state.Manifests, clk clock.Clock) *Sources {
	if clk == nil {
		clk = clock.Real{}
	}
	return &Sources{ms: ms, clk: clk}
}

var _ state.SourceStore = (*Sources)(nil)

// OnChange sets the function told about applied changes once their transaction commits (the scheduler's
// Sources). A removal is told as a record with exp 0.
func (s *Sources) OnChange(fn func(changed []brokerlocal.SourceRecord)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notify = fn
}

func (s *Sources) changed(tx *store.Tx, recs ...brokerlocal.SourceRecord) {
	s.mu.Lock()
	fn := s.notify
	s.mu.Unlock()
	if fn != nil {
		tx.OnCommit(func() { fn(recs) })
	}
}

func refuse(code, reason string) error { return &state.ChangeError{Code: code, Reason: reason} }

// pollGrant is the grant-shaped description of a poll of rec that the ceiling checks (step 6): a read of the
// kind's op by the source's root, for its consumer and use. It is never signed or sent; the source record is the standing authority.
func pollGrant(rec brokerlocal.SourceRecord, op string) grant.Grant {
	return grant.Grant{Con: rec.Con, Act: grant.Action{K: grant.ActionHTTP, Op: op, Slot: brokerlocal.SlotDefault, Consumer: rec.For(), Use: rec.Use()},
		Cls: grant.Class{Kind: manifest.KindRead}, Chain: grant.Chain{Root: rec.Root}}
}

// SourceGrant is pollGrant for the stream host: the grant-shaped description of a read of the kind's op
// by the source's root that the ceiling checks before a stream message of the source goes out.
func SourceGrant(rec brokerlocal.SourceRecord, op string) grant.Grant { return pollGrant(rec, op) }

// SpecOf returns the manifest and the watch spec of a source's kind on its connection.
func SpecOf(ms *state.Manifests, conn brokerlocal.ConnectionRecord, kind string) (*state.Manifest, manifest.WatchSpec, bool) {
	return specOf(ms, conn, kind)
}

// StreamOf returns the stream of manifest m that feeds spec, when spec names one with a stream mechanism the broker
// runs.
func StreamOf(m manifest.Manifest, spec manifest.WatchSpec) (manifest.Stream, bool) {
	if spec.Stream == "" {
		return manifest.Stream{}, false
	}
	for _, st := range m.Streams {
		if st.Kind == spec.Stream && st.Mechanism != "" && st.Connect != nil {
			return st, true
		}
	}
	return manifest.Stream{}, false
}

// Hosted reports whether the stream host alone reads a kind's changes, so the scheduler never polls it (23 Near real
// time): a long-poll stream, whose request is the kind's poll itself and which is its service's only consumer (an
// offset that confirms), or a kind only a stream carries (StreamOnly).
func Hosted(m manifest.Manifest, spec manifest.WatchSpec) bool {
	st, ok := StreamOf(m, spec)
	return ok && st.Mechanism == manifest.StreamLongPoll || StreamOnly(spec)
}

// StreamOnly reports whether no poll can list a kind's changes (a stream cursor): what its stream misses is lost.
func StreamOnly(spec manifest.WatchSpec) bool { return spec.Cursor.Kind == manifest.CursorStream }

// specOf returns the watch spec of a source's kind in its connection's manifest.
func specOf(ms *state.Manifests, conn brokerlocal.ConnectionRecord, kind string) (*state.Manifest, manifest.WatchSpec, bool) {
	m, ok := ms.Get(conn.Connector, conn.Major)
	if !ok {
		return nil, manifest.WatchSpec{}, false
	}
	spec, ok := m.Manifest.Watches[kind]
	if !ok {
		return nil, manifest.WatchSpec{}, false
	}
	op, ok := m.Router.Op(spec.Op)
	if !ok || op.Kind != manifest.KindRead {
		return nil, manifest.WatchSpec{}, false
	}
	return m, spec, true
}

// tightestCap returns the tightest effective cap of a kind's event types.
func tightestCap(spec manifest.WatchSpec) (lo time.Duration, ok bool) {
	for t, ec := range spec.Events {
		if ec.CapS < 0 {
			return 0, false
		}
		c, err := latency.Effective(t, latency.Class(ec.Class), uint32(ec.CapS)) //nolint:gosec // G115: checked ≥ 0
		if err != nil {
			return 0, false
		}
		if lo == 0 || c < lo {
			lo = c
		}
	}
	return lo, lo > 0
}

// argsDec decodes canonical arguments: a CBOR map with string keys, bounded like broker-local objects.
var argsDec = sync.OnceValues(func() (cbor.DecMode, error) {
	return cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   8,
		MaxArrayElements:  1024,
		MaxMapPairs:       256,
		UTF8:              cbor.UTF8RejectInvalid,
		DefaultMapType:    reflect.TypeFor[map[string]any](),
		IntDec:            cbor.IntDecConvertSignedOrFail,
		ExtraReturnErrors: cbor.ExtraDecErrorNone,
	}.DecMode()
})

// DecodeArgs decodes a source record's canonical arguments.
func DecodeArgs(b []byte) (map[string]any, error) {
	if len(b) == 0 || len(b) > brokerlocal.MaxSourceArgsBytes {
		return nil, errors.New("watch: arguments out of bounds")
	}
	dm, err := argsDec()
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := dm.Unmarshal(b, &m); err != nil || m == nil {
		return nil, errors.New("watch: arguments are not a CBOR map")
	}
	return m, nil
}

// check is what ApplySource checks beyond the shape.
func (s *Sources) check(tx *store.Tx, rec brokerlocal.SourceRecord) error {
	conn, ok, err := tx.Record(rec.Con)
	if err != nil {
		return err
	}
	if !ok {
		return refuse(grant.RefusalConnectionUnknown, "connection")
	}
	_, spec, ok := specOf(s.ms, conn, rec.Kind)
	if !ok {
		return refuse(CodeWatchKindUnknown, "kind")
	}
	if spec.Cursor.Kind == manifest.CursorStream && spec.Stream == "" {
		return refuse(CodeWatchKindUnknown, "kind")
	}
	if err := ceiling.Check(conn, pollGrant(rec, spec.Op), false); err != nil {
		return refuse(grant.RefusalCeilingDenied, "ceiling")
	}
	lo, ok := tightestCap(spec)
	capD := time.Duration(rec.CapS) * time.Second
	switch {
	case !ok:
		return refuse(CodeWatchKindUnknown, "event classes")
	case int(rec.Cadence.MinS) < spec.Cadence.MinS:
		return refuse(brokerlocal.CodeInvalidObject, "cadence.min_s under the spec's min_s")
	// max_s above the spec's is accepted up to cap_s (the record's shape): a gateway on an earlier manifest
	// version proposes the max_s it had (slack 1.9.0 lowered several kinds' max_s for headroom under the cap), and
	// the scheduler never polls an idle source later than cap − the poll's duration − the margin (maxInterval), so
	// a larger max_s can't make a source miss its cap.
	// A cap looser than the kind's event caps is the owner's (a watch's max_latency_s, up to MaxSourceCapS in the
	// record's shape): it slows the source, which only takes less of the service; tighter would poll past the
	// manifest's cadence.
	case capD < lo:
		return refuse(brokerlocal.CodeInvalidObject, "cap_s under the kind's latency caps")
	case time.Duration(rec.Cadence.MinS)*time.Second > latency.MaxInterval(capD, 0):
		return refuse(brokerlocal.CodeInvalidObject, "cap_s leaves no room for min_s")
	}
	args, err := DecodeArgs(rec.Args)
	if err != nil {
		return refuse(brokerlocal.CodeInvalidObject, "args")
	}
	if spec.Cursor.Kind != manifest.CursorStream {
		if err := pollspec.CheckArgs(spec, args); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "args don't fill the poll request")
		}
	}
	return nil
}

// ApplySource implements state.SourceStore.
func (s *Sources) ApplySource(tx *store.Tx, rec brokerlocal.SourceRecord, now uint64) ([]byte, bool, error) {
	ids, err := index(tx)
	if err != nil {
		return nil, false, err
	}
	old, exists, err := getSource(tx, rec.ID)
	if err != nil {
		return nil, false, err
	}
	if rec.Removal() {
		if !exists {
			return nil, false, refuse(brokerlocal.CodeInvalidObject, "no such source")
		}
		if err := drop(tx, rec.ID); err != nil {
			return nil, false, err
		}
		if err := putIndex(tx, slices.DeleteFunc(ids, func(x string) bool { return x == rec.ID })); err != nil {
			return nil, false, err
		}
		s.changed(tx, brokerlocal.SourceRecord{V: rec.V, ID: rec.ID, Con: old.Con})
		return nil, false, nil
	}
	if exists && old.Consumer == "" {
		old.Consumer = rec.Consumer // from before sources named one: it goes on where it is
	}
	old.WithoutAgent = rec.WithoutAgent // somebody stated it, or took it back
	if exists && old.Key() != rec.Key() {
		return nil, false, refuse(brokerlocal.CodeInvalidObject, "a source's connection, kind, arguments, root and consumer can't change")
	}
	if err := s.check(tx, rec); err != nil {
		return nil, false, err
	}
	// A lapsed source with the same key gives way to the new one, and lapsed sources make room at the limit: the
	// gateway creates a lapsed source again under a new id (23 Source records, Renewal).
	key := rec.Key()
	var gone []brokerlocal.SourceRecord
	full := !exists && len(ids) >= MaxSources
	for _, id := range ids {
		if id == rec.ID {
			continue
		}
		o, ok, err := getSource(tx, id)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			continue
		}
		lapsed := o.Exp <= now
		if o.Key() == key && !lapsed {
			return nil, false, refuse(CodeSourceExists, "same connection, kind, arguments, root and consumer")
		}
		if lapsed && (o.Key() == key || full) {
			gone = append(gone, o)
		}
	}
	for _, o := range gone {
		if err := drop(tx, o.ID); err != nil {
			return nil, false, err
		}
		ids = slices.DeleteFunc(ids, func(x string) bool { return x == o.ID })
	}
	if len(gone) > 0 {
		if err := putIndex(tx, ids); err != nil {
			return nil, false, err
		}
		removed := make([]brokerlocal.SourceRecord, 0, len(gone))
		for _, o := range gone {
			removed = append(removed, brokerlocal.SourceRecord{V: o.V, ID: o.ID, Con: o.Con})
		}
		s.changed(tx, removed...)
	}
	if !exists && len(ids) >= MaxSources {
		return nil, false, refuse(CodeSourceLimit, "sources")
	}
	exp := brokerlocal.ClampSourceExp(rec.Exp, now)
	clipped := exp != rec.Exp
	rec.Exp = exp
	b, err := brokerlocal.Marshal(rec)
	if err != nil {
		return nil, false, err
	}
	if err := tx.PutMeta(metaSource+rec.ID, b); err != nil {
		return nil, false, err
	}
	if !exists {
		if err := putIndex(tx, append(ids, rec.ID)); err != nil {
			return nil, false, err
		}
		// The creation time goes in with the record: whatever happens before the first poll (a restart, failing
		// polls), the source starts from here (pollspec.Poll.Born).
		if u := s.clk.Now().Unix(); u > 0 {
			if err := tx.PutMeta(metaBorn+rec.ID, binary.BigEndian.AppendUint64(nil, uint64(u))); err != nil {
				return nil, false, err
			}
		}
	}
	s.changed(tx, rec)
	if !clipped {
		return nil, false, nil
	}
	return b, true, nil
}

// Digests implements state.SourceStore.
func (s *Sources) Digests(tx *store.Tx) ([]brokerlocal.ObjectDigest, error) {
	recs, err := list(tx)
	if err != nil {
		return nil, err
	}
	out := make([]brokerlocal.ObjectDigest, 0, len(recs))
	for _, r := range recs {
		d, err := brokerlocal.SourceDigest(r)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// RenewSource implements state.SourceStore. A renewal to exp ≤ now ends the source: its exp becomes now, and it
// lapses like a source never renewed.
func (s *Sources) RenewSource(tx *store.Tx, id string, exp, now uint64) (bool, error) {
	rec, ok, err := getSource(tx, id)
	if err != nil || !ok || rec.Exp <= now {
		return false, err
	}
	if exp <= now {
		rec.Exp = now
	} else {
		rec.Exp = brokerlocal.ClampSourceExp(exp, now)
	}
	b, err := brokerlocal.Marshal(rec)
	if err != nil {
		return false, err
	}
	if err := tx.PutMeta(metaSource+id, b); err != nil {
		return false, err
	}
	s.changed(tx, rec)
	return true, nil
}

// NextEpoch implements state.SourceStore.
func (s *Sources) NextEpoch(tx *store.Tx) (uint64, error) {
	var e uint64
	if b := tx.Meta(metaEpoch); len(b) == 8 {
		e = binary.BigEndian.Uint64(b)
	} else if len(b) != 0 {
		return 0, fmt.Errorf("%w: epoch", store.ErrCorrupt)
	}
	e++
	return e, tx.PutMeta(metaEpoch, binary.BigEndian.AppendUint64(nil, e))
}

// List returns the stored source records, lapsed ones included, in id order.
func (s *Sources) List(st *store.Store) ([]brokerlocal.SourceRecord, error) {
	var out []brokerlocal.SourceRecord
	err := st.View(func(tx *store.Tx) error {
		var err error
		out, err = list(tx)
		return err
	})
	return out, err
}

// Committed returns a source's committed cursor and seen-set encodings (nil before the first commit), and whether a
// rejected batch's gap is still to be reported.
func (s *Sources) Committed(st *store.Store, id string) (cursor, seen []byte, gap bool, err error) {
	err = st.View(func(tx *store.Tx) error {
		cursor, seen, gap = tx.Meta(metaCursor+id), tx.Meta(metaSeen+id), len(tx.Meta(metaGap+id)) > 0
		return nil
	})
	return cursor, seen, gap, err
}

// Unnamed returns what a source remembers of items without a usable id, as of its committed cursor, with the gap still
// owed for some of them (KeepOwed).
func (s *Sources) Unnamed(st *store.Store, id string) (pollspec.Unnamed, error) {
	var u pollspec.Unnamed
	err := st.View(func(tx *store.Tx) error {
		u = pollspec.DecodeUnnamed(tx.Meta(metaUnnamed + id))
		if b := tx.Meta(metaOwed + id); len(b) == 8 {
			u.Owed = true
			if u.Full == 0 {
				u.Full = int64(binary.BigEndian.Uint64(b)) //nolint:gosec // written by KeepOwed
			}
		}
		return nil
	})
	return u, err
}

// KeepOwed stores that a source owes a gap for items it left out since full (pollspec.Unnamed.Full), apart from its
// cursor: a batch that isn't acked yet keeps what it will store. Commit clears it with the gap. A source that was
// removed meanwhile is left alone.
func (s *Sources) KeepOwed(st *store.Store, id string, full int64) error {
	return st.Update(func(tx *store.Tx) error {
		if _, ok, err := getSource(tx, id); err != nil || !ok {
			return err
		}
		return tx.PutMeta(metaOwed+id, binary.BigEndian.AppendUint64(nil, uint64(full))) //nolint:gosec // a clock's unix second
	})
}

// Born returns when a source was created, on the watch clock (ApplySource records it in the record's
// transaction); zero for a source stored before the broker recorded creations (pollspec.Poll.Born).
func (s *Sources) Born(st *store.Store, id string) (time.Time, error) {
	var born time.Time
	err := st.View(func(tx *store.Tx) error {
		if b := tx.Meta(metaBorn + id); len(b) == 8 {
			if u := binary.BigEndian.Uint64(b); u > 0 && u <= math.MaxInt64 {
				born = time.Unix(int64(u), 0)
			}
		}
		return nil
	})
	return born, err
}

// Commit stores a source's committed cursor (when cursor isn't empty: a stream batch keeps the stored one), its
// seen-set and unnamed items (each when it isn't nil) and whether the batch was rejected (its gap is then reported by
// the next batch, after a restart too), in one transaction. told clears the gap KeepOwed stored: this batch carried it.
// A source that was removed meanwhile is left alone.
func (s *Sources) Commit(st *store.Store, id string, cursor, seen, unnamed []byte, gap, told bool) error {
	if len(seen) > maxSeenSize {
		seen = []byte{} // too large to keep (MaxSeenBytes prevents it): the gateway's per-event dedupe absorbs repeats
	}
	return st.Update(func(tx *store.Tx) error {
		if _, ok, err := getSource(tx, id); err != nil || !ok {
			return err
		}
		if len(cursor) > 0 {
			if err := tx.PutMeta(metaCursor+id, cursor); err != nil {
				return err
			}
		}
		var g []byte
		if gap {
			g = []byte{1}
		}
		if err := tx.PutMeta(metaGap+id, g); err != nil {
			return err
		}
		if seen != nil {
			if err := tx.PutMeta(metaSeen+id, seen); err != nil {
				return err
			}
		}
		if told {
			if err := tx.PutMeta(metaOwed+id, nil); err != nil {
				return err
			}
		}
		if unnamed != nil {
			return tx.PutMeta(metaUnnamed+id, unnamed)
		}
		return nil
	})
}

// StorePrimed stores the cursor, seen-set and unnamed items of a source's poll that delivered nothing as committed (a
// new source's start: pollspec.Result.Primed), in one transaction; a rejected batch's gap still to be reported stays.
// A source that was removed meanwhile is left alone.
func (s *Sources) StorePrimed(st *store.Store, id string, cursor, seen, unnamed []byte) error {
	if len(cursor) == 0 {
		return errors.New("watch: an empty primed cursor")
	}
	if len(seen) > maxSeenSize {
		seen = []byte{}
	}
	return st.Update(func(tx *store.Tx) error {
		if _, ok, err := getSource(tx, id); err != nil || !ok {
			return err
		}
		if err := tx.PutMeta(metaCursor+id, cursor); err != nil {
			return err
		}
		if err := tx.PutMeta(metaSeen+id, seen); err != nil {
			return err
		}
		return tx.PutMeta(metaUnnamed+id, unnamed)
	})
}

// PollState is the state a source's polls gave it, as the store keeps it across a restart. The stream host's report on
// the source's stream isn't in it: that is made anew when the stream connects or fails to.
type PollState struct {
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
	ExpectedS uint32 `json:"expected_s,omitempty"`
	OnTime    int    `json:"on_time,omitempty"` // polls on time in a row, while they decide the state (onTimePolls)
}

// PollStates returns the stored state of every source whose polls left it degraded or failing. One that can't be read is
// left out: the source starts as ok, and its next poll says what it is.
func (s *Sources) PollStates(st *store.Store) (map[string]PollState, error) {
	out := map[string]PollState{}
	err := st.View(func(tx *store.Tx) error {
		ids, err := index(tx)
		if err != nil {
			return err
		}
		for _, id := range ids {
			var p PollState
			if b := tx.Meta(metaState + id); len(b) > 0 && json.Unmarshal(b, &p) == nil &&
				(p.State == StateDegraded || p.State == StateFailing) {
				out[id] = p
			}
		}
		return nil
	})
	return out, err
}

// KeepPollStates stores the states of sources in one transaction; ok deletes a source's. A source that was removed
// meanwhile is left alone.
func (s *Sources) KeepPollStates(st *store.Store, states map[string]PollState) error {
	return st.Update(func(tx *store.Tx) error {
		for id, p := range states {
			if _, ok, err := getSource(tx, id); err != nil {
				return err
			} else if !ok {
				continue
			}
			var b []byte
			if p.State != StateOK {
				var err error
				if b, err = json.Marshal(p); err != nil {
					return err
				}
			}
			if err := tx.PutMeta(metaState+id, b); err != nil {
				return err
			}
		}
		return nil
	})
}

// LoadSummaries returns every source's saved poll summary state (PollSummaries), removed sources' included.
func (s *Sources) LoadSummaries(st *store.Store) (map[string][]byte, error) {
	out := map[string][]byte{}
	err := st.View(func(tx *store.Tx) error {
		ids, err := sumIndex(tx)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if b := tx.Meta(metaSum + id); len(b) > 0 {
				out[id] = append([]byte(nil), b...)
			}
		}
		return nil
	})
	return out, err
}

// SaveSummaries stores a source's poll summary state; nil deletes it.
func (s *Sources) SaveSummaries(st *store.Store, id string, b []byte) error {
	return st.Update(func(tx *store.Tx) error {
		ids, err := sumIndex(tx)
		if err != nil {
			return err
		}
		has := slices.Contains(ids, id)
		switch {
		case len(b) > 0 && !has:
			ids = append(ids, id)
		case len(b) == 0 && has:
			ids = slices.DeleteFunc(ids, func(x string) bool { return x == id })
		}
		if has != (len(b) > 0) {
			slices.Sort(ids)
			enc, err := json.Marshal(ids)
			if err != nil {
				return err
			}
			if err := tx.PutMeta(metaSumIdx, enc); err != nil {
				return err
			}
		}
		return tx.PutMeta(metaSum+id, b)
	})
}

func sumIndex(tx *store.Tx) ([]string, error) {
	b := tx.Meta(metaSumIdx)
	if len(b) == 0 {
		return nil, nil
	}
	var ids []string
	if err := json.Unmarshal(b, &ids); err != nil {
		return nil, fmt.Errorf("%w: poll summary index", store.ErrCorrupt)
	}
	return ids, nil
}

// drop deletes a source's record and cursor state (not its poll summaries, which still go out).
func drop(tx *store.Tx, id string) error {
	for _, k := range []string{metaSource, metaCursor, metaSeen, metaUnnamed, metaOwed, metaGap, metaBorn, metaState} {
		if err := tx.PutMeta(k+id, nil); err != nil {
			return err
		}
	}
	return nil
}

func index(tx *store.Tx) ([]string, error) {
	b := tx.Meta(metaIndex)
	if len(b) == 0 {
		return nil, nil
	}
	var ids []string
	if err := json.Unmarshal(b, &ids); err != nil {
		return nil, fmt.Errorf("%w: source index", store.ErrCorrupt)
	}
	return ids, nil
}

func putIndex(tx *store.Tx, ids []string) error {
	slices.Sort(ids)
	b, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	return tx.PutMeta(metaIndex, b)
}

func getSource(tx *store.Tx, id string) (brokerlocal.SourceRecord, bool, error) {
	b := tx.Meta(metaSource + id)
	if len(b) == 0 {
		return brokerlocal.SourceRecord{}, false, nil
	}
	r, err := brokerlocal.DecodeSource(b)
	if err != nil || r.ID != id {
		return brokerlocal.SourceRecord{}, false, fmt.Errorf("%w: source record", store.ErrCorrupt)
	}
	return r, true, nil
}

func list(tx *store.Tx) ([]brokerlocal.SourceRecord, error) {
	ids, err := index(tx)
	if err != nil {
		return nil, err
	}
	out := make([]brokerlocal.SourceRecord, 0, len(ids))
	for _, id := range ids {
		r, ok, err := getSource(tx, id)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, r)
		}
	}
	return out, nil
}
