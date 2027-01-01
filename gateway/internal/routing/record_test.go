package routing_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// recordWorld is a connection the gateway knows from its broker's report, and the log its state writes to.
type recordWorld struct {
	*world
	st       *routing.State
	log      *fakes.AuditLog
	brk      core.BrokerID
	con      string
	original []byte // the record of the first report, active
	last     int64  // the place of the broker's last report
}

// places counts the writes of a test's brokers.
var places atomic.Int64

// sendReport has the broker report r, in its order: what of it names no place comes after everything before it.
func sendReport(st *routing.State, ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, run int64, r *brokerv1.StateReport) (core.RecordFollowUp, error) {
	if r.GetRecordRevision() == 0 {
		r.RecordRevision = places.Add(int64(len(r.GetChanges())) + 1)
	}
	return st.BrokerState(ctx, wsp, brk, run, ordered(r))
}

// ordered gives the outcomes of r that name no place the last ones up to the report's.
func ordered(r *brokerv1.StateReport) *brokerv1.StateReport {
	for i, c := range r.GetChanges() {
		if c.GetRecordRevision() == 0 {
			c.RecordRevision = r.GetRecordRevision() - int64(len(r.GetChanges())-1-i)
		}
	}
	return r
}

func newRecordWorld(t *testing.T) *recordWorld {
	t.Helper()
	w := &recordWorld{world: newWorld(t), log: &fakes.AuditLog{}, con: ids.New(ids.PrefixConnection)}
	w.st = routing.NewState(w.world.st.WithWorkspace, nil).WithAudit(w.log)
	w.brk = core.BrokerID(w.broker())
	w.original = record(t, w.con)
	w.report(change("applied_locally", w.con, w.original))
	w.setStatus("active") // adopted
	return w
}

func change(status, con string, obj []byte) *brokerv1.StateReport {
	return &brokerv1.StateReport{Changes: []*brokerv1.ChangeOutcome{{Status: status, Id: con, Object: obj, Label: "gh"}},
		Objects: holds(con, obj).GetObjects()}
}

// holds is a report that names only the digest of the record the broker has.
func holds(con string, obj []byte) *brokerv1.StateReport {
	d := sha256.Sum256(obj)
	return &brokerv1.StateReport{Objects: []*brokerv1.ObjectDigest{{Kind: "connection", Id: con, Sha256: d[:]}}}
}

// report has the broker report r, after its last report if r names no place.
func (w *recordWorld) report(r *brokerv1.StateReport) core.RecordFollowUp {
	w.t.Helper()
	if r.GetRecordRevision() == 0 {
		r.RecordRevision = w.last + int64(max(1, len(r.GetChanges())))
	}
	w.last = max(w.last, r.GetRecordRevision())
	todo, err := w.st.BrokerState(w.ctx, w.wsp, w.brk, 1, ordered(r))
	if err != nil {
		w.t.Fatal(err)
	}
	return todo
}

// answer is an answer from the place of the last report.
func (w *recordWorld) answer(obj []byte) core.RecordFollowUp {
	w.t.Helper()
	return w.answerAt(w.last, obj)
}

// answerAt is an answer with that revision.
func (w *recordWorld) answerAt(revision int64, obj []byte) core.RecordFollowUp {
	w.t.Helper()
	todo, err := w.st.BrokerRecord(w.ctx, w.wsp, w.brk, w.con, obj, core.PlaceOf(1, revision))
	if err != nil {
		w.t.Fatal(err)
	}
	return todo
}

// edited is the original record with a change.
func (w *recordWorld) edited(edit func(r *brokerlocal.ConnectionRecord)) []byte {
	w.t.Helper()
	rec, err := brokerlocal.DecodeRecord(w.original)
	if err != nil {
		w.t.Fatal(err)
	}
	edit(&rec)
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		w.t.Fatal(err)
	}
	return obj
}

func (w *recordWorld) setStatus(status string) {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		return q.ConnectionSetStatus(w.ctx, status, time.Now(), string(w.wsp), w.con)
	})
}

// stop disables the connection as the gateway does.
func (w *recordWorld) stop() {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		_, err := q.ConnectionStop(w.ctx, time.Now(), string(w.wsp), w.con)
		return err
	})
}

// confirm records that the broker made the gateway's last disabling.
func (w *recordWorld) confirm() {
	w.t.Helper()
	w.confirmStop(w.row().Stops)
}

func (w *recordWorld) confirmStop(stop int64) {
	w.t.Helper()
	if err := w.st.BrokerDisabled(w.ctx, w.wsp, w.brk, w.con, core.Disabled{Stop: stop}); err != nil {
		w.t.Fatal(err)
	}
}

// at gives a report its place in the broker's order.
func at(revision int64, r *brokerv1.StateReport) *brokerv1.StateReport {
	r.RecordRevision = revision
	return r
}

func (w *recordWorld) row() (c store.Connection) {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		rows, err := q.ConnectionGet(w.ctx, string(w.wsp), w.con)
		if err == nil && len(rows) != 1 {
			err = errors.New("no such connection")
		}
		if err == nil {
			c = rows[0]
		}
		return err
	})
	return c
}

func (w *recordWorld) wantStatus(when, want string) {
	w.t.Helper()
	if got := w.row().Status; got != want {
		w.t.Errorf("%s: %s, want %s", when, got, want)
	}
}

func disabled(r *brokerlocal.ConnectionRecord) { r.Status = brokerlocal.StatusDisabled }
func narrower(r *brokerlocal.ConnectionRecord) { r.Ceiling.Ops = []string{"github.issue.get"} }

func fileHost(r *brokerlocal.ConnectionRecord) {
	r.Ceiling.FileHosts = []brokerlocal.FenceEntry{{Scheme: "https", Host: "files.example.com", PathPrefix: "/"}}
}

// wantDisabling checks that the broker is to be sent obj with nothing but its status changed to disabled.
func (w *recordWorld) wantDisabling(todo core.RecordFollowUp, obj []byte) []byte {
	w.t.Helper()
	rec, err := brokerlocal.DecodeRecord(obj)
	if err != nil {
		w.t.Fatal(err)
	}
	disabled(&rec)
	want, err := brokerlocal.Marshal(rec)
	if err != nil {
		w.t.Fatal(err)
	}
	p := w.disabling()
	if len(todo.Disable) != 1 || todo.Disable[0] != w.con || p.GetKind() != brokerv1.ChangeProposal_NARROW ||
		p.GetConnectionId() != w.con || string(p.GetObject()) != string(want) {
		w.t.Fatalf("to disable: %v, %v", todo.Disable, p)
	}
	return want
}

func (w *recordWorld) disabling() *brokerv1.ChangeProposal {
	w.t.Helper()
	p, _, _, err := w.st.Disabling(w.ctx, w.wsp, w.brk, w.con)
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

// events are the names of the entries so far.
func (w *recordWorld) events() []string {
	var out []string
	for _, e := range w.log.Entries() {
		out = append(out, e.Event)
	}
	return out
}

// A connection was disabled at the gateway while its broker couldn't be told: nothing the broker says of its old, active
// record enables it, and the broker is sent the disabling as soon as the gateway has the record.
func TestABrokersOldRecordEnablesNothing(t *testing.T) {
	t.Run("the answer", func(t *testing.T) {
		w := newRecordWorld(t)
		lost := w.edited(narrower)
		w.stop()
		if todo := w.report(holds(w.con, lost)); len(todo.Unknown) != 1 || len(todo.Disable) != 0 {
			t.Fatalf("follow-up %+v", todo)
		}
		off := w.wantDisabling(w.answer(lost), lost)
		w.wantStatus("after the answer", "disabled")
		// The outcome of the disabling carries no record; the digest shows that the broker made exactly it.
		if todo := w.report(holds(w.con, off)); len(todo.Unknown)+len(todo.Disable) != 0 {
			t.Errorf("follow-up after the disabling %+v", todo)
		}
		if string(w.row().Record) != string(off) {
			t.Error("the disabled record isn't stored")
		}
	})
	t.Run("a report of the known record", func(t *testing.T) {
		w := newRecordWorld(t)
		w.stop()
		w.wantDisabling(w.report(holds(w.con, w.original)), w.original)
		w.wantStatus("after the report", "disabled")
	})
	for _, status := range []string{"applied_locally", "applied", "clipped"} {
		t.Run("a report with a record, "+status, func(t *testing.T) {
			w := newRecordWorld(t)
			w.stop()
			edited := w.edited(narrower)
			w.wantDisabling(w.report(change(status, w.con, edited)), edited)
			w.wantStatus("after the report", "disabled")
		})
	}
	// The same in a report each: the host's own "off" is no confirmation of the gateway's.
	t.Run("several reports", func(t *testing.T) {
		w := newRecordWorld(t)
		w.stop()
		off := w.edited(disabled)
		w.wantDisabling(w.report(change("applied_locally", w.con, off)), off)
		w.wantDisabling(w.report(change("applied_locally", w.con, w.original)), w.original)
		w.wantStatus("after the reports", "disabled")
	})
	// The operator's last command disables it: nothing was kept from being enabled.
	t.Run("a report that ends with off", func(t *testing.T) {
		w := newRecordWorld(t)
		w.stop()
		off := w.edited(disabled)
		r := change("applied_locally", w.con, off)
		r.Changes = append(change("applied_locally", w.con, w.original).GetChanges(), r.GetChanges()...)
		w.wantDisabling(w.report(r), off)
		if es := w.events(); len(es) != 0 {
			t.Errorf("entries %v", es)
		}
	})
	// Off and on again on the broker's host, before the broker learnt of the disabling here: still no answer to it.
	t.Run("a report with several records", func(t *testing.T) {
		w := newRecordWorld(t)
		w.stop()
		r := change("applied_locally", w.con, w.original)
		r.Changes = append(change("applied_locally", w.con, w.edited(disabled)).GetChanges(), r.GetChanges()...)
		w.wantDisabling(w.report(r), w.original)
		w.wantStatus("after the report", "disabled")
	})
}

// Enabling is a change on the broker's host, made to a record the gateway knew as disabled. It has an entry, once.
func TestEnablingOnTheBrokersHost(t *testing.T) {
	w := newRecordWorld(t)
	w.report(change("applied_locally", w.con, w.edited(disabled)))
	w.wantStatus("disabled on the host", "disabled")
	if todo := w.report(change("applied_locally", w.con, w.original)); len(todo.Disable) != 0 {
		t.Errorf("to disable: %v", todo.Disable)
	}
	w.wantStatus("enabled on the host", "active")
	w.report(change("applied_locally", w.con, w.original))
	if es := w.log.Entries(); len(es) != 1 || es[0].Event != routing.EventEnabledAtBroker || es[0].Fields["connection"] != w.con ||
		es[0].Fields["label"] != "gh" || es[0].Fields["broker"] != string(w.brk) {
		t.Errorf("entries %+v", es)
	}
}

// The operator enables a connection on the host while the broker doesn't know that the gateway disabled it. It stays
// disabled, with an entry that says so; once the broker has made the disabling, the same command counts.
func TestAnEnablingThatDoesNotCount(t *testing.T) {
	w := newRecordWorld(t)
	w.stop()
	off := w.wantDisabling(w.report(change("applied_locally", w.con, w.original)), w.original)
	if got := w.events(); !slices.Equal(got, []string{routing.EventKeptDisabled}) {
		t.Errorf("entries %v", got)
	}
	w.report(change("applied_locally", w.con, w.original)) // again, before the broker has the disabling
	w.report(holds(w.con, off))
	w.confirm()
	w.report(change("applied_locally", w.con, w.original))
	w.wantStatus("enabled again", "active")
	if got := w.events(); !slices.Equal(got, []string{routing.EventKeptDisabled, routing.EventEnabledAtBroker}) {
		t.Errorf("entries %v", got)
	}
}

// The broker's outcomes go out on one of its tunnels. The digest of an enabling can come first, on another one: the enabling
// still counts, unless the gateway disabled the connection meanwhile.
func TestAnEnablingBehindItsDigest(t *testing.T) {
	for _, stop := range []bool{false, true} {
		w := newRecordWorld(t)
		w.report(at(5, change("applied_locally", w.con, w.edited(disabled))))
		w.report(at(7, holds(w.con, w.original))) // another connection's record was written after it
		want := "active"
		if stop {
			w.stop()
			want = "disabled"
		}
		w.report(at(6, change("applied_locally", w.con, w.original)))
		w.wantStatus("after the report", want)
		if r := w.row(); string(r.Record) != string(w.original) || r.RecordRevision != 7 {
			t.Errorf("revision %d, the record isn't the newest", r.RecordRevision)
		}
	}
}

// Two gateways serve one broker, and one of them is behind: what its reports say was overtaken, and changes nothing. The
// first case enabled a connection that the gateway had disabled.
func TestALateReportChangesNothing(t *testing.T) {
	t.Run("off and on again", func(t *testing.T) {
		w := newRecordWorld(t)
		off := w.edited(disabled)
		w.report(at(5, change("applied_locally", w.con, off)))
		w.report(at(6, change("applied_locally", w.con, w.original)))
		w.stop()
		w.report(at(7, holds(w.con, off)))
		w.confirm()
		before := w.events()
		for _, r := range []*brokerv1.StateReport{at(5, change("applied_locally", w.con, off)), at(6, change("applied_locally", w.con, w.original))} {
			if todo := w.report(r); len(todo.Unknown)+len(todo.Disable) != 0 {
				t.Errorf("follow-up %+v", todo)
			}
		}
		w.wantStatus("after the late reports", "disabled")
		if got := w.events(); !slices.Equal(got, before) || string(w.row().Record) != string(off) {
			t.Errorf("entries %v, then %v", before, got)
		}
	})
	t.Run("a digest", func(t *testing.T) {
		w := newRecordWorld(t)
		narrow := w.edited(narrower)
		w.report(at(5, change("applied_locally", w.con, narrow)))
		if todo := w.report(at(4, holds(w.con, w.original))); len(todo.Unknown) != 0 {
			t.Errorf("asks for the older record: %v", todo.Unknown)
		}
		if r, d := w.row(), sha256.Sum256(narrow); string(r.RecordDigest) != string(d[:]) || r.RecordRevision != 5 {
			t.Errorf("revision %d, the older digest was stored", r.RecordRevision)
		}
	})
	// A broker restored from a backup counts on from the backup's, in a new run.
	t.Run("a later run", func(t *testing.T) {
		w := newRecordWorld(t)
		narrow := w.edited(narrower)
		w.report(at(5, change("applied_locally", w.con, narrow)))
		for _, step := range []struct {
			run  int64
			obj  []byte
			want []byte
		}{{2, w.original, w.original}, {1, narrow, w.original}} {
			if _, err := sendReport(w.st, w.ctx, w.wsp, w.brk, step.run, at(3, change("applied_locally", w.con, step.obj))); err != nil {
				t.Fatal(err)
			}
			if string(w.row().Record) != string(step.want) {
				t.Errorf("run %d: wrong record", step.run)
			}
		}
	})
}

// appliedAt stores obj, a change with that revision, as admin does after the broker applied it. The report with the outcome
// isn't stored, unless the test does so before. It says whether obj was stored.
func (w *recordWorld) appliedAt(revision int64, obj []byte) (stored bool) {
	w.t.Helper()
	rec, err := brokerlocal.DecodeRecord(obj)
	if err != nil {
		w.t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		stored, err = routing.Applied(w.ctx, q, w.wsp, w.brk, w.con, rec, obj, core.PlaceOf(1, revision), time.Now())
		return err
	})
	return stored
}

func (w *recordWorld) wantRecord(when string, obj []byte) {
	w.t.Helper()
	if string(w.row().Record) != string(obj) {
		w.t.Errorf("%s: another record is stored", when)
	}
}

// The gateway narrowed a connection and the report with the outcome was lost. The outcome says where in the broker's order the
// narrowing stands: no report from before it brings the wider record back, and one from after it counts.
func TestAReportDoesNotUndoANarrowing(t *testing.T) {
	setup := func(t *testing.T) (*recordWorld, []byte) {
		w := newRecordWorld(t)
		w.report(at(5, change("applied_locally", w.con, w.original)))
		narrow := w.edited(narrower)
		if !w.appliedAt(8, narrow) {
			t.Fatal("the narrowing isn't stored")
		}
		return w, narrow
	}
	quiet := func(t *testing.T, todo core.RecordFollowUp) {
		t.Helper()
		if len(todo.Unknown) != 0 {
			t.Errorf("asks for the record: %v", todo.Unknown)
		}
	}
	major := func(r *brokerlocal.ConnectionRecord) { r.Major = 2 } // as wide as the original
	t.Run("the known report again", func(t *testing.T) {
		w, narrow := setup(t)
		for _, r := range []*brokerv1.StateReport{at(5, change("applied_locally", w.con, w.original)), at(5, holds(w.con, w.original))} {
			quiet(t, w.report(r))
			w.wantRecord("after the report", narrow)
		}
	})
	t.Run("reports of older changes", func(t *testing.T) {
		w, narrow := setup(t)
		for i, obj := range [][]byte{w.edited(major), w.original} {
			quiet(t, w.report(at(int64(6+i), change("applied_locally", w.con, obj))))
			w.wantRecord("after the report", narrow)
		}
		quiet(t, w.report(at(8, holds(w.con, narrow))))
		quiet(t, w.report(at(7, change("applied_locally", w.con, w.original))))
		w.wantRecord("after the outcome's report", narrow)
	})
	t.Run("a newer change", func(t *testing.T) {
		w, _ := setup(t)
		wider := w.edited(major)
		quiet(t, w.report(at(9, change("applied_locally", w.con, wider))))
		w.wantRecord("after the report", wider)
	})
	t.Run("the known record and a newer change", func(t *testing.T) {
		w, narrow := setup(t)
		r := at(9, change("applied_locally", w.con, w.original))
		r.Changes = append(change("applied", w.con, narrow).GetChanges(), r.GetChanges()...)
		quiet(t, w.report(r))
		w.wantRecord("after the report", w.original)
	})
	// The usual way: the report with the outcome is stored first.
	t.Run("with the outcome's report", func(t *testing.T) {
		w := newRecordWorld(t)
		w.report(at(5, change("applied_locally", w.con, w.original)))
		narrow := w.edited(narrower)
		w.report(at(6, holds(w.con, narrow)))
		if !w.appliedAt(6, narrow) {
			t.Error("the narrowing isn't stored")
		}
		w.report(at(5, change("applied_locally", w.con, w.original)))
		w.wantRecord("after the older report", narrow)
		quiet(t, w.report(at(7, change("applied_locally", w.con, w.original))))
		w.wantRecord("after a newer report", w.original)
	})
}

// One report has several outcomes of a connection: the first must not make the next ones look repeated.
func TestAReportsOutcomesCountInOrder(t *testing.T) {
	w := newRecordWorld(t)
	r := at(5, change("applied_locally", w.con, w.original))
	r.Changes = append(append(change("applied_locally", w.con, w.edited(narrower)).GetChanges(),
		change("applied_locally", w.con, w.edited(disabled)).GetChanges()...), r.GetChanges()...)
	w.report(r)
	w.wantRecord("after the report", w.original)
	w.wantStatus("after the report", "active")
	want := []string{routing.EventCeilingChanged, routing.EventCeilingChanged, routing.EventEnabledAtBroker}
	if got := w.events(); !slices.Equal(got, want) {
		t.Errorf("entries %v, want %v", got, want)
	}
	w.report(r) // through the other tunnel: the last outcome is the known record, and changes nothing
	if got := w.events(); !slices.Equal(got, want) {
		t.Errorf("entries after it came again %v", got)
	}
}

// Two gateways sent the same disabling. The host enables the connection after the first confirmation, and somebody disables
// it again: the other confirmation, which comes only now, isn't one of that.
func TestAConfirmationIsOfItsOwnDisabling(t *testing.T) {
	w := newRecordWorld(t)
	off := w.edited(disabled)
	w.stop()
	_, first, _, err := w.st.Disabling(w.ctx, w.wsp, w.brk, w.con)
	if err != nil {
		t.Fatal(err)
	}
	w.report(at(5, holds(w.con, off)))
	w.confirmStop(first)
	w.report(at(6, change("applied_locally", w.con, w.original)))
	w.wantStatus("enabled on the host", "active")
	w.stop()
	w.confirmStop(first)
	w.report(at(7, change("applied_locally", w.con, w.original)))
	w.wantStatus("after the first one's confirmation", "disabled")
	_, second, _, err := w.st.Disabling(w.ctx, w.wsp, w.brk, w.con)
	if err != nil || second == first {
		t.Fatalf("the second disabling is %d, the first %d, %v", second, first, err)
	}
	w.report(at(8, holds(w.con, off)))
	w.confirmStop(second)
	w.report(at(9, change("applied_locally", w.con, w.original)))
	w.wantStatus("after its own", "active")
	want := []string{routing.EventEnabledAtBroker, routing.EventKeptDisabled, routing.EventEnabledAtBroker}
	if got := w.events(); !slices.Equal(got, want) {
		t.Errorf("entries %v, want %v", got, want)
	}
}

// A disabling is read again before it is sent: enabled on the host, disabled there, or unknown by now, there is none.
func TestADisablingIsReadAgain(t *testing.T) {
	w := newRecordWorld(t)
	if p := w.disabling(); p != nil {
		t.Errorf("an active connection: %v", p)
	}
	w.stop()
	if w.disabling() == nil {
		t.Fatal("nothing to send for a connection disabled only here")
	}
	other, _, _, err := w.st.Disabling(w.ctx, w.wsp, w.broker(), w.con)
	if err != nil || other != nil {
		t.Errorf("another broker: %v, %v", other, err)
	}
	w.report(holds(w.con, w.edited(narrower)))
	if p, _, later, err := w.st.Disabling(w.ctx, w.wsp, w.brk, w.con); err != nil || p != nil || !later {
		t.Errorf("made from an old record: %v, later %v, %v", p, later, err)
	}
	w.report(change("applied_locally", w.con, w.edited(disabled)))
	if w.disabling() == nil {
		t.Error("the host's own disabling is taken for a confirmation")
	}
	w.confirm()
	if p := w.disabling(); p != nil {
		t.Errorf("the broker has it disabled: %v", p)
	}
}

// An answer is stored only if it is the record the broker reported last, and from the broker that holds the connection.
func TestAnAnswerIsTheReportedRecord(t *testing.T) {
	w := newRecordWorld(t)
	narrow := w.edited(narrower)
	w.report(change("applied_locally", w.con, narrow))
	before := len(w.log.Entries())
	w.answer(w.original) // older and wider
	if string(w.row().Record) != string(narrow) {
		t.Error("an older record replaced the reported one")
	}
	if n := len(w.log.Entries()); n != before {
		t.Errorf("%d entries for a dropped answer", n-before)
	}
	other := ids.New(ids.PrefixConnection)
	if _, err := w.st.BrokerRecord(w.ctx, w.wsp, w.brk, w.con, record(t, other), core.RecordPlace{}); err == nil {
		t.Error("another connection's record was accepted")
	}
	if _, err := w.st.BrokerRecord(w.ctx, w.wsp, core.BrokerID(w.broker()), w.con, narrow, core.PlaceOf(1, 9)); err == nil {
		t.Error("another broker's record was accepted")
	}
	unheld := newRecordWorld(t)
	unheld.con = unheld.insertWithoutBroker()
	if _, err := unheld.st.BrokerRecord(unheld.ctx, unheld.wsp, unheld.brk, unheld.con, record(t, unheld.con), core.PlaceOf(1, 9)); err == nil {
		t.Error("an answer claimed a connection that no broker holds")
	}
	// A connection the gateway removed and its broker disabled is neither asked for nor updated.
	w.setStatus("removed")
	if todo := w.report(holds(w.con, w.original)); len(todo.Unknown)+len(todo.Disable) != 0 {
		t.Errorf("follow-up for a removed connection %+v", todo)
	}
	w.answer(w.original)
	if string(w.row().Record) != string(narrow) {
		t.Error("an answer changed a removed connection")
	}
}

// Every answer that changes the record leaves an entry with both digests and what changed, also where the ceiling the API
// shows stays the same.
func TestAnAnswerIsAudited(t *testing.T) {
	digest := func(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
	for name, tc := range map[string]struct {
		edit func(r *brokerlocal.ConnectionRecord)
		want string
	}{
		"ceiling":    {narrower, "ceiling"},
		"file_hosts": {fileHost, "ceiling"},
		"fence": {func(r *brokerlocal.ConnectionRecord) {
			r.Fence["default"] = append(r.Fence["default"], brokerlocal.FenceEntry{Scheme: "https", Host: "uploads.github.com", PathPrefix: "/"})
		}, "fence"},
		"slots":          {func(r *brokerlocal.ConnectionRecord) { r.Slots = append(r.Slots, "extra") }, "slots"},
		"status":         {disabled, "status"},
		"account":        {func(r *brokerlocal.ConnectionRecord) { r.Account = "5678" }, "account"},
		"address":        {func(r *brokerlocal.ConnectionRecord) { r.AccountActsAs = "ann@example.com" }, "account_acts_as"},
		"config":         {func(r *brokerlocal.ConnectionRecord) { r.Config = map[string]string{"org": "acme"} }, "config"},
		"major":          {func(r *brokerlocal.ConnectionRecord) { r.Major = 2 }, "major"},
		"shared account": {func(r *brokerlocal.ConnectionRecord) { yes := true; r.AllowSharedAccount = &yes }, "allow_shared_account"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRecordWorld(t)
			next := w.edited(tc.edit)
			if todo := w.report(holds(w.con, next)); len(todo.Unknown) != 1 {
				t.Fatalf("follow-up %+v", todo)
			}
			w.answer(next)
			w.answer(next) // changes nothing any more
			es := w.log.Entries()
			if len(es) != 1 || es[0].Event != routing.EventRecordChanged {
				t.Fatalf("entries %+v", es)
			}
			f := es[0].Fields
			changes, _ := f["changes"].(map[string]any)
			if f["status"] != "answered" || f["connection"] != w.con || f["from_digest"] != digest(w.original) ||
				f["to_digest"] != digest(next) || len(changes) != 1 || changes[tc.want] == nil {
				t.Errorf("entry %+v", f)
			}
			if todo := w.report(holds(w.con, next)); len(todo.Unknown) != 0 {
				t.Errorf("asked again: %v", todo.Unknown)
			}
		})
	}
}

// Rules and ops name a Google account by its address, not by the stable id it is pinned by. The record carries both, so
// no rule sees the stable id in between.
func TestARecordCarriesTheAddress(t *testing.T) {
	w := newRecordWorld(t)
	for _, tc := range []struct{ account, address, want string }{
		{"ann@example.com", "", "ann@example.com"}, // not moved yet
		{"1100", "ann@example.com", "ann@example.com"},
		{"1100", "ann.new@example.com", "ann.new@example.com"},
		{"2200", "", "2200"}, // another account doesn't keep the address
	} {
		next := w.edited(func(r *brokerlocal.ConnectionRecord) { r.Account, r.AccountActsAs = tc.account, tc.address })
		w.report(holds(w.con, next))
		w.answer(next)
		var c store.Connection
		w.q(func(q *store.Queries) error {
			rows, err := q.ConnectionGet(w.ctx, string(w.wsp), w.con)
			if err == nil && len(rows) == 1 {
				c = rows[0]
			}
			return err
		})
		if got := routing.ConnectionOf(c, nil).AccountID; got != tc.want {
			t.Errorf("%+v: rules see %q", tc, got)
		}
	}
}

// insertWithoutBroker creates a connection as the gateway does before any broker reports it.
func (w *recordWorld) insertWithoutBroker() string {
	w.t.Helper()
	con := ids.New(ids.PrefixConnection)
	w.q(func(q *store.Queries) error {
		bs, err := q.BrokerGet(w.ctx, string(w.wsp), string(w.brk))
		if err != nil {
			return err
		}
		_, err = q.ConnectionInsert(w.ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: con, Label: "new",
			Connector: "github", ConnectorMajor: 1, Scope: "shared", BrokerGroupID: &bs[0].GroupID, Config: []byte(`{}`),
			Status: "pending", Health: "unknown", Origin: "tunnel", Now: time.Now()})
		return err
	})
	return con
}

// A connection that became a member's own on the broker's host: the entry names the scope and the owner.
func TestAnAnsweredScopeIsAudited(t *testing.T) {
	w := newRecordWorld(t)
	next := w.edited(func(r *brokerlocal.ConnectionRecord) { r.Scope, r.Owner = "personal", ids.New(ids.PrefixUser) })
	w.report(holds(w.con, next))
	w.answer(next)
	es := w.log.Entries()
	if len(es) != 1 {
		t.Fatalf("entries %+v", es)
	}
	if ch, _ := es[0].Fields["changes"].(map[string]any); ch["scope"] == nil || ch["owner"] == nil {
		t.Errorf("changes %+v", ch)
	}
}

// browserProfile adds a browser profile, on a host of its own.
func (w *world) browserProfile() string {
	w.t.Helper()
	host, con := storetest.SeedBrowserHost(w.t, w.db, w.wsp, "den"), ids.New(ids.PrefixConnection)
	w.q(func(q *store.Queries) error {
		_, err := q.ConnectionInsert(w.ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: con, Label: "shop",
			Connector: core.ConnectorBrowser, ConnectorMajor: 1, Scope: "shared", BrowserHostID: &host, Config: json.RawMessage(`{}`),
			Status: "active", Health: "unknown", Origin: "tunnel", Now: time.Now()})
		return err
	})
	return con
}

// A broker can't take a browser profile: whatever it reports about one changes nothing, and it can't bring one either.
func TestABrokerReportsABrowserProfile(t *testing.T) {
	for kind, add := range map[string]func(w *recordWorld) string{
		"on a host":     func(w *recordWorld) string { return w.browserProfile() },
		"at a provider": func(w *recordWorld) string { return storetest.SeedProvidedProfile(w.t, w.db, w.wsp, w.con) },
	} {
		t.Run(kind, func(t *testing.T) {
			w := newRecordWorld(t)
			profile := add(w)
			w.con = profile
			before := w.row()
			made := ids.New(ids.PrefixConnection)
			browser := w.edited(func(r *brokerlocal.ConnectionRecord) { r.ID, r.Connector = made, core.ConnectorBrowser })
			for name, r := range map[string]*brokerv1.StateReport{
				"holds it":     holds(profile, record(t, profile)),
				"applied":      change("applied", profile, record(t, profile)),
				"made locally": change("applied_locally", profile, record(t, profile)),
				"brings one":   change("applied_locally", made, browser),
			} {
				todo, err := sendReport(w.st, w.ctx, w.wsp, w.brk, 1, r)
				if err == nil {
					t.Errorf("%s: %+v", name, todo)
				} else if name != "brings one" && !strings.Contains(err.Error(), "isn't its own") {
					t.Errorf("%s: refused only by the database: %v", name, err)
				}
				if after := w.row(); !reflect.DeepEqual(before, after) {
					t.Errorf("%s: before %+v, after %+v", name, before, after)
				}
			}
			w.q(func(q *store.Queries) error {
				if rows, err := q.ConnectionGet(w.ctx, string(w.wsp), made); err != nil || len(rows) != 0 {
					t.Errorf("a broker brought %+v, %v", rows, err)
				}
				return nil
			})
		})
	}
}

// The outcome of a creation was lost: the record the gateway gets later is its first, and has an entry too.
func TestAFirstRecordIsAudited(t *testing.T) {
	w := newRecordWorld(t)
	w.con = w.insertWithoutBroker()
	obj := record(t, w.con)
	w.report(holds(w.con, obj))
	w.answer(obj)
	es := w.log.Entries()
	if len(es) != 1 || es[0].Event != routing.EventRecordChanged || es[0].Fields["from_digest"] != nil {
		t.Fatalf("entries %+v", es)
	}
	if ch, _ := es[0].Fields["changes"].(map[string]any); ch["ceiling"] == nil || ch["fence"] == nil {
		t.Errorf("changes %+v", ch)
	}
}

// The hosts a download may be redirected to are part of the ceiling: a report that changes only them is audited.
func TestAReportedFileHostIsAudited(t *testing.T) {
	w := newRecordWorld(t)
	w.report(change("applied_locally", w.con, w.edited(fileHost)))
	es := w.log.Entries()
	if len(es) != 1 || es[0].Event != routing.EventCeilingChanged {
		t.Fatalf("entries %+v", es)
	}
	if to, _ := es[0].Fields["to"].(map[string]any); to["file_hosts"] == nil {
		t.Errorf("entry %+v", es[0].Fields)
	}
}

// The entry of a disabling the broker made late names the connection and the broker.
func TestALateDisablingIsAudited(t *testing.T) {
	w := newRecordWorld(t)
	if err := w.st.BrokerDisabled(w.ctx, w.wsp, w.brk, w.con, core.Disabled{Entry: true}); err != nil {
		t.Fatal(err)
	}
	es := w.log.Entries()
	if len(es) != 1 || es[0].Event != routing.EventDisabledAtBroker || es[0].Fields["connection"] != w.con ||
		es[0].Fields["broker"] != string(w.brk) {
		t.Errorf("entries %+v", es)
	}
}

// narrowed is record with a narrower ceiling, whose change is audited.
func narrowed(t *testing.T, id string) []byte {
	t.Helper()
	rec, err := brokerlocal.DecodeRecord(record(t, id))
	if err != nil {
		t.Fatal(err)
	}
	narrower(&rec)
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

// own gives each outcome of a report the revision its change made.
func own(r *brokerv1.StateReport, revisions ...int64) *brokerv1.StateReport {
	for i, n := range revisions {
		r.Changes[i].RecordRevision = n
	}
	return r
}

// The report with an outcome was lost at this gateway, and another tunnel is behind: the outcome, the broker's answers and
// the confirmation of a disabling name their own place, so nothing from before it counts any more, and what comes after it
// counts at once.
func TestALostReportLeavesNothingOpen(t *testing.T) {
	setup := func(t *testing.T) (w *recordWorld, wide, narrow []byte) {
		w = newRecordWorld(t)
		w.report(at(5, own(change("applied_locally", w.con, w.original), 5)))
		return w, w.edited(func(r *brokerlocal.ConnectionRecord) { r.Major = 2 }), w.edited(narrower)
	}
	quiet := func(t *testing.T, todo core.RecordFollowUp) {
		t.Helper()
		if len(todo.Unknown)+len(todo.Disable) != 0 {
			t.Errorf("follow-up %+v", todo)
		}
	}
	t.Run("an answer from before a narrowing", func(t *testing.T) {
		w, wide, narrow := setup(t)
		w.appliedAt(8, narrow)
		quiet(t, w.report(at(7, holds(w.con, wide))))
		w.answerAt(7, wide)
		w.wantRecord("after the answer", narrow)
	})
	t.Run("the same record from before a narrowing", func(t *testing.T) {
		w, wide, narrow := setup(t)
		w.appliedAt(8, narrow)
		quiet(t, w.report(at(6, own(change("applied_locally", w.con, narrow), 6))))
		quiet(t, w.report(at(7, own(change("applied_locally", w.con, wide), 7))))
		w.wantRecord("after the late reports", narrow)
		quiet(t, w.report(at(9, own(change("applied_locally", w.con, wide), 9))))
		w.wantRecord("after a newer one", wide)
	})
	t.Run("an enabling from before the hub's disabling", func(t *testing.T) {
		w, _, _ := setup(t)
		w.stop()
		if err := w.st.BrokerDisabled(w.ctx, w.wsp, w.brk, w.con, core.Disabled{Stop: w.row().Stops,
			Object: w.edited(disabled), Place: core.PlaceOf(1, 8)}); err != nil {
			t.Fatal(err)
		}
		w.wantRecord("after the confirmation", w.edited(disabled))
		quiet(t, w.report(at(7, own(change("applied_locally", w.con, w.original), 7))))
		w.wantStatus("after the late enabling", "disabled")
		w.report(at(9, own(change("applied_locally", w.con, w.original), 9)))
		w.wantStatus("after a new enabling", "active")
	})
	t.Run("an answer from after the reported digest", func(t *testing.T) {
		w, wide, narrow := setup(t)
		if todo := w.report(at(7, holds(w.con, wide))); len(todo.Unknown) != 1 {
			t.Errorf("doesn't ask for the record: %+v", todo)
		}
		w.answerAt(8, narrow)
		w.wantRecord("after the answer", narrow)
		if r, d := w.row(), sha256.Sum256(narrow); string(r.RecordDigest) != string(d[:]) || r.RecordRevision != 8 {
			t.Errorf("revision %d, or the record isn't known as the newest", r.RecordRevision)
		}
		quiet(t, w.report(at(7, holds(w.con, wide))))
	})
	t.Run("the known record from after the reported digest", func(t *testing.T) {
		w, wide, _ := setup(t)
		w.report(at(7, holds(w.con, wide)))
		before := w.events()
		w.answerAt(8, w.original)
		if r, d := w.row(), sha256.Sum256(w.original); string(r.RecordDigest) != string(d[:]) || r.RecordRevision != 8 {
			t.Errorf("revision %d, or the record isn't known as the newest", r.RecordRevision)
		}
		if got := w.events(); !slices.Equal(got, before) {
			t.Errorf("entries %v for a record that stays, before %v", got, before)
		}
	})
	// The record changed and changed back: the answer looks like what is known, but the change in between is still to come.
	for name, place := range map[string]core.RecordPlace{"later": core.PlaceOf(1, 8), "in a later run": core.PlaceOf(2, 3)} {
		t.Run("the known record and digest from "+name, func(t *testing.T) {
			w, wide, _ := setup(t)
			before := w.events()
			todo, err := w.st.BrokerRecord(w.ctx, w.wsp, w.brk, w.con, w.original, place)
			if err != nil {
				t.Fatal(err)
			}
			quiet(t, todo)
			if r := w.row(); (core.RecordPlace{Run: r.RecordRun, Revision: r.RecordRevision}) != place {
				t.Errorf("known from run %d, revision %d, want %+v", r.RecordRun, r.RecordRevision, place)
			}
			quiet(t, w.report(at(6, own(change("applied_locally", w.con, wide), 6))))
			w.wantRecord("after the change in between", w.original)
			if got := w.events(); !slices.Equal(got, before) {
				t.Errorf("entries %v for a record that stays, before %v", got, before)
			}
		})
	}
	t.Run("a change from before what is known", func(t *testing.T) {
		w, wide, narrow := setup(t)
		w.report(at(9, own(change("applied_locally", w.con, wide), 9)))
		if w.appliedAt(8, narrow) {
			t.Error("an older change is said to be stored")
		}
		w.wantRecord("after the late write", wide)
	})
	// The outcome waited at the broker, whose newer change went out on the other tunnel.
	t.Run("an old outcome in a new report", func(t *testing.T) {
		w, wide, narrow := setup(t)
		w.report(at(7, own(change("applied_locally", w.con, narrow), 7)))
		r := own(change("applied_locally", w.con, wide), 6)
		r.Objects = holds(w.con, narrow).GetObjects()
		quiet(t, w.report(at(8, r)))
		w.wantRecord("after the old outcome", narrow)
	})
}

// The outcomes of one report each count from their own place, in their order.
func TestOutcomesWithTheirOwnPlacesCountInOrder(t *testing.T) {
	w := newRecordWorld(t)
	r := at(7, change("applied_locally", w.con, w.original))
	r.Changes = append(append(change("applied_locally", w.con, w.edited(narrower)).GetChanges(),
		change("applied_locally", w.con, w.edited(disabled)).GetChanges()...), r.GetChanges()...)
	own(r, 5, 6, 7)
	w.report(r)
	w.wantRecord("after the report", w.original)
	w.wantStatus("after the report", "active")
	want := []string{routing.EventCeilingChanged, routing.EventCeilingChanged, routing.EventEnabledAtBroker}
	for range 2 { // the second time through the other tunnel
		if got := w.events(); !slices.Equal(got, want) {
			t.Errorf("entries %v, want %v", got, want)
		}
		w.report(r)
	}
}

// A broker whose clock is behind the gateway's clips every source proposed to it. That outcome is no connection record, and
// the other changes and the digests of its report count.
func TestAClippedSourceKeepsNothingBack(t *testing.T) {
	w := newRecordWorld(t)
	src, err := brokerlocal.Marshal(brokerlocal.SourceRecord{V: brokerlocal.Version, ID: ids.New(ids.PrefixSource), Con: w.con,
		Kind: "gitlab.issue.changed", Args: []byte{0xa0}, Cadence: brokerlocal.Cadence{MinS: 30, MaxS: 60}, CapS: 60, Root: "usr_a", Exp: 1})
	if err != nil {
		t.Fatal(err)
	}
	narrow := w.edited(narrower)
	r := change("applied_locally", w.con, narrow)
	r.Changes = append(r.Changes, &brokerv1.ChangeOutcome{Kind: brokerv1.ChangeProposal_SOURCE, Status: "clipped", Object: src})
	w.report(r)
	w.wantRecord("after the report", narrow)
}

// While a stopped connection's drafts are being deleted at the service, its broker isn't sent the disabling, at a report
// or a reconnect either: the credential goes with it. It is once they are through.
func (w *recordWorld) end(q *store.Queries) error {
	if rows, err := q.ConnectionEnd(w.ctx, time.Now(), string(w.wsp), w.con); err != nil || len(rows) != 1 {
		return fmt.Errorf("removing: %d rows, %w", len(rows), err)
	}
	return keeper.MarkEnding(w.ctx, q, w.wsp, []string{w.con}, time.Now())
}

// A connection was removed while its broker was away. When the broker is back it is told, as for a disabled one: by its
// report, also if it answers with a record the gateway doesn't know. Once it has confirmed that, the gateway is through.
func TestARemovedConnectionIsDisabledAtItsBroker(t *testing.T) {
	w := newRecordWorld(t)
	w.q(w.end)
	w.wantDisabling(w.report(holds(w.con, w.original)), w.original)
	narrow := w.edited(narrower)
	if todo := w.report(holds(w.con, narrow)); len(todo.Unknown) != 1 {
		t.Fatalf("an unknown record of a removed connection isn't asked for: %+v", todo)
	}
	w.wantDisabling(w.answer(narrow), narrow)
	w.wantStatus("after the broker's record", "removed")
	w.confirm()
	if todo := w.report(holds(w.con, narrow)); len(todo.Unknown)+len(todo.Disable) != 0 {
		t.Errorf("follow-up after the broker confirmed: %+v", todo)
	}
}

func TestABrokerIsNotToldWhileDraftsAreDeleted(t *testing.T) {
	w := newRecordWorld(t)
	acts := time.Now().Add(30 * 24 * time.Hour)
	w.q(func(q *store.Queries) error {
		if err := q.KeptPut(w.ctx, store.KeptPutParams{WorkspaceID: string(w.wsp), ConnectionID: w.con, Op: "slack.draft.renew", Item: "Q1",
			Input: json.RawMessage(`{}`), RenewAt: acts, ActsAt: &acts, CallID: "call_x", Chain: []string{"usr_x"}, Now: time.Now()}); err != nil {
			return err
		}
		return w.end(q)
	})
	w.report(holds(w.con, w.original))
	if p := w.disabling(); p != nil {
		t.Fatalf("sent while the drafts are deleted: %v", p)
	}
	w.q(func(q *store.Queries) error {
		_, err := q.KeptDelete(w.ctx, store.KeptDeleteParams{WorkspaceID: string(w.wsp), ConnectionID: w.con, Op: "slack.draft.renew", Item: "Q1",
			Match: json.RawMessage(`{}`)})
		return err
	})
	w.wantDisabling(w.report(holds(w.con, w.original)), w.original)
}

// deletedAt has the broker say, at that revision, that it has no such connection.
func (w *recordWorld) deletedAt(run, revision int64) {
	w.t.Helper()
	if err := w.st.BrokerDisabled(w.ctx, w.wsp, w.brk, w.con, core.Disabled{Deleted: true, Place: core.PlaceOf(run, revision)}); err != nil {
		w.t.Fatal(err)
	}
}

// The host deleted the connection before the broker was told of its removal: its word that it has none ends the wait for
// it, is audited once, and holds against a report from before the deletion, which has the same place.
func TestADeletedConnectionIsOwedNothing(t *testing.T) {
	w := newRecordWorld(t)
	w.report(holds(w.con, w.original)) // so that there is a place before the last one
	w.q(w.end)
	before := w.row()
	if routing.DisabledAtBroker(before) || len(w.owed()) != 1 {
		t.Fatal("nothing is owed before the broker said anything")
	}
	w.deletedAt(1, w.last-1) // from before what the gateway knows
	w.deletedAt(1, 0)        // without a place
	if err := w.st.BrokerDisabled(w.ctx, w.wsp, "brk_other", w.con, core.Disabled{Deleted: true, Place: core.PlaceOf(1, w.last)}); err != nil {
		t.Fatal(err)
	}
	if after := w.row(); !reflect.DeepEqual(before, after) {
		t.Fatalf("before %+v, after %+v", before, after)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := w.st.BrokerDisabled(w.ctx, w.wsp, w.brk, w.con, core.Disabled{Deleted: true, Place: core.PlaceOf(1, w.last)}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	w.report(at(w.last, holds(w.con, w.original)))
	if c := w.row(); !c.DeletedAtBroker() || routing.StopOwed(c) || c.Status != "removed" || !routing.DisabledAtBroker(c) || len(w.owed()) != 0 || w.disabling() != nil {
		t.Errorf("deleted %v, owed %v and %v, status %s, to send %v", c.DeletedAtBroker(), routing.StopOwed(c), w.owed(), c.Status, w.disabling())
	}
	if got := w.events(); !slices.Equal(got, []string{routing.EventDeletedAtBroker}) {
		t.Errorf("entries %v", got)
	}
}

// owed are the connections the background work tells the broker of.
func (w *recordWorld) owed() (out []store.ConnectionsOwedRow) {
	w.t.Helper()
	w.q(func(q *store.Queries) (err error) {
		out, err = q.ConnectionsOwed(w.ctx, store.ConnectionsOwedParams{WorkspaceID: string(w.wsp), Before: time.Now().Add(time.Hour),
			Brokers: []string{string(w.brk)}, Lim: 10})
		return err
	})
	return out
}

// restored is a report of the broker's next run, whose store came back from a backup.
func (w *recordWorld) restored(revision int64, r *brokerv1.StateReport) core.RecordFollowUp {
	w.t.Helper()
	todo, err := w.st.BrokerState(w.ctx, w.wsp, w.brk, 2, ordered(at(revision, r)))
	if err != nil {
		w.t.Fatal(err)
	}
	return todo
}

// wantOwed checks that the gateway's last stop is owed to the broker, which has the connection.
func (w *recordWorld) wantOwed(status string) {
	w.t.Helper()
	if c := w.row(); c.DeletedAtBroker() || !routing.StopOwed(c) || routing.DisabledAtBroker(c) || c.Status != status || len(w.owed()) != 1 {
		w.t.Errorf("deleted %v, stops %d of %d confirmed, disabled at the broker %v, status %s, owed %v",
			c.DeletedAtBroker(), c.StopsConfirmed, c.Stops, routing.DisabledAtBroker(c), c.Status, w.owed())
	}
}

// An admin disabled the connection and its broker had none; then its store is restored, where the connection is active. An
// edit on the host doesn't enable it, in the first report or a later one, as if the broker had never said that it had none.
func TestAnEditAfterARestoreEnablesNothing(t *testing.T) {
	for _, gone := range []bool{true, false} {
		for _, first := range []bool{true, false} {
			t.Run(fmt.Sprintf("deleted %v, in the first report %v", gone, first), func(t *testing.T) {
				w := newRecordWorld(t)
				w.stop()
				if gone {
					w.deletedAt(1, w.last)
				}
				if !first {
					w.wantDisabling(w.restored(1, holds(w.con, w.original)), w.original)
				}
				narrow := w.edited(narrower)
				todo := w.restored(2, change("applied_locally", w.con, narrow))
				w.wantOwed("disabled")
				w.wantDisabling(todo, narrow)
				if got := w.events(); slices.Contains(got, routing.EventEnabledAtBroker) || !slices.Contains(got, routing.EventKeptDisabled) {
					t.Errorf("entries %v", got)
				}
			})
		}
	}
}

// A removed connection its broker didn't have is there after all: a restored store has it, or its creation was still on
// its way when the broker was asked. However the gateway learns of the record, the broker is sent the disabling.
func TestARecordAfterADeletionIsStopped(t *testing.T) {
	for name, back := range map[string]func(w *recordWorld) core.RecordFollowUp{
		"a restored store": func(w *recordWorld) core.RecordFollowUp { return w.restored(1, holds(w.con, w.original)) },
		"a late creation":  func(w *recordWorld) core.RecordFollowUp { return w.report(change("applied", w.con, w.original)) },
		"its digest":       func(w *recordWorld) core.RecordFollowUp { return w.report(holds(w.con, w.original)) },
		"an answer":        func(w *recordWorld) core.RecordFollowUp { return w.answerAt(w.last+1, w.original) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newRecordWorld(t)
			w.q(w.end)
			w.deletedAt(1, w.last)
			todo := back(w)
			w.wantOwed("removed")
			w.wantDisabling(todo, w.original)
		})
	}
}

// The record the gateway kept was disabled, and the one that is there again is active: the old one doesn't stand for it.
func TestAnOldDisabledRecordDoesNotStandForALaterOne(t *testing.T) {
	w := newRecordWorld(t)
	w.report(change("applied_locally", w.con, w.edited(disabled)))
	w.q(w.end)
	w.deletedAt(1, w.last)
	todo := w.report(holds(w.con, w.original))
	w.wantOwed("removed")
	if len(todo.Unknown) != 1 {
		t.Errorf("the record isn't asked for: %+v", todo)
	}
	w.wantDisabling(w.answer(w.original), w.original)
}

// Who set the credential stays with the account: the first account of a connection and the same one again leave it, and another one,
// set on the broker's host, makes it unknown.
func TestAnotherAccountForgetsWhoSignedIn(t *testing.T) {
	w := newRecordWorld(t)
	revision := int64(0)
	report := func(account *string) {
		t.Helper()
		revision++
		w.q(func(q *store.Queries) error {
			run := int64(2)
			return q.ConnectionReported(w.ctx, store.ConnectionReportedParams{BrokerID: string(w.brk), Record: w.original, RecordDigest: []byte{1},
				Run: &run, Revision: &revision, AccountID: account, Now: time.Now(), WorkspaceID: string(w.wsp), ID: w.con})
		})
	}
	report(nil) // a new connection: nobody has said yet which account it is
	w.q(func(q *store.Queries) error {
		return q.ConnectionActivityCredential(w.ctx, store.ConnectionActivityCredentialParams{WorkspaceID: string(w.wsp), ConnectionID: w.con,
			Source: "pasted", SetBy: "usr_bob"})
	})
	for i, c := range []struct {
		account string
		known   bool
	}{{"1", true}, {"1", true}, {"2", false}} {
		report(&c.account)
		known, account := false, w.row().AccountID
		w.q(func(q *store.Queries) error {
			rows, err := q.ConnectionActivityList(w.ctx, string(w.wsp), []string{w.con})
			known = err == nil && len(rows) == 1 && rows[0].CredentialSetBy != nil
			return err
		})
		if account == nil || *account != c.account || known != c.known {
			t.Errorf("report %d: account %v, known %v", i, account, known)
		}
	}
}

// The same when the answer of a credential action names the other account, which comes before the broker's report. An answer
// that is not stored forgets nothing.
func TestAnotherAccountInAnAnswerForgetsWhoSignedIn(t *testing.T) {
	w := newRecordWorld(t)
	digest := sha256.Sum256(w.original)
	run, revision := int64(2), int64(1)
	w.q(func(q *store.Queries) error {
		return q.ConnectionReported(w.ctx, store.ConnectionReportedParams{BrokerID: string(w.brk), Record: w.original, RecordDigest: digest[:],
			Run: &run, Revision: &revision, Now: time.Now(), WorkspaceID: string(w.wsp), ID: w.con})
	})
	w.q(func(q *store.Queries) error {
		return q.ConnectionActivityCredential(w.ctx, store.ConnectionActivityCredentialParams{WorkspaceID: string(w.wsp), ConnectionID: w.con,
			Source: "pasted", SetBy: "usr_bob"})
	})
	for _, c := range []struct {
		name, account string
		seen          []byte
		stored        int64
		known         bool
	}{
		{"the first account", "1", digest[:], 1, true},
		{"the same account", "1", digest[:], 1, true},
		{"another account, of an older record", "2", []byte{1}, 0, true},
		{"another account", "2", digest[:], 1, false},
	} {
		var n int64
		known := false
		w.q(func(q *store.Queries) (err error) {
			if n, err = q.ConnectionSetAccount(w.ctx, store.ConnectionSetAccountParams{AccountID: c.account, Run: run, Revision: revision,
				Now: time.Now(), WorkspaceID: string(w.wsp), ID: w.con, SeenDigest: c.seen}); err != nil {
				return err
			}
			rows, err := q.ConnectionActivityList(w.ctx, string(w.wsp), []string{w.con})
			known = err == nil && len(rows) == 1 && rows[0].CredentialSetBy != nil
			return err
		})
		if n != c.stored || known != c.known {
			t.Errorf("%s: stored %d, known %v", c.name, n, known)
		}
	}
}

// During an update, a gateway from before absent_run stores the record that is there again, by statements that say nothing
// of it (ConnectionRecordDigest, ConnectionReported): the deletion holds no longer, and the stop is owed.
func TestAnOlderGatewayEndsADeletion(t *testing.T) {
	digest := func(w *recordWorld) []byte { d := sha256.Sum256(w.original); return d[:] }
	for name, stmt := range map[string]func(w *recordWorld, q *store.Queries) error{
		"digest": func(w *recordWorld, q *store.Queries) error {
			return q.ConnectionRecordDigest(w.ctx, store.ConnectionRecordDigestParams{BrokerID: string(w.brk), RecordDigest: digest(w),
				Run: 2, Revision: 1, Now: time.Now(), WorkspaceID: string(w.wsp), ID: w.con})
		},
		"record": func(w *recordWorld, q *store.Queries) error {
			run, revision := int64(2), int64(1)
			return q.ConnectionReported(w.ctx, store.ConnectionReportedParams{BrokerID: string(w.brk), Record: w.original, RecordDigest: digest(w),
				Run: &run, Revision: &revision, Now: time.Now(), WorkspaceID: string(w.wsp), ID: w.con})
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRecordWorld(t)
			w.q(w.end)
			w.deletedAt(1, w.last)
			w.q(func(q *store.Queries) error { return stmt(w, q) })
			w.wantOwed("removed")
		})
	}
}

// confirmAt has the broker's run 1 make the gateway's last disabling as that write.
func (w *recordWorld) confirmAt(stop, revision int64) {
	w.t.Helper()
	if err := w.st.BrokerDisabled(w.ctx, w.wsp, w.brk, w.con, core.Disabled{Stop: stop, Object: w.edited(disabled), Place: core.PlaceOf(1, revision)}); err != nil {
		w.t.Fatal(err)
	}
	w.last = max(w.last, revision)
}

func (w *recordWorld) count(event string) (n int) {
	for _, e := range w.events() {
		if e == event {
			n++
		}
	}
	return n
}

// A stop is owed again, once, when the broker comes back with a store from before it, whatever its first report brings. An
// edit on the host doesn't enable the connection before the broker has confirmed that.
func TestAStoreFromBeforeAStopIsStoppedAgain(t *testing.T) {
	for _, status := range []string{"disabled", "removed"} {
		for name, back := range map[string]func(w *recordWorld, narrow []byte){
			"its digest": func(w *recordWorld, _ []byte) { w.restored(w.last-1, holds(w.con, w.original)) },
			"an edit":    func(w *recordWorld, narrow []byte) { w.restored(w.last, change("applied_locally", w.con, narrow)) },
			"another connection's edit first": func(w *recordWorld, narrow []byte) {
				r := change("applied_locally", w.con, narrow)
				other := &brokerv1.ChangeOutcome{Kind: brokerv1.ChangeProposal_CREDENTIAL, Status: "applied_locally", Id: ids.New(ids.PrefixConnection)}
				r.Changes = append([]*brokerv1.ChangeOutcome{other}, r.Changes...)
				w.restored(w.last+1, r)
			},
		} {
			t.Run(status+", "+name, func(t *testing.T) {
				w := newRecordWorld(t)
				w.report(holds(w.con, w.original))
				if status == "disabled" {
					w.stop()
				} else {
					w.q(w.end)
				}
				stop := w.row().Stops
				w.confirmAt(stop, w.last+1)
				if routing.StopOwed(w.row()) {
					t.Fatal("not confirmed")
				}
				back(w, w.edited(narrower))
				w.wantOwed(status)
				if c := w.row(); c.Stops != stop+1 {
					t.Errorf("stop %d after %d", c.Stops, stop)
				}
				w.confirmAt(stop, w.last) // late, of the old stop
				w.wantOwed(status)
				if w.count(routing.EventStoreRestored) != 1 || w.count(routing.EventEnabledAtBroker) != 0 {
					t.Errorf("entries %v", w.events())
				}
				w.restored(w.last+2, holds(w.con, w.edited(narrower)))
				if err := w.st.BrokerDisabled(w.ctx, w.wsp, w.brk, w.con, core.Disabled{Stop: stop + 1, Object: w.edited(disabled), Place: core.PlaceOf(2, w.last+3)}); err != nil {
					t.Fatal(err)
				}
				w.restored(w.last+3, holds(w.con, w.edited(disabled)))
				if c := w.row(); c.Stops != stop+1 || routing.StopOwed(c) || !routing.DisabledAtBroker(c) || w.count(routing.EventStoreRestored) != 1 {
					t.Errorf("once confirmed: stop %d, owed %v, entries %v", c.Stops, routing.StopOwed(c), w.events())
				}
			})
		}
	}
}

// A new run of the broker is no restore: neither what it reports first, nor a refusal, which names the last write and made
// none, nor a stop whose place isn't known makes a new stop. An enabling the host made while the broker was away counts.
func TestARestartStopsNothingAgain(t *testing.T) {
	refused := &brokerv1.ChangeOutcome{Kind: brokerv1.ChangeProposal_NARROW, Status: "refused", Code: "connection_unknown", Id: "con_x"}
	for name, c := range map[string]struct {
		confirm func(w *recordWorld)
		back    func(w *recordWorld)
		status  string
	}{
		"the same store": {nil, func(w *recordWorld) { w.restored(w.last, holds(w.con, w.edited(disabled))) }, "disabled"},
		"a refusal": {nil, func(w *recordWorld) {
			r := holds(w.con, w.edited(disabled))
			refused.RecordRevision = w.last
			r.Changes = []*brokerv1.ChangeOutcome{refused}
			w.restored(w.last, r)
		}, "disabled"},
		"an edit not reported yet": {nil, func(w *recordWorld) {
			w.restored(w.last+1, change("applied_locally", w.con, w.edited(func(r *brokerlocal.ConnectionRecord) { disabled(r); narrower(r) })))
		}, "disabled"},
		"an enabling not reported yet": {nil, func(w *recordWorld) { w.restored(w.last+1, change("applied_locally", w.con, w.original)) }, "active"},
		// By another tunnel: from before the confirmation, and of the same run.
		"a late report of the same run": {nil, func(w *recordWorld) {
			if _, err := w.st.BrokerState(w.ctx, w.wsp, w.brk, 1, at(w.last-1, holds(w.con, w.original))); err != nil {
				w.t.Fatal(err)
			}
		}, "disabled"},
		"no place, an empty store": {(*recordWorld).confirm, func(w *recordWorld) { w.restored(1, &brokerv1.StateReport{}) }, "disabled"},
		"no place, an early store": {(*recordWorld).confirm, func(w *recordWorld) { w.restored(1, holds(w.con, w.edited(disabled))) }, "disabled"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRecordWorld(t)
			w.report(holds(w.con, w.original))
			w.stop()
			if c.confirm != nil {
				c.confirm(w)
			} else {
				w.confirmAt(1, w.last+1)
			}
			c.back(w)
			if r := w.row(); r.Stops != 1 || routing.StopOwed(r) || r.Status != c.status || w.count(routing.EventStoreRestored) != 0 {
				t.Errorf("stop %d, owed %v, status %s, entries %v", r.Stops, routing.StopOwed(r), r.Status, w.events())
			}
		})
	}
}

// The confirmation of a stop comes late, from a run before the one the gateway has heard from: the store may be from
// before it, so the stop stays owed.
func TestAConfirmationOfAnEarlierRunDoesNotCount(t *testing.T) {
	w := newRecordWorld(t)
	w.report(holds(w.con, w.original))
	w.stop()
	w.restored(1, holds(w.con, w.original))
	w.confirmAt(1, w.last+1)
	w.wantOwed("disabled")
}

// The host had enabled the connection since the stop. A store from before both doesn't bring the stop back.
func TestAStoreFromBeforeAnEnablingStopsNothing(t *testing.T) {
	w := newRecordWorld(t)
	w.report(holds(w.con, w.original))
	w.stop()
	w.confirmAt(1, w.last+1)
	w.report(change("applied_locally", w.con, w.original))
	w.wantStatus("after the enabling", "active")
	w.restored(1, holds(w.con, w.original))
	if c := w.row(); c.Status != "active" || c.Stops != 1 || routing.StopOwed(c) || w.count(routing.EventStoreRestored) != 0 {
		t.Errorf("status %s, stop %d, owed %v, entries %v", c.Status, c.Stops, routing.StopOwed(c), w.events())
	}
}

// A disabling that the host undid is over for good. When the host disables the connection itself, in the restored store, that
// doesn't bring the old one back, and its enabling counts.
func TestAnUndoneStopIsNotMadeAgain(t *testing.T) {
	w := newRecordWorld(t)
	w.report(holds(w.con, w.original))
	w.stop()
	w.confirmAt(1, w.last+10)
	w.report(change("applied_locally", w.con, w.original))
	w.wantStatus("after the enabling", "active")
	w.restored(2, holds(w.con, w.original))
	w.restored(3, change("applied_locally", w.con, w.edited(disabled)))
	w.wantStatus("disabled on the host", "disabled")
	w.restored(3, holds(w.con, w.edited(disabled)))
	w.restored(4, change("applied_locally", w.con, w.original))
	if c := w.row(); c.Status != "active" || c.Stops != 1 || routing.StopOwed(c) || w.count(routing.EventStoreRestored) != 0 || w.count(routing.EventKeptDisabled) != 0 {
		t.Errorf("status %s, stop %d, owed %v, entries %v", c.Status, c.Stops, routing.StopOwed(c), w.events())
	}
}

// A connection was added on the broker's host while the gateway couldn't store the report, and the broker tells of an
// addition only once. A later report that names it makes the gateway ask, and the answer adds it as a report would have: an
// admin still has to adopt it.
func TestALostConnectionIsAskedFor(t *testing.T) {
	w := newRecordWorld(t)
	first := w.con
	w.con = ids.New(ids.PrefixConnection)
	obj := record(t, w.con)
	away := errors.New("the database is away")
	lost := routing.NewState(func(context.Context, core.WorkspaceID, func(*store.Queries) error) error { return away }, nil)
	if _, err := sendReport(lost, w.ctx, w.wsp, w.brk, 1, change("applied_locally", w.con, obj)); !errors.Is(err, away) {
		t.Fatal(err)
	}

	todo := w.report(holds(w.con, obj))
	if len(todo.Unknown) != 1 || todo.Unknown[0].GetId() != w.con || len(todo.Disable) != 0 {
		t.Fatalf("follow-up %+v", todo)
	}
	if _, err := w.st.BrokerRecord(w.ctx, w.wsp, "brk_nobody", w.con, obj, core.PlaceOf(1, w.last)); err == nil {
		t.Error("an unknown broker added a connection")
	}
	browser := w.edited(func(r *brokerlocal.ConnectionRecord) { r.ID, r.Connector = w.con, core.ConnectorBrowser })
	if _, err := w.st.BrokerRecord(w.ctx, w.wsp, w.brk, w.con, browser, core.PlaceOf(1, w.last)); err == nil {
		t.Error("an answer added a browser profile")
	}

	// Two sessions of the broker can answer at once.
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if _, err := w.st.BrokerRecord(w.ctx, w.wsp, w.brk, w.con, obj, core.PlaceOf(1, w.last)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	c := w.row()
	if c.Status != "pending" || c.Origin != "local" || c.Label != w.con || c.BrokerID == nil || *c.BrokerID != string(w.brk) ||
		string(c.Record) != string(obj) {
		t.Errorf("added %+v", c)
	}
	es := w.log.Entries()
	if len(es) != 1 || es[0].Event != routing.EventRecordChanged || es[0].Fields["connection"] != w.con || es[0].Fields["from_digest"] != nil {
		t.Errorf("entries %+v", es)
	}
	both := holds(w.con, obj)
	both.Objects = append(both.Objects, holds(first, w.original).GetObjects()...)
	if todo := w.report(both); len(todo.Unknown) != 0 {
		t.Errorf("asked again: %v", todo.Unknown)
	}

	// Removed on purpose, it is not asked for and not added again.
	w.setStatus("removed")
	if todo := w.report(holds(w.con, w.edited(func(r *brokerlocal.ConnectionRecord) { r.ID = w.con; narrower(r) }))); len(todo.Unknown) != 0 {
		t.Errorf("asked for a removed connection: %v", todo.Unknown)
	}
	w.answer(obj)
	w.wantStatus("after an answer", "removed")
}

// A workspace that is being deleted gets no new connection, however often the broker is asked; once restored it does.
func TestALostConnectionIsRefusedWhileTheWorkspaceIsDeleted(t *testing.T) {
	w := newRecordWorld(t)
	w.con = ids.New(ids.PrefixConnection)
	obj := w.edited(func(r *brokerlocal.ConnectionRecord) { r.ID = w.con })
	if todo := w.report(holds(w.con, obj)); len(todo.Unknown) != 1 {
		t.Fatalf("follow-up %+v", todo)
	}
	if err := w.world.st.CloseWorkspace(w.ctx, ids.WorkspaceID(w.wsp), 1, time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := w.st.BrokerRecord(w.ctx, w.wsp, w.brk, w.con, obj, core.PlaceOf(1, w.last)); !errors.Is(err, core.ErrRecordRefused) || !store.IsDeleting(err) {
		t.Errorf("answer while the workspace is being deleted: %v", err)
	}
	if err := w.world.st.ReopenWorkspace(w.ctx, ids.WorkspaceID(w.wsp), 2); err != nil {
		t.Fatal(err)
	}
	w.answer(obj)
	w.wantStatus("of the added connection", "pending")
}

// The owner of a lost connection can be a user this workspace never had, when the broker's store came from another
// installation. Asking for the record again can't help, so the refusal says so instead of failing on the owner's row.
func TestALostConnectionOfAnUnknownOwnerIsRefused(t *testing.T) {
	w := newRecordWorld(t)
	first := w.con
	w.con = ids.New(ids.PrefixConnection)
	obj := w.edited(func(r *brokerlocal.ConnectionRecord) {
		r.ID, r.Scope, r.Owner = w.con, "personal", ids.New(ids.PrefixUser)
	})
	if todo := w.report(holds(w.con, obj)); len(todo.Unknown) != 1 {
		t.Fatalf("follow-up %+v", todo)
	}
	_, err := w.st.BrokerRecord(w.ctx, w.wsp, w.brk, w.con, obj, core.PlaceOf(1, w.last))
	if !errors.Is(err, core.ErrRecordRefused) || !strings.Contains(err.Error(), w.con) {
		t.Errorf("answer: %v", err)
	}
	if todo := w.report(holds(w.con, obj)); len(todo.Unknown) != 1 {
		t.Error("a refused connection was added")
	}
	if n := len(w.log.Entries()); n != 0 {
		t.Errorf("%d entries", n)
	}
	w.con = first
	w.wantStatus("of the other connection", "active")
}
