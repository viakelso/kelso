package routing_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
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

func (w *recordWorld) report(r *brokerv1.StateReport) core.RecordFollowUp {
	w.t.Helper()
	todo, err := w.st.BrokerState(w.ctx, w.wsp, w.brk, 1, r)
	if err != nil {
		w.t.Fatal(err)
	}
	return todo
}

func (w *recordWorld) answer(obj []byte) core.RecordFollowUp {
	w.t.Helper()
	todo, err := w.st.BrokerRecord(w.ctx, w.wsp, w.brk, w.con, obj)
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
	p, err := w.st.Disabling(w.ctx, w.wsp, w.brk, w.con)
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
		w.setStatus("disabled")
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
		w.setStatus("disabled")
		w.wantDisabling(w.report(holds(w.con, w.original)), w.original)
		w.wantStatus("after the report", "disabled")
	})
	for _, status := range []string{"applied_locally", "applied", "clipped"} {
		t.Run("a report with a record, "+status, func(t *testing.T) {
			w := newRecordWorld(t)
			w.setStatus("disabled")
			edited := w.edited(narrower)
			w.wantDisabling(w.report(change(status, w.con, edited)), edited)
			w.wantStatus("after the report", "disabled")
		})
	}
	// Off and on again on the broker's host, before the broker learnt of the disabling here: still no answer to it.
	t.Run("a report with several records", func(t *testing.T) {
		w := newRecordWorld(t)
		w.setStatus("disabled")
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
	w.setStatus("disabled")
	off := w.wantDisabling(w.report(change("applied_locally", w.con, w.original)), w.original)
	if got := w.events(); !slices.Equal(got, []string{routing.EventKeptDisabled}) {
		t.Errorf("entries %v", got)
	}
	w.report(holds(w.con, off))
	w.report(change("applied_locally", w.con, w.original))
	w.wantStatus("enabled again", "active")
	if got := w.events(); !slices.Equal(got, []string{routing.EventKeptDisabled, routing.EventEnabledAtBroker}) {
		t.Errorf("entries %v", got)
	}
}

// The gateway has a disabled record, but the broker has reported another one since: whether the broker knew of the
// disabling isn't known, so an active record doesn't count as an enabling.
func TestAnOutdatedDisabledRecordIsNoKnowledge(t *testing.T) {
	w := newRecordWorld(t)
	w.report(change("applied_locally", w.con, w.edited(disabled)))
	w.report(holds(w.con, w.edited(narrower)))
	w.report(change("applied_locally", w.con, w.original))
	w.wantStatus("after the report", "disabled")
}

// A disabling is read again before it is sent: enabled on the host, disabled there, or unknown by now, there is none.
func TestADisablingIsReadAgain(t *testing.T) {
	w := newRecordWorld(t)
	if p := w.disabling(); p != nil {
		t.Errorf("an active connection: %v", p)
	}
	w.setStatus("disabled")
	if w.disabling() == nil {
		t.Fatal("nothing to send for a connection disabled only here")
	}
	other, err := w.st.Disabling(w.ctx, w.wsp, w.broker(), w.con)
	if err != nil || other != nil {
		t.Errorf("another broker: %v, %v", other, err)
	}
	w.report(holds(w.con, w.edited(narrower)))
	if p := w.disabling(); p != nil {
		t.Errorf("made from an old record: %v", p)
	}
	w.report(change("applied_locally", w.con, w.edited(disabled)))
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
	if _, err := w.st.BrokerRecord(w.ctx, w.wsp, w.brk, w.con, record(t, other)); err == nil {
		t.Error("another connection's record was accepted")
	}
	if _, err := w.st.BrokerRecord(w.ctx, w.wsp, core.BrokerID(w.broker()), w.con, narrow); err == nil {
		t.Error("another broker's record was accepted")
	}
	unheld := newRecordWorld(t)
	unheld.con = unheld.insertWithoutBroker()
	if _, err := unheld.st.BrokerRecord(unheld.ctx, unheld.wsp, unheld.brk, unheld.con, record(t, unheld.con)); err == nil {
		t.Error("an answer claimed a connection that no broker holds")
	}
	// A connection the gateway removed is neither asked for nor updated.
	w.q(func(q *store.Queries) error { return q.ConnectionRemove(w.ctx, time.Now(), string(w.wsp), w.con) })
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
			Connector: "github", ConnectorMajor: 1, Scope: "shared", BrokerGroupID: bs[0].GroupID, Config: []byte(`{}`),
			Status: "pending", Health: "unknown", Origin: "tunnel", Now: time.Now()})
		return err
	})
	return con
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
	if err := w.st.BrokerDisabled(w.ctx, w.wsp, w.brk, w.con); err != nil {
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
