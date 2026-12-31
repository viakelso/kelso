package state_test

import (
	"context"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// A report has a higher record revision after each change of a record, whoever made it, and the same one without a change:
// the gateway takes nothing from a report with a lower one than it knows.
func TestReportsAreOrdered(t *testing.T) {
	e := newEnv(t)
	last := int64(0)
	report := func(what string, changed bool) {
		t.Helper()
		rep, err := e.st.Report()
		if err != nil {
			t.Fatal(err)
		}
		if got := rep.GetRecordRevision(); got < 1 || changed != (got > last) || got < last {
			t.Errorf("%s: revision %d after %d", what, got, last)
		}
		last = rep.GetRecordRevision()
	}
	report("an empty store", true)
	rec, err := e.st.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "github", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	report("a new connection", true)
	report("no change", false)
	for _, status := range []string{"disabled", "active", "active"} {
		if _, err := e.st.LocalEditConnection(context.Background(), rec.ID, state.LocalEdit{Status: &status}); err != nil {
			t.Fatal(err)
		}
		report("an edit to "+status, true)
	}
}

// Each outcome names the write that made its change, not the report's, which is that of the last one: a gateway that got a
// later change first must see that this one is older. A record's answer names what it is up to.
func TestOutcomesAreOrdered(t *testing.T) {
	e := newEnv(t)
	rec, err := e.st.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "github", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	off := brokerlocal.StatusDisabled
	if rec, err = e.st.LocalEditConnection(context.Background(), rec.ID, state.LocalEdit{Status: &off}); err != nil {
		t.Fatal(err)
	}
	narrower := rec
	narrower.Ceiling.Ops = []string{"github.issue.get"}
	if out := e.narrow(narrower); out.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("narrow: %v", out)
	}
	if out := e.narrow(rec); out.GetStatus() != brokerlocal.OutcomeRefused {
		t.Fatalf("a widening: %v", out)
	}
	rep, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	last := int64(0)
	var refused *brokerv1.ChangeOutcome
	for i, o := range rep.GetChanges() {
		if o.GetId() != rec.ID {
			continue
		}
		if o.GetStatus() == brokerlocal.OutcomeRefused {
			refused = o
			continue
		}
		if o.GetRecordRevision() <= last {
			t.Errorf("outcome %d: revision %d after %d", i, o.GetRecordRevision(), last)
		}
		last = o.GetRecordRevision()
	}
	if last != rep.GetRecordRevision() {
		t.Errorf("the last change is %d, the report %d", last, rep.GetRecordRevision())
	}
	if refused.GetRecordRevision() != 0 {
		t.Errorf("a refused change is said to be write %d", refused.GetRecordRevision())
	}
	if obj, revision, none, err := e.st.RecordObject(rec.ID); err != nil || len(obj) == 0 || none || revision != last {
		t.Errorf("the answer is up to %d, want %d, %v", revision, last, err)
	}
}

// A lock that narrows the record writes it, and reports that as any other edit on the host; one that leaves the record as it
// is reports nothing.
func TestALocksOutcomeIsOrdered(t *testing.T) {
	e := newEnv(t)
	ceiling := wide()
	rec, err := e.st.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "github", Major: 1, Ceiling: &ceiling})
	if err != nil {
		t.Fatal(err)
	}
	before, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second time the record is within the lock
		if _, _, err := e.st.SetLock(rec.ID, state.LockOptions{Access: "read"}); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	var got []*brokerv1.ChangeOutcome
	for _, o := range rep.GetChanges() {
		if o.GetRecordRevision() > before.GetRecordRevision() {
			got = append(got, o)
		}
	}
	if rep.GetRecordRevision() != before.GetRecordRevision()+1 || len(got) != 1 || got[0].GetRecordRevision() != rep.GetRecordRevision() {
		t.Fatalf("from %d to %d: %v", before.GetRecordRevision(), rep.GetRecordRevision(), got)
	}
	expectOutcome(t, got[0], brokerlocal.OutcomeAppliedLocally, "")
	if now, err := brokerlocal.DecodeRecord(got[0].GetObject()); err != nil || now.ID != rec.ID || now.Ceiling.Access != brokerlocal.AccessRead {
		t.Errorf("the outcome's record: access %s, %v", now.Ceiling.Access, err)
	}
}

// The first credential pins the account in the record: that write has its place too.
func TestAPinsOutcomeIsOrdered(t *testing.T) {
	e := newEnv(t)
	e.prober.set(canary.GitHubPAT("order"), "1001")
	rec := e.githubRecord(conA, brokerlocal.DefaultCreationCap())
	if out := e.create(rec); out.GetRecordRevision() == 0 {
		t.Fatalf("create: %v", out)
	}
	if _, err := e.putOverTunnel(conA, canary.GitHubPAT("order")); err != nil {
		t.Fatal(err)
	}
	rep, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	o := rep.GetChanges()[len(rep.GetChanges())-1]
	if len(o.GetObject()) == 0 || o.GetRecordRevision() != rep.GetRecordRevision() {
		t.Errorf("the pin is write %d, the report %d: %v", o.GetRecordRevision(), rep.GetRecordRevision(), o.GetStatus())
	}
	// So has the one that a check makes when the pin moves to the account's stable id.
	e.prober.set(canary.GitHubPAT("order"), steadyAccount)
	e.prober.earlier = map[string]string{steadyAccount: "1001"}
	if _, err := e.st.Check(context.Background(), conA, brokerlocal.SlotDefault); err != nil {
		t.Fatal(err)
	}
	pinned := o.GetRecordRevision()
	if rep, err = e.st.Report(); err != nil {
		t.Fatal(err)
	}
	o = rep.GetChanges()[len(rep.GetChanges())-1]
	if len(o.GetObject()) == 0 || o.GetRecordRevision() <= pinned || o.GetRecordRevision() != rep.GetRecordRevision() {
		t.Errorf("the move is write %d after %d, the report %d", o.GetRecordRevision(), pinned, rep.GetRecordRevision())
	}
}

// A connection deleted on the host is refused with a code of its own, and with its place: the gateway then stops asking for
// the disabling. A malformed or widening change isn't refused with it, whether or not there is a connection.
func TestADeletedConnectionIsNamed(t *testing.T) {
	e := newEnv(t)
	var recs []brokerlocal.ConnectionRecord
	for range 2 {
		rec, err := e.st.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "github", Major: 1})
		if err != nil {
			t.Fatal(err)
		}
		rec.Status = brokerlocal.StatusDisabled
		recs = append(recs, rec)
	}
	gone, kept := recs[0], recs[1]
	if err := e.st.LocalDeleteConnection(context.Background(), gone.ID); err != nil {
		t.Fatal(err)
	}
	rep, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	out := e.narrow(gone)
	expectOutcome(t, out, brokerlocal.OutcomeRefused, brokerlocal.CodeConnectionUnknown)
	if out.GetId() != gone.ID || out.GetKind() != state.KindNarrow || out.GetRecordRevision() != rep.GetRecordRevision() {
		t.Errorf("outcome %v, want the connection and revision %d", out, rep.GetRecordRevision())
	}
	if _, revision, none, err := e.st.RecordObject(gone.ID); err != nil || !none || revision != rep.GetRecordRevision() {
		t.Errorf("the record's answer: none %v, revision %d, %v", none, revision, err)
	}
	for name, p := range map[string]*brokerv1.ChangeProposal{
		"garbage":      {ConnectionId: gone.ID, Object: []byte{0xa1, 0x01}},
		"id mismatch":  {ConnectionId: kept.ID, Object: marshal(t, gone)},
		"with a slot":  {ConnectionId: gone.ID, Object: marshal(t, gone), Slot: "default"},
		"no change id": {ConnectionId: gone.ID, Object: marshal(t, gone)},
	} {
		if p.Kind = state.KindNarrow; name != "no change id" {
			p.ChangeId = changeID()
		}
		out := e.st.Apply(context.Background(), p)
		expectOutcome(t, out, brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
		if out.GetRecordRevision() != 0 {
			t.Errorf("%s: revision %d", name, out.GetRecordRevision())
		}
	}
	expectOutcome(t, e.narrow(kept), brokerlocal.OutcomeApplied, "")
}

// The broker says the same of an id it never had, whose creation may still be on its way: the record that is created then
// has a later place, which tells the gateway that its word doesn't hold any more.
func TestACreationAfterTheAbsenceHasALaterPlace(t *testing.T) {
	e := newEnv(t)
	rec := e.githubRecord(conA, brokerlocal.DefaultCreationCap())
	off := rec
	off.Status = brokerlocal.StatusDisabled
	out := e.narrow(off)
	expectOutcome(t, out, brokerlocal.OutcomeRefused, brokerlocal.CodeConnectionUnknown)
	created := e.create(rec)
	expectOutcome(t, created, brokerlocal.OutcomeApplied, "")
	if out.GetRecordRevision() == 0 || created.GetRecordRevision() <= out.GetRecordRevision() {
		t.Errorf("absent up to %d, created at %d", out.GetRecordRevision(), created.GetRecordRevision())
	}
}
