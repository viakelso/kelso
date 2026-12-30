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
	if obj, revision, err := e.st.RecordObject(rec.ID); err != nil || len(obj) == 0 || revision != last {
		t.Errorf("the answer is up to %d, want %d, %v", revision, last, err)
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
