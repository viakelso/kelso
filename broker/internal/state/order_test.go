package state_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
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
