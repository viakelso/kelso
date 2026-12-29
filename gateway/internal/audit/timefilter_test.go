package audit_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// TestListTimeFilters (12 API): since and until bound the entries by the time they were written, half-open, with
// the other filters and paging; erased entries keep their time and still match; a range that ends before it starts
// is invalid_input. The plan reads an index, not the whole table.
func TestListTimeFilters(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.appendN(t, 6)
	e.settle(t)
	// Entries 1 and 2 were written two days ago, 3 and 4 one day ago, 5 and 6 now. The log's triggers keep entries
	// immutable, so the test moves their times on an admin connection with triggers off.
	now := time.Now()
	day := 24 * time.Hour
	storetest.BackdateAuditEntries(t, e.db, string(e.wsp), map[uint64]time.Time{1: now.Add(-2 * day), 2: now.Add(-2 * day), 3: now.Add(-day), 4: now.Add(-day)})
	seqs := func(q core.AuditQuery) []uint64 {
		t.Helper()
		p, err := e.log.List(ctx, e.wsp, q)
		if err != nil {
			t.Fatalf("%+v: %v", q, err)
		}
		var out []uint64
		for _, r := range p.Items {
			out = append(out, r.Seq)
		}
		return out
	}
	eq := func(a []uint64, b ...uint64) bool { return slices.Equal(a, b) }
	half := 12 * time.Hour
	for name, c := range map[string]struct {
		q    core.AuditQuery
		want []uint64
	}{
		"since":              {core.AuditQuery{Since: now.Add(-day - half)}, []uint64{3, 4, 5, 6}},
		"until":              {core.AuditQuery{Until: now.Add(-day - half)}, []uint64{1, 2}},
		"range":              {core.AuditQuery{Since: now.Add(-day - half), Until: now.Add(-half)}, []uint64{3, 4}},
		"since is inclusive": {core.AuditQuery{Since: now.Add(-day)}, []uint64{3, 4, 5, 6}},
		"until is exclusive": {core.AuditQuery{Until: now.Add(-day)}, []uint64{1, 2}},
		"with since_seq":     {core.AuditQuery{Since: now.Add(-day - half), SinceSeq: 4}, []uint64{5, 6}},
		"with kind":          {core.AuditQuery{Until: now.Add(-half), Kind: core.AuditAdmin}, nil},
		"nothing in range":   {core.AuditQuery{Since: now.Add(time.Hour)}, nil},
	} {
		if got := seqs(c.q); !eq(got, c.want...) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	// Paging within a range.
	p1, err := e.log.List(ctx, e.wsp, core.AuditQuery{Since: now.Add(-day - half), Limit: 3})
	if err != nil || len(p1.Items) != 3 || p1.Complete {
		t.Fatalf("first page: %+v %v", p1, err)
	}
	if got := seqs(core.AuditQuery{Since: now.Add(-day - half), Limit: 3, SinceSeq: p1.NextSeq}); !eq(got, 6) {
		t.Fatalf("second page: %v", got)
	}
	// An erased entry keeps its time.
	if err := e.log.Erase(ctx, e.wsp, 3, "usr_alice", "test"); err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	if got := seqs(core.AuditQuery{Since: now.Add(-day - half), Until: now.Add(-half)}); !eq(got, 3, 4) {
		t.Fatalf("erased entry in range: %v", got)
	}
	for _, q := range []core.AuditQuery{{Since: now, Until: now}, {Since: now, Until: now.Add(-time.Second)}} {
		if _, err := e.log.List(ctx, e.wsp, q); kelso.CodeOf(err) != problem.InvalidInput {
			t.Errorf("%+v: %v, want invalid_input", q, err)
		}
	}
	// Index-backed: on a log of 50 000 entries over 50 days.
	storetest.SeedAuditEntries(t, e.db, string(e.wsp), 1001, 50000, now.Add(-60*day), 86400*time.Millisecond)
	explain := func(since, until time.Time) string {
		return storetest.ExplainAuditRange(t, e.db, string(e.wsp), since, until)
	}
	// A range with fewer entries than a page reads audit_entries_time; a wider one may walk the workspace's sequence
	// index instead (it fills the page sooner); neither reads the table in full.
	if plan := explain(now.Add(-20*day), now.Add(-20*day+time.Hour)); !strings.Contains(plan, "audit_entries_time") {
		t.Errorf("an hour's range doesn't use audit_entries_time:\n%s", plan)
	}
	for _, r := range [][2]time.Time{{now.Add(-20 * day), now.Add(-19 * day)}, {now.Add(-20 * day), {}}, {now.Add(-90 * day), now}} {
		until := r[1]
		if until.IsZero() {
			until = now.Add(day)
		}
		if plan := explain(r[0], until); strings.Contains(plan, "Seq Scan") {
			t.Errorf("a range %v..%v reads the table in full:\n%s", r[0], until, plan)
		}
	}
}
