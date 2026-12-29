package audit_test

import (
	"bytes"
	"context"
	"testing"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
)

// Verify handles a large log: several sequencer batches, verification and export pages and checkpoints across page
// boundaries.
func TestLargeLog(t *testing.T) {
	if testing.Short() {
		t.Skip("large log")
	}
	const n = 3000
	ctx := context.Background()
	e := setup(t, func(c *audit.Config) { c.CheckpointEvery = 700; c.BatchSize = 1000 })
	for start := 0; start < n; start += 500 {
		if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
			for i := start; i < start+500; i++ {
				if err := e.log.Append(ctx, q, e.entry(i)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		e.settle(t)
	}
	if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	rep := e.verify(t)
	if !rep.OK() || rep.Entries != n || rep.Covered != n || rep.Checkpoints < 4 {
		t.Fatalf("%v %+v", codes(rep), rep)
	}
	// A range that starts and ends inside pages.
	rep, _, err := e.log.VerifyLog(ctx, e.wsp, audit.VerifyOptions{From: 999, To: 2001})
	if err != nil || !rep.OK() || rep.Entries != 1003 {
		t.Fatalf("range: %v %+v %v", codes(rep), rep, err)
	}
	var buf bytes.Buffer
	if last, err := e.log.Export(ctx, e.wsp, &buf, 0); err != nil || last != n {
		t.Fatal(last, err)
	}
	ks, _ := e.log.LogKeys(ctx, e.wsp)
	xrep, err := tlog.VerifyExport(&buf, tlog.VerifierOptions{Origin: e.log.Origin(e.wsp), Keys: ks, Workspace: string(e.wsp)})
	if err != nil || !xrep.OK() || xrep.Entries != n {
		t.Fatalf("export: %v %+v %v", xrep.Problems, xrep, err)
	}
	// A wrong stored frontier for a range verification shows at the next checkpoint.
	bad := &tamperView{View: e.log.View(e.wsp), zero: true}
	rep, _, err = e.log.VerifyView(ctx, e.wsp, bad, audit.VerifyOptions{From: 1001})
	if err != nil || !hasCode(rep, tlog.ProblemCheckpointRoot) {
		t.Fatalf("bad frontier: %v %v", codes(rep), err)
	}
}
