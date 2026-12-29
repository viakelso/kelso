package files_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

func (e *env) seedApproval(t *testing.T, id, status string, n int, exp time.Time) {
	t.Helper()
	storetest.SeedFileApproval(t, e.db, string(e.wsp), id, status, n, e.clock.Now(), exp)
}

func TestApprovalsForFileSteps(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	a := files.Approvals{Tx: e.st.WithWorkspace, Clock: e.clock}
	exp := e.clock.Now().Add(10 * time.Minute)
	e.seedApproval(t, "apr_1", "executed", 3, exp)

	got, err := a.FileApproval(ctx, e.wsp, "apr_1")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Usable || got.Broker != "brk_1" || !got.Exp.Equal(exp) || got.Bind["id"] != "F1" || len(got.DH) != 2 {
		t.Fatalf("approval %+v", got)
	}
	// n = 3 file step grants, then none.
	for i := range 3 {
		if err := a.UseFileGrant(ctx, e.wsp, "apr_1"); err != nil {
			t.Fatalf("grant %d: %v", i+1, err)
		}
	}
	if err := a.UseFileGrant(ctx, e.wsp, "apr_1"); kelso.CodeOf(err) != problem.ApprovalClosed {
		t.Fatalf("fourth grant: %v", err)
	}
	if got, _ := a.FileApproval(ctx, e.wsp, "apr_1"); got.Usable {
		t.Fatal("usable with its grants used up")
	}

	// After the statement's exp, nothing more.
	e.seedApproval(t, "apr_2", "executing", 3, exp)
	e.clock.Advance(10 * time.Minute)
	if err := a.UseFileGrant(ctx, e.wsp, "apr_2"); kelso.CodeOf(err) != problem.ApprovalClosed {
		t.Fatalf("after exp: %v", err)
	}
	if got, _ := a.FileApproval(ctx, e.wsp, "apr_2"); got.Usable {
		t.Fatal("usable after exp")
	}

	// Revoked or failed approvals give no grants.
	e.seedApproval(t, "apr_3", "failed", 3, e.clock.Now().Add(time.Hour))
	if err := a.UseFileGrant(ctx, e.wsp, "apr_3"); kelso.CodeOf(err) != problem.ApprovalClosed {
		t.Fatalf("failed approval: %v", err)
	}
	if got, _ := a.FileApproval(ctx, e.wsp, "apr_3"); got.Usable {
		t.Fatal("a failed approval is usable")
	}
	if _, err := a.FileApproval(ctx, e.wsp, "apr_none"); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("unknown: %v", err)
	}
}
