package approvals_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// approved is a held call that may run now.
func (w *world) approved(body string) core.ApprovalID {
	w.t.Helper()
	a := w.hold(w.comment(body))
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		w.t.Fatal(err)
	}
	return a.ID
}

// leasesEnd lets the time of every gateway's lease run out.
func (w *world) leasesEnd() {
	w.t.Helper()
	w.exec(`UPDATE ` + w.db.IdentitySchema + `.gateway_leases SET until = clock_timestamp()`)
}

// leftOver is what a search and a round of svc find.
func (w *world) leftOver(svc *approvals.Service, want int) {
	w.t.Helper()
	found, err := svc.LeftOver(w.ctx, []core.WorkspaceID{w.wsp})
	if err != nil || slices.Contains(found, w.wsp) != (want > 0) {
		w.t.Fatalf("searched: %v %v, want %d approvals", found, err, want)
	}
	if n, err := svc.Recover(w.ctx, w.wsp); err != nil || n != want {
		w.t.Fatalf("recovered %d, want %d: %v", n, want, err)
	}
}

// A gateway that starts leaves alone what another one is executing. Once that one's lease has run out its execution is
// unknown, and stays so although the gateway goes on after all.
func TestAnotherGatewayExecutes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	second := w.service(approvals.Config{})
	id := w.approved("live")
	if _, err := w.svc.Claim(w.ctx, w.wsp, id); err != nil {
		t.Fatal(err)
	}
	w.leftOver(second, 0)
	if err := w.svc.UseGrant(w.ctx, w.wsp, id); err != nil {
		t.Fatalf("a grant after the other gateway started: %v", err)
	}
	if err := w.svc.Finish(w.ctx, w.wsp, id, core.ExecutionResult{Status: core.ApprovalExecuted}); err != nil {
		t.Fatalf("finish after the other gateway started: %v", err)
	}

	id = w.approved("dead")
	if _, err := w.svc.Claim(w.ctx, w.wsp, id); err != nil {
		t.Fatal(err)
	}
	w.leasesEnd()
	w.leftOver(w.svc, 0) // it runs, whatever its lease says
	w.leftOver(second, 1)
	if r := w.row(id); r.Status != string(core.ApprovalUnknown) || *r.ResultCode != approvals.CodeRestarted {
		t.Fatalf("row %+v", r)
	}
	wantCode(t, w.svc.UseGrant(w.ctx, w.wsp, id), problem.ApprovalClosed)
	wantCode(t, w.svc.Finish(w.ctx, w.wsp, id, core.ExecutionResult{Status: core.ApprovalExecuted}), problem.ApprovalClosed)
	if r := w.row(id); r.Status != string(core.ApprovalUnknown) {
		t.Fatalf("a late result made it %s", r.Status)
	}
	w.leftOver(second, 0)
}

// Executions of a release that wrote no owner are left over. They are found behind more than one page of live ones.
func TestRecoverBehindLiveExecutions(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	id := w.approved("live")
	if _, err := w.svc.Claim(w.ctx, w.wsp, id); err != nil {
		t.Fatal(err)
	}
	const more = `INSERT INTO approvals SELECT (jsonb_populate_record(a, jsonb_build_object('id', '%s' || g.i))).*
		FROM approvals a, generate_series(100, 250) AS g (i) WHERE a.id = '%s'`
	w.exec(fmt.Sprintf(more, "apr_0", id))
	w.leftOver(w.service(approvals.Config{}), 0)
	const last = core.ApprovalID("apr_zzzzzzzzzzzzzzzzzzzzzzzzzz")
	w.exec(fmt.Sprintf(`INSERT INTO approvals SELECT (jsonb_populate_record(a, '{"id": "%s", "executor": null}')).* FROM approvals a WHERE a.id = '%s'`, last, id))
	w.leftOver(w.service(approvals.Config{}), 1)
	if s := w.row(last).Status; s != string(core.ApprovalUnknown) {
		t.Fatalf("the one without an owner is %s", s)
	}
}

// leaseOf is another gateway's lease with something in the way.
type leaseOf struct {
	approvals.Lease
	broken error
	held   func() // after the lease was renewed
	read   func() // after the leases were read
}

func (l *leaseOf) Hold(ctx context.Context) (string, error) {
	if l.broken != nil {
		return "", l.broken
	}
	id, err := l.Lease.Hold(ctx)
	if l.held != nil {
		l.held()
	}
	return id, err
}

func (l *leaseOf) Live(ctx context.Context) (map[string]bool, error) {
	live, err := l.Lease.Live(ctx)
	if l.read != nil {
		l.read()
	}
	return live, err
}

// A gateway that can't renew its lease executes nothing, or another one would end what it does. The approval waits.
func TestNoLeaseNoClaim(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	l := &leaseOf{Lease: w.idn.NewLease(), broken: errors.New("no database")}
	svc := w.service(approvals.Config{Lease: l})
	id := w.approved("waits")
	refused := func(why string) {
		t.Helper()
		_, err := svc.Claim(w.ctx, w.wsp, id)
		if a := core.AnswerOf(err); err == nil || a.Code != problem.Transient || a.RetryAfter <= 0 {
			t.Fatalf("%s: %v", why, err)
		}
		if s := w.row(id).Status; s != string(core.ApprovalApproved) {
			t.Fatalf("%s: it is %s", why, s)
		}
	}
	refused("it can't renew")
	l.broken, l.held = nil, w.leasesEnd // the process stands still after the renewal
	refused("its lease ran out before the claim")
	l.held = nil
	if _, err := svc.Claim(w.ctx, w.wsp, id); err != nil {
		t.Fatal(err)
	}
	w.leftOver(w.svc, 0) // the claim renewed the lease
}

// A gateway that starts and executes while another one looks for left-over executions isn't taken for one that is gone.
func TestRecoverWhileAnotherGatewayStarts(t *testing.T) {
	t.Parallel()
	for name, look := range map[string]func(w *world, svc *approvals.Service) (bool, error){
		"a search": func(w *world, svc *approvals.Service) (bool, error) {
			found, err := svc.LeftOver(w.ctx, []core.WorkspaceID{w.wsp})
			return len(found) > 0, err
		},
		"a round": func(w *world, svc *approvals.Service) (bool, error) {
			n, err := svc.Recover(w.ctx, w.wsp)
			return n > 0, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			running, id := w.approved("running"), w.approved("started")
			if _, err := w.svc.Claim(w.ctx, w.wsp, running); err != nil {
				t.Fatal(err)
			}
			started := false
			l := &leaseOf{Lease: w.idn.NewLease(), read: func() {
				if started {
					return
				}
				started = true
				if _, err := w.service(approvals.Config{}).Claim(w.ctx, w.wsp, id); err != nil {
					t.Error(err)
				}
			}}
			if found, err := look(w, w.service(approvals.Config{Lease: l})); err != nil || found || !started {
				t.Errorf("found something: %t, the other started: %t, %v", found, started, err)
			}
			if s := w.row(id).Status; s != string(core.ApprovalExecuting) {
				t.Errorf("it is %s", s)
			}
		})
	}
}

// Only a workspace with something left over is found.
func TestLeftOverNamesTheWorkspace(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	id := w.approved("dead")
	if _, err := w.svc.Claim(w.ctx, w.wsp, id); err != nil {
		t.Fatal(err)
	}
	w.leasesEnd()
	other := core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	found, err := w.service(approvals.Config{}).LeftOver(w.ctx, []core.WorkspaceID{other, w.wsp})
	if err != nil || !slices.Equal(found, []core.WorkspaceID{w.wsp}) {
		t.Fatalf("found %v: %v", found, err)
	}
}
