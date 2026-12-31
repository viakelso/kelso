package approvals_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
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

// An execution whose call is recorded ends with the call's entry, so it isn't ended here without one.
func TestRecoverLeavesRecordedCalls(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	id := w.approved("recorded")
	if _, err := w.svc.Claim(w.ctx, w.wsp, id); err != nil {
		t.Fatal(err)
	}
	w.exec(fmt.Sprintf(`INSERT INTO call_starts (workspace_id, id, executor, kind, call_id, connection_id, connector, broker_id,
			approval_id, chain, op, tier, outcome, rules, grants, started_at)
		SELECT workspace_id, 'aud_1', executor, 'call', 'call_1', 'con_1', 'github', 'brk_1', id, '{}', 'op', 'typed', 'ask', '{}', '{x}', now()
		FROM approvals WHERE id = '%s'`, id))
	w.leasesEnd()
	second := w.service(approvals.Config{})
	if n, err := second.Recover(w.ctx, w.wsp); err != nil || n != 0 || w.row(id).Status != string(core.ApprovalExecuting) {
		t.Fatalf("ended %d (%v), it is %s", n, err, w.row(id).Status)
	}
	w.exec(`DELETE FROM call_starts`)
	w.leftOver(second, 1)
}

// An approval that somebody holds in an open transaction is passed over, in every round, and one that can't end doesn't stop
// the others either.
func TestRecoverPassesAHeldApproval(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	order := []core.ApprovalID{w.approved("a"), w.approved("b"), w.approved("c")}
	slices.Sort(order) // as Recover takes them
	first, second := order[0], order[1]
	for _, id := range order {
		if _, err := w.svc.Claim(w.ctx, w.wsp, id); err != nil {
			t.Fatal(err)
		}
	}
	w.leasesEnd()
	w.exec(`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''no''; END'`)
	w.exec(fmt.Sprintf(`CREATE TRIGGER refuse BEFORE UPDATE ON approvals FOR EACH ROW WHEN (OLD.id = '%s') EXECUTE FUNCTION refuse()`, second))
	other := w.service(approvals.Config{})
	held, free, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		_ = w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			_, err := q.ApprovalGetForUpdate(w.ctx, string(w.wsp), string(first))
			close(held)
			<-free
			return err
		})
	}()
	<-held
	for i, want := range []int{1, 0} {
		if n, err := other.Recover(w.ctx, w.wsp); err == nil || n != want {
			t.Errorf("round %d ended %d, want %d: %v", i, n, want, err)
		}
	}
	close(free)
	<-done
	w.exec(`DROP TRIGGER refuse ON approvals`)
	w.leftOver(other, 2)
}

// An approval whose end takes for ever keeps the next one waiting for some seconds, not for the whole round.
func TestRecoverHasLimitedTimeForEach(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	order := []core.ApprovalID{w.approved("a"), w.approved("b")}
	slices.Sort(order) // as Recover takes them
	for _, id := range order {
		if _, err := w.svc.Claim(w.ctx, w.wsp, id); err != nil {
			t.Fatal(err)
		}
	}
	w.leasesEnd()
	w.exec(`CREATE FUNCTION stall() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep(120); RETURN NEW; END'`)
	w.exec(fmt.Sprintf(`CREATE TRIGGER stall BEFORE UPDATE ON approvals FOR EACH ROW WHEN (OLD.id = '%s') EXECUTE FUNCTION stall()`, order[0]))
	ctx, cancel := context.WithTimeout(w.ctx, 25*time.Second)
	defer cancel()
	if n, err := w.service(approvals.Config{}).Recover(ctx, w.wsp); err == nil || n != 1 || w.row(order[1]).Status != string(core.ApprovalUnknown) {
		t.Errorf("ended %d (%v), the second is %s", n, err, w.row(order[1]).Status)
	}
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
