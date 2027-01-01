package browsers

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// close closes the workspace for the deletion with this number. It is the install's own, which CloseWorkspace refuses.
func (w *world) close(deletion int64) {
	w.Helper()
	w.exec(`INSERT INTO workspace_fences (workspace_id, generation, state, closed_at, rows_after, log_after) VALUES ('%s', %d, 'closed', now(), now(), now())
		ON CONFLICT (workspace_id) DO UPDATE SET generation = excluded.generation, state = 'closed'`, w.wsp, deletion)
}

// deletedAt is when the host's confirmation was recorded.
func (w *world) deletedAt() (at *time.Time) {
	w.Helper()
	w.tx(func(q *store.Queries) error {
		hs, err := q.BrowserHostGet(w.ctx, string(w.wsp), w.host)
		if len(hs) == 1 {
			at = hs[0].ProfilesDeletedAt
		}
		return err
	})
	return at
}

// The order to delete the workspace's profiles reaches the host on the gateway process that has its connection, and its
// answer comes back to the process that gave it. What the host couldn't delete is no confirmation.
func TestTheEndOfTheWorkspaceReachesTheHost(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	one, two := w.twoGateways(ctx, "one", "two")
	st := w.dial(ctx, two, con)
	w.exec(`UPDATE browser_profiles SET uncertain_since = now() WHERE connection_id = '%s'`, con)
	w.close(3)
	type result struct {
		n   int
		err error
	}
	for _, c := range []struct {
		failed []v1.ProfilesDeleted_Part
		ok     bool
	}{{[]v1.ProfilesDeleted_Part{v1.ProfilesDeleted_PART_DATA}, false}, {nil, true}} {
		done := make(chan result, 1)
		go func() {
			n, err := one.DeleteProfiles(ctx, w.wsp, w.host, 3)
			done <- result{n, err}
		}()
		var order *v1.DeleteProfiles
		for order == nil {
			f, err := st.Receive()
			if err != nil {
				t.Fatal(err)
			}
			order = f.GetDeleteProfiles()
		}
		if order.GetWorkspaceId() != string(w.wsp) || order.GetDeletion() != 3 {
			t.Errorf("the order %v", order)
		}
		if err := st.Send(&v1.HostFrame{Frame: &v1.HostFrame_ProfilesDeleted{ProfilesDeleted: &v1.ProfilesDeleted{
			RequestId: order.GetRequestId(), WorkspaceId: order.GetWorkspaceId(), Deletion: 3, Profiles: 2, Failed: c.failed}}}); err != nil {
			t.Fatal(err)
		}
		switch r := <-done; {
		case r.n != 2:
			t.Errorf("%d profiles", r.n)
		case c.ok && r.err != nil:
			t.Errorf("confirmed: %v", r.err)
		case !c.ok && (r.err == nil || !strings.Contains(r.err.Error(), "data")):
			t.Errorf("with data left: %v", r.err)
		}
		// What the gateway held of a browser there would keep the workspace from being sealed for good.
		if recorded := w.deletedAt() != nil; recorded != c.ok || (w.wanted(con).UncertainSince == nil) != c.ok {
			t.Errorf("failed %v: recorded %v, the profile %+v", c.failed, recorded, w.wanted(con))
		}
	}
}

// A host that isn't connected anywhere doesn't answer, and that is no confirmation.
func TestTheEndOfTheWorkspaceWithoutTheHost(t *testing.T) {
	w := testWorld(t)
	w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	one, _ := w.twoGateways(ctx, "one", "two")
	short, stop := context.WithTimeout(ctx, 500*time.Millisecond)
	defer stop()
	if _, err := one.DeleteProfiles(short, w.wsp, w.host, 3); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("without the host: %v", err)
	}
}

// Request ids are those of one gateway process and one connection. An answer that another process's order gets late, on
// the host's connection to this one, with the same request id, confirms nothing; nor does one for another workspace.
func TestAnOldAnswerConfirmsNothing(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	one, two := w.twoGateways(ctx, "one", "two")
	orderOn := func(st *hostStream) *v1.DeleteProfiles {
		t.Helper()
		for {
			f, err := st.Receive()
			if err != nil {
				t.Fatal(err)
			}
			if o := f.GetDeleteProfiles(); o != nil {
				return o
			}
		}
	}

	first := w.dial(ctx, two, con)
	w.close(4)
	short, stop := context.WithCancel(ctx)
	gaveUp := make(chan error, 1)
	go func() {
		_, err := one.DeleteProfiles(short, w.wsp, w.host, 3)
		gaveUp <- err
	}()
	old := orderOn(first)
	stop()
	if err := <-gaveUp; !errors.Is(err, ErrNoAnswer) {
		t.Errorf("the first order: %v", err)
	}
	_ = first.CloseRequest()

	second := w.dial(ctx, one, con)
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := two.DeleteProfiles(ctx, w.wsp, w.host, 4)
		done <- result{n, err}
	}()
	now := orderOn(second)
	if now.GetRequestId() != old.GetRequestId() || now.GetDeletion() != 4 {
		t.Fatalf("the orders %v and %v", old, now)
	}
	for _, a := range []*v1.ProfilesDeleted{
		{RequestId: old.GetRequestId(), WorkspaceId: old.GetWorkspaceId(), Deletion: old.GetDeletion(), Profiles: 5},
		{RequestId: now.GetRequestId(), WorkspaceId: "wsp_test-other", Deletion: now.GetDeletion(), Profiles: 6},
		{RequestId: now.GetRequestId(), WorkspaceId: now.GetWorkspaceId(), Deletion: now.GetDeletion(), Profiles: 2},
	} {
		if err := second.Send(&v1.HostFrame{Frame: &v1.HostFrame_ProfilesDeleted{ProfilesDeleted: a}}); err != nil {
			t.Fatal(err)
		}
	}
	if r := <-done; r.n != 2 || r.err != nil {
		t.Errorf("confirmed %d profiles: %v", r.n, r.err)
	}
}

// A context that ends while the order is being given is no answer either: the order may have gone out with the commit.
func TestTheEndOfTheWorkspaceGivenUpWhileOrdering(t *testing.T) {
	w := testWorld(t)
	w.profile("shop")
	gone, stop := context.WithCancel(w.ctx)
	stop()
	if _, err := w.s().DeleteProfiles(gone, w.wsp, w.host, 3); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a context that ended: %v", err)
	}
}

// The deletion job runs in the gateway of another workspace. Its order reaches the host all the same. A confirmation that comes when
// nobody waits for it any more is recorded, and one for a workspace that isn't closed for that deletion isn't.
func TestTheOrderComesFromAnotherWorkspacesGateway(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	_, two := w.twoGateways(ctx, "one", "two")
	cfg := w.cfg
	cfg.Workspace, cfg.Instance = core.WorkspaceID(ids.New(ids.PrefixWorkspace)), "home"
	home, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = w.st.Listen(ctx, CutChannel, home.Heard) }()
	st := w.dial(ctx, two, con)
	answer := func(deletion int64, wait time.Duration) (n int, err error) {
		t.Helper()
		short, stop := context.WithTimeout(ctx, wait)
		defer stop()
		done := make(chan struct{})
		go func() {
			defer close(done)
			n, err = home.DeleteProfiles(short, w.wsp, w.host, deletion)
		}()
		for {
			f, rerr := st.Receive()
			if rerr != nil {
				t.Fatal(rerr)
			}
			o := f.GetDeleteProfiles()
			if o == nil {
				continue
			}
			if deletion == 7 {
				<-done // too late
			}
			if serr := st.Send(&v1.HostFrame{Frame: &v1.HostFrame_ProfilesDeleted{ProfilesDeleted: &v1.ProfilesDeleted{
				RequestId: o.GetRequestId(), WorkspaceId: o.GetWorkspaceId(), Deletion: o.GetDeletion(), Profiles: 1}}}); serr != nil {
				t.Fatal(serr)
			}
			<-done
			return n, err
		}
	}
	if _, err := answer(6, 2*time.Second); !errors.Is(err, ErrNoAnswer) || w.deletedAt() != nil {
		t.Errorf("an open workspace: %v, recorded %v", err, w.deletedAt())
	}
	w.close(7)
	if _, err := answer(7, time.Second); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("before the host answered: %v", err)
	}
	for end := time.Now().Add(10 * time.Second); w.deletedAt() == nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the late confirmation isn't recorded")
		}
	}
	w.exec(`UPDATE browser_hosts SET profiles_deleted_at = NULL`)
	w.close(8)
	// LISTEN says nothing when it is ready, so the first order of all may have gone unheard by home. This one may not.
	if n, err := answer(8, 20*time.Second); n != 1 || err != nil || w.deletedAt() == nil {
		t.Errorf("confirmed %d profiles: %v, recorded %v", n, err, w.deletedAt())
	}
}

// A host that is slow with an order gets no second one for the same deletion, however often and from however many processes it is
// asked for. Everybody who asked meanwhile gets the one answer. When the connection ended without one, the order goes out again.
func TestOneOrderAtATimeForASlowHost(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	one, two := w.twoGateways(ctx, "one", "two")
	st := w.dial(ctx, two, con)
	w.close(3)
	orders := func(st *hostStream) <-chan *v1.DeleteProfiles {
		c := make(chan *v1.DeleteProfiles, 100)
		go func() {
			defer close(c)
			for {
				f, err := st.Receive()
				if err != nil {
					return
				}
				if o := f.GetDeleteProfiles(); o != nil {
					c <- o
				}
			}
		}()
		return c
	}
	answer := func(st *hostStream, o *v1.DeleteProfiles) {
		t.Helper()
		if err := st.Send(&v1.HostFrame{Frame: &v1.HostFrame_ProfilesDeleted{ProfilesDeleted: &v1.ProfilesDeleted{
			RequestId: o.GetRequestId(), WorkspaceId: o.GetWorkspaceId(), Deletion: o.GetDeletion(), Profiles: 2}}}); err != nil {
			t.Fatal(err)
		}
	}
	round := func(s *Service) {
		t.Helper()
		short, stop := context.WithTimeout(ctx, 50*time.Millisecond)
		defer stop()
		if _, err := s.DeleteProfiles(short, w.wsp, w.host, 3); !errors.Is(err, ErrNoAnswer) {
			t.Errorf("before the host answered: %v", err)
		}
	}
	// keeps waits until a process has so many callers that wait, and so many orders under way.
	keeps := func(s *Service, callers, orders int) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			s.mu.Lock()
			all, here, under := len(s.deletes), len(s.deletes[string(w.wsp)+" "+w.host+" 3"]), len(s.ordered)
			s.mu.Unlock()
			if here == callers && (all == 0) == (callers == 0) && under == orders {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%d callers wait, of %d entries, and %d orders are under way, want %d and %d", here, all, under, callers, orders)
			}
		}
	}
	got := orders(st)
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 3)
	ask := func(s *Service) {
		n, err := s.DeleteProfiles(ctx, w.wsp, w.host, 3)
		done <- result{n, err}
	}

	for range 20 {
		round(one)
		round(two)
	}
	first := <-got
	keeps(one, 0, 0)
	keeps(two, 0, 1)
	go ask(one)
	go ask(one)
	go ask(two)
	keeps(one, 2, 0)
	keeps(two, 1, 1)
	if len(got) != 0 {
		t.Fatalf("%d further orders while the first is under way", len(got))
	}
	answer(st, first)
	for range 3 {
		if r := <-done; r.n != 2 || r.err != nil {
			t.Errorf("the answer: %d profiles, %v", r.n, r.err)
		}
	}
	if w.deletedAt() == nil {
		t.Error("the confirmation isn't recorded")
	}

	// The next order goes out again, and once more when its connection ended without an answer.
	round(one)
	<-got
	_ = st.CloseRequest()
	keeps(one, 0, 0)
	keeps(two, 0, 0)
	st = w.dial(ctx, two, con)
	got = orders(st)
	go ask(one)
	again := <-got
	keeps(one, 1, 0)
	answer(st, again)
	if r := <-done; r.n != 2 || r.err != nil {
		t.Errorf("after a new connection: %d profiles, %v", r.n, r.err)
	}
}
