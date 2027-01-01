package browsers

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

// The order to delete the workspace's profiles reaches the host on the gateway process that has its connection, and its
// answer comes back to the process that gave it. What the host couldn't delete is no confirmation.
func TestTheEndOfTheWorkspaceReachesTheHost(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	one, two := w.twoGateways(ctx, "one", "two")
	st := w.dial(ctx, two, con)
	type result struct {
		n   int
		err error
	}
	for _, c := range []struct {
		failed []v1.ProfilesDeleted_Part
		ok     bool
	}{{nil, true}, {[]v1.ProfilesDeleted_Part{v1.ProfilesDeleted_PART_DATA}, false}} {
		done := make(chan result, 1)
		go func() {
			n, err := one.DeleteProfiles(ctx, w.host, 3)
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
	if _, err := one.DeleteProfiles(short, w.host, 3); !errors.Is(err, ErrNoAnswer) {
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
	short, stop := context.WithCancel(ctx)
	gaveUp := make(chan error, 1)
	go func() {
		_, err := one.DeleteProfiles(short, w.host, 3)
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
		n, err := two.DeleteProfiles(ctx, w.host, 4)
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
	if _, err := w.s().DeleteProfiles(gone, w.host, 3); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a context that ended: %v", err)
	}
}
