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
			RequestId: order.GetRequestId(), Profiles: 2, Failed: c.failed}}}); err != nil {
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
