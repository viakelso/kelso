package host

import (
	"context"
	"errors"
	"testing"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/browser/internal/backend"
)

type deletionBackend struct {
	backend.Backend
	fail bool
}

func (b *deletionBackend) DeleteProfile(ctx context.Context, id string) error {
	if b.fail {
		return errors.New("deletion refused")
	}
	return b.Backend.DeleteProfile(ctx, id)
}

// Per-profile deletion waits for the browser to stop, never starts a browser, and leaves other profiles and tombstones intact.
func TestDeleteOneProfileWithoutStartingABrowser(t *testing.T) {
	stopped := make(chan struct{})
	w := newWire(t, func(m *machine) { m.stopping = stopped })
	t.Cleanup(func() {
		select {
		case <-stopped:
		default:
			close(stopped)
		}
	})
	w.tell(want("p", 1, "a"))
	w.tell(yes(w.question()))
	w.reached("p", 1, 0)
	w.tell(want("other", 1, "b"))
	w.tell(yes(w.question()))
	w.reached("other", 1, 0)
	d := &v1.GatewayFrame{Frame: &v1.GatewayFrame_Want{Want: &v1.Want{ProfileId: "p", Number: 2, State: &v1.Want_Deleted{Deleted: &v1.Deleted{}}}}}
	w.tell(d)
	w.quiet()
	w.machine.mu.Lock()
	if !w.machine.data["p"] || len(w.machine.deleted) != 0 {
		t.Error("profile data deleted before its browser stopped")
	}
	w.machine.mu.Unlock()
	close(stopped)
	r := w.next("profile deletion", func(f *v1.HostFrame) bool { return f.GetReached() != nil }).GetReached()
	if r.GetProfileId() != "p" || !r.GetDataDeleted() || r.GetFailure() != 0 {
		t.Fatalf("%v", r)
	}
	w.machine.mu.Lock()
	if w.machine.data["p"] || !w.machine.data["other"] || len(w.machine.deleted) != 1 {
		t.Errorf("data %+v, deleted %+v", w.machine.data, w.machine.deleted)
	}
	w.machine.mu.Unlock()
	w.tell(want("p", 1, "old"))
	if m, ok := w.h.cfg.Memory.Profile("p"); !ok || m.Want.GetNumber() != 2 || m.Want.GetDeleted() == nil {
		t.Fatal("lost the deletion tombstone")
	}
	w.tell(d)
	r = w.next("repeated deletion", func(f *v1.HostFrame) bool { return f.GetReached() != nil }).GetReached()
	if !r.GetDataDeleted() {
		t.Fatal("repeated deletion not confirmed")
	}
	w.crash(w.h)
	w.h = w.boot()
	w.connect()
	w.tell(want("p", 1, "old"))
	w.tell(d)
	r = w.next("deletion after restart", func(f *v1.HostFrame) bool { return f.GetReached() != nil }).GetReached()
	if !r.GetDataDeleted() || r.GetNumber() != 2 {
		t.Fatal("deletion lost after restart")
	}
	w.machine.mu.Lock()
	started := w.machine.started
	w.machine.mu.Unlock()
	if started != 2 {
		t.Fatalf("deletion started a browser: %d starts", started)
	}
}

// A failed volume deletion stays a failure and can be retried at the same number without starting a browser.
func TestFailedProfileDeletionCanBeRetried(t *testing.T) {
	w := newWire(t, nil)
	b := &deletionBackend{Backend: w.h.cfg.Backend, fail: true}
	w.h.cfg.Backend = b
	d := &v1.GatewayFrame{Frame: &v1.GatewayFrame_Want{Want: &v1.Want{ProfileId: "p", Number: 1, State: &v1.Want_Deleted{Deleted: &v1.Deleted{}}}}}
	w.tell(d)
	r := w.next("failed deletion", func(f *v1.HostFrame) bool { return f.GetReached() != nil }).GetReached()
	if r.GetDataDeleted() || r.GetFailure() != v1.Failure_FAILURE_DELETE {
		t.Fatalf("%v", r)
	}
	b.fail = false
	w.tell(d)
	r = w.next("retried deletion", func(f *v1.HostFrame) bool { return f.GetReached() != nil }).GetReached()
	if !r.GetDataDeleted() || r.GetFailure() != 0 {
		t.Fatalf("%v", r)
	}
}
