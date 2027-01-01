package host

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

// end gives the order to delete the workspace's profiles, and returns the answer.
func (w *wire) end(request uint64) *v1.ProfilesDeleted {
	w.Helper()
	w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_DeleteProfiles{DeleteProfiles: &v1.DeleteProfiles{RequestId: request,
		WorkspaceId: "ws_test", Deletion: 3}}})
	a := w.next("the answer to the end", func(f *v1.HostFrame) bool { return f.GetProfilesDeleted() != nil }).GetProfilesDeleted()
	if a.GetRequestId() != request {
		w.Errorf("the answer to %d is for %d", request, a.GetRequestId())
	}
	return a
}

// left is what is on the disk of the workspace: the data of profiles, their wanted states and the journal's files.
func (w *wire) left() (data, records, lines []string) {
	w.Helper()
	w.mu.Lock()
	for p := range w.data {
		data = append(data, p)
	}
	w.mu.Unlock()
	lines, err := filepath.Glob(filepath.Join(w.dir, "journal", "*.jsonl"))
	if err != nil {
		w.Fatal(err)
	}
	return data, w.h.cfg.Memory.Profiles(), lines
}

// The end of a workspace ends its browsers and deletes the data of every profile, also of one the host doesn't know any
// more, their wanted states and the journal. The same order again finds nothing, and says so the same way.
func TestTheEndOfAWorkspace(t *testing.T) {
	w := newWire(t, nil)
	w.runs("prf_a", 1, "ses_a")
	w.runs("prf_b", 1, "ses_b")
	w.tell(want("prf_b", 2, ""))
	w.reached("prf_b", 2, 0)
	w.mu.Lock()
	w.data["prf_old"] = true
	w.mu.Unlock()
	if data, records, lines := w.left(); len(data) != 3 || len(records) != 2 || len(lines) != 2 {
		t.Fatalf("before: %v, %v, %v", data, records, lines)
	}

	if a := w.end(7); a.GetProfiles() != 3 || len(a.GetFailed()) != 0 {
		t.Errorf("the answer %v", a)
	}
	if data, records, lines := w.left(); len(data)+len(records)+len(lines) != 0 {
		t.Errorf("left: %v, %v, %v", data, records, lines)
	}
	w.mu.Lock()
	if len(w.browsers) != 0 {
		t.Error("a browser runs")
	}
	w.mu.Unlock()
	if a := w.end(8); a.GetProfiles() != 0 || len(a.GetFailed()) != 0 {
		t.Errorf("the answer again %v", a)
	}
}

// A browser that doesn't end means no confirmation, and nothing is deleted. Nothing starts meanwhile, and a wanted state
// that comes once the deletion has begun is not written down.
func TestAnEndWithABrowserThatStays(t *testing.T) {
	was := endWait
	endWait = 300 * time.Millisecond
	t.Cleanup(func() { endWait = was })
	w := newWire(t, nil)
	w.runs("prf_a", 1, "ses_a")
	w.mu.Lock()
	w.hung = true
	w.mu.Unlock()
	w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_DeleteProfiles{DeleteProfiles: &v1.DeleteProfiles{RequestId: 7}}})
	w.begun()
	w.tell(want("prf_c", 1, "ses_c"))
	w.reached("prf_c", 1, v1.Failure_FAILURE_GONE)
	a := w.next("the answer to the end", func(f *v1.HostFrame) bool { return f.GetProfilesDeleted() != nil }).GetProfilesDeleted()
	if !slices.Equal(a.GetFailed(), []v1.ProfilesDeleted_Part{v1.ProfilesDeleted_PART_BROWSER}) {
		t.Errorf("the answer %v", a)
	}
	if data, records, lines := w.left(); len(data) != 1 || !slices.Equal(records, []string{"prf_a"}) || len(lines) != 1 {
		t.Errorf("left: %v, %v, %v", data, records, lines)
	}
}

// What can't be deleted is named, and the rest goes all the same.
func TestAnEndThatLeavesData(t *testing.T) {
	w := newWire(t, func(m *machine) { m.deleteFails = errors.New("docker doesn't answer") })
	w.runs("prf_a", 1, "ses_a")
	a := w.end(7)
	if !slices.Equal(a.GetFailed(), []v1.ProfilesDeleted_Part{v1.ProfilesDeleted_PART_DATA}) {
		t.Errorf("the answer %v", a)
	}
	if _, records, lines := w.left(); len(records)+len(lines) != 0 {
		t.Errorf("left: %v, %v", records, lines)
	}
}

// pause stops every end of the workspace once the memory is cleared, until the test lets it go on.
func (w *wire) pause() (cleared <-chan struct{}, goOn func()) {
	at, on := make(chan struct{}), make(chan struct{})
	w.h.cleared = func() {
		at <- struct{}{}
		<-on
	}
	return at, func() { on <- struct{}{} }
}

// begun waits until an end of the workspace is under way: from then on nothing is written until it answers.
func (w *wire) begun() {
	w.Helper()
	for range 500 {
		w.h.mu.Lock()
		n := w.h.closing
		w.h.mu.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	w.Fatal("the end of the workspace never begins")
}

// ended waits until no end of the workspace is under way.
func (w *wire) ended() {
	w.Helper()
	for range 500 {
		w.h.mu.Lock()
		n := w.h.closing
		w.h.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	w.Fatal("the end of the workspace never ends")
}

// order gives the order to delete the workspace's profiles, and doesn't wait.
func (w *wire) order(request, deletion uint64) {
	w.Helper()
	w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_DeleteProfiles{DeleteProfiles: &v1.DeleteProfiles{RequestId: request,
		WorkspaceId: "ws_test", Deletion: deletion}}})
}

// From the start of the end to its answer nothing is written: a running and a stopped wanted state, also after a new
// connection, are answered without a browser and without a record, and an event is refused. The host takes them again
// afterwards. The answer goes only to the connection that gave the order: it is gone, so nobody gets one.
func TestNothingIsWrittenDuringTheEnd(t *testing.T) {
	w := newWire(t, nil)
	w.runs("prf_a", 1, "ses_a")
	w.tell(want("prf_b", 1, ""))
	w.reached("prf_b", 1, 0)
	cleared, goOn := w.pause()
	w.order(7, 3)
	<-cleared

	w.connect()
	w.tell(want("prf_a", 2, "ses_a2"))
	w.reached("prf_a", 2, v1.Failure_FAILURE_GONE)
	w.tell(want("prf_b", 2, ""))
	w.reached("prf_b", 2, 0)
	if err := w.h.Report(&v1.Event{ProfileId: "prf_a"}); !errors.Is(err, errDeleting) {
		t.Errorf("an event during the end: %v", err)
	}
	goOn()
	w.ended()
	if data, records, lines := w.left(); len(data)+len(records)+len(lines) != 0 || len(w.h.cfg.Memory.Events()) != 0 {
		t.Errorf("left: %v, %v, %v, %v", data, records, lines, w.h.cfg.Memory.Events())
	}
	for {
		select {
		case f := <-w.c.out:
			if f.GetProfilesDeleted() != nil {
				t.Errorf("an answer on another connection: %v", f)
			}
			continue
		default:
		}
		break
	}
	w.h.cleared = nil
	w.runs("prf_c", 1, "ses_c")
	if _, records, lines := w.left(); len(records) != 1 || len(lines) != 1 {
		t.Errorf("after the end: %v, %v", records, lines)
	}
}

// An order that waits behind another one isn't begun when its connection has ended meanwhile; the order on the new
// connection, with the same request id, gets its own answer.
func TestAnOrderWhoseConnectionEnded(t *testing.T) {
	w := newWire(t, nil)
	w.runs("prf_a", 1, "ses_a")
	cleared, goOn := w.pause()
	w.order(1, 3)
	<-cleared
	w.order(2, 4)
	w.connect()
	goOn()
	w.ended()
	begun := make(chan struct{}, 2)
	w.h.cleared = func() { begun <- struct{}{} }
	a := w.end(2)
	if a.GetWorkspaceId() != "ws_test" || a.GetDeletion() != 3 || len(a.GetFailed()) != 0 {
		t.Errorf("the answer %v", a)
	}
	if len(begun) != 1 {
		t.Errorf("%d orders begun after the new connection", len(begun))
	}
}
