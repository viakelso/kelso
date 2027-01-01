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

// A browser that doesn't end means no confirmation, and nothing is deleted. Nothing starts meanwhile.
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
	w.tell(want("prf_c", 1, "ses_c"))
	w.reached("prf_c", 1, v1.Failure_FAILURE_GONE)
	a := w.next("the answer to the end", func(f *v1.HostFrame) bool { return f.GetProfilesDeleted() != nil }).GetProfilesDeleted()
	if !slices.Equal(a.GetFailed(), []v1.ProfilesDeleted_Part{v1.ProfilesDeleted_PART_BROWSER}) {
		t.Errorf("the answer %v", a)
	}
	if data, records, lines := w.left(); len(data) != 1 || len(records) != 2 || len(lines) != 1 {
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
