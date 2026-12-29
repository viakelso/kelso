package events

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// The …limit_reached throttle counts what it leaves unaudited, keys a workspace limit's refusals by principal too,
// keeps a key with refusals still unreported when it prunes, and a failed entry's refusals are reported by the next.
func TestLimitNotes(t *testing.T) {
	var n limitNotes
	t0 := time.Unix(1_700_000_000, 0)
	a := limitHit{setting: core.SettingWatchesPerWorkspace, owner: core.OwnerKey{Root: "usr_a", Client: "cli"}}
	b := limitHit{setting: core.SettingWatchesPerWorkspace, owner: core.OwnerKey{Root: "usr_b", Client: "cli"}}
	if due, s := n.due("w", a, t0); !due || s != 0 {
		t.Fatalf("first: %v %d", due, s)
	}
	for range 3 {
		if due, _ := n.due("w", a, t0.Add(time.Minute)); due {
			t.Fatal("audited within the window")
		}
	}
	if due, _ := n.due("w", b, t0.Add(time.Minute)); !due {
		t.Fatal("another principal at the same workspace limit was hidden")
	}
	// Past the window, b's due prunes: a's key still holds 3 unreported refusals and stays.
	if due, _ := n.due("w", b, t0.Add(2*LimitReachedEvery)); !due {
		t.Fatal("b after the window")
	}
	due, s := n.due("w", a, t0.Add(2*LimitReachedEvery))
	if !due || s != 3 {
		t.Fatalf("a after the window: %v %d, want the 3 suppressed", due, s)
	}
	// The entry couldn't be written: the next refusal is due and reports those 3 and the failed one.
	n.forget("w", a, s)
	if due, s := n.due("w", a, t0.Add(2*LimitReachedEvery+time.Second)); !due || s != 4 {
		t.Fatalf("after a failed entry: %v %d", due, s)
	}
}
