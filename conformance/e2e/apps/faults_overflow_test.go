package apps

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/stack"
)

// overflowCap is the gateway's cap of unacked events per subscription (23 The queue: 10 000 events or 50 MB).
const overflowCap = 10000

// overflowStall is how long the overflow's intake may make no progress: longer than the broker's longest stream
// backoff (streams.MaxBackoff, 5 min), which a stream that failed under load may wait out once.
const overflowStall = 6 * time.Minute

// A subscription nobody reads overflows; the oldest events go and one subscription.gap
// event says so, however many batches the overflow spans. The app then sees exactly the newest events, in order,
// after the gap.
func TestFaultsOverflowIsOneGap(t *testing.T) {
	t.Parallel()
	skipDefect(t, "overflow-gap-per-batch")
	r := newRig(t, rigOptions{fakeClock: true})
	sub := r.subscription("overflow")
	r.watch("telegram", "telegram.update.received", map[string]any{"chat_id": faultChat}, []string{"message.created"}, sub)

	// 10% over the cap: getUpdates answers at most 100 updates, so the overflow spans about ten batches.
	const total = overflowCap + overflowCap/10
	ms := r.sendTelegram("ovf", total)
	start := time.Now()
	// Full is cap-1 rows: each overflowing batch drops to cap-1 to make room for a gap, and the batches after the
	// first merge into that gap without adding a row. How long the intake takes depends on the machine (about a
	// hundred batches, each a transaction that trims a full queue), so the deadline is on progress: the service
	// confirming updates or the queue changing. A stream that stopped takes in nothing for longer than its longest
	// backoff.
	last, lastPending, lastQueued := time.Now(), -1, -1
	if err := stack.WaitFor("every message to be taken in", time.Hour, func() (bool, error) {
		pending, queued := r.pendingTelegram(), r.queued(sub)
		if pending == 0 && queued >= overflowCap-1 {
			return true, nil
		}
		if pending != lastPending || queued != lastQueued {
			last, lastPending, lastQueued = time.Now(), pending, queued
		}
		if stalled := time.Since(last); stalled > overflowStall {
			return false, fmt.Errorf("no progress for %v", stalled.Round(time.Second))
		}
		return false, nil
	}); err != nil {
		t.Fatalf("%v (queued %d, %d updates pending at the service, %v since the messages were sent)", err, r.queued(sub),
			r.pendingTelegram(), time.Since(start).Round(time.Second))
	}
	// The last batch is confirmed at the service only after its ack, so wait until the queue settles.
	settled := -1
	if err := stack.WaitFor("the queue to settle", time.Minute, func() (bool, error) {
		n := r.queued(sub)
		ok := n == settled
		settled = n
		time.Sleep(500 * time.Millisecond)
		return ok, nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d messages taken in %v; %d events queued", total, time.Since(start).Round(time.Second), settled)
	if settled > overflowCap {
		t.Errorf("%d events queued, over the cap of %d", settled, overflowCap)
	}

	var evs []event
	after := ""
	for {
		page, cur, more, err := r.poll(sub, after, 500, 0)
		if err != nil {
			t.Fatal(err)
		}
		evs = append(evs, page...)
		if len(page) == 0 || !more {
			if cur != "" {
				r.ack(sub, cur)
			}
			break
		}
		r.ack(sub, cur)
		after = cur
	}
	var gaps []event
	var kept []string
	for _, e := range evs {
		if e.Type == "subscription.gap" {
			gaps = append(gaps, e)
			continue
		}
		if i := strings.Index(string(e.Raw), "ovf-"); i >= 0 && i+len("ovf-000000") <= len(e.Raw) {
			kept = append(kept, string(e.Raw[i:i+len("ovf-000000")]))
		}
	}
	if len(gaps) != 1 {
		for _, g := range gaps {
			t.Logf("gap: %s", g.Raw)
		}
		t.Fatalf("%d subscription.gap events for one overflow, want 1", len(gaps))
	}
	var gap struct {
		Data struct {
			Dropped int    `json:"dropped"`
			Reason  string `json:"reason"`
			Sources []struct {
				Source, Kind, From, To string
			} `json:"sources"`
		} `json:"data"`
	}
	if err := json.Unmarshal(gaps[0].Raw, &gap); err != nil {
		t.Fatal(err)
	}
	if gap.Data.Reason != "overflow" || len(gap.Data.Sources) != 1 || gap.Data.Sources[0].Kind != "telegram.update.received" {
		t.Errorf("gap %s", gaps[0].Raw)
	}
	if gap.Data.Dropped+len(kept) != total {
		t.Errorf("gap says %d dropped and %d kept, of %d", gap.Data.Dropped, len(kept), total)
	}
	// The kept events are the newest, each once, in the service's order.
	want := ms[total-len(kept):]
	for i := range kept {
		if kept[i] != want[i] {
			t.Fatalf("kept[%d] = %s, want %s (the newest %d, in order)", i, kept[i], want[i], len(want))
		}
	}
}

// pendingTelegram is the number of updates the telegram fake still holds (not yet confirmed by an offset).
func (r *rig) pendingTelegram() int { return len(r.s.Fakes.Telegram.Pending()) }
