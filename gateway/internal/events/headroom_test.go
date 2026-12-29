package events

import (
	"sort"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/latency"
)

// TestEveryKindLeavesHeadroomUnderItsCaps: for every watch kind of every first-party manifest and every event type it
// may emit, the cadence the gateway gives a source at that event's cap leaves the poll (latency.RequestAllowance a
// request) and latency.Margin under the cap, and min_s fits under max_s, so no kind's idle polls can deliver past its
// cap. A kind whose max_s equals its cap would deliver after it.
func TestEveryKindLeavesHeadroomUnderItsCaps(t *testing.T) {
	kinds, err := NewWatchKinds(firstParty(t)...)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ks := range kinds.byCon {
		for _, k := range ks {
			types := make([]string, 0, len(k.Spec.Events))
			for typ := range k.Spec.Events {
				types = append(types, typ)
			}
			sort.Strings(types)
			for _, typ := range types {
				capDur, ok := k.EventCap(typ)
				if !ok {
					t.Errorf("%s %s: no cap", k.Name, typ)
					continue
				}
				minS, maxS, err := cadence(k, int(capDur/time.Second))
				if err != nil {
					t.Errorf("%s %s (cap %v): %v", k.Name, typ, capDur, err)
					continue
				}
				poll := time.Duration(k.RequestsPerPoll()) * latency.RequestAllowance
				if worst := time.Duration(maxS)*time.Second + poll + latency.Margin; worst > capDur || minS > maxS {
					t.Errorf("%s %s: cadence %d..%d s, a poll of %v and the %v margin reach %v, past the %v cap",
						k.Name, typ, minS, maxS, poll, latency.Margin, worst, capDur)
				}
				n++
			}
		}
	}
	if n < 30 {
		t.Fatalf("checked %d kind and event pairs; the catalog has more", n)
	}
}
