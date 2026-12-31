package watch_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/grant"
)

// Nobody states for what use a watch is, so a rule about AI agents ends its polls on the day it begins, and the source says why.
func TestPollsEndWhenARuleBegins(t *testing.T) {
	start := epoch0.Add(10 * time.Minute)
	h := newHarness(t, func(h *harness) {
		var err error
		if h.ms, err = state.NewManifests([]state.ManifestSource{{JSON: manifestJSON(t, func(m map[string]any) {
			m["provider_rules"] = []any{map[string]any{"use": "agent", "way": "tool", "from": start.Format(time.RFC3339),
				"provider": "Demo", "url": "https://demo.example/terms"}}
		})}}); err != nil {
			t.Fatal(err)
		}
	})
	src := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(src))
	reqs := func() int { return len(pathReqs(h, "/api/projects/p1/issues")) }
	h.advance(9*time.Minute, 5*time.Second)
	if reqs() == 0 {
		t.Fatal("no poll before the date")
	}
	h.advance(time.Minute, 5*time.Second)
	n := reqs()
	h.advance(10*time.Minute, 5*time.Second)
	if m := reqs(); m != n {
		t.Errorf("%d polls after the date", m-n)
	}
	var st, reason string
	_, _, all := h.gw.received()
	for _, s := range all {
		if s.GetSourceId() == src.ID {
			st, reason = s.GetState(), s.GetReason()
		}
	}
	if st != watch.StateFailing || reason != grant.RefusalProviderRule {
		t.Errorf("the source: %s %s", st, reason)
	}
}
