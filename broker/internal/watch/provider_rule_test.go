package watch_test

import (
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/grant"
)

// A rule about AI agents ends an agent's polls on the day it begins, and the source says why. The same source without an agent beside
// it polls on. The one that has ended polls again, from where it was, once somebody states that no agent is behind it.
func TestPollsUnderARuleAboutAgents(t *testing.T) {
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
	last := func(src string) (st, reason string) {
		_, _, all := h.gw.received()
		for _, s := range all {
			if s.GetSourceId() == src {
				st, reason = s.GetState(), s.GetReason()
			}
		}
		return st, reason
	}
	items := func(src string) []string {
		b, _, _ := h.gw.received()
		return itemIDs(t, b, src, "", "/id")
	}
	agents, others := h.issueSource(h.conA, usrA, "p1", 60), h.issueSource(h.conA, usrA, "p1", 60)
	others.WithoutAgent = true
	expectApplied(t, h.source(agents))
	expectApplied(t, h.source(others))
	h.svc.putIssue("p1", 1, "one")
	h.advance(9*time.Minute, 5*time.Second)
	if a, o := items(agents.ID), items(others.ID); !slices.Contains(a, "1") || !slices.Contains(o, "1") {
		t.Fatalf("before the date: %v and %v", a, o)
	}
	h.advance(time.Minute, 5*time.Second)
	h.svc.putIssue("p1", 2, "two")
	h.advance(10*time.Minute, 5*time.Second)
	if a, o := items(agents.ID), items(others.ID); slices.Contains(a, "2") || !slices.Contains(o, "2") {
		t.Errorf("after the date: the agent's has %v, the other %v", a, o)
	}
	if st, reason := last(agents.ID); st != watch.StateFailing || reason != grant.RefusalProviderRule {
		t.Errorf("the agent's source: %s %s", st, reason)
	}
	if st, reason := last(others.ID); st == watch.StateFailing {
		t.Errorf("the other source: %s", reason)
	}
	reqs := func() int { return len(pathReqs(h, "/api/projects/p1/issues")) }
	others.Exp = 0
	expectApplied(t, h.source(others))
	n := reqs()
	h.advance(10*time.Minute, 5*time.Second)
	if m := reqs(); m != n {
		t.Errorf("%d polls for an agent after the date", m-n)
	}

	agents.WithoutAgent = true
	expectApplied(t, h.source(agents))
	if reqs() == n {
		t.Error("no poll right after the statement")
	}
	h.advance(10*time.Minute, 5*time.Second)
	if a := items(agents.ID); !slices.Contains(a, "2") {
		t.Errorf("after the statement: %v", a)
	}
	n = reqs()
	agents.WithoutAgent = false
	expectApplied(t, h.source(agents))
	h.advance(10*time.Minute, 5*time.Second)
	if m := reqs(); m != n {
		t.Errorf("%d polls after the statement was taken back", m-n)
	}
}

// A statement that is taken back while a poll reads page after page holds for its next request. The poll ends without a batch, and its
// cursor stays, so nothing is missing and nothing counts as a gap once the statement is made again.
func TestAStatementTakenBackBetweenTwoPages(t *testing.T) {
	h := newHarness(t, func(h *harness) {
		var err error
		if h.ms, err = state.NewManifests([]state.ManifestSource{{JSON: manifestJSON(t, func(m map[string]any) {
			m["provider_rules"] = []any{map[string]any{"use": "agent", "way": "tool", "from": epoch0.Format(time.RFC3339),
				"provider": "Demo", "url": "https://demo.example/terms"}}
		})}}); err != nil {
			t.Fatal(err)
		}
	})
	src := h.issueSource(h.conA, usrA, "p1", 60)
	src.WithoutAgent = true
	expectApplied(t, h.source(src))
	reqs := func() int { return len(pathReqs(h, "/api/projects/p1/issues")) }
	hold := make(chan struct{})
	h.svc.mu.Lock()
	h.svc.perPage, h.svc.hold = 1, hold
	h.svc.mu.Unlock()
	for i, title := range []string{"one", "two", "three"} {
		h.svc.putIssue("p1", i+1, title)
	}
	n := reqs()
	h.clk.Advance(time.Minute)
	for deadline := time.Now().Add(20 * time.Second); reqs() == n; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no poll")
		}
	}
	src.WithoutAgent = false
	expectApplied(t, h.apply(src))
	h.svc.mu.Lock()
	h.svc.hold = nil
	h.svc.mu.Unlock()
	close(hold)
	h.settle()
	h.advance(10*time.Minute, 5*time.Second)
	if m := reqs(); m != n+1 {
		t.Errorf("%d requests after the statement was taken back", m-n-1)
	}
	batches, _, _ := h.gw.received()
	if got := itemIDs(t, batches, src.ID, "", "/id"); len(got) != 0 {
		t.Errorf("the poll that was cut short delivered %v", got)
	}
	if st, _ := h.sch.Status(src.ID); st.State != watch.StateFailing || st.Reason != grant.RefusalProviderRule {
		t.Errorf("the source: %s %s", st.State, st.Reason)
	}

	src.WithoutAgent = true
	expectApplied(t, h.source(src))
	h.advance(5*time.Minute, 5*time.Second)
	batches, _, _ = h.gw.received()
	got := itemIDs(t, batches, src.ID, "", "/id")
	for _, id := range []string{"1", "2", "3"} {
		if !slices.Contains(got, id) {
			t.Errorf("issue %s is missing: %v", id, got)
		}
	}
	for _, b := range batches {
		if b.GetGap() {
			t.Error("a gap, though nothing was lost")
		}
	}
}
