package watch_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// A poll is for its source's consumer: once that one withdrew it sends nothing and the source says why, while the same
// connection is polled for the others. A new consent ends it without anybody touching the watch.
func TestPollForThoseWhoMay(t *testing.T) {
	h := newHarness(t)
	if _, err := h.state.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "planner", Apps: []string{"app_one"}}}}); err != nil {
		t.Fatal(err)
	}
	withdraw := func(c store.Consumer) {
		n, err := h.st.NewConsent()
		if err == nil {
			err = h.st.Update(func(tx *store.Tx) error { return tx.WithdrawConsent(h.conA, "default", c, n) })
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	app, own := h.issueSource(h.conA, usrA, "papp", 60), h.issueSource(h.conA, usrA, "pown", 60)
	app.Consumer = "app_one"
	withdraw(store.Consumer{Kind: store.ConsumerProduct, ID: "planner"})
	expectApplied(t, h.source(app))
	expectApplied(t, h.source(own))
	reqs := func(p string) int { return len(pathReqs(h, "/api/projects/"+p+"/issues")) }
	last := func(src string) (st, reason string) {
		_, _, all := h.gw.received()
		for _, s := range all {
			if s.GetSourceId() == src {
				st, reason = s.GetState(), s.GetReason()
			}
		}
		return st, reason
	}
	h.advance(5*time.Minute, 5*time.Second)
	if reqs("papp") != 0 || reqs("pown") == 0 {
		t.Errorf("%d polls for the product, %d for the workspace", reqs("papp"), reqs("pown"))
	}
	if st, reason := last(app.ID); st != watch.StateFailing || reason != grant.RefusalUseNotPermitted {
		t.Errorf("the product's source: %s %s", st, reason)
	}
	if st, reason := last(own.ID); st == watch.StateFailing {
		t.Errorf("the workspace's source: %s", reason)
	}
	withdraw(store.Workspace)
	n := reqs("pown")
	h.advance(5*time.Minute, 5*time.Second)
	if reqs("pown") != n {
		t.Errorf("%d polls after the withdrawal", reqs("pown")-n)
	}
	if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: h.conA, Slot: "default", Kind: store.KindToken, Secret: []byte(h.tokA)}); err != nil {
		t.Fatal(err)
	}
	h.advance(10*time.Minute, 5*time.Second)
	if reqs("pown") == n || reqs("papp") != 0 {
		t.Errorf("after a new consent: %d polls for the workspace, %d for the product", reqs("pown")-n, reqs("papp"))
	}
}

// A source from before sources named an app polls for that app as soon as it is named, and not only after a restart.
func TestASourceThatGetsItsAppPollsForIt(t *testing.T) {
	h := newHarness(t)
	if _, err := h.state.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "planner", Apps: []string{"app_one"}}}}); err != nil {
		t.Fatal(err)
	}
	n, err := h.st.NewConsent()
	if err == nil {
		err = h.st.Update(func(tx *store.Tx) error {
			return tx.WithdrawConsent(h.conA, "default", store.Consumer{Kind: store.ConsumerProduct, ID: "planner"}, n)
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	src := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(src))
	reqs := func() int { return len(pathReqs(h, "/api/projects/p1/issues")) }
	h.advance(5*time.Minute, 5*time.Second)
	before := reqs()
	src.Consumer = "app_one"
	expectApplied(t, h.source(src))
	h.advance(5*time.Minute, 5*time.Second)
	if m := reqs(); before == 0 || m != before {
		t.Errorf("%d polls before, %d for an app that may not", before, m-before)
	}
}
