package watch_test

import (
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/watch"
)

// A source that follows the interval the service asks for (X-Poll-Interval) is not degraded for it, even past its
// cap: the service won't answer sooner, so polling sooner gains nothing and the latency is the service's.
func TestPollIntervalBeyondCapStaysOK(t *testing.T) {
	h := newHarness(t)
	h.svc.mu.Lock()
	h.svc.header = http.Header{"X-Poll-Interval": {"60"}}
	h.svc.mu.Unlock()
	rec := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(rec))
	h.advance(5*time.Minute, time.Second)
	st, _ := h.sch.Status(rec.ID)
	if st.State != watch.StateOK {
		t.Fatalf("status %+v", st)
	}
	_, _, sts := h.gw.received()
	for _, s := range sts {
		if s.GetState() == watch.StateDegraded {
			t.Fatalf("statuses %v", sts)
		}
	}
	rs := pathReqs(h, "/api/channels/c1/messages")
	if len(rs) < 3 || len(rs) > 6 {
		t.Fatalf("%d polls in 5 minutes at a 60 s poll interval", len(rs))
	}
	for i := 1; i < len(rs); i++ {
		if d := rs[i].At.Sub(rs[i-1].At); d < time.Minute {
			t.Fatalf("polled %v after the last, under the service's 60 s", d)
		}
	}
}

// A broker reports every source's state on each session, "ok" included: the gateway may still hold a state an
// older broker reported (degraded for poll_interval), and only a report clears it.
func TestSessionReportsEverySourceState(t *testing.T) {
	h := newHarness(t)
	rec := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(rec))
	h.advance(time.Minute, time.Second)
	_, _, sts := h.gw.received()
	if len(sts) != 1 || !sts[0].GetCovering() || len(changes(sts)) != 0 {
		t.Fatalf("statuses before the restart %v, want the one that it covers", sts)
	}
	h.restart()
	_, _, sts = h.gw.received()
	if sts = sts[1:]; len(sts) == 0 || sts[0].GetSourceId() != rec.ID || sts[0].GetState() != watch.StateOK || sts[0].GetReason() != "" {
		t.Fatalf("statuses after the restart %v", sts)
	}
	n := 1 + len(sts)
	h.restartSession()
	h.settle()
	if _, _, sts = h.gw.received(); len(sts) != n+1 || sts[n].GetState() != watch.StateOK {
		t.Fatalf("statuses after a new session %v", sts)
	}
}
