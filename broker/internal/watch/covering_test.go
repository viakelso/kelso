package watch_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/watch"
)

// covering lists what the frames about a source said of covering, those that said nothing left out.
func (h *harness) covering(src string) []bool {
	_, _, sts := h.gw.received()
	var out []bool
	for _, st := range sts {
		if st.GetSourceId() == src && st.Covering != nil {
			out = append(out, st.GetCovering())
		}
	}
	return out
}

// changes leaves out the frames that repeat the state and reason a source has (ok before its first frame): those that are
// sent for covering alone.
func changes(sts []*brokerv1.SourceStatus) []*brokerv1.SourceStatus {
	last := map[string]string{}
	var out []*brokerv1.SourceStatus
	for _, st := range sts {
		now := st.GetState() + " " + st.GetReason()
		was, ok := last[st.GetSourceId()]
		if !ok {
			was = watch.StateOK + " "
		}
		if last[st.GetSourceId()] = now; now != was {
			out = append(out, st)
		}
	}
	return out
}

func (h *harness) wantCovering(what, src string, want ...bool) {
	h.t.Helper()
	if got := h.covering(src); !slices.Equal(got, want) {
		h.t.Fatalf("%s: covering %v, want %v", what, got, want)
	}
}

// A polled source covers from the end of its first poll that worked, whatever its stream does. It says so once, again after
// a renewal and in every session, and not after a restart before a poll has worked. A lapsed one says nothing more.
func TestCoveringFromTheFirstGoodPoll(t *testing.T) {
	h := newHarness(t)
	h.svc.fail(fault{status: http.StatusBadGateway})
	rec := h.messageSource(h.conA, "c1")
	expectApplied(t, h.source(rec))
	h.wantCovering("a first poll that failed", rec.ID)
	h.advance(2*time.Minute, time.Second)
	h.wantCovering("the first one that worked", rec.ID, true)
	h.sch.StreamCovers(rec.ID, true)
	h.sch.StreamCovers(rec.ID, false)
	h.settle()
	h.advance(2*time.Minute, time.Second)
	h.wantCovering("its stream comes and goes", rec.ID, true)

	h.sch.Renew(&brokerv1.SourceRenew{SourceId: rec.ID, ExpUnix: h.clk.Now().Add(time.Hour).Unix()})
	h.settle()
	h.advance(time.Second, time.Second)
	h.wantCovering("a renewal", rec.ID, true, true)
	h.restartSession()
	h.settle()
	h.wantCovering("a new session", rec.ID, true, true, true)

	h.svc.fail(fault{status: http.StatusBadGateway})
	h.restart()
	h.wantCovering("a restart", rec.ID, true, true, true)
	h.advance(2*time.Minute, time.Second)
	h.wantCovering("a poll after it", rec.ID, true, true, true, true)

	h.advance(2*time.Hour, time.Minute)
	if st, _ := h.sch.Status(rec.ID); st.State != watch.StateLapsed {
		t.Fatalf("the source is %s", st.State)
	}
	_, _, sts := h.gw.received()
	if last := sts[len(sts)-1]; last.GetState() != watch.StateLapsed || last.Covering != nil {
		t.Fatalf("the last frame is %v", last)
	}
}

// A source whose first listing is only read for where it starts covers once the whole listing was read, not after the first
// of the polls that takes.
func TestCoveringAfterTheWholeFirstListing(t *testing.T) {
	h := newHarness(t)
	h.svc.perPage = 1
	for i := range 7 { // a poll reads five pages
		h.svc.putIssue("p1", i+1, strings.Repeat("x", i+1))
	}
	h.clk.Advance(time.Minute)
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	rec.Kind = "sample.issue.all"
	expectApplied(t, h.source(rec))
	h.wantCovering("the first part", rec.ID, false)
	h.advance(2*time.Minute, time.Second)
	h.wantCovering("the whole", rec.ID, false, true)
	if b, _, _ := h.gw.received(); len(b) != 0 {
		t.Fatalf("the first listing delivered %d batches", len(b))
	}
}
