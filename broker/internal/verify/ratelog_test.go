package verify_test

import (
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// A rate_limited refusal carries the wait until the request would fit and leaves a log line
// naming the connection and the limit that refused it.
func TestRateRefusalCarriesWaitAndLogs(t *testing.T) {
	h := newHarness(t)
	r := issueGet()
	rec, _, _ := h.state.Record(h.con)
	rec.Ceiling.Rate = brokerlocal.Rate{RPS: 2, Burst: 1, Concurrency: 1}
	if o := h.state.Apply(h.ctx, &brokerv1.ChangeProposal{ChangeId: "n1", Kind: state.KindNarrow, ConnectionId: h.con, Object: mustMarshal(t, rec)}); o.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("narrow %v", o)
	}
	h.clock.Advance(time.Hour)
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r)), r), brokerv1.ExecResult_OK, "")
	res := h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r)), r)
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if ms := res.Frame.GetRetryAfterMs(); ms != 500 {
		t.Fatalf("retry_after_ms %d, want 500", ms)
	}
	logs := h.logs.String()
	if !strings.Contains(logs, "rate_limited") || !strings.Contains(logs, "reason=rate") || !strings.Contains(logs, h.con) ||
		!strings.Contains(logs, "retry_after") {
		t.Fatalf("log: %s", logs)
	}
}
