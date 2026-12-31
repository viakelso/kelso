package verify_test

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// holdHarness is a harness whose GitHub ops draw from one rate group of 10 requests a second with a burst of 1, and
// whose executor logs to h.logs.
func holdHarness(t *testing.T) (*harness, *ceiling.Groups) {
	t.Helper()
	h, groups := groupsHarness(t, func(m *manifest.Manifest) {
		m.RateGroups = map[string]manifest.RateGroup{"core": {RPS: 10, Burst: 1}}
		for i := range m.Ops {
			m.Ops[i].RateGroup = "core"
		}
	})
	exec, err := verify.New(verify.Config{BrokerID: h.brokerID, Workspace: workspace, Boot: h.clock.Now().Add(-time.Minute),
		Now: h.clock.Now, Keys: h.keys, State: h.state, Limiter: h.limiter, Groups: groups, Outbound: h.out, Mail: h.mail,
		Scanner: testScanner{}, Credentials: h.state, Receipts: h.receipts, Log: slog.New(slog.NewTextHandler(h.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	h.exec = exec
	return h, groups
}

// heldReq is an ExecRequest for an issue read that may be held for hold, with its deadline the execution timeout
// (30 s) plus extra from now, as the gateway sets it for an approved run.
func (h *harness) heldReq(hold, extra time.Duration) (*brokerv1.ExecRequest, httpReq) {
	r := issueGet()
	return &brokerv1.ExecRequest{ExecId: "x1", Grant: h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", r)),
		HoldMs:         uint32(hold.Milliseconds()),
		DeadlineUnixMs: time.Now().Add(verify.DefaultTimeout + extra).UnixMilli(), // a wall-clock bound
		Action:         &brokerv1.ExecRequest_Http{Http: r.proto()}}, r
}

// 06 Held requests: a request the gateway lets the broker hold waits for its rate group's token instead of being
// refused, runs once it is due, and leaves a log line saying so; the token it took ahead of time is gone, so a
// request after it that may not be held is refused behind it.
func TestHeldRequestWaitsForItsRateGroup(t *testing.T) {
	h, _ := holdHarness(t)
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", issueGet())), issueGet()), brokerv1.ExecResult_OK, "")
	req, r := h.heldReq(5*time.Second, 5*time.Second)
	start := time.Now()
	res := h.exec.Exec(h.ctx, req, r.body)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if took := time.Since(start); took < 90*time.Millisecond {
		t.Fatalf("a held request ran after %v, before its token was due (100 ms)", took)
	}
	if n := h.out.count(); n != 2 {
		t.Fatalf("%d requests sent, want 2", n)
	}
	logs := h.logs.String()
	if !strings.Contains(logs, `msg="request held for its rate"`) || !strings.Contains(logs, `reason="rate group"`) ||
		!strings.Contains(logs, "waited=100ms") {
		t.Fatalf("log: %s", logs)
	}
	res = h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", issueGet())), issueGet())
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if ms := res.Frame.GetRetryAfterMs(); ms != 200 {
		t.Fatalf("behind the held request: retry after %d ms, want 200", ms)
	}
}

// A held request is held only while its whole execution timeout still fits before its deadline: when its token is
// due later than that, it is refused at once (nothing sent, nothing taken from the group), and the log line says
// how long it waited for and how long it could be held.
func TestHeldRequestPastItsDeadlineIsRefused(t *testing.T) {
	h, groups := holdHarness(t)
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", issueGet())), issueGet()), brokerv1.ExecResult_OK, "")
	// 99 held calls queue ahead, so the next token is due in 10 s. The deadline runs in real time: what it leaves must
	// outlast a pause of the machine before the request is checked.
	for range 99 {
		if _, err := groups.CallWithin(h.con, groupManifest(h), "core", 1, "call", h.clock.Now(), time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	req, r := h.heldReq(8*time.Second, 5*time.Second) // asks 8 s, but the deadline leaves 5 s
	start := time.Now()
	res := h.exec.Exec(h.ctx, req, r.body)
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if took := time.Since(start); took >= 5*time.Second {
		t.Fatalf("refused after %v: a request that can't fit waits for nothing", took)
	}
	if ms := res.Frame.GetRetryAfterMs(); ms != 10_000 {
		t.Fatalf("retry after %d ms, want 10000", ms)
	}
	logs := h.logs.String()
	if !strings.Contains(logs, `msg="request refused: rate_limited"`) || !strings.Contains(logs, `reason="rate group"`) ||
		!strings.Contains(logs, "retry_after=10s") || strings.Contains(logs, "request held") {
		t.Fatalf("log: %s", logs)
	}
	if m := regexp.MustCompile(` hold=(\S+)`).FindStringSubmatch(logs); m == nil {
		t.Fatalf("no hold in the log: %s", logs)
	} else if d, err := time.ParseDuration(m[1]); err != nil || d <= 0 || d > 5*time.Second {
		t.Fatalf("hold %s: want the 5 s the deadline left, less than the 10 s wait", m[1])
	}
	// Nothing was taken: the group's next token is still 10 s away.
	req, r = h.heldReq(5*time.Second, 5*time.Second)
	h.clock.Advance(10 * time.Second)
	expectStatus(t, h.exec.Exec(h.ctx, req, r.body), brokerv1.ExecResult_OK, "")
	if n := h.out.count(); n != 2 {
		t.Fatalf("%d requests sent, want 2", n)
	}
	// Without hold_ms (a gateway before it, an unapproved run) nothing is held.
	req, r = h.heldReq(0, 5*time.Second)
	expectStatus(t, h.exec.Exec(h.ctx, req, r.body), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
}

// A held request ends when the broker stops (its context ends) before its token is due: refused rate_limited with
// reason "broker stopping", nothing sent, and its token given back.
func TestHeldRequestEndsWhenTheBrokerStops(t *testing.T) {
	h, groups := holdHarness(t)
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", issueGet())), issueGet()), brokerv1.ExecResult_OK, "")
	ctx, cancel := context.WithCancel(h.ctx)
	req, r := h.heldReq(20*time.Second, 20*time.Second)
	// Four held calls queue ahead of it, so its token is due in 500 ms.
	for range 4 {
		if _, err := groups.CallWithin(h.con, groupManifest(h), "core", 1, "call", h.clock.Now(), time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan verify.Result, 1)
	go func() { done <- h.exec.Exec(ctx, req, r.body) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	res := <-done
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if n := h.out.count(); n != 1 {
		t.Fatalf("%d requests sent, want 1", n)
	}
	if logs := h.logs.String(); !strings.Contains(logs, `reason="broker stopping"`) {
		t.Fatalf("log: %s", logs)
	}
	// Its token went back: the fifth token (500 ms) is free again, so a request held now is due then.
	if hd, err := groups.CallWithin(h.con, groupManifest(h), "core", 1, "call", h.clock.Now(), time.Minute); err != nil || hd.Wait != 500*time.Millisecond {
		t.Fatalf("after the stop: %v, wait %v", err, hd.Wait)
	}
}

// groupManifest is the connection's manifest as the executor charges it.
func groupManifest(h *harness) *manifest.Manifest {
	m, _ := h.state.Manifests().Get("github", 1)
	return &m.Manifest
}

// A held request the gateway cancels (its caller gave up) ends at once: refused rate_limited with reason
// "canceled", nothing sent, its token given back.
func TestHeldRequestEndsWhenTheGatewayCancelsIt(t *testing.T) {
	h, groups := holdHarness(t)
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "github.issue.get@1", issueGet())), issueGet()), brokerv1.ExecResult_OK, "")
	req, r := h.heldReq(20*time.Second, 20*time.Second)
	req.ExecId = "call_x.2"
	done := make(chan verify.Result, 1)
	go func() { done <- h.exec.Exec(h.ctx, req, r.body) }()
	deadline := time.Now().Add(5 * time.Second)
	for !h.exec.CancelHeld("call_x.2") {
		if time.Now().After(deadline) {
			t.Fatal("the request was never held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	expectStatus(t, <-done, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if n := h.out.count(); n != 1 {
		t.Fatalf("%d requests sent, want 1", n)
	}
	if logs := h.logs.String(); !strings.Contains(logs, `reason=canceled`) {
		t.Fatalf("log: %s", logs)
	}
	if hd, err := groups.CallWithin(h.con, groupManifest(h), "core", 1, "call", h.clock.Now(), time.Minute); err != nil || hd.Wait != 100*time.Millisecond {
		t.Fatalf("after the cancel: %v, wait %v", err, hd.Wait)
	}
	if h.exec.CancelHeld("call_x.2") {
		t.Fatal("a request that ended is still held")
	}
}
