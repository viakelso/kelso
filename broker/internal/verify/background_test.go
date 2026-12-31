package verify_test

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

const (
	backgroundRead = "github.issue.get@1"
	ordinaryCall   = ceiling.OpRawHTTP // on the same route, so it draws from the same rate group
)

// backgroundHarness is a harness whose github.issue.get is background work in group, a connection of it with the ceiling
// rate, and a function that sends one request of an op there. Raw requests on no op's route have a group of their own.
func backgroundHarness(t *testing.T, group manifest.RateGroup, rate brokerlocal.Rate) (*harness, string, func(op string) verify.Result) {
	t.Helper()
	h, _ := groupsHarness(t, func(m *manifest.Manifest) {
		m.RateGroups = map[string]manifest.RateGroup{"core": group, "other": {RPS: 1000, Burst: 1000}}
		m.Raw.RateGroup, m.Raw.PrefixRateGroups = "other", nil
		for i := range m.Ops {
			m.Ops[i].RateGroup = "core"
			m.Ops[i].Background = m.Ops[i].ID == "github.issue.get"
		}
	})
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"github.*"}, Raw: brokerlocal.TierAllow,
		MCP: brokerlocal.TierDeny, Rate: rate}
	rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &c, AllowSharedAccount: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
		Secret: []byte(h.secret)}); err != nil {
		t.Fatal(err)
	}
	return h, rec.ID, func(op string) verify.Result {
		r := issueGet()
		return h.execHTTP(h.sign(h.gk, h.baseGrant(rec.ID, op, r)), r)
	}
}

func defaultRate() brokerlocal.Rate { return brokerlocal.DefaultCreationCap().Rate }

// However many background reads a connection at the default ceiling asks for at once, the ordinary calls after them find
// their half of its burst, or of the group's when that is smaller. A read that the group refuses costs the connection
// nothing.
func TestBackgroundBurstLeavesTheConnectionToCalls(t *testing.T) {
	for name, c := range map[string]struct {
		group            manifest.RateGroup
		asked, ran, left int
	}{
		"small group": {manifest.RateGroup{RPS: 1, Burst: 4}, 20, 2, 2},
		"large group": {manifest.RateGroup{RPS: 1, Burst: 50}, 60, 10, 10},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, send := backgroundHarness(t, c.group, defaultRate())
			for i := range c.asked {
				if i < c.ran {
					expectStatus(t, send(backgroundRead), brokerv1.ExecResult_OK, "")
					continue
				}
				res := send(backgroundRead)
				expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
				if res.Frame.GetRetryAfterMs() == 0 {
					t.Fatal("a refusal without a wait")
				}
			}
			for range c.left {
				expectStatus(t, send(ordinaryCall), brokerv1.ExecResult_OK, "")
			}
			if n := h.out.count(); n != c.ran+c.left {
				t.Fatalf("%d requests sent, want %d", n, c.ran+c.left)
			}
		})
	}
}

// A read refused by its group gives the connection's token back: the connection's whole burst less the reads that ran is
// there for calls of another group.
func TestBackgroundRefusedByItsGroupCostsTheConnectionNothing(t *testing.T) {
	h, con, send := backgroundHarness(t, manifest.RateGroup{RPS: 0.001, Burst: 4}, defaultRate())
	for i := range 20 {
		if got, ok := send(backgroundRead).Frame.GetStatus(), i < 2; (got == brokerv1.ExecResult_OK) != ok {
			t.Fatalf("read %d: %v", i, got)
		}
	}
	r := issueGet()
	r.url = "https://api.github.com/repos/acme/app/commits" // no op's route
	for i := range 18 {
		if res := h.execHTTP(h.sign(h.gk, h.baseGrant(con, ceiling.OpRawHTTP, r)), r); res.Frame.GetStatus() != brokerv1.ExecResult_OK {
			t.Fatalf("call %d: %v %s", i, res.Frame.GetStatus(), res.Frame.GetRefusal())
		}
	}
}

// A reader that asks ten times a second for ten minutes gets half of the connection's rate, and a call a second beside it
// is never refused.
func TestBackgroundReaderLeavesCallsTheirRate(t *testing.T) {
	h, _, send := backgroundHarness(t, manifest.RateGroup{RPS: 10, Burst: 100}, defaultRate())
	read := 0
	for i := range 6000 {
		if send(backgroundRead).Frame.GetStatus() == brokerv1.ExecResult_OK {
			read++
		}
		if i%10 == 9 {
			expectStatus(t, send(ordinaryCall), brokerv1.ExecResult_OK, "")
		}
		h.clock.Advance(100 * time.Millisecond)
	}
	if math.Abs(float64(read)-1500) > 15 {
		t.Fatalf("%d background reads in 600 s at 5 a second, want about 1500", read)
	}
}

// Background reads that wait for a slow service leave a slot to a call.
func TestBackgroundReadsLeaveASlot(t *testing.T) {
	h, _, send := backgroundHarness(t, manifest.RateGroup{RPS: 10, Burst: 100}, defaultRate())
	started, finish := make(chan struct{}, 8), make(chan struct{})
	h.out.answer = func(verify.Call, []byte) (*verify.Response, error) {
		started <- struct{}{}
		<-finish
		return &verify.Response{Status: 200, Body: []byte("{}")}, nil
	}
	done := make(chan verify.Result, 8)
	var sends sync.WaitGroup
	for range 3 {
		sends.Go(func() { done <- send(backgroundRead) })
	}
	for range 3 {
		<-started
	}
	// next sends one more request: whether it reached the service, or else its refusal.
	next := func(op string) (bool, string) {
		sends.Go(func() { done <- send(op) })
		select {
		case <-started:
			return true, ""
		case res := <-done:
			return false, res.Frame.GetRefusal()
		}
	}
	if sent, refusal := next(backgroundRead); sent || refusal != grant.RefusalRateLimited {
		t.Errorf("a fourth read: sent %v, refusal %q", sent, refusal)
	}
	if sent, refusal := next(ordinaryCall); !sent {
		t.Errorf("a call beside three reads: %s", refusal)
	}
	close(finish)
	sends.Wait()
}

// An approved read isn't held for the connection's rate either: a held request takes a token ahead of its time, and calls
// after it would wait behind it.
func TestBackgroundReadIsNotHeldForTheConnection(t *testing.T) {
	h, con, send := backgroundHarness(t, manifest.RateGroup{RPS: 100, Burst: 1000}, brokerlocal.Rate{RPS: 1, Burst: 2, Concurrency: 4})
	for range 2 {
		expectStatus(t, send(ordinaryCall), brokerv1.ExecResult_OK, "")
	}
	req, r := h.heldReq(5*time.Second, 5*time.Second)
	req.Grant = h.sign(h.gk, h.baseGrant(con, backgroundRead, r))
	res := h.exec.Exec(h.ctx, req, r.body)
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if ms := res.Frame.GetRetryAfterMs(); ms != 2000 { // one request above the one that stays for calls
		t.Fatalf("retry_after_ms %d, want 2000", ms)
	}
	h.clock.Advance(time.Second)
	expectStatus(t, send(ordinaryCall), brokerv1.ExecResult_OK, "")
	if n := h.out.count(); n != 3 {
		t.Fatalf("%d requests sent, want 3", n)
	}
}

// A ceiling without a rate refuses background work for good and names the setting, instead of a wait that never helps.
// Ordinary calls use up its burst.
func TestBackgroundReadWithoutRoomNamesTheSetting(t *testing.T) {
	h, _, send := backgroundHarness(t, manifest.RateGroup{RPS: 10, Burst: 100}, brokerlocal.Rate{RPS: 0, Burst: 20, Concurrency: 4})
	res := send(backgroundRead)
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied)
	if d := res.Frame.GetRefusalDetail(); !strings.Contains(d, "rps must be at least 1") || res.Frame.GetRetryAfterMs() != 0 {
		t.Fatalf("detail %q, retry_after_ms %d", d, res.Frame.GetRetryAfterMs())
	}
	if n := h.out.count(); n != 0 {
		t.Fatalf("%d requests sent, want none", n)
	}
	expectStatus(t, send(ordinaryCall), brokerv1.ExecResult_OK, "")
}

// With any burst, of the service's group or of a ceiling somebody set, a reader that waits as told gets half of the rate
// and no more, and a call that was refused gets its turn when it was told to, before the reader.
func TestBackgroundReadGetsItsTurnWithASmallBurst(t *testing.T) {
	for _, burst := range []uint{1, 2, 4} {
		tight := brokerlocal.Rate{RPS: 1, Burst: burst, Concurrency: 4}
		for name, c := range map[string]struct {
			group manifest.RateGroup
			rate  brokerlocal.Rate
		}{
			"group":                  {manifest.RateGroup{RPS: 1, Burst: float64(burst)}, defaultRate()},
			"group, small share":     {manifest.RateGroup{RPS: 1, Burst: float64(burst), PollShare: 0.1}, defaultRate()},
			"ceiling":                {manifest.RateGroup{RPS: 10, Burst: 100}, tight},
			"group with the ceiling": {manifest.RateGroup{RPS: 5, Burst: 4, CeilingRate: true}, tight},
		} {
			t.Run(fmt.Sprintf("%s, burst %d", name, burst), func(t *testing.T) {
				h, _, send := backgroundHarness(t, c.group, c.rate)
				reads := func(d time.Duration) (n int) {
					for end := h.clock.Now().Add(d); h.clock.Now().Before(end); {
						res := send(backgroundRead)
						if res.Frame.GetStatus() == brokerv1.ExecResult_OK {
							n++
							continue
						}
						expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
						h.clock.Advance(time.Duration(res.Frame.GetRetryAfterMs()) * time.Millisecond)
					}
					return n
				}
				if n := reads(100 * time.Second); n < 49 || n > 53 {
					t.Fatalf("%d reads in 100 s at one a second", n)
				}
				var res verify.Result
				for res = send(ordinaryCall); res.Frame.GetStatus() == brokerv1.ExecResult_OK; {
					res = send(ordinaryCall)
				}
				expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
				h.clock.Advance(time.Duration(res.Frame.GetRetryAfterMs()) * time.Millisecond)
				expectStatus(t, send(backgroundRead), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
				expectStatus(t, send(ordinaryCall), brokerv1.ExecResult_OK, "")
				if n := reads(100 * time.Second); n < 47 {
					t.Fatalf("%d reads in the 100 s after the call", n)
				}
				// A call that never comes back holds the reader up only for a while.
				for send(ordinaryCall).Frame.GetStatus() == brokerv1.ExecResult_OK {
				}
				if n := reads(100 * time.Second); n < 44 {
					t.Fatalf("%d reads in the 100 s after a call that gave up", n)
				}
			})
		}
	}
}

// A connection with one request at a time: a background read takes the only slot when nothing runs, a call beside it waits
// until it ends, and a call that waits for the slot goes first.
func TestBackgroundReadTakesTheOnlySlotLast(t *testing.T) {
	h, _, send := backgroundHarness(t, manifest.RateGroup{RPS: 10, Burst: 100}, brokerlocal.Rate{RPS: 5, Burst: 20, Concurrency: 1})
	started, finish := make(chan struct{}, 1), make(chan struct{})
	h.out.answer = func(verify.Call, []byte) (*verify.Response, error) {
		started <- struct{}{}
		<-finish
		return &verify.Response{Status: 200, Body: []byte("{}")}, nil
	}
	refused := func(op string) {
		t.Helper()
		done := make(chan verify.Result, 1)
		go func() { done <- send(op) }()
		var res verify.Result
		select {
		case <-started:
			close(finish)
			t.Fatalf("%s was sent", op)
		case res = <-done:
		}
		expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
		if ms := res.Frame.GetRetryAfterMs(); int64(ms) != ceiling.BusyRetry.Milliseconds() {
			t.Fatalf("retry_after_ms %d", ms)
		}
	}
	// runs sends a request, does during while the service works on it, and lets it end.
	runs := func(op string, during func()) {
		t.Helper()
		done := make(chan verify.Result, 1)
		go func() { done <- send(op) }()
		select {
		case <-started:
		case res := <-done:
			t.Fatalf("%s: %v %s", op, res.Frame.GetStatus(), res.Frame.GetRefusal())
		}
		during()
		finish <- struct{}{}
		expectStatus(t, <-done, brokerv1.ExecResult_OK, "")
	}
	runs(backgroundRead, func() { refused(ordinaryCall) }) // the slot is free
	refused(backgroundRead)                                // the call waits for it
	runs(ordinaryCall, func() { refused(backgroundRead) })
	runs(backgroundRead, func() { refused(ordinaryCall) })
	h.clock.Advance(time.Minute) // that call gave up
	runs(backgroundRead, func() {})
}

// A reader that ordinary calls keep out for long is told so, beside the wait: otherwise it can't tell a busy moment from a
// connection without room for it. It asks as it is told to.
func TestBackgroundReadSaysItGotNoRoomForLong(t *testing.T) {
	group, limit := manifest.RateGroup{RPS: 1, Burst: 4}, brokerlocal.Rate{RPS: 1, Burst: 4, Concurrency: 4}
	wide := manifest.RateGroup{RPS: 100, Burst: 1000}
	for name, c := range map[string]struct {
		group manifest.RateGroup
		rate  brokerlocal.Rate
	}{"the group": {group, defaultRate()}, "the connection": {wide, limit}} {
		t.Run(name, func(t *testing.T) {
			h, _, send := backgroundHarness(t, c.group, c.rate)
			// busy lets calls take everything for d and returns what a read is told at the end.
			busy := func(d time.Duration) string {
				t.Helper()
				detail := ""
				for end := h.clock.Now().Add(d); h.clock.Now().Before(end); h.clock.Advance(time.Second) {
					res := send(ordinaryCall)
					for ; res.Frame.GetStatus() == brokerv1.ExecResult_OK; res = send(ordinaryCall) {
					}
					if d := res.Frame.GetRefusalDetail(); d != "" {
						t.Fatalf("a call is told %q", d)
					}
					res = send(backgroundRead)
					expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
					if res.Frame.GetRetryAfterMs() == 0 {
						t.Fatal("no wait")
					}
					detail = res.Frame.GetRefusalDetail()
				}
				return detail
			}
			if d := busy(55 * time.Second); d != "" {
				t.Fatalf("within a minute: %q", d)
			}
			if d := busy(130 * time.Second); d != "no background read of this connection has got through since one was refused 3 min ago" {
				t.Fatalf("after three minutes: %q", d)
			}
			h.clock.Advance(4 * time.Second) // the calls pause
			expectStatus(t, send(backgroundRead), brokerv1.ExecResult_OK, "")
			if d := busy(55 * time.Second); d != "" {
				t.Fatalf("within a minute after one got through: %q", d)
			}
			if d := busy(60 * time.Second); d == "" {
				t.Fatal("nothing said the second time")
			}
			// Nobody asks for a while. The next read isn't told that it waited.
			h.clock.Advance(3 * time.Hour)
			if d := busy(55 * time.Second); d != "" {
				t.Fatalf("after a pause: %q", d)
			}
		})
	}
}

// A slow service tells a long wait. A read that asks again before it is over is kept out by its own share, not by others.
func TestBackgroundReadThatComesTooEarlyIsNotToldOfOthers(t *testing.T) {
	h, _, send := backgroundHarness(t, manifest.RateGroup{RPS: 0.004, Burst: 2}, defaultRate())
	expectStatus(t, send(backgroundRead), brokerv1.ExecResult_OK, "")
	for range 48 { // 480 of the 500 s it is told
		res := send(backgroundRead)
		expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
		if d := res.Frame.GetRefusalDetail(); d != "" {
			t.Fatalf("told %q", d)
		}
		h.clock.Advance(10 * time.Second)
	}
	h.clock.Advance(20 * time.Second)
	expectStatus(t, send(backgroundRead), brokerv1.ExecResult_OK, "")
}

// Whoever backs off furthest waits longest, and is told so too.
func TestBackgroundReadThatAsksRarelyIsTold(t *testing.T) {
	h, _, send := backgroundHarness(t, manifest.RateGroup{RPS: 1, Burst: 4}, defaultRate())
	for hour := range 4 {
		for send(ordinaryCall).Frame.GetStatus() == brokerv1.ExecResult_OK {
		}
		res := send(backgroundRead)
		expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
		if d := res.Frame.GetRefusalDetail(); (d != "") != (hour > 0) {
			t.Fatalf("hour %d: %q", hour, d)
		}
		h.clock.Advance(time.Hour)
	}
}
