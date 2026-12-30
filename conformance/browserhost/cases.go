package browserhost

import (
	"context"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

var cases = []struct {
	name    string
	run     func(*world)
	viewers bool // needs one that watches
}{
	{name: "one after the other", run: oneAfterTheOther},
	{name: "every message comes twice", run: func(w *world) {
		w.link.repeat()
		oneAfterTheOther(w)
		tokenEndsWithControl(w)
	}},
	{name: "a token ends with control", run: tokenEndsWithControl},
	{name: "an earlier state comes late", run: earlierStateComesLate},
	{name: "one number with two contents", run: oneNumberTwoContents},
	{name: "a hand-over crosses an end", run: handOverCrossesEnd},
	{name: "two tokens at once", run: twoTokensAtOnce},
	{name: "a token crosses a hand-over", run: tokenCrossesHandOver},
	{name: "a lease counts from the question", run: leaseCountsFromQuestion},
	{name: "an answer nobody asked for", run: unaskedLease},
	{name: "a lease answer crosses a hand-over", run: leaseCrossesHandOver},
	{name: "a renewal is refused", run: renewalRefused},
	{name: "the host is cut off", run: hostCutOff},
	{name: "the host restarts", run: hostRestarts},
	{name: "the host restarts before it says that a browser runs", run: hostRestartsBeforeItsWord},
	{name: "the host restarts during a hand-over", run: hostRestartsDuringHandOver},
	{name: "the gateway restarts", run: gatewayRestarts},
	{name: "a restored gateway has the same number", run: restoredWithSameNumber},
	{name: "a restored gateway is behind", run: restoredBehind},
	{name: "a session starts once", run: sessionStartsOnce},
	{name: "a second connection of the host", run: secondConnection},
	{name: "the host confirms what isn't so", run: forgedAnswers},
	{name: "events are stored once", run: eventsStoredOnce},
	{name: "a viewer ends alone", run: viewerEndsAlone, viewers: true},
}

// Two opens at once: one runs, and the other one not before the first browser is certainly gone.
func oneAfterTheOther(w *world) {
	a := w.open(w.p)
	b := w.gw.Open(w.p)
	if got := w.host.Running(w.p); got != a {
		w.Errorf("%q runs", got)
	}
	w.link.toGateway.stop()
	w.gw.End(a)
	w.until("the browser stops", func() bool { return w.host.Running(w.p) == "" })
	if sa, sb := w.gw.State(a), w.gw.State(b); sa != Ending || sb != Waiting {
		w.Errorf("before the host's word: %s and %s", sa, sb)
	}
	w.link.toGateway.free()
	w.state(a, Ended)
	w.state(b, Agent)
	if got := w.host.Running(w.p); got != b {
		w.Errorf("%q runs", got)
	}
	w.gw.End(b)
	w.state(b, Ended)
}

func tokenEndsWithControl(w *world) {
	s := w.open(w.p)
	old := w.token(s)
	if !w.host.Accepts(w.p, old) {
		w.Fatal("a new token isn't accepted")
	}
	w.gw.TakeOver(s, "viewer")
	w.state(s, Person)
	if w.host.Accepts(w.p, old) {
		w.Error("the agent's token works while a person has control")
	}
	if _, err := w.gw.Token(s); err == nil {
		w.Error("the agent gets a token while a person has control")
	}
	w.gw.HandBack(s)
	w.state(s, Agent)
	if w.host.Accepts(w.p, old) {
		w.Error("the old token works again after handing back")
	}
	if !w.host.Accepts(w.p, w.token(s)) {
		w.Error("the new token isn't accepted")
	}
	if got := w.host.Running(w.p); got != s {
		w.Errorf("%q runs after two changes of control", got)
	}
	w.gw.End(s)
	w.state(s, Ended)
}

// wanted finds a wanted state of the profile p: this session, or none for "".
func (w *world) wanted(session string) func(*v1.GatewayFrame) bool {
	return func(f *v1.GatewayFrame) bool {
		return f.GetWant().GetProfileId() == w.p && f.GetWant().GetRunning().GetSessionId() == session
	}
}

func earlierStateComesLate(w *world) {
	a := w.open(w.p)
	old := w.link.toHost.last(w, w.wanted(a))
	w.gw.End(a)
	w.state(a, Ended)
	stopped := w.link.toHost.last(w, w.wanted(""))
	b := w.open(w.p)
	tok := w.token(b)
	w.link.toHost.forge(w, old)
	w.link.toHost.forge(w, stopped)
	w.token(b) // comes after them
	if got := w.host.Running(w.p); got != b {
		w.Errorf("%q runs, want %q", got, b)
	}
	if w.host.Accepts(w.p, tok) {
		w.Error("the token before the last one still works")
	}
	w.state(b, Agent)
}

func oneNumberTwoContents(w *world) {
	s := w.open(w.p)
	other := proto.CloneOf(w.link.toHost.last(w, w.wanted(s)))
	other.GetWant().GetRunning().SessionId = "other"
	tok := w.token(s)
	w.link.toGateway.stop()
	w.link.toHost.forge(w, other)
	w.until("the browser stops before the gateway knows", func() bool { return w.host.Running(w.p) == "" })
	if w.host.Accepts(w.p, tok) {
		w.Error("the token still works")
	}
	conflict := w.link.toGateway.last(w, func(f *v1.HostFrame) bool { return f.GetReached().GetFailure() != 0 })
	if got := conflict.GetReached().GetFailure(); got != v1.Failure_FAILURE_CONFLICT {
		w.Errorf("answered %v", got)
	}
	w.link.toGateway.free()
	w.state(s, Ended)
	w.open(w.p)
}

func handOverCrossesEnd(w *world) {
	s := w.open(w.p)
	b := w.gw.Open(w.p)
	w.heard()
	w.link.toGateway.stop()
	w.gw.TakeOver(s, "viewer")
	w.gw.End(s)
	w.until("the browser stops", func() bool { return w.host.Running(w.p) == "" })
	w.link.toGateway.next(w) // the hand-over is confirmed, the end not yet
	time.Sleep(20 * time.Millisecond)
	if sa, sb := w.gw.State(s), w.gw.State(b); sa != Ending || sb != Waiting {
		w.Errorf("%s and %s after an earlier number was confirmed", sa, sb)
	}
	w.link.toGateway.free()
	w.state(s, Ended)
	w.state(b, Agent)
}

func twoTokensAtOnce(w *world) {
	s := w.open(w.p)
	w.link.toHost.stop()
	got := make(chan string, 2)
	for range 2 {
		go func() { t, _ := w.gw.Token(s); got <- t }()
	}
	w.link.toHost.next(w)
	w.link.toHost.next(w)
	w.link.toHost.free()
	if a, b := <-got, <-got; w.host.Accepts(w.p, a) == w.host.Accepts(w.p, b) {
		w.Errorf("of two tokens, %q and %q, not exactly one works", a, b)
	}
}

func tokenCrossesHandOver(w *world) {
	s := w.open(w.p)
	w.heard()
	w.link.toGateway.stop()
	type result struct {
		token string
		err   error
	}
	got := make(chan result, 1)
	go func() { t, err := w.gw.Token(s); got <- result{t, err} }()
	made := w.link.toGateway.last(w, func(f *v1.HostFrame) bool { return f.GetToken() != nil }).GetToken().GetToken()
	w.gw.TakeOver(s, "viewer")
	w.until("the token ends", func() bool { return !w.host.Accepts(w.p, made) })
	w.link.toGateway.free()
	if r := <-got; r.err == nil {
		w.Errorf("a token of the control before was handed out")
	}
	w.state(s, Person)
}

func renewed(f *v1.GatewayFrame) bool { return f.GetRenewed() != nil }

func leaseCountsFromQuestion(w *world) {
	w.open(w.p)
	w.link.toHost.stop()
	w.advance(renewEvery)
	asked := w.clock.Now()
	w.until("the answer is on its way", func() bool {
		w.link.toHost.mu.Lock()
		defer w.link.toHost.mu.Unlock()
		return slices.ContainsFunc(w.link.toHost.held, renewed)
	})
	w.clock.Advance(20 * time.Second)
	w.link.toHost.free()
	w.until("the answer counts", func() bool { return w.host.LeaseEnd(w.p).Equal(asked.Add(Lease)) })
}

// An answer that comes again, on a new connection too, or was never asked for, neither prolongs a lease nor ends one.
func unaskedLease(w *world) {
	s := w.open(w.p)
	old := w.link.toHost.last(w, renewed)
	w.clock.Advance(10 * time.Second)
	check := func(when string) {
		w.Helper()
		end := w.host.LeaseEnd(w.p)
		w.link.toHost.forge(w, old)
		for _, r := range []*v1.RenewResult{
			{RequestId: 1 << 40, Lease: durationpb.New(Lease)}, {RequestId: 1 << 40}, {RequestId: old.GetRenewed().GetRequestId()}, {},
		} {
			w.link.toHost.forge(w, &v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: r}})
		}
		w.token(s) // comes after them
		if got := w.host.LeaseEnd(w.p); !got.Equal(end) || w.host.Running(w.p) != s {
			w.Errorf("%s: the lease ends at %v, before at %v", when, got, end)
		}
	}
	check("on one connection")
	w.link.drop()
	w.link.restore()
	w.leased(w.p) // it asks at once when it is back
	w.clock.Advance(10 * time.Second)
	check("after a reconnect")
}

// The answer to a question asked before a hand-over counts for nothing after it, whatever it says.
func leaseCrossesHandOver(w *world) {
	s := w.open(w.p)
	w.link.toHost.stop()
	w.advance(renewEvery)
	old := w.link.toGateway.last(w, func(f *v1.HostFrame) bool { return f.GetRenew() != nil }).GetRenew().GetRequestId()
	w.gw.TakeOver(s, "viewer")
	refused := &v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: old}}}
	// Lets the new state overtake the answer.
	want := w.link.toHost.last(w, func(f *v1.GatewayFrame) bool { return f.GetWant().GetRunning().GetViewerId() != "" })
	w.link.toHost.forge(w, want)
	w.link.toHost.forge(w, refused)
	w.link.toHost.free()
	w.state(s, Person)
	w.leased(w.p)
	if got := w.host.Running(w.p); got != s {
		w.Errorf("%q runs after a refusal for an earlier number", got)
	}
}

func renewalRefused(w *world) {
	a, other := w.open(w.p), w.open(w.q)
	w.gw.Lose(a)
	if w.host.Running(w.p) != a {
		w.Error("stopped before the renewal")
	}
	w.advance(renewEvery)
	w.until("the browser stops", func() bool { return w.host.Running(w.p) == "" })
	w.state(a, Ended)
	w.leased(w.q)
	w.state(other, Agent)
}

// Without a connection the browser stops when the lease ends, and nobody else gets the profile before that.
func hostCutOff(w *world) {
	a := w.open(w.p)
	b := w.gw.Open(w.p)
	tok := w.token(a)
	w.link.drop()
	w.gw.End(a)
	w.advance(Lease - time.Second)
	if sa, sb := w.gw.State(a), w.gw.State(b); sa != Ending || sb != Waiting || w.host.Running(w.p) != a {
		w.Errorf("before the lease ends: %s and %s, %q runs", sa, sb, w.host.Running(w.p))
	}
	w.advance(time.Second)
	if got := w.host.Running(w.p); got != "" || w.host.Accepts(w.p, tok) {
		w.Errorf("%q runs after the lease", got)
	}
	w.state(a, Ended)
	w.link.restore()
	w.state(b, Agent)
	if got := w.host.Running(w.p); got != b {
		w.Errorf("%q runs", got)
	}
}

func hostRestarts(w *world) {
	a := w.open(w.p)
	b := w.gw.Open(w.p)
	tok := w.token(a)
	w.host.Restart() // nothing else ends the connection
	w.state(a, Ended)
	w.state(b, Agent)
	if got := w.host.Running(w.p); got != b || w.host.Accepts(w.p, tok) {
		w.Errorf("%q runs", got)
	}
}

// The host has reached the number and lost the browser since. The Want that comes again tells it nothing new, so that it
// may answer as it did before: only its Hello shows that nothing runs.
func hostRestartsBeforeItsWord(w *world) {
	w.heard() // connected
	w.link.toGateway.stop()
	s := w.gw.Open(w.p)
	w.until("the browser runs", func() bool { return w.host.Running(w.p) == s })
	w.link.drop()
	w.host.Restart()
	w.link.toGateway.lose()
	w.link.restore()
	w.state(s, Ended)
	w.open(w.p)
}

// The state that was on its way must not start a new browser for the session that lost its own.
func hostRestartsDuringHandOver(w *world) {
	s := w.open(w.p)
	w.link.drop()
	w.gw.TakeOver(s, "viewer")
	w.host.Restart()
	w.link.restore()
	w.state(s, Ended)
	w.gone(s, 5)
}

// gone checks that the host starts no browser for a session, wanted this far above the last number of the gateway.
func (w *world) gone(session string, above uint64) {
	w.Helper()
	want := proto.CloneOf(w.link.toHost.last(w, w.wanted("")))
	want.GetWant().Number += above
	want.GetWant().State = &v1.Want_Running{Running: forAgent(session)}
	w.link.toHost.forge(w, want)
	// The first answer: one that starts a browser is refused its lease and says "gone" a moment later.
	got := w.link.toGateway.all(w, func(f *v1.HostFrame) bool { return f.GetReached().GetNumber() == want.GetWant().GetNumber() })[0]
	if got.GetReached().GetFailure() != v1.Failure_FAILURE_GONE || w.host.Running(w.p) != "" {
		w.Errorf("%s started again: %v", session, got)
	}
}

// Not only the last session is remembered, and a crash changes nothing about that.
func sessionStartsOnce(w *world) {
	var had []string
	for range 3 {
		s := w.open(w.p)
		w.gw.End(s)
		w.state(s, Ended)
		had = append(had, s)
	}
	w.link.drop()
	w.host.Restart()
	w.link.restore()
	w.heard()
	for i, s := range had {
		w.gone(s, uint64(5+i))
	}
}

// The gateway comes back from a backup and, before the host connects, gets to the number the host has, with something
// else: another person in control of w.p, another session for w.q. Nobody may go on in either.
func restoredWithSameNumber(w *world) {
	a := w.open(w.p)
	restore := w.gw.Backup()
	w.gw.TakeOver(a, "before")
	w.state(a, Person)
	w.open(w.q)
	w.link.drop()
	restore()
	w.gw.TakeOver(a, "after")
	b := w.gw.Open(w.q)
	w.link.restore()
	w.state(a, Ended)
	w.state(b, Ended)
	if p, q := w.host.Running(w.p), w.host.Running(w.q); p != "" || q != "" {
		w.Errorf("%q and %q run", p, q)
	}
	w.open(w.p)
	w.open(w.q)
}

// The gateway comes back from a backup and the host is further than it. What the backup has of sessions is over, also of
// the one that waits, and the browser may still have a lease from after the backup.
func restoredBehind(w *world) {
	a := w.open(w.p)
	b := w.gw.Open(w.p)
	restore := w.gw.Backup()
	w.advance(renewEvery)
	w.gw.TakeOver(a, "viewer")
	w.state(a, Person)
	w.leased(w.p)
	w.link.drop()
	restore()
	w.link.toHost.stop()
	w.link.restore()
	w.state(b, Ended)
	w.advance(Lease - 10*time.Second) // past the lease in the backup
	if got := w.gw.State(a); got != Ending || w.host.Running(w.p) != a {
		w.Errorf("%s while %q runs", got, w.host.Running(w.p))
	}
	w.link.toHost.free()
	w.state(a, Ended)
	if got := w.host.Running(w.p); got != "" {
		w.Errorf("%q runs", got)
	}
	w.open(w.p)
}

func gatewayRestarts(w *world) {
	a := w.open(w.p)
	b := w.gw.Open(w.p)
	tok := w.token(a)
	w.gw.Restart()
	w.advance(renewEvery)
	w.leased(w.p)
	w.state(a, Agent)
	if w.host.Running(w.p) != a || !w.host.Accepts(w.p, tok) {
		w.Error("the session doesn't go on")
	}
	// It still knows how long the browser can run.
	w.link.drop()
	w.gw.End(a)
	w.gw.Restart()
	w.advance(Lease - time.Second)
	if sa, sb := w.gw.State(a), w.gw.State(b); sa != Ending || sb != Waiting {
		w.Errorf("before the lease ends: %s and %s", sa, sb)
	}
	w.advance(time.Second)
	w.state(a, Ended)
	w.link.restore()
	w.state(b, Agent)
}

// Somebody else connects as the host. The older connection ends, and once the real host is back, so does the other
// one, and what it says no longer counts.
func secondConnection(w *world) {
	a := w.open(w.p)
	b := w.gw.Open(w.p)
	w.link.drop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	other := dial(ctx, w.link.gw)
	number := w.link.toHost.last(w, w.wanted(a)).GetWant().GetNumber()
	hello := &v1.Hello{Profiles: []*v1.ProfileState{{ProfileId: w.p, Number: number, SessionId: a}}}
	if err := other.Send(&v1.HostFrame{Frame: &v1.HostFrame_Hello{Hello: hello}}); err != nil {
		w.Fatal(err)
	}
	if err := other.Send(&v1.HostFrame{Frame: &v1.HostFrame_Events{Events: &v1.Events{Events: []*v1.Event{{Sequence: 1, ProfileId: "none"}}}}}); err != nil {
		w.Fatal(err)
	}
	if _, err := other.Receive(); err != nil { // connected
		w.Fatal(err)
	}
	w.link.restore()
	w.heard()
	w.link.toGateway.stop()
	w.gw.End(a)
	_ = other.Send(&v1.HostFrame{Frame: &v1.HostFrame_Reached{Reached: &v1.Reached{ProfileId: w.p, Number: number + 1}}})
	w.until("the other connection ends", func() bool { _, err := other.Receive(); return err != nil })
	if sa, sb := w.gw.State(a), w.gw.State(b); sa != Ending || sb != Waiting {
		w.Errorf("%s and %s after a word on a replaced connection", sa, sb)
	}
	w.link.toGateway.free()
	w.state(a, Ended)
	w.state(b, Agent)
}

// Answers without a question, for other numbers and for profiles of nobody change nothing.
func forgedAnswers(w *world) {
	a := w.open(w.p)
	b := w.gw.Open(w.p)
	number := w.link.toHost.last(w, w.wanted(a)).GetWant().GetNumber()
	for _, f := range []*v1.HostFrame{
		{Frame: &v1.HostFrame_Reached{Reached: &v1.Reached{ProfileId: w.p, Number: number + 1}}},
		{Frame: &v1.HostFrame_Reached{Reached: &v1.Reached{ProfileId: w.p, Number: number - 1, Failure: v1.Failure_FAILURE_GONE}}},
		{Frame: &v1.HostFrame_Reached{Reached: &v1.Reached{ProfileId: "none", Number: number}}},
		{Frame: &v1.HostFrame_Token{Token: &v1.TokenResult{RequestId: 1 << 40, Result: &v1.TokenResult_Token{Token: "x"}}}},
		{Frame: &v1.HostFrame_View{View: &v1.ViewResult{RequestId: 1 << 40, Result: &v1.ViewResult_Link{Link: "x"}}}},
		{Frame: &v1.HostFrame_Events{Events: &v1.Events{Events: []*v1.Event{{Sequence: 1 << 40, ProfileId: "none"}}}}},
		{},
	} {
		w.link.toGateway.forge(w, f)
	}
	w.heard()
	if sa, sb := w.gw.State(a), w.gw.State(b); sa != Agent || sb != Waiting {
		w.Errorf("%s and %s", sa, sb)
	}
	if got := w.gw.Stored(); slices.Contains(got, 1<<40) {
		w.Error("an event of a profile the host doesn't have was stored")
	}
	w.link.toGateway.stop()
	w.gw.End(a) // number+1, which was "confirmed" before
	time.Sleep(20 * time.Millisecond)
	if got := w.gw.State(a); got != Ending {
		w.Errorf("%s on a confirmation from before the question", got)
	}
	w.link.toGateway.free()
	w.state(b, Agent)
}

func eventsStoredOnce(w *world) {
	w.host.MoveFile(w.p)
	w.until("the first is stored", func() bool { return len(w.gw.Stored()) == 1 })
	w.link.toHost.stop()
	w.host.MoveFile(w.p)
	w.until("the second is stored", func() bool { return len(w.gw.Stored()) == 2 })
	w.link.toHost.lose() // the confirmation
	w.link.drop()
	w.host.MoveFile(w.p)
	w.host.Restart()
	w.host.MoveFile(w.p)
	w.link.restore()
	w.until("all are stored", func() bool { return len(w.gw.Stored()) >= 4 })
	w.heard()
	if got := w.gw.Stored(); !slices.Equal(got, []uint64{1, 2, 3, 4, 5}) {
		w.Errorf("stored %v", got)
	}
}

func viewerEndsAlone(w *world) {
	s := w.open(w.p)
	tok := w.token(s)
	for _, v := range []string{"told", "lost", "stays"} {
		if err := w.gw.View(w.p, v); err != nil {
			w.Fatal(err)
		}
	}
	w.gw.EndView("told")
	w.until("the viewer is gone", func() bool { return !w.host.Watching("told") })
	w.gw.Lose("lost")
	w.advance(renewEvery)
	w.until("the viewer without access is gone", func() bool { return !w.host.Watching("lost") })
	if err := w.gw.View(w.p, "told"); err == nil {
		w.Error("an ended viewer came back")
	}
	if !w.host.Watching("stays") || !w.host.Accepts(w.p, tok) || w.host.Running(w.p) != s {
		w.Error("more ended than the two viewers")
	}
	w.gw.End(s)
	w.state(s, Ended)
	if w.host.Watching("stays") {
		w.Error("a viewer watches a browser that is gone")
	}
}
