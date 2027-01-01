package browserhost

import (
	"context"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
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
	{name: "a token from before a person had control", run: tokenFromBeforeAPerson},
	{name: "no lease before the first answer", run: noLeaseBeforeAnswer},
	{name: "a lease counts from the question", run: leaseCountsFromQuestion},
	{name: "a lease is too long", run: leaseTooLong},
	{name: "a lease of less than nothing", run: leaseOfLessThanNothing},
	{name: "the gateway never answers", run: gatewayNeverAnswers},
	{name: "half of the answers get lost", run: halfTheAnswersGetLost},
	{name: "other hosts in a hand-over", run: otherHosts},
	{name: "sessions end with questions open", run: endsWithQuestionsOpen},
	{name: "a yes comes after the lease", run: yesAfterTheLease},
	{name: "an answer nobody asked for", run: unaskedLease},
	{name: "a lease answer crosses a hand-over", run: leaseCrossesHandOver},
	{name: "a lease answer crosses two hand-overs", run: leaseCrossesTwoHandOvers},
	{name: "a question for an earlier number", run: questionForEarlierNumber},
	{name: "a renewal is refused", run: renewalRefused},
	{name: "the host is cut off", run: hostCutOff},
	{name: "the host restarts", run: hostRestarts},
	{name: "the host restarts before it says that a browser runs", run: hostRestartsBeforeItsWord},
	{name: "the host restarts during a hand-over", run: hostRestartsDuringHandOver},
	{name: "the host comes back with an old copy", run: hostWithOldCopy},
	{name: "the gateway restarts", run: gatewayRestarts},
	{name: "a restored gateway has the same number", run: restoredWithSameNumber},
	{name: "a restored gateway is behind", run: restoredBehind},
	{name: "a session starts once", run: sessionStartsOnce},
	{name: "a second connection of the host", run: secondConnection},
	{name: "the host confirms what isn't so", run: forgedAnswers},
	{name: "events are stored once", run: eventsStoredOnce},
	{name: "a refused event isn't confirmed", run: refusedEventNotConfirmed},
	{name: "events of what the gateway doesn't know", run: eventsOfTheUnknown},
	{name: "a restored gateway has lost events", run: restoredWithoutEvents},
	{name: "a restored gateway has lost a session with an event", run: restoredWithoutTheSession},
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

// The agent has control again when the token comes, but the host has ended that token.
func tokenFromBeforeAPerson(w *world) {
	s := w.open(w.p)
	w.heard()
	w.link.toGateway.stop()
	got := make(chan error, 1)
	go func() { _, err := w.gw.Token(s); got <- err }()
	w.link.toGateway.last(w, func(f *v1.HostFrame) bool { return f.GetToken() != nil })
	// The host's word on each change overtakes the token.
	number := w.link.toHost.last(w, w.wanted(s)).GetWant().GetNumber()
	word := func(n uint64) {
		w.link.toGateway.forge(w, w.link.toGateway.last(w, func(f *v1.HostFrame) bool { return f.GetReached().GetNumber() == n }))
	}
	w.gw.TakeOver(s, "viewer")
	word(number + 1)
	w.state(s, Person)
	w.gw.HandBack(s)
	word(number + 2)
	w.state(s, Agent)
	w.link.toGateway.free()
	if <-got == nil {
		w.Error("a token was handed out that the host has ended")
	}
}

func renewed(f *v1.GatewayFrame) bool { return f.GetRenewed() != nil }

// A browser gets no way out before the gateway has said yes once.
func noLeaseBeforeAnswer(w *world) {
	w.heard() // connected
	w.link.toHost.stop()
	s := w.gw.Open(w.p)
	asked := w.clock.Now()
	w.link.toHost.forge(w, w.link.toHost.last(w, w.wanted(s)))
	w.link.toHost.last(w, renewed) // the answer is held back
	if got := w.host.LeaseEnd(w.p); w.host.Running(w.p) != s || !got.IsZero() {
		w.Errorf("%q runs, with a lease until %v", w.host.Running(w.p), got)
	}
	w.clock.Advance(20 * time.Second)
	w.link.toHost.free()
	w.until("the answer counts", func() bool { return w.host.LeaseEnd(w.p).Equal(asked.Add(Lease)) })
}

// askedAnew has the host ask for a renewal, and holds the answer back. It returns the question.
func (w *world) askedAnew() (id uint64) {
	w.Helper()
	w.link.toHost.stop()
	before := w.link.toGateway.last(w, func(f *v1.HostFrame) bool { return f.GetRenew() != nil }).GetRenew().GetRequestId()
	w.advance(renewEvery)
	return w.link.toGateway.last(w, func(f *v1.HostFrame) bool { return f.GetRenew().GetRequestId() > before }).GetRenew().GetRequestId()
}

// The gateway has no such lease to give, so nobody can say what it meant.
func leaseTooLong(w *world) {
	for _, d := range []*durationpb.Duration{durationpb.New(Lease + 1), durationpb.New(5 * Lease), {Seconds: 60, Nanos: -1}, {Seconds: 1 << 40}} {
		w.endsOn(&v1.RenewResult{Lease: d})
	}
}

// Whatever it was meant to say, it isn't a yes.
func leaseOfLessThanNothing(w *world) {
	for _, d := range []time.Duration{0, -time.Minute} {
		w.endsOn(&v1.RenewResult{Lease: durationpb.New(d)})
	}
}

// endsOn opens a session and checks that this answer to a renewal ends it.
func (w *world) endsOn(r *v1.RenewResult) {
	w.Helper()
	s := w.open(w.p)
	r.RequestId = w.askedAnew()
	w.link.toHost.forge(w, &v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: r}})
	w.until("the browser stops", func() bool { return w.host.Running(w.p) == "" })
	w.link.toHost.free()
	w.state(s, Ended)
}

// The link is up and takes every question, but no answer comes. The session doesn't wait for ever, and the questions don't
// pile up. A late answer brings nothing back.
func gatewayNeverAnswers(w *world) {
	w.heard() // connected
	w.link.toHost.stop()
	s := w.gw.Open(w.p)
	w.link.toHost.forge(w, w.link.toHost.last(w, w.wanted(s)))
	hello := func(f *v1.HostFrame) bool { return f.GetHello() != nil }
	before := len(w.link.toGateway.all(w, hello))
	for passed := renewEvery; passed < Lease; passed += renewEvery {
		w.askedAnew()
		if n := w.host.Asked(); w.host.Running(w.p) != s || n > maxQuestions {
			w.Errorf("after %v: %q waits, with %d questions", passed, w.host.Running(w.p), n)
		}
	}
	w.advance(renewEvery) // a whole lease without an answer
	w.until("the session ends", func() bool { return w.host.Running(w.p) == "" })
	w.until("the host leaves a link that brings no answer", func() bool { return len(w.link.toGateway.all(w, hello)) > before })
	w.state(s, Ended)
	if n := w.host.Asked(); n != 0 {
		w.Errorf("%d questions stay", n)
	}
	w.link.toHost.free()
	w.open(w.p)
}

// A browser can't take other hosts while it runs, and "reached" would say that it had. So it ends, and the agent opens anew.
func otherHosts(w *world) {
	s := w.open(w.p)
	number := w.link.toHost.last(w, w.wanted(s)).GetWant().GetNumber()
	w.link.toHost.stop()
	w.gw.TakeOver(s, "viewer")
	next := proto.CloneOf(w.link.toHost.last(w, func(f *v1.GatewayFrame) bool { return f.GetWant().GetNumber() == number+1 }))
	next.GetWant().GetRunning().Hosts = append(next.GetWant().GetRunning().GetHosts(), "other.test")
	w.link.toHost.forge(w, next)
	w.state(s, Ended)
	if got := w.host.Running(w.p); got != "" {
		w.Errorf("%q runs", got)
	}
}

// Only every second answer comes, for several leases: the browser goes on, and the questions whose answer can't count any
// more don't pile up. It stays within the time that a gateway lets a session run that no agent has used (10 minutes).
func halfTheAnswersGetLost(w *world) {
	s := w.open(w.p)
	for i := range 4 * maxQuestions {
		if i%2 == 0 {
			w.askedAnew() // its answer is held
			w.until("the answer is held", func() bool {
				w.link.toHost.mu.Lock()
				defer w.link.toHost.mu.Unlock()
				return len(w.link.toHost.held) > 0
			})
			w.link.toHost.lose() // and lost
		} else {
			w.advance(renewEvery)
			w.leased(w.p)
		}
		if n := w.host.Asked(); w.host.Running(w.p) != s || n > maxQuestions {
			w.Fatalf("after %d questions: %q runs, with %d questions open", i+1, w.host.Running(w.p), n)
		}
	}
}

// Nothing of a session, or of an earlier number, stays with the host.
func endsWithQuestionsOpen(w *world) {
	for range 5 {
		s := w.open(w.p)
		for range 2 {
			w.askedAnew()
		}
		number := w.link.toHost.last(w, w.wanted(s)).GetWant().GetNumber()
		next := func() {
			number++
			w.link.toHost.forge(w, w.link.toHost.last(w, func(f *v1.GatewayFrame) bool { return f.GetWant().GetNumber() == number }))
		}
		w.gw.TakeOver(s, "viewer")
		next()
		w.until("only the question for the new number is open", func() bool { return w.host.Asked() == 1 })
		w.gw.End(s)
		next()
		w.until("no question is open", func() bool { return w.host.Asked() == 0 })
		w.link.toHost.free()
		w.state(s, Ended)
	}
}

func yesAfterTheLease(w *world) {
	s := w.open(w.p)
	const later = 10 * time.Second // so that the lease ends before the host leaves a link without answers
	w.clock.Advance(later)
	id := w.askedAnew()
	late := w.link.toHost.last(w, func(f *v1.GatewayFrame) bool { return f.GetRenewed().GetRequestId() == id })
	w.advance(Lease - renewEvery - later)
	w.state(s, Ended)
	reached := func(f *v1.HostFrame) bool { return f.GetReached().GetProfileId() == w.p }
	n := len(w.link.toGateway.all(w, reached))
	// The host still wants the session: that it is over is held back too, and would hide a browser that started again.
	w.link.toHost.forge(w, late)
	w.link.toHost.forge(w, w.link.toHost.last(w, w.wanted(s))) // is answered after it
	w.until("the host has had the answer", func() bool { return len(w.link.toGateway.all(w, reached)) > n })
	if got := w.host.Running(w.p); got != "" {
		w.Errorf("%q runs after its lease", got)
	}
}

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

// As before, but the host never sees the state in between.
func leaseCrossesTwoHandOvers(w *world) {
	s := w.open(w.p)
	old := w.askedAnew()
	number := w.link.toHost.last(w, w.wanted(s)).GetWant().GetNumber()
	w.gw.TakeOver(s, "viewer")
	w.gw.HandBack(s)
	w.link.toHost.forge(w, w.link.toHost.last(w, func(f *v1.GatewayFrame) bool { return f.GetWant().GetNumber() == number+2 }))
	w.link.toHost.forge(w, &v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: old}}})
	w.link.toHost.free()
	w.token(s) // comes after them
	w.state(s, Agent)
	w.leased(w.p)
	if got := w.host.Running(w.p); got != s {
		w.Errorf("%q runs after a refusal for an earlier number", got)
	}
}

// A yes would tell the host that the state it still has is right.
func questionForEarlierNumber(w *world) {
	s := w.open(w.p)
	number := w.link.toHost.last(w, w.wanted(s)).GetWant().GetNumber()
	w.gw.TakeOver(s, "viewer")
	w.state(s, Person)
	const id = 1 << 40
	w.link.toGateway.forge(w, &v1.HostFrame{Frame: &v1.HostFrame_Renew{Renew: &v1.Renew{RequestId: id, Idle: durationpb.New(0),
		Subject: &v1.Renew_Profile{Profile: &v1.Held{ProfileId: w.p, Number: number}}}}})
	if a := w.link.toHost.last(w, func(f *v1.GatewayFrame) bool { return f.GetRenewed().GetRequestId() == id }); a.GetRenewed().GetLease() != nil {
		w.Errorf("renewed: %v", a)
	}
	w.state(s, Person)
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

// Without a connection the browser stops when the lease ends. The gateway can't know that, so nobody else gets the profile
// until the host is back and says so.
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
	w.advance(Lease)
	if sa, sb := w.gw.State(a), w.gw.State(b); sa != Ending || sb != Waiting {
		w.Errorf("after the lease, without the host's word: %s and %s", sa, sb)
	}
	w.link.restore()
	w.state(a, Ended)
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
	if sa, sb := w.gw.State(a), w.gw.State(b); sa != Ending || sb != Waiting {
		w.Errorf("after the lease, without the host's word: %s and %s", sa, sb)
	}
	w.link.restore()
	w.state(a, Ended)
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
	w.link.restore()
	w.host.MoveFile(w.p)
	w.until("all are stored", func() bool { return len(w.gw.Stored()) >= 4 })
	w.heard()
	if got := w.gw.Stored(); !slices.Equal(got, []uint64{1, 2, 3, 4, 5}) {
		w.Errorf("stored %v", got)
	}
}

// A host whose disk was put back to an earlier time has forgotten which sessions it has started, and looks fine to itself.
// Only the gateway's number of events shows it. It must not start the session a second time, nor any other.
func hostWithOldCopy(w *world) {
	w.heard()
	restore := w.host.Backup()
	w.heard()
	w.link.toGateway.stop() // the gateway doesn't hear that the session has started, so it will want it again
	s := w.gw.Open(w.p)
	w.until("the browser runs", func() bool { return w.host.Running(w.p) == s })
	w.link.drop()
	w.link.toGateway.lose()
	w.link.toHost.stop()
	restore()
	w.link.restore()
	for w.link.toHost.nextUnless(w, stored) {
		time.Sleep(5 * time.Millisecond) // too short only hides a fault
		if got := w.host.Running(w.p); got != "" {
			w.Errorf("%s runs before the gateway has said how many events it has", got)
		}
	}
	w.link.toHost.free()
	w.state(s, Ended)
	w.state(w.gw.Open(w.q), Ended)
	if p, q := w.host.Running(w.p), w.host.Running(w.q); p != "" || q != "" {
		w.Errorf("%q and %q run", p, q)
	}
}

func stored(f *v1.GatewayFrame) bool { return f.GetEventsStored() != nil }

// A confirmation covers everything before it, so the host would delete an event that nobody has.
func refusedEventNotConfirmed(w *world) {
	w.host.MoveFile(w.p)
	w.until("the first is stored", func() bool { return len(w.gw.Stored()) == 1 })
	others := w.open(w.q)
	for i, refused := range []*v1.Event{{ProfileId: "none"}, {ProfileId: w.p, SessionId: others}} {
		refused.Sequence, refused.Event = 2, &v1.Event_FileMoved{FileMoved: &v1.FileMoved{}}
		w.link.toGateway.forge(w, &v1.HostFrame{Frame: &v1.HostFrame_Events{Events: &v1.Events{Events: []*v1.Event{
			refused, {Sequence: 3, ProfileId: w.p, Event: &v1.Event_FileMoved{FileMoved: &v1.FileMoved{}}},
		}}}})
		w.until("it is answered", func() bool { return len(w.link.toHost.all(w, stored)) >= i+3 }) // after the Hello's and the first
	}
	for _, f := range w.link.toHost.all(w, stored) {
		if n := f.GetEventsStored().GetSequence(); n > 1 {
			w.Errorf("confirmed up to %d", n)
		}
	}
	w.heard() // the host's own second
	if got := w.gw.Stored(); !slices.Equal(got, []uint64{1, 2}) {
		w.Errorf("stored %v", got)
	}
}

// A gateway restored from a backup has lost profiles too, and a newer host has events of a kind that this gateway doesn't
// know. The host would repeat a refused one for ever, with every later one behind it.
func eventsOfTheUnknown(w *world) {
	newer := &v1.Event{Sequence: 2, ProfileId: w.p}
	newer.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 99, protowire.BytesType), nil))
	w.link.toGateway.forge(w, &v1.HostFrame{Frame: &v1.HostFrame_Events{Events: &v1.Events{Events: []*v1.Event{
		{Sequence: 1, ProfileId: "con_" + strings.Repeat("a", 26), Event: &v1.Event_FileMoved{FileMoved: &v1.FileMoved{}}}, newer,
	}}}})
	w.until("both are stored", func() bool { return slices.Equal(w.gw.Stored(), []uint64{1, 2}) })
	w.until("both are confirmed", func() bool {
		return slices.ContainsFunc(w.link.toHost.all(w, stored), func(f *v1.GatewayFrame) bool { return f.GetEventsStored().GetSequence() == 2 })
	})
}

// The host has deleted what was confirmed, so a gateway restored from a backup never gets it again. It still has to take
// what comes after that.
func restoredWithoutEvents(w *world) {
	w.heard()
	restore := w.gw.Backup()
	w.heard()
	w.link.toHost.last(w, func(f *v1.GatewayFrame) bool { return f.GetEventsStored().GetSequence() == 2 })
	w.token(w.open(w.q)) // the host has handled that
	restore()
	w.host.MoveFile(w.p)
	w.until("the third is stored", func() bool { return slices.Contains(w.gw.Stored(), 3) })
}

// The host repeats an event until it is confirmed, with every later one behind it. So the gateway has to take one about a
// session that it has forgotten.
func restoredWithoutTheSession(w *world) {
	restore := w.gw.Backup()
	w.open(w.p)
	w.link.toGateway.stop()
	w.host.MoveFile(w.p)
	w.link.toGateway.lose()
	restore()
	w.until("the event of the lost session is stored", func() bool { return slices.Contains(w.gw.Stored(), 1) })
	w.until("its browser is gone", func() bool { return w.host.Running(w.p) == "" })
	w.open(w.p)
	w.heard()
	if got := w.gw.Stored(); !slices.Equal(got, []uint64{1, 2}) {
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
