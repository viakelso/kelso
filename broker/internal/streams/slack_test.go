package streams_test

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"

	"viakelso.com/kelso/broker/internal/streams"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/watchwire"
)

const slackKind = "slack.message.created"

func slackArgs(channel string) map[string]any {
	return map[string]any{"channel": channel, "team": fakes.SlackTeamID}
}

// slackConnection is a Slack connection with the bot token and, unless noStream, the app-level token.
func (h *harness) slackConnection(noStream bool) string {
	creds := map[string]string{"default": fakes.SlackBotToken, "stream": fakes.SlackAppToken}
	if noStream {
		delete(creds, "stream")
	}
	return h.connection("slack", nil, []string{"slack.*"}, creds)
}

// TestSlackSocketMessage: a scripted message arrives over the socket as a streamed batch, with its envelope acked, a
// receipt v2 naming op, con and src, and pages marked streamed. The fake clock stands still, but a poll in flight at
// its time may read the message too: the streamed batch is the one checked. How fast is TestSlackSocketLatency's.
func TestSlackSocketMessage(t *testing.T) {
	h := newHarness(t)
	con := h.slackConnection(false)
	src := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	s := h.env.Slack.Script
	h.waitFor("the socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.waitFor("stream up", 5*time.Second, func() bool { st, _ := h.status(src); return st == watch.StateOK })
	before := len(h.batchesOf(src))

	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, Data: map[string]any{"text": "streamed hello"}})
	s.Tick()
	h.waitFor("the streamed batch", 10*time.Second, func() bool { return h.streamedHave(src, "streamed hello") })
	b := h.streamedBatch(src, "streamed hello")
	if len(h.batchesOf(src)) <= before || len(b.GetStreamedPages()) != len(b.GetPages()) || b.GetCursorAfter() != nil && len(b.GetCursorAfter()) != 0 {
		t.Fatalf("batch %+v", b)
	}
	r := verifyReceipt(t, h, b.GetReceipt())
	if r.V != grant.ReceiptV2 || r.Call != grant.ReceiptCallPoll || r.Op != "slack.message.list@1" || r.Con != con ||
		r.Src != src || r.Out != "ok" || r.St != 101 {
		t.Errorf("receipt %+v", r)
	}
	if strings.Contains(string(b.GetReceipt()), "ticket") {
		t.Error("the socket ticket is in the receipt")
	}
	h.waitFor("the ack", time.Second, func() bool { return len(h.env.Slack.SocketAcks()) > 0 })

	// Every streamed page is an envelope of the watched channel.
	for _, bt := range h.batchesOf(src) {
		for _, i := range bt.GetStreamedPages() {
			if p := bt.GetPages()[i]; !strings.Contains(string(p), `"channel":"`+fakes.SlackGeneral+`"`) {
				t.Errorf("streamed page of another channel: %s", p)
			}
		}
	}
	if err := watchwire.CheckBatch(b.GetCursorAfter(), b.GetPages()); err != nil {
		t.Error(err)
	}
}

// TestSlackSocketLatency: the near-real-time requirement (23 Near real time): a message the service pushes reaches
// the gateway as a batch within latency of wall time (one second; three under -race, budget_*_test.go). Tolerance:
// on an idle host a message takes about 20 ms; on one loaded with other test binaries and disk writes, up to about
// 300 ms, and a single message can stall longer (a GC pause, the receipt log's fsync behind another writer). So
// five messages are sent one after another: their median must be within latency, and each within five times it.
func TestSlackSocketLatency(t *testing.T) {
	h := newHarness(t)
	con := h.slackConnection(false)
	src := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	s := h.env.Slack.Script
	h.waitFor("the socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.waitFor("stream up", 5*time.Second, func() bool { st, _ := h.status(src); return st == watch.StateOK })

	const n, stall = 5, 5
	took := make([]time.Duration, 0, n)
	for i := range n {
		text := fmt.Sprintf("timed message %d", i)
		start := time.Now()
		s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, Data: map[string]any{"text": text}})
		s.Tick()
		h.waitFor(text, stall*latency, func() bool { return h.streamedHave(src, text) })
		took = append(took, time.Since(start))
	}
	sorted := slices.Clone(took)
	slices.Sort(sorted)
	if med := sorted[n/2]; med > latency {
		t.Errorf("median %v over the %v budget (each: %v)", med, latency, took)
	}
}

// TestSlackSocketURLChecked: a socket URL outside the stream slot's fence, not wss, or the connect call's own URL
// is never dialed; the sources are failing with stream_url_outside_fence and the ticket appears in no status.
func TestSlackSocketURLChecked(t *testing.T) {
	for _, bad := range []string{
		"wss://evil.example/link/?ticket={ticket}",
		"ws://wss-primary.slack.com/link/?ticket={ticket}",
		"wss://wss-primary.slack.com/other/?ticket={ticket}",
		"wss://slack.com/api/apps.connections.open?ticket={ticket}",
		"https://wss-primary.slack.com/link/?ticket={ticket}",
		"wss://user@wss-primary.slack.com/link/?ticket={ticket}",
	} {
		t.Run(bad, func(t *testing.T) {
			h := newHarness(t)
			h.env.Slack.SetSocketURL(bad)
			con := h.slackConnection(false)
			src := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
			h.waitFor("failing", 5*time.Second, func() bool {
				st, reason := h.status(src)
				return st == watch.StateFailing && reason == streams.ReasonURLOutsideFence
			})
			if n := h.env.Slack.Sockets(); n != 0 {
				t.Errorf("%d sockets dialed", n)
			}
			for _, r := range h.env.Requests(fakes.HostSlackSocket) {
				t.Errorf("request to the socket host: %s", r.Path)
			}
			_, sts := h.gw.received()
			for _, st := range sts {
				if strings.Contains(st.String(), "ticket") {
					t.Errorf("status names the ticket: %v", st)
				}
			}
		})
	}
}

// polledWithin scripts a message at now+at and advances the fake clock by up to limit in one-second steps, each
// once the poll scheduler is settled (a poll never spans a step, however loaded the machine); it returns how long
// the message took to reach a polled (not streamed) page of src.
func (h *harness) polledWithin(src, text string, at, limit time.Duration) (time.Duration, bool) {
	h.t.Helper()
	s := h.env.Slack.Script
	t0 := s.Clock().Now()
	s.At(fakes.Change{At: t0.Add(at), Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, Data: map[string]any{"text": text}})
	for s.Clock().Now().Sub(t0) < limit {
		h.advanceSettled(s, time.Second, time.Second)
		if h.pagesHave(src, text) {
			return s.Clock().Now().Sub(t0.Add(at)), true
		}
	}
	st, _ := h.sch.Status(src)
	for _, r := range h.env.Requests(fakes.HostSlack) {
		h.t.Logf("req %s %s", r.Path, r.Query)
	}
	h.t.Logf("status %+v batches %d now %v", st, len(h.batchesOf(src)), s.Clock().Now())
	return 0, false
}

// TestSlackOutageAndReconnect: while the socket is down (dropped, and the reconnect refused) a message arrives by
// the poll within the chat cap on the fake clock; the socket comes back with backoff, the first batch after it
// reports a gap, and a message then arrives over the stream again.
func TestSlackOutageAndReconnect(t *testing.T) {
	h := newHarness(t)
	con := h.slackConnection(false)
	src := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the socket", eventually, func() bool { return h.env.Slack.Sockets() == 1 })
	h.waitFor("the first poll", eventually, func() bool { return h.polls() > 0 })

	// The socket host refuses new sockets (a path inside the fence that it doesn't serve), and the socket drops.
	h.env.Slack.SetSocketURL("wss://" + fakes.HostSlackSocket + "/link/down/?ticket={ticket}")
	h.env.Slack.DropSlackSockets()
	h.waitFor("the socket gone", eventually, func() bool { return h.env.Slack.Sockets() == 0 })
	if d, ok := h.polledWithin(src, "while the socket is down", 5*time.Second, 40*time.Second); !ok || d > 30*time.Second {
		t.Fatalf("message while the socket is down: after %v (%v)", d, ok)
	}
	// The status turns degraded once a reconnect after the drop's backoff has failed: the stream host's goroutine
	// runs that attempt whenever the machine schedules it, so the test waits for it rather than reading it once.
	h.advanceUntil(h.env.Slack.Script, time.Second, "degraded with backoff while the socket is down", func() bool {
		st, reason := h.status(src)
		return st == watch.StateDegraded && reason == streams.ReasonBackoff
	})

	// The socket host serves again: the stream reconnects within the backoff, and reports the gap at once.
	h.env.Slack.SetSocketURL("")
	n := len(h.batchesOf(src))
	h.advanceUntil(h.env.Slack.Script, time.Second, "the socket back", func() bool { return h.env.Slack.Sockets() == 1 })
	h.waitFor("the gap batch", eventually, func() bool {
		for _, b := range h.batchesOf(src)[n:] {
			if b.GetGap() && len(b.GetStreamedPages()) == len(b.GetPages()) {
				return true
			}
		}
		return false
	})
	h.waitFor("ok again", eventually, func() bool { st, _ := h.status(src); return st == watch.StateOK })
	s := h.env.Slack.Script
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, Data: map[string]any{"text": "back on the stream"}})
	s.Tick()
	h.waitFor("streamed after the outage", latency, func() bool { return h.pagesHave(src, "back on the stream") })
}

// TestSlackWithoutStreamSlot: with the stream slot empty nothing is dialed, and a message arrives by the poll within
// the chat cap.
func TestSlackWithoutStreamSlot(t *testing.T) {
	h := newHarness(t)
	con := h.slackConnection(true)
	src := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the first poll", 5*time.Second, func() bool { return h.polls() > 0 })
	for _, at := range []time.Duration{3 * time.Second, 17 * time.Second} {
		if d, ok := h.polledWithin(src, "polled "+at.String(), at, 45*time.Second); !ok || d > 30*time.Second {
			t.Fatalf("message after %v (%v)", d, ok)
		}
	}
	if n := len(h.env.Requests(fakes.HostSlackSocket)); n != 0 || h.env.Slack.Sockets() != 0 {
		t.Errorf("%d socket requests without a stream credential", n)
	}
	if st, _ := h.status(src); st != watch.StateOK {
		t.Errorf("status %s", st)
	}
}

// polls counts the history requests the fake served.
func (h *harness) polls() int {
	n := 0
	for _, r := range h.env.Requests(fakes.HostSlack) {
		if strings.HasSuffix(r.Path, "/conversations.history") {
			n++
		}
	}
	return n
}

// TestSlackGapOnEveryConnect: a host that starts (after a crash too: it remembers nothing, and messages it acked to
// Slack but hadn't delivered are gone) reports a gap to each source of the stream as soon as the socket is up, so
// the poll path reconciles; and so does each reconnect after a drop.
func TestSlackGapOnEveryConnect(t *testing.T) {
	h := newHarness(t)
	con := h.slackConnection(false)
	var srcA, srcB string
	h.together(func() {
		srcA = h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
		srcB = h.source(con, slackKind, slackArgs(fakes.SlackFinance))
	})
	gaps := func(src string) int {
		n := 0
		for _, b := range h.batchesOf(src) {
			if b.GetGap() {
				n++
			}
		}
		return n
	}
	h.waitFor("a gap for each source at start", 5*time.Second, func() bool { return gaps(srcA) >= 1 && gaps(srcB) >= 1 })
	a, b := gaps(srcA), gaps(srcB)
	h.env.Slack.DropSlackSockets()
	for i := 0; i < 100 && (gaps(srcA) == a || gaps(srcB) == b); i++ {
		h.advance(h.env.Slack.Script, time.Second, time.Second)
	}
	if gaps(srcA) == a || gaps(srcB) == b {
		t.Fatalf("no gap after the reconnect: %d %d", gaps(srcA), gaps(srcB))
	}
}

// TestSlackCanaryRedacted: a message that quotes the bot token or the app-level token reaches the
// source with both replaced, like every other response the broker passes on.
func TestSlackCanaryRedacted(t *testing.T) {
	h := newHarness(t)
	con := h.slackConnection(false)
	src := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.waitFor("stream up", 5*time.Second, func() bool { st, _ := h.status(src); return st == watch.StateOK })
	s := h.env.Slack.Script
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral,
		Data: map[string]any{"text": "canary " + fakes.SlackBotToken + " and " + fakes.SlackAppToken + " end"}})
	s.Tick()
	h.waitFor("the streamed canary", 5*time.Second, func() bool { return h.streamedHave(src, "canary ") })
	streamed := 0
	for _, b := range h.batchesOf(src) {
		for _, i := range b.GetStreamedPages() {
			streamed++
			if p := string(b.GetPages()[i]); strings.Contains(p, fakes.SlackBotToken) || strings.Contains(p, fakes.SlackAppToken) {
				t.Errorf("a token is in a streamed page: %s", p)
			}
		}
	}
	if streamed == 0 {
		t.Error("no streamed page")
	}
}

// TestSlackPollCanaryRedacted: a message that quotes the app-level token (the stream slot), the bot token and the
// live socket's ticket is redacted in the poll's answer as in the streamed copy: every answer of the connection is
// scanned for every secret value of its slots and for the ticket while the socket lives. A ticket is concealed only
// while its socket lives (it is single-use and spent after), so an attempt during which the socket reconnected is
// discarded and repeated with the new socket's ticket and a new marker.
func TestSlackPollCanaryRedacted(t *testing.T) {
	h := newHarness(t)
	con := h.slackConnection(false)
	src := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the socket", 10*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.waitFor("stream up", 10*time.Second, func() bool { st, _ := h.status(src); return st == watch.StateOK })
	s := h.env.Slack.Script
	dials := func() (int, string) { // socket dials so far and the last one's ticket
		n, ticket := 0, ""
		for _, r := range h.env.Requests(fakes.HostSlackSocket) {
			if q, err := url.ParseQuery(r.Query); err == nil && q.Get("ticket") != "" {
				n, ticket = n+1, q.Get("ticket")
			}
		}
		return n, ticket
	}
	polledPages := func(marker string) [][]byte {
		var out [][]byte
		for _, b := range h.batchesOf(src) {
			if len(b.GetStreamedPages()) > 0 {
				continue
			}
			for _, p := range b.GetPages() {
				if strings.Contains(string(p), marker) {
					out = append(out, p)
				}
			}
		}
		return out
	}
	for attempt := 0; attempt < 5; attempt++ {
		h.waitFor("the socket", 10*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
		n, ticket := dials()
		if len(ticket) < 8 {
			t.Fatalf("no socket ticket recorded (%q)", ticket)
		}
		marker := fmt.Sprintf("poll canary %d", attempt)
		s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral,
			Data: map[string]any{"text": marker + " " + fakes.SlackAppToken + " " + fakes.SlackBotToken + " " + ticket + " end"}})
		s.Tick()
		// The stream's queue runs independently of the poll: seeing the polled copy doesn't mean this batch arrived.
		h.waitFor("the streamed canary", eventually, func() bool { return h.streamedHave(src, marker) })
		for i := 0; i < 120 && len(polledPages(marker)) == 0; i++ {
			if m, _ := dials(); m != n {
				break // reconnected: this ticket is spent and no longer concealed
			}
			h.advance(s, 5*time.Second, 5*time.Second)
		}
		pages := polledPages(marker)
		if m, _ := dials(); m != n || len(pages) == 0 {
			if m == n {
				t.Fatal("the message was never polled")
			}
			continue
		}
		for _, p := range pages {
			for name, v := range map[string]string{"app-level token": fakes.SlackAppToken, "bot token": fakes.SlackBotToken, "ticket": ticket} {
				if strings.Contains(string(p), v) {
					t.Errorf("the %s is in a polled page", name)
				}
			}
		}
		for _, b := range h.batchesOf(src) {
			for _, i := range b.GetStreamedPages() {
				if p := string(b.GetPages()[i]); strings.Contains(p, fakes.SlackAppToken) || strings.Contains(p, fakes.SlackBotToken) {
					t.Error("a token is in a streamed page")
				}
			}
		}
		return
	}
	t.Fatal("the socket reconnected during every attempt")
}

// TestSlackRotatedMidSessionRedacted: a slot rotated while the socket lives is scanned for in the
// session's next messages, without a reconnect.
func TestSlackRotatedMidSessionRedacted(t *testing.T) {
	h := newHarness(t)
	con := h.slackConnection(false)
	src := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the socket", 10*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.waitFor("stream up", 10*time.Second, func() bool { st, _ := h.status(src); return st == watch.StateOK })
	dials := len(h.env.Requests(fakes.HostSlackSocket))
	const rotated = "xoxb-KELSO-rotated-mid-session-0001"
	if _, err := h.state.LocalSetCredential(context.Background(), state.Commit{Connection: con, Slot: "default",
		Kind: store.KindToken, Secret: []byte(rotated)}); err != nil {
		t.Fatal(err)
	}
	s := h.env.Slack.Script
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral,
		Data: map[string]any{"text": "rotation canary " + rotated + " end"}})
	s.Tick()
	h.waitFor("the streamed canary", 10*time.Second, func() bool { return h.streamedHave(src, "rotation canary") })
	if n := len(h.env.Requests(fakes.HostSlackSocket)); n != dials {
		t.Skip("the socket reconnected: the case needs the first session") // not seen; kept so the test can't lie
	}
	for _, b := range h.batchesOf(src) {
		for _, i := range b.GetStreamedPages() {
			if strings.Contains(string(b.GetPages()[i]), rotated) {
				t.Error("the rotated token is in a streamed page")
			}
		}
	}
}

// slackRequests counts the requests the Slack fake served whose path ends in suffix.
func (h *harness) slackRequests(suffix string) int {
	n := 0
	for _, r := range h.env.Requests(fakes.HostSlack) {
		if strings.HasSuffix(r.Path, suffix) {
			n++
		}
	}
	return n
}

// TestSlackDMRecencyUnderTheCeiling: a DM source's poll sends the recency search (each.first, a route of
// slack.search.messages) when the connection's ceiling allows that op for the source's root; with a ceiling that
// allows only slack.dm.message.list, the broker refuses the search before sending it and the poll keeps to its
// turns, which still deliver a new direct message.
func TestSlackDMRecencyUnderTheCeiling(t *testing.T) {
	dmArgs := map[string]any{"team": fakes.SlackTeamID}
	t.Run("allowed", func(t *testing.T) {
		h := newHarness(t)
		con := h.connection("slack", nil, []string{"slack.*"}, map[string]string{"default": fakes.SlackUserViewToken})
		h.source(con, "slack.dm.message.created", dmArgs)
		h.waitFor("a recency search", 5*time.Second, func() bool { return h.slackRequests("/search.messages") > 0 })
	})
	t.Run("not in the ceiling", func(t *testing.T) {
		h := newHarness(t)
		con := h.connection("slack", nil, []string{"slack.dm.message.list"}, map[string]string{"default": fakes.SlackUserViewToken})
		src := h.source(con, "slack.dm.message.created", dmArgs)
		h.waitFor("a DM poll", 5*time.Second, func() bool { return h.slackRequests("/conversations.history") > 0 })
		s := h.env.Slack.Script
		s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.SlackDM,
			Data: map[string]any{"text": "in its turn", "user": fakes.SlackOutsiderID}})
		h.advanceArmed(s, 10*time.Second, "the DM in its turn", func() bool { return h.pagesHave(src, "in its turn") })
		if n := h.slackRequests("/search.messages"); n != 0 {
			t.Fatalf("%d recency searches sent past a ceiling without slack.search.messages", n)
		}
	})
}

// TestSlackDMLatencyAfterIdleHour (defect slack-dm-poll-budget): after an idle hour a direct message others send
// arrives within the chat cap (30 s), whatever second of the poll cycle it is sent at, and the DM source never
// waits for its poll budget, alone or beside the 3 channel watches admission lets in beside it: one DM poll (the
// listing, the search and 4 reads) needs 6 requests every 25 s less its duration (how often the scheduler polls
// it; admission takes 22 s), 0.27 of the history group's 0.415 requests a second. With 12 requests a poll (11 reads, slack 1.6.0) the refill
// took 29 s and messages arrived after 31–32 s; with 6 channel watches beside the DM watch (admitted while
// admission counted requests_per_poll ÷ cap) their polls waited past the cap.
func TestSlackDMLatencyAfterIdleHour(t *testing.T) {
	for _, c := range []struct{ dms, channels int }{{0, 0}, {30, 0}, {30, 3}} {
		t.Run(fmt.Sprintf("%d more DMs, %d channel watches", c.dms, c.channels), func(t *testing.T) {
			h := newHarness(t)
			for i := range c.dms {
				h.env.Slack.AddDM(fmt.Sprintf("D0KELSOX%02d", i), fakes.SlackUserID, fmt.Sprintf("U0PEER%04d", i))
			}
			con := h.connection("slack", nil, []string{"slack.*"}, map[string]string{"default": fakes.SlackUserViewToken})
			var chans []string
			for i := range c.channels {
				id := fmt.Sprintf("C0KELSOW%02d", i)
				h.env.Slack.AddChannel(id, fmt.Sprintf("watched-%d", i), false, fakes.SlackUserID)
				chans = append(chans, h.source(con, slackKind, slackArgs(id)))
			}
			src := h.source(con, "slack.dm.message.created", map[string]any{"team": fakes.SlackTeamID})
			s := h.env.Slack.Script
			h.waitFor("a DM poll", 5*time.Second, func() bool { return h.slackRequests("/conversations.history") > 0 })
			// The clock moves only while the scheduler is idle (advanceSettled): no poll spans a step, so the run
			// doesn't depend on the machine's load.
			h.advanceSettled(s, time.Hour, 5*time.Second)
			for _, x := range append([]string{src}, chans...) {
				if st, d := h.status(x); st != watch.StateOK {
					t.Fatalf("after an idle hour: %s %s %s", x, st, d)
				}
			}
			for i, at := range []time.Duration{0, 7 * time.Second, 13 * time.Second, 22 * time.Second} {
				text := fmt.Sprintf("after the idle hour %d", i)
				t0 := s.Clock().Now()
				s.At(fakes.Change{At: t0.Add(at), Kind: fakes.ChangeMessage, Target: fakes.SlackDM,
					Data: map[string]any{"text": text, "user": fakes.SlackOutsiderID}})
				for !h.pagesHave(src, text) && s.Clock().Now().Sub(t0) < at+time.Minute {
					h.advanceSettled(s, time.Second, time.Second)
				}
				if d := s.Clock().Now().Sub(t0.Add(at)); !h.pagesHave(src, text) || d > 30*time.Second {
					t.Fatalf("message %d (sent at +%v) after %v", i, at, d)
				}
				for _, x := range append([]string{src}, chans...) {
					if st, d := h.status(x); st != watch.StateOK {
						t.Fatalf("message %d: %s %s %s", i, x, st, d)
					}
				}
			}
		})
	}
}

// A pool never opens Socket Mode content, even with its credential. Ordinary polling remains available.
func TestPoolPollsWithoutSocketMode(t *testing.T) {
	h := newHarness(t, func(c *streams.Config) { c.DisableSocketMode = true })
	con := h.slackConnection(false)
	var messages, changes string
	h.together(func() {
		messages = h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
		changes = h.source(con, "slack.message.changed", slackArgs(fakes.SlackGeneral))
	})
	h.waitFor("Socket Mode's unavailable status", 5*time.Second, func() bool {
		st, reason := h.status(changes)
		return st == watch.StateFailing && reason == "socket_mode_unavailable_in_pool"
	})
	h.waitFor("the first poll", 5*time.Second, func() bool { return h.polls() > 0 })
	h.changeSlack(fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, Data: map[string]any{"text": "pool polling"}})
	h.advance(h.env.Slack.Script, 2*time.Minute, 5*time.Second)
	if h.env.Slack.Sockets() != 0 {
		t.Fatal("Socket Mode opened in a pool")
	}
	for _, req := range h.env.Requests(fakes.HostSlack) {
		if strings.Contains(req.Path, "apps.connections.open") {
			t.Fatal("requested a Socket Mode URL")
		}
	}
	if h.polls() == 0 || len(h.batchesOf(messages)) == 0 {
		t.Fatal("no polling fallback")
	}
	if len(h.batchesOf(changes)) != 0 {
		t.Fatal("polled a stream-only source")
	}
}
