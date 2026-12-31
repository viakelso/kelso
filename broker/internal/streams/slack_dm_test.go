package streams_test

// Real-time direct messages for a Slack user (slack 1.10.0; 23 Real-time direct messages for a Slack user): the
// connections of one Slack app share its socket, and slack.dm.message.created matches an envelope only when its
// authorization names the source's connection's own account. These run against the Slack fake, which delivers each
// envelope once per app and names one installation that sees it (fakes.Slack.SetUserEvents, SetNamedFirst).

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/streams"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

const dmKind = "slack.dm.message.created"

var dmArgs = map[string]any{"team": fakes.SlackTeamID}

// userConnection is a Slack connection with a user token and the app-level token app ("" for none).
func (h *harness) userConnection(token, app string) string {
	creds := map[string]string{"default": token}
	if app != "" {
		creds["stream"] = app
	}
	return h.connection("slack", nil, []string{"slack.*"}, creds)
}

// sendSlack scripts a message in a conversation now and applies it.
func (h *harness) sendSlack(channel, text, user string) {
	s := h.env.Slack.Script
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: channel,
		Data: map[string]any{"text": text, "user": user}})
	s.Tick()
}

// streamGap waits until a source got its stream's gap batch: the stream (its own socket or the app's shared one)
// serves it.
func (h *harness) streamGap(src string) {
	h.t.Helper()
	h.waitFor("the stream's gap for "+src, 10*time.Second, func() bool {
		for _, b := range h.batchesOf(src) {
			if b.GetGap() && len(b.GetStreamedPages()) == len(b.GetPages()) {
				return true
			}
		}
		return false
	})
}

// streamedBatch returns the last streamed batch of src whose page contains s.
func (h *harness) streamedBatch(src, s string) *brokerv1.WatchBatch {
	var out *brokerv1.WatchBatch
	for _, b := range h.batchesOf(src) {
		for _, i := range b.GetStreamedPages() {
			if strings.Contains(string(b.GetPages()[i]), s) {
				out = b
			}
		}
	}
	return out
}

// polledHave reports whether a polled (not streamed) page of src contains s.
func (h *harness) polledHave(src, s string) bool {
	for _, b := range h.batchesOf(src) {
		streamed := map[uint32]bool{}
		for _, i := range b.GetStreamedPages() {
			streamed[i] = true
		}
		for i, p := range b.GetPages() {
			if !streamed[uint32(i)] && strings.Contains(string(p), s) {
				return true
			}
		}
	}
	return false
}

// connects counts the apps.connections.open calls the fake served.
func (h *harness) connects() int { return h.slackRequests("/apps.connections.open") }

// TestSlackAppSharedSocket: a second connection of the same Slack app attaches to the first one's socket instead of
// opening its own (before slack 1.10.0 it was refused, stream_app_in_use): one socket, both connections' channel
// sources streamed, each batch with its own connection's receipt, both ok, and the second doesn't call
// apps.connections.open again while it stays attached.
func TestSlackAppSharedSocket(t *testing.T) {
	h := newHarness(t)
	conA := h.slackConnection(false)
	srcA := h.source(conA, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the first socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.streamGap(srcA)
	conB := h.slackConnection(false)
	srcB := h.source(conB, slackKind, slackArgs(fakes.SlackGeneral))
	h.streamGap(srcB)
	h.waitFor("one socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.sendSlack(fakes.SlackGeneral, "to both", fakes.SlackUserID)
	h.waitFor("both streamed", latency, func() bool { return h.streamedHave(srcA, "to both") && h.streamedHave(srcB, "to both") })
	for src, con := range map[string]string{srcA: conA, srcB: conB} {
		r := verifyReceipt(t, h, h.streamedBatch(src, "to both").GetReceipt())
		if r.Con != con || r.Src != src || r.Op != "slack.message.list@1" || r.St != 101 {
			t.Errorf("receipt of %s: %+v", src, r)
		}
		if st, reason := h.status(src); st != watch.StateOK {
			t.Errorf("%s: %s %s", src, st, reason)
		}
	}
	n := h.connects()
	h.advance(h.env.Slack.Script, 10*time.Minute, 15*time.Second) // real time for the keepalive's ping and pong
	if m := h.connects(); m != n {
		t.Errorf("apps.connections.open %d more times while attached", m-n)
	}
	if h.env.Slack.Sockets() != 1 {
		t.Errorf("%d sockets", h.env.Slack.Sockets())
	}
}

// TestSlackDMStreamed: with the app subscribed to message.im on behalf of the user, a direct message reaches the
// user connection's DM source over the stream within a second, as a streamed batch with a receipt naming the kind's
// op, the connection and the source. The fan-out poll keeps its cadence meanwhile (keep_cadence): the stream can't
// show whether the app subscribes to user events, so the poll stays the backstop. A channel message the user's
// token could read is no direct message and reaches no DM source.
func TestSlackDMStreamed(t *testing.T) {
	h := newHarness(t)
	h.env.Slack.SetUserEvents(fakes.SlackUserID)
	con := h.userConnection(fakes.SlackUserViewToken, fakes.SlackAppToken)
	src := h.source(con, dmKind, dmArgs)
	h.streamGap(src)

	start := time.Now()
	h.sendSlack(fakes.SlackDM, "a direct message in real time", fakes.SlackOutsiderID)
	h.waitFor("the streamed DM", latency, func() bool { return h.streamedHave(src, "a direct message in real time") })
	if d := time.Since(start); d > latency {
		t.Errorf("after %v", d)
	}
	b := h.streamedBatch(src, "a direct message in real time")
	r := verifyReceipt(t, h, b.GetReceipt())
	if r.V != grant.ReceiptV2 || r.Op != "slack.dm.message.list@1" || r.Con != con || r.Src != src || r.St != 101 ||
		r.Acct != fakes.SlackTeamID+":"+fakes.SlackUserID {
		t.Errorf("receipt %+v", r)
	}
	if len(b.GetCursorAfter()) != 0 {
		t.Error("a streamed batch moved the poll cursor")
	}

	h.sendSlack(fakes.SlackGeneral, "a channel message", fakes.SlackOutsiderID)
	lists := h.slackRequests("/conversations.list")
	h.advanceSettled(h.env.Slack.Script, 2*time.Minute, 5*time.Second)
	if n := h.slackRequests("/conversations.list") - lists; n < 4 {
		t.Errorf("%d fan-out polls in 2 minutes with the stream up: the poll relaxed", n)
	}
	if h.streamedHave(src, "a channel message") {
		t.Error("a channel message reached the DM source over the stream")
	}
	if st, reason := h.status(src); st != watch.StateOK {
		t.Errorf("status %s %s", st, reason)
	}
}

// TestSlackDMRoutedByAuthorization: a bot connection and two user connections of one app share one socket; an
// envelope reaches a DM source only when its authorization names that source's connection's account: never
// another user's, never the socket holder's, never a connection Slack doesn't name. A group DM both users are in
// reaches the one Slack names over the stream; the other gets it from its own poll within its cap. An envelope
// naming an installation no connection has is no one's.
//
// The connections share the app's one poll budget, so the gateway admits their sources against it (23 Cadence,
// budgets and backoff): two DM fan-outs at the 30 s chat cap beside a channel watch need more than it holds, and
// the peer's watch accepts 90 s (max_latency_s; its stream carries most DMs, the poll is the backstop), so the
// gateway gives its source max_s 82 (90 − 3 requests' allowance − the 5 s margin). Both then poll within their caps
// and neither reports a wait.
func TestSlackDMRoutedByAuthorization(t *testing.T) {
	h := newHarness(t)
	const peerDM, both, others = "D0KELSOPEER", "G0KELSOBOTH", "D0KELSOOTHR"
	h.env.Slack.AddDM(peerDM, fakes.SlackPeerID, fakes.SlackOutsiderID)
	h.env.Slack.AddDM(both, fakes.SlackUserID, fakes.SlackPeerID, fakes.SlackOutsiderID)
	h.env.Slack.AddDM(others, fakes.SlackOutsiderID, "U0KELSOOLD")
	h.env.Slack.SetUserEvents(fakes.SlackUserID, fakes.SlackPeerID, fakes.SlackOutsiderID)
	bot := h.slackConnection(false)
	chanSrc := h.source(bot, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the bot's socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.streamGap(chanSrc)
	user := h.userConnection(fakes.SlackUserViewToken, fakes.SlackAppToken)
	dmU := h.source(user, dmKind, dmArgs)
	peer := h.userConnection(fakes.SlackPeerViewToken, fakes.SlackAppToken)
	dmP := h.sourceAt(peer, dmKind, dmArgs, usrA, 90, brokerlocal.Cadence{MinS: 10, MaxS: 82})
	h.streamGap(dmU)
	h.streamGap(dmP)
	h.waitFor("one socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	all := map[string]string{chanSrc: "bot", dmU: "user", dmP: "peer"}
	caps := map[string]time.Duration{dmU: 30 * time.Second, dmP: 90 * time.Second}
	// Every source's first poll ran at once, and what the user and peer connections' own budgets spent before
	// they joined the app's was carried into it: the shared budget starts short. With the socket up the sources
	// poll only every reconcile_s, so a minute refills it, as Slack's limit would. The waits until then are
	// reported (poll_budget_shared), until three polls in a row were on time; none after.
	h.advanceSettled(h.env.Slack.Script, 3*time.Minute, 5*time.Second)
	_, sts := h.gw.received()
	reported := len(sts)
	only := func(text string, want ...string) {
		t.Helper()
		if len(want) > 0 {
			h.waitFor(text, latency, func() bool {
				for _, w := range want {
					if !h.streamedHave(w, text) {
						return false
					}
				}
				return true
			})
		}
		time.Sleep(50 * time.Millisecond) // a wrong delivery would be as quick as the right one
		for src, name := range all {
			if got := h.streamedHave(src, text); got != (len(want) > 0 && contains(want, src)) {
				t.Errorf("%q streamed to %s: %v", text, name, got)
			}
		}
	}

	h.sendSlack(fakes.SlackDM, "the user's DM", fakes.SlackOutsiderID)
	only("the user's DM", dmU)
	h.sendSlack(peerDM, "the peer's DM", fakes.SlackOutsiderID)
	only("the peer's DM", dmP)
	h.sendSlack(fakes.SlackGeneral, "a channel message", fakes.SlackOutsiderID)
	only("a channel message", chanSrc)
	h.sendSlack(others, "nobody's DM", fakes.SlackOutsiderID)
	only("nobody's DM")

	// A group DM of both users: the user's installation is named first, then (SetNamedFirst) the peer's.
	h.sendSlack(both, "group DM, user named", fakes.SlackOutsiderID)
	only("group DM, user named", dmU)
	h.env.Slack.SetNamedFirst(fakes.SlackPeerID)
	h.sendSlack(both, "group DM, peer named", fakes.SlackOutsiderID)
	only("group DM, peer named", dmP)
	// Each source polls the group DM it didn't get over the stream within its own cap, and the shared budget holds
	// both: no wait is reported.
	s := h.env.Slack.Script
	t0 := s.Clock().Now()
	pending := []struct{ src, text string }{{dmP, "group DM, user named"}, {dmU, "group DM, peer named"}}
	for len(pending) > 0 && s.Clock().Now().Sub(t0) < 2*time.Minute {
		h.advanceSettled(s, time.Second, time.Second)
		pending = slices.DeleteFunc(pending, func(x struct{ src, text string }) bool {
			if !h.polledHave(x.src, x.text) {
				return false
			}
			if d := s.Clock().Now().Sub(t0); d > caps[x.src] {
				t.Errorf("%q polled for %s after %v, past its %v cap", x.text, all[x.src], d, caps[x.src])
			}
			return true
		})
	}
	for _, x := range pending {
		t.Errorf("%q never polled for %s", x.text, all[x.src])
	}
	for _, src := range []string{dmU, dmP} {
		if st, _ := h.sch.Status(src); st.State != watch.StateOK {
			t.Errorf("%s: %s %s", all[src], st.State, st.Reason)
		}
	}
	if _, sts := h.gw.received(); slices.ContainsFunc(sts[reported:], func(st *brokerv1.SourceStatus) bool {
		return st.GetState() != watch.StateOK
	}) {
		t.Errorf("a source reported a wait within the shared budget: %v", sts[reported:])
	}

	for src, con := range map[string]string{dmU: user, dmP: peer} {
		for _, b := range h.batchesOf(src) {
			if len(b.GetStreamedPages()) == 0 {
				continue
			}
			if r := verifyReceipt(t, h, b.GetReceipt()); r.Con != con || r.Src != src {
				t.Errorf("receipt of %s names %s %s", all[src], r.Con, r.Src)
			}
		}
	}
	if n := h.env.Slack.Sockets(); n != 1 {
		t.Errorf("%d sockets", n)
	}
}

// TestSlackDMSharedBudgetReported: three DM fan-outs at the 30 s chat cap beside a channel watch need more than the
// app's one history poll budget holds (5 history requests every 25 s each, 0.6 a second, of 0.415; since slack
// 1.15.0 a poll's recency search is the search group's, so two alone would about fit): the gateway refuses the
// second at admission (poll_budget_shared, with the cap that would fit), and a broker that has them anyway (a gateway
// before the shared budget, or a share learned after admission) reports the wait instead of missing the cap
// silently: degraded poll_budget_shared with the latency it meets. Every connection of the app reports one share
// key, which names no service id.
func TestSlackDMSharedBudgetReported(t *testing.T) {
	h := newHarness(t)
	const both = "G0KELSOBOTH"
	h.env.Slack.AddDM(both, fakes.SlackUserID, fakes.SlackPeerID, fakes.SlackOutsiderID)
	h.env.Slack.SetUserEvents(fakes.SlackUserID, fakes.SlackPeerID, fakes.SlackOutsiderID)
	bot := h.slackConnection(false)
	chanSrc := h.source(bot, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the bot's socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.streamGap(chanSrc)
	user := h.userConnection(fakes.SlackUserViewToken, fakes.SlackAppToken)
	peer := h.userConnection(fakes.SlackPeerViewToken, fakes.SlackAppToken)
	var dmU, dmP string
	h.together(func() {
		dmU = h.source(user, dmKind, dmArgs)
		dmP = h.source(peer, dmKind, dmArgs)
		h.source(bot, dmKind, dmArgs) // the third fan-out of the app's budget (the bot's own DMs)
	})
	h.streamGap(dmU)
	h.streamGap(dmP)
	s := h.env.Slack.Script
	h.advanceSettled(s, 3*time.Minute, 5*time.Second) // the start-up polls' cost refills (TestSlackDMRoutedByAuthorization)

	// A group DM of both users reaches each source once over the stream and once by its poll, the other then
	// polled at its cadence until the socket drops: both fan-outs poll at the chat cap.
	h.sendSlack(both, "group DM, user named", fakes.SlackOutsiderID)
	h.waitFor("the user's streamed group DM", latency, func() bool { return h.streamedHave(dmU, "group DM, user named") })
	h.env.Slack.SetNamedFirst(fakes.SlackPeerID)
	h.sendSlack(both, "group DM, peer named", fakes.SlackOutsiderID)
	h.waitFor("the peer's streamed group DM", latency, func() bool { return h.streamedHave(dmP, "group DM, peer named") })
	// Both are past their caps for good, and say so throughout: the state doesn't turn with their polls.
	for range 36 {
		h.advanceSettled(s, 5*time.Second, time.Second)
		for _, src := range []string{dmU, dmP} {
			if st, _ := h.sch.Status(src); st.State != watch.StateDegraded || st.Reason != watch.ReasonPollBudgetShared {
				t.Fatalf("%s: %q %q, want degraded %s", src, st.State, st.Reason, watch.ReasonPollBudgetShared)
			}
		}
	}
	_, sts := h.gw.received()
	for _, src := range []string{dmU, dmP} {
		var last *brokerv1.SourceStatus
		for _, st := range sts {
			if st.GetSourceId() == src {
				last = st
			}
		}
		if last.GetState() != watch.StateDegraded || last.GetReason() != watch.ReasonPollBudgetShared ||
			last.GetExpectedLatencyS() <= 30 {
			t.Errorf("the gateway last heard %v, want degraded %s past the 30 s cap", last, watch.ReasonPollBudgetShared)
		}
	}

	shares := h.gw.budgetShares()
	key := shares[bot]
	if len(key) != 64 || strings.Trim(key, "0123456789abcdef") != "" || strings.Contains(key, fakes.SlackTeamID) {
		t.Fatalf("share key %q", key)
	}
	if shares[user] != key || shares[peer] != key {
		t.Errorf("the app's connections report different shares: %v", shares)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// TestSlackDMNarrowedCeiling: a ceiling narrowed so it no longer allows the DM kind's op stops that connection's
// DM source at the next envelope, whichever connection holds the socket, and doesn't stop the other's.
func TestSlackDMNarrowedCeiling(t *testing.T) {
	h := newHarness(t)
	const peerDM = "D0KELSOPEER"
	h.env.Slack.AddDM(peerDM, fakes.SlackPeerID, fakes.SlackOutsiderID)
	h.env.Slack.SetUserEvents(fakes.SlackUserID, fakes.SlackPeerID)
	user := h.userConnection(fakes.SlackUserViewToken, fakes.SlackAppToken)
	dmU := h.source(user, dmKind, dmArgs)
	h.waitFor("the user's socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	peer := h.userConnection(fakes.SlackPeerViewToken, fakes.SlackAppToken)
	dmP := h.source(peer, dmKind, dmArgs)
	h.streamGap(dmU)
	h.streamGap(dmP)
	for _, con := range []string{user, peer} {
		rec, _, _ := h.state.Record(con)
		ceil := rec.Ceiling
		ceil.Ops = []string{"slack.message.list"}
		if con == peer {
			ceil.Ops = []string{"slack.*"} // unchanged
		}
		if _, err := h.state.LocalEditConnection(context.Background(), con, state.LocalEdit{Ceiling: &ceil}); err != nil {
			t.Fatal(err)
		}
	}
	h.sendSlack(peerDM, "to the peer", fakes.SlackOutsiderID)
	h.sendSlack(fakes.SlackDM, "to the narrowed user", fakes.SlackOutsiderID)
	h.waitFor("the peer's DM", latency, func() bool { return h.streamedHave(dmP, "to the peer") })
	time.Sleep(50 * time.Millisecond)
	if h.streamedHave(dmU, "to the narrowed user") {
		t.Error("a DM reached a source past its connection's narrowed ceiling")
	}
}

// TestSlackSocketHandover: when the connection holding the app's socket stops streaming (its last source removed),
// a connection attached to it opens the app's socket itself, its source reports a gap for the handover, and its
// direct messages arrive over the stream again.
func TestSlackSocketHandover(t *testing.T) {
	h := newHarness(t)
	h.env.Slack.SetUserEvents(fakes.SlackUserID)
	bot := h.slackConnection(false)
	chanSrc := h.source(bot, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the bot's socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.streamGap(chanSrc)
	user := h.userConnection(fakes.SlackUserViewToken, fakes.SlackAppToken)
	dm := h.source(user, dmKind, dmArgs)
	h.streamGap(dm)
	h.sendSlack(fakes.SlackDM, "before the handover", fakes.SlackOutsiderID)
	h.waitFor("streamed before", latency, func() bool { return h.streamedHave(dm, "before the handover") })
	gaps := func() int {
		n := 0
		for _, b := range h.batchesOf(dm) {
			if b.GetGap() {
				n++
			}
		}
		return n
	}
	g, connects := gaps(), h.connects()

	h.removeSource(bot, chanSrc)
	h.advanceArmed(h.env.Slack.Script, time.Second, "the user's own socket", func() bool {
		return h.connects() > connects && h.env.Slack.Sockets() == 1
	})
	h.waitFor("the handover's gap", 5*time.Second, func() bool { return gaps() > g })
	h.sendSlack(fakes.SlackDM, "after the handover", fakes.SlackOutsiderID)
	h.waitFor("streamed after", latency, func() bool { return h.streamedHave(dm, "after the handover") })
	if n := h.env.Slack.Sockets(); n != 1 {
		t.Errorf("%d sockets", n)
	}
}

// TestSlackOtherAppOwnSocket: a connection whose app-level token belongs to another Slack app opens its own socket
// and shares nothing: an event of the first app never reaches it, even one naming its account.
func TestSlackOtherAppOwnSocket(t *testing.T) {
	h := newHarness(t)
	h.env.Slack.SetUserEvents(fakes.SlackUserID)
	bot := h.slackConnection(false)
	chanSrc := h.source(bot, slackKind, slackArgs(fakes.SlackGeneral))
	h.streamGap(chanSrc)
	user := h.userConnection(fakes.SlackUserViewToken, fakes.SlackOtherAppToken)
	dm := h.source(user, dmKind, dmArgs)
	h.streamGap(dm)
	h.waitFor("two sockets", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 2 })
	h.sendSlack(fakes.SlackDM, "an event of the first app", fakes.SlackOutsiderID)
	h.sendSlack(fakes.SlackGeneral, "a channel message", fakes.SlackOutsiderID)
	h.waitFor("the bot's channel message", latency, func() bool { return h.streamedHave(chanSrc, "a channel message") })
	time.Sleep(50 * time.Millisecond)
	if h.streamedHave(dm, "an event of the first app") {
		t.Error("another app's event reached the connection")
	}
}

// TestSlackChannelKindByAuthorization: on the app's shared socket the channel kind is matched by
// the envelope's authorization too. A peer's channel source naming the user's DM id, or a group DM both are in,
// gets nothing of the user's direct messages over the stream, neither the message nor a gap: a direct
// conversation's events are never a channel source's (channel_type), and an account Slack didn't name gets none.
// A channel message Slack names the bot for reaches the bot's source; the user's source on the same channel gets a
// gap at once and the message from its poll within the chat cap (polled at its cadence from then on, not
// reconcile_s).
func TestSlackChannelKindByAuthorization(t *testing.T) {
	h := newHarness(t)
	const both = "G0KELSOBOTH"
	h.env.Slack.AddDM(both, fakes.SlackUserID, fakes.SlackPeerID, fakes.SlackOutsiderID)
	h.env.Slack.SetUserEvents(fakes.SlackUserID, fakes.SlackPeerID)
	bot := h.slackConnection(false)
	chanB := h.source(bot, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the bot's socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.streamGap(chanB)
	var dmU, chanU, spyDM, spyG string
	h.together(func() { // each connection has two sources, and each source's gap is awaited
		user := h.userConnection(fakes.SlackUserViewToken, fakes.SlackAppToken)
		dmU = h.source(user, dmKind, dmArgs)
		chanU = h.source(user, slackKind, slackArgs(fakes.SlackGeneral))
		peer := h.userConnection(fakes.SlackPeerViewToken, fakes.SlackAppToken)
		spyDM = h.source(peer, slackKind, slackArgs(fakes.SlackDM))
		spyG = h.source(peer, slackKind, slackArgs(both))
	})
	for _, src := range []string{dmU, chanU, spyDM, spyG} {
		h.streamGap(src)
	}
	h.waitFor("one socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	gaps := func(src string) int {
		n := 0
		for _, b := range h.batchesOf(src) {
			if b.GetGap() {
				n++
			}
		}
		return n
	}
	spyGaps := gaps(spyDM) + gaps(spyG)

	h.sendSlack(fakes.SlackDM, "the user's DM", fakes.SlackOutsiderID)
	h.waitFor("the user's DM", latency, func() bool { return h.streamedHave(dmU, "the user's DM") })
	h.sendSlack(both, "group DM, user named", fakes.SlackOutsiderID)
	h.waitFor("the group DM", latency, func() bool { return h.streamedHave(dmU, "group DM, user named") })
	h.env.Slack.SetNamedFirst(fakes.SlackPeerID)
	h.sendSlack(both, "group DM, peer named", fakes.SlackOutsiderID)
	h.env.Slack.SetNamedFirst("")
	time.Sleep(100 * time.Millisecond) // a wrong delivery would be as quick as the right one
	for _, x := range []struct{ src, text string }{
		{spyDM, "the user's DM"}, {spyG, "group DM, user named"}, {spyG, "group DM, peer named"},
	} {
		if h.streamedHave(x.src, x.text) {
			t.Errorf("%q streamed to the peer's channel source", x.text)
		}
	}
	if n := gaps(spyDM) + gaps(spyG); n != spyGaps {
		t.Errorf("%d gaps reported to the peer's channel sources for direct messages", n-spyGaps)
	}

	g := gaps(chanU)
	h.sendSlack(fakes.SlackGeneral, "named for the bot", fakes.SlackOutsiderID)
	h.waitFor("the bot's channel message", latency, func() bool { return h.streamedHave(chanB, "named for the bot") })
	h.waitFor("the user's gap", 5*time.Second, func() bool { return gaps(chanU) > g })
	if h.streamedHave(chanU, "named for the bot") {
		t.Error("a message Slack named the bot for streamed to the user's source")
	}
	s := h.env.Slack.Script
	t0 := s.Clock().Now()
	for !h.polledHave(chanU, "named for the bot") && s.Clock().Now().Sub(t0) < 2*time.Minute {
		h.advanceSettled(s, time.Second, time.Second)
	}
	if d := s.Clock().Now().Sub(t0); !h.polledHave(chanU, "named for the bot") || d > 30*time.Second {
		t.Errorf("polled for the user after %v", d)
	}
}

// TestSlackAttachedCredentialChanged: an attached runner checks its own app-level token again when
// its stream slot changes. Rotated to another app's token, the user connection leaves the bot's socket within a
// rescan and opens the other app's socket itself, and the first app's direct messages no longer reach it.
func TestSlackAttachedCredentialChanged(t *testing.T) {
	h := newHarness(t)
	h.env.Slack.SetUserEvents(fakes.SlackUserID)
	bot := h.slackConnection(false)
	chanSrc := h.source(bot, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the bot's socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.streamGap(chanSrc)
	user := h.userConnection(fakes.SlackUserViewToken, fakes.SlackAppToken)
	dm := h.source(user, dmKind, dmArgs)
	h.streamGap(dm)
	h.sendSlack(fakes.SlackDM, "while attached", fakes.SlackOutsiderID)
	h.waitFor("streamed while attached", latency, func() bool { return h.streamedHave(dm, "while attached") })
	if n := h.env.Slack.Sockets(); n != 1 {
		t.Fatalf("%d sockets", n)
	}

	if _, err := h.state.LocalSetCredential(context.Background(), state.Commit{Connection: user, Slot: "stream",
		Kind: store.KindToken, Secret: []byte(fakes.SlackOtherAppToken)}); err != nil {
		t.Fatal(err)
	}
	h.advance(h.env.Slack.Script, streams.RescanEvery+5*time.Second, time.Second) // a rescan, then the reconnect's backoff
	h.waitFor("the other app's socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 2 })
	h.sendSlack(fakes.SlackDM, "after the rotation", fakes.SlackOutsiderID)
	time.Sleep(100 * time.Millisecond)
	if h.streamedHave(dm, "after the rotation") {
		t.Error("the first app's DM reached a connection whose token is now another app's")
	}
}

// A connection counts for the app its stream named as long as the stream's token stays: a new token for its calls changes
// nothing, a new stream token does until the next hello.
func TestSlackAppHoldsForTheStreamsToken(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	bot := h.slackConnection(false)
	h.streamGap(h.source(bot, slackKind, slackArgs(fakes.SlackGeneral)))
	user := h.userConnection(fakes.SlackUserViewToken, fakes.SlackAppToken)
	h.streamGap(h.source(user, dmKind, dmArgs))
	limit := func(con string) string { return h.keys.Of(ctx, con).Limit }
	set := func(con, slot, token string) {
		t.Helper()
		if _, err := h.state.LocalSetCredential(ctx, state.Commit{Connection: con, Slot: slot, Kind: store.KindToken,
			Secret: []byte(token)}); err != nil {
			t.Fatal(err)
		}
	}
	greeted := func(con string) {
		t.Helper()
		if got := limit(con); got != "" {
			t.Fatalf("a new stream token counts for %q before its stream said hello", got)
		}
		h.advance(h.env.Slack.Script, streams.RescanEvery+5*time.Second, time.Second) // a rescan, then the reconnect's backoff
		h.waitFor("the new stream's hello", 10*time.Second, func() bool { return limit(con) != "" })
	}
	app := limit(bot)
	if app == "" || limit(user) != app {
		t.Fatalf("one app: %q and %q", app, limit(user))
	}

	set(bot, "default", fakes.SlackBotToken) // storing it again makes it another credential
	if got := limit(bot); got != app {
		t.Fatalf("after a new token for the calls: %q, want %q", got, app)
	}
	hellos := h.connects()
	h.advance(h.env.Slack.Script, streams.RescanEvery+5*time.Second, time.Second)
	if got := limit(bot); got != app || h.connects() != hellos {
		t.Fatalf("a rescan later: %q, want %q, %d new connects", got, app, h.connects()-hellos)
	}

	set(user, "stream", fakes.SlackOtherAppToken)
	greeted(user)
	other := limit(user)
	if other == app || limit(bot) != app {
		t.Fatalf("after the user's new stream token: %q, and the bot %q", other, limit(bot))
	}

	set(bot, "default", fakes.SlackBotToken)
	set(bot, "stream", fakes.SlackOtherAppToken)
	greeted(bot)
	if got := limit(bot); got != other {
		t.Fatalf("after both tokens: %q, want %q", got, other)
	}
}

// TestSlackPeerSecretsRedactedInEveryCopy: every copy of a message read on the shared socket is
// scanned for every attached connection's credentials, so a channel message that echoes the user connection's
// token is redacted in the bot's copy too.
func TestSlackPeerSecretsRedactedInEveryCopy(t *testing.T) {
	h := newHarness(t)
	h.env.Slack.SetUserEvents(fakes.SlackUserID)
	bot := h.slackConnection(false)
	chanSrc := h.source(bot, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the bot's socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.streamGap(chanSrc)
	user := h.userConnection(fakes.SlackUserViewToken, fakes.SlackAppToken)
	h.streamGap(h.source(user, dmKind, dmArgs))
	h.sendSlack(fakes.SlackGeneral, "canary "+fakes.SlackUserViewToken+" end", fakes.SlackOutsiderID)
	h.waitFor("the canary", latency, func() bool { return h.streamedHave(chanSrc, "canary") })
	for _, b := range h.batchesOf(chanSrc) {
		for _, i := range b.GetStreamedPages() {
			if strings.Contains(string(b.GetPages()[i]), fakes.SlackUserViewToken) {
				t.Error("the user connection's token is in the bot's streamed copy")
			}
		}
	}
}
