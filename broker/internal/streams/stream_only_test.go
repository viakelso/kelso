package streams_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/streams"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/conformance/fakes"
)

// Kinds only a stream carries (manifest cursor stream): slack.message.changed and its siblings.

func (h *harness) gaps(src string) int {
	n := 0
	for _, b := range h.batchesOf(src) {
		if b.GetGap() {
			n++
		}
	}
	return n
}

// changeSlack scripts a change now and applies it.
func (h *harness) changeSlack(c fakes.Change) {
	s := h.env.Slack.Script
	c.At = s.Clock().Now()
	s.At(c)
	s.Tick()
}

// TestStreamOnlyDelivered: an edit, a reaction and a deletion each reach the source of their kind over the socket and
// no other; the sources are never polled, however long the stream works; a dropped socket is a gap once it is back.
func TestStreamOnlyDelivered(t *testing.T) {
	h := newHarness(t)
	const ts = "1768469400.000100"
	con := h.slackConnection(false)
	var changed, reacted string
	h.together(func() {
		changed = h.source(con, "slack.message.changed", slackArgs(fakes.SlackGeneral))
		reacted = h.source(con, "slack.message.reacted", slackArgs(fakes.SlackGeneral))
	})
	h.streamGap(changed)
	h.streamGap(reacted)
	h.changeSlack(fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"text": "a new message"}})
	h.changeSlack(fakes.Change{Kind: fakes.ChangeUpdate, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"text": "edited text"}})
	h.changeSlack(fakes.Change{Kind: fakes.ChangeReact, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"emoji": "tada"}})
	h.changeSlack(fakes.Change{Kind: fakes.ChangeDelete, Target: fakes.SlackGeneral, ID: ts})
	h.waitFor("the changes", latency, func() bool {
		return h.streamedHave(changed, "edited text") && h.streamedHave(changed, `"message_deleted"`) && h.streamedHave(reacted, `"reaction_added"`)
	})
	if h.streamedHave(changed, `"reaction_added"`) || h.streamedHave(reacted, "edited text") || h.streamedHave(reacted, "a new message") {
		t.Error("a change reached the other kind's source")
	}
	h.advance(h.env.Slack.Script, 10*time.Minute, 15*time.Second)
	if n := h.polls(); n != 0 {
		t.Errorf("%d polls of kinds only the stream carries", n)
	}
	before := h.gaps(changed)
	h.env.Slack.DropSlackSockets()
	for i := 0; i < 100 && h.gaps(changed) == before; i++ {
		h.advance(h.env.Slack.Script, time.Second, time.Second)
	}
	if h.gaps(changed) == before {
		t.Error("no gap after the reconnect")
	}
	for _, src := range []string{changed, reacted} {
		if st, reason := h.status(src); st != watch.StateOK {
			t.Errorf("%s: %s %s", src, st, reason)
		}
	}
}

// TestStreamOnlyWithoutStream: without the stream credential nothing can bring the changes: the source is failing with
// stream_unavailable and nothing is polled for it.
func TestStreamOnlyWithoutStream(t *testing.T) {
	h := newHarness(t)
	src := h.source(h.slackConnection(true), "slack.message.changed", slackArgs(fakes.SlackGeneral))
	h.waitFor("the status", 5*time.Second, func() bool {
		st, reason := h.status(src)
		return st == watch.StateFailing && reason == streams.ReasonStreamUnavailable
	})
	h.advance(h.env.Slack.Script, 2*time.Minute, 5*time.Second)
	if n := h.polls(); n != 0 {
		t.Errorf("%d polls", n)
	}
}

// TestStreamOnlyDown: while the socket can't connect, the source is degraded with stream_down (its changes are lost,
// not late), where a polled kind of the same stream says it backs off; both are ok again once the socket is back.
func TestStreamOnlyDown(t *testing.T) {
	h := newHarness(t)
	con := h.slackConnection(false)
	var only, polled string
	h.together(func() {
		only = h.source(con, "slack.message.changed", slackArgs(fakes.SlackGeneral))
		polled = h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	})
	h.streamGap(only)
	h.env.Slack.SetSocketURL("wss://" + fakes.HostSlackSocket + "/link/down/?ticket={ticket}")
	h.env.Slack.DropSlackSockets()
	h.advanceUntil(h.env.Slack.Script, time.Second, "degraded while the socket is down", func() bool {
		st, reason := h.status(only)
		pst, preason := h.status(polled)
		return st == watch.StateDegraded && reason == streams.ReasonStreamDown && pst == watch.StateDegraded && preason == streams.ReasonBackoff
	})
	h.env.Slack.SetSocketURL("")
	h.advanceUntil(h.env.Slack.Script, time.Second, "ok once the socket is back", func() bool {
		st, _ := h.status(only)
		pst, _ := h.status(polled)
		return st == watch.StateOK && pst == watch.StateOK
	})
}

// TestStreamOnlyNamedForAnother: a change Slack named another connection of the app for doesn't reach the source, and
// no poll will bring it: the source reports a gap and is degraded with stream_shared, until the socket is back after a
// drop. A new message named for another connection is no change the source watches.
func TestStreamOnlyNamedForAnother(t *testing.T) {
	h := newHarness(t)
	const ts = "1768469400.000100"
	bot := h.slackConnection(false)
	botSrc := h.source(bot, "slack.message.changed", slackArgs(fakes.SlackGeneral))
	h.streamGap(botSrc)
	user := h.userConnection(fakes.SlackUserViewToken, fakes.SlackAppToken)
	var one, all string
	h.together(func() {
		one = h.source(user, "slack.message.changed", slackArgs(fakes.SlackGeneral))
		all = h.source(user, "slack.message.account_changed", map[string]any{"team": fakes.SlackTeamID})
	})
	h.streamGap(one)
	h.streamGap(all)
	h.changeSlack(fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"text": "new"}})
	time.Sleep(100 * time.Millisecond) // a wrong report would be as quick as the right one
	gaps := map[string]int{one: h.gaps(one), all: h.gaps(all)}
	for src := range gaps {
		if st, reason := h.status(src); st != watch.StateOK {
			t.Fatalf("%s after a new message: %s %s", src, st, reason)
		}
	}
	h.changeSlack(fakes.Change{Kind: fakes.ChangeUpdate, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"text": "named for the bot"}})
	h.waitFor("the bot's edit", latency, func() bool { return h.streamedHave(botSrc, "named for the bot") })
	for src, n := range gaps {
		h.waitFor("the gap and the status", 5*time.Second, func() bool {
			st, reason := h.status(src)
			return h.gaps(src) > n && st == watch.StateDegraded && reason == streams.ReasonStreamShared
		})
		if h.streamedHave(src, "named for the bot") {
			t.Error("a change Slack named the bot for reached the user's source")
		}
	}
	if st, reason := h.status(botSrc); st != watch.StateOK {
		t.Errorf("the bot's source: %s %s", st, reason)
	}
	h.env.Slack.DropSlackSockets()
	for i := 0; i < 100; i++ {
		a, _ := h.status(one)
		b, _ := h.status(all)
		if a == watch.StateOK && b == watch.StateOK {
			return
		}
		h.advance(h.env.Slack.Script, time.Second, time.Second)
	}
	t.Error("still degraded after the reconnect")
}

// TestMattermostChanges: the WebSocket's edits, deletions and reactions reach the change kinds' sources, for one
// channel and for the account, and never the source for new posts; a new post reaches only that one.
func TestMattermostChanges(t *testing.T) {
	h := newHarness(t)
	const id = "kelsopost00000000000000321"
	con := h.mmConnection()
	args := map[string]any{"channel_id": fakes.MattermostTownSquare}
	var created, changed, account string
	h.together(func() {
		created = h.source(con, "mattermost.post.created", args)
		changed = h.source(con, "mattermost.post.changed", args)
		account = h.source(con, "mattermost.post.account_changed", map[string]any{})
	})
	for _, src := range []string{created, changed, account} {
		h.streamGap(src)
	}
	s := h.env.Mattermost.Script
	for _, c := range []fakes.Change{
		{Kind: fakes.ChangeMessage, ID: id, Data: map[string]any{"message": "a new post"}},
		{Kind: fakes.ChangeUpdate, ID: id, Data: map[string]any{"message": "edited post"}},
		{Kind: fakes.ChangeReact, ID: id, Data: map[string]any{"emoji": "tada"}},
		{Kind: fakes.ChangeReact, ID: id, Data: map[string]any{"emoji": "tada", "remove": true}},
		{Kind: fakes.ChangeDelete, ID: id},
	} {
		c.At, c.Target = s.Clock().Now(), fakes.MattermostTownSquare
		s.At(c)
		s.Tick()
	}
	events := []string{`"post_edited"`, `"reaction_added"`, `"reaction_removed"`, `"post_deleted"`}
	for _, src := range []string{changed, account} {
		for _, ev := range events {
			h.waitFor(ev, latency, func() bool { return h.streamedHave(src, ev) })
		}
		if h.streamedHave(src, `"posted"`) {
			t.Error("a new post was pushed to a change kind's source")
		}
	}
	h.waitFor("the new post", latency, func() bool { return h.streamedHave(created, "a new post") })
	for _, ev := range events {
		if h.streamedHave(created, ev) {
			t.Errorf("%s was pushed to the source for new posts", ev)
		}
	}
}

// TestStreamOnlyJoinsLiveSocket: a source stored while its connection's socket is already up misses what Slack pushes
// until the stream takes it up, and no poll finds it: its first batch reports a gap, as at a connect. The source that
// was on the socket all along got the change and reports none.
func TestStreamOnlyJoinsLiveSocket(t *testing.T) {
	h := newHarness(t)
	const ts = "1768469400.000100"
	con := h.slackConnection(false)
	first := h.source(con, "slack.message.changed", slackArgs(fakes.SlackGeneral))
	h.streamGap(first)
	before, connects := h.gaps(first), h.connects()
	var late string
	h.together(func() {
		late = h.sourceAs(con, "slack.message.changed", slackArgs(fakes.SlackGeneral), usrB)
		h.changeSlack(fakes.Change{Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"text": "a new message"}})
		h.changeSlack(fakes.Change{Kind: fakes.ChangeUpdate, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"text": "edited early"}})
		h.waitFor("the edit at the first source", latency, func() bool { return h.streamedHave(first, "edited early") })
	})
	h.streamGap(late)
	if h.streamedHave(late, "edited early") {
		t.Error("the late source got a change from before the stream took it up")
	}
	h.changeSlack(fakes.Change{Kind: fakes.ChangeUpdate, Target: fakes.SlackGeneral, ID: ts, Data: map[string]any{"text": "edited later"}})
	h.waitFor("the next edit", latency, func() bool { return h.streamedHave(late, "edited later") })
	if n := h.gaps(late); n != 1 {
		t.Errorf("%d gaps reported to the late source, want 1", n)
	}
	if n := h.gaps(first); n != before || h.connects() != connects {
		t.Errorf("the first source: %d gaps, was %d; connects %d, was %d", n, before, h.connects(), connects)
	}
}
