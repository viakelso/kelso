package streams_test

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func (h *harness) withdraw(con string, c store.Consumer) {
	h.t.Helper()
	n, err := h.st.NewConsent()
	if err == nil {
		err = h.st.Update(func(tx *store.Tx) error { return tx.WithdrawConsent(con, "default", c, n) })
	}
	if err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) notPermitted(src string) bool {
	st, reason := h.status(src)
	return st == watch.StateFailing && reason == grant.RefusalUseNotPermitted
}

// product names the product planner, whose app is app_1.
func (h *harness) product() store.Consumer {
	h.t.Helper()
	if _, err := h.state.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "planner", Apps: []string{"app_1"}}}}); err != nil {
		h.t.Fatal(err)
	}
	return store.Consumer{Kind: store.ConsumerProduct, ID: "planner"}
}

// A withdrawal stops the events of its consumer at once and says why. The others on the same stream go on: what was dropped is
// confirmed to the service, or it would come again for ever. When nobody is left the stream ends, and a new credential
// brings it back with a gap.
func TestStreamForThoseWhoMay(t *testing.T) {
	h := newHarness(t)
	planner := h.product()
	con := h.telegramConnection(fakes.TelegramBotToken)
	chat := map[string]any{"chat_id": int64(fakes.TelegramSupergroup)}
	var own, app string
	h.together(func() {
		h.consumer = ""
		own = h.source(con, tgKind, chat)
		h.consumer = "app_1"
		app = h.source(con, tgKind, chat)
	})
	s := h.env.Telegram.Script
	say := func(text string) {
		s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: strconv.Itoa(fakes.TelegramSupergroup), Data: map[string]any{"text": text}})
		s.Tick()
	}
	h.waitFor("the fixtures' update", 10*time.Second, func() bool { return len(h.batchesOf(own)) > 0 && len(h.batchesOf(app)) > 0 })

	h.withdraw(con, planner)
	say("after the withdrawal")
	h.waitFor("the others' update", 10*time.Second, func() bool { return h.pagesHave(own, "after the withdrawal") })
	h.waitFor("the reason", 10*time.Second, func() bool { return h.notPermitted(app) })
	h.waitFor("the confirmation", 10*time.Second, func() bool { return len(h.env.Telegram.Pending()) == 0 })
	if h.pagesHave(app, "after the withdrawal") {
		t.Error("an event for a consumer that withdrew")
	}
	if st, reason := h.status(own); st != watch.StateOK {
		t.Errorf("the other source: %s %s", st, reason)
	}

	// How the stream is doesn't hide why the refused source gets nothing.
	h.env.Inject(fakes.HostTelegram, fakes.Fault{Status: http.StatusTooManyRequests,
		Body: `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 5","parameters":{"retry_after":5}}`})
	say("ends the hold") // the next hold gets the 429
	h.waitFor("degraded", 10*time.Second, func() bool { st, _ := h.status(own); return st == watch.StateDegraded })
	if !h.notPermitted(app) {
		t.Error("the stream's state took the place of the reason")
	}
	h.advanceUntil(s, 5*time.Second, "ok after that", func() bool { st, _ := h.status(own); return st == watch.StateOK })

	// The request is held already, so its answer comes after the withdrawal and is dropped.
	h.waitFor("the next held request", 10*time.Second, h.env.Telegram.Holding)
	h.withdraw(con, store.Workspace)
	say("for nobody")
	h.waitFor("the reason", 10*time.Second, func() bool { return h.notPermitted(own) })
	h.advance(s, time.Minute, 5*time.Second)
	n := len(h.getUpdates())
	h.advance(s, 5*time.Minute, 5*time.Second)
	if m := len(h.getUpdates()); m != n {
		t.Errorf("%d more requests for nobody", m-n)
	}

	if _, err := h.state.LocalSetCredential(context.Background(), state.Commit{Connection: con, Slot: "default", Kind: store.KindToken,
		Secret: []byte(fakes.TelegramBotToken)}); err != nil {
		t.Fatal(err)
	}
	h.advanceUntil(s, 5*time.Second, "ok again", func() bool { st, _ := h.status(own); return st == watch.StateOK })
	before := len(h.batchesOf(own))
	say("agreed again")
	h.waitFor("the update", 10*time.Second, func() bool { return h.pagesHave(own, "agreed again") })
	gap := false
	for _, b := range h.batchesOf(own) {
		gap = gap || b.GetGap()
	}
	if !gap || len(h.batchesOf(own)) == before {
		t.Error("what was missed isn't reported as a gap")
	}
	if h.pagesHave(own, "for nobody") || !h.notPermitted(app) || h.pagesHave(app, "agreed again") {
		t.Error("something was delivered without a consent")
	}
}

// A withdrawal while no request is held, here in the wait after a 429, shows its reason as soon as the next one is refused. The
// stream's own state, which ends with it, doesn't take the reason away.
func TestWithdrawalBetweenTwoRequests(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	src := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the fixtures' update", 10*time.Second, func() bool { return len(h.batchesOf(src)) > 0 })
	s := h.env.Telegram.Script
	h.env.Inject(fakes.HostTelegram, fakes.Fault{Status: http.StatusTooManyRequests,
		Body: `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 5","parameters":{"retry_after":5}}`})
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: strconv.Itoa(fakes.TelegramSupergroup), Data: map[string]any{"text": "ends the hold"}})
	s.Tick()
	h.waitFor("degraded", 10*time.Second, func() bool { st, _ := h.status(src); return st == watch.StateDegraded })
	h.armed(s, 5*time.Second, "the wait after the 429")
	h.withdraw(con, store.Workspace)
	n, batches := len(h.getUpdates()), len(h.batchesOf(src))
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: strconv.Itoa(fakes.TelegramSupergroup), Data: map[string]any{"text": "unread"}})
	s.Tick()
	s.Advance(5 * time.Second) // far from the host's next look at its sources
	h.waitFor("the reason", 10*time.Second, func() bool { return h.notPermitted(src) })
	h.waitFor("the end of the stream", 10*time.Second, h.host.Ended)
	if !h.notPermitted(src) {
		t.Error("the end of the stream took the reason away")
	}
	h.advance(s, 2*time.Minute, 5*time.Second)
	if m := len(h.getUpdates()); m != n {
		t.Errorf("%d requests after the withdrawal", m-n)
	}
	if m := len(h.batchesOf(src)); m != batches {
		t.Errorf("%d batches after the withdrawal", m-batches)
	}

	// Nobody read what came meanwhile, so it is still at the service. Whoever agrees again lets it be read, as a poll reads on from
	// its cursor: it is neither lost nor a gap.
	if _, err := h.state.LocalSetCredential(context.Background(), state.Commit{Connection: con, Slot: "default", Kind: store.KindToken,
		Secret: []byte(fakes.TelegramBotToken)}); err != nil {
		t.Fatal(err)
	}
	h.advanceUntil(s, 5*time.Second, "what came meanwhile", func() bool { return h.pagesHave(src, "unread") })
	for _, b := range h.batchesOf(src)[batches:] {
		if b.GetGap() {
			t.Error("a gap, though nothing was missed")
		}
	}
}

// What was dropped for want of a consent is confirmed to the service, so it never comes again. The gap that says so is owed across
// a restart of the broker, until the gateway has the batch that reports it, and is reported once.
func TestDroppedEventIsAGapAfterARestart(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	src := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	s := h.env.Telegram.Script
	h.waitFor("the fixtures' update", 10*time.Second, func() bool { return len(h.batchesOf(src)) > 0 })
	h.waitFor("the next held request", 10*time.Second, h.env.Telegram.Holding)
	h.withdraw(con, store.Workspace)
	tgSay(s, fakes.TelegramSupergroup, "for nobody")
	h.waitFor("the reason", 10*time.Second, func() bool { return h.notPermitted(src) })
	h.waitFor("the end of the stream", 10*time.Second, h.host.Ended)
	restart := func() {
		h.stop()
		h.start()
	}
	restart()

	if _, err := h.state.LocalSetCredential(context.Background(), state.Commit{Connection: con, Slot: "default", Kind: store.KindToken,
		Secret: []byte(fakes.TelegramBotToken)}); err != nil {
		t.Fatal(err)
	}
	reported := func(text string) bool {
		t.Helper()
		n := len(h.batchesOf(src))
		tgSay(s, fakes.TelegramSupergroup, text)
		h.advanceUntil(s, 5*time.Second, text, func() bool { return h.pagesHave(src, text) })
		return slices.ContainsFunc(h.batchesOf(src)[n:], (*brokerv1.WatchBatch).GetGap)
	}
	h.gw.setHold(true)
	if !reported("agreed again") {
		t.Error("what was dropped before the restart isn't reported as a gap")
	}
	n := len(h.batchesOf(src))
	restart() // the gateway never confirmed that batch
	h.gw.setHold(false)
	h.advanceUntil(s, 5*time.Second, "the batch again", func() bool { return len(h.batchesOf(src)) > n })
	if !slices.ContainsFunc(h.batchesOf(src)[n:], (*brokerv1.WatchBatch).GetGap) {
		t.Error("the gap went with a batch that the gateway never confirmed")
	}
	if h.pagesHave(src, "for nobody") {
		t.Error("something was delivered without a consent")
	}

	h.waitFor("the confirmation", 10*time.Second, func() bool { return len(h.env.Telegram.Pending()) == 0 })
	if reported("later") {
		t.Error("the gap reported again")
	}
	restart()
	if reported("after another restart") {
		t.Error("the gap reported again after a restart")
	}
}

// The gap doesn't wait for an event of its source: one for somebody else, or none at all, brings it too.
func TestOwedGapNeedsNoEvent(t *testing.T) {
	for name, text := range map[string]string{"an empty answer": "", "an event for another source": "for the other"} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			con := h.telegramConnection(fakes.TelegramBotToken)
			var src, other string
			h.together(func() {
				src = h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
				other = h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramGroup)})
			})
			s := h.env.Telegram.Script
			h.waitFor("the fixtures' update", 10*time.Second, func() bool { return len(h.batchesOf(src)) > 0 })
			h.waitFor("the next held request", 10*time.Second, h.env.Telegram.Holding)
			h.withdraw(con, store.Workspace)
			tgSay(s, fakes.TelegramSupergroup, "for nobody")
			h.waitFor("the end of the stream", 10*time.Second, h.host.Ended)
			h.stop()
			h.start()
			n := len(h.batchesOf(src))
			if _, err := h.state.LocalSetCredential(context.Background(), state.Commit{Connection: con, Slot: "default", Kind: store.KindToken,
				Secret: []byte(fakes.TelegramBotToken)}); err != nil {
				t.Fatal(err)
			}
			// The host looks at one source after the other, so the credential may come after its look at src. Until it looks
			// again, on its clock, src is still refused and an answer doesn't bring the gap.
			h.advanceUntil(s, 5*time.Second, "the next held request, with a consent for the source", func() bool {
				return h.env.Telegram.Holding() && !h.notPermitted(src)
			})
			if text != "" {
				tgSay(s, fakes.TelegramGroup, text)
				h.waitFor("the other's event", eventually, func() bool { return h.pagesHave(other, text) })
			} else {
				h.advance(s, 2*time.Minute, 5*time.Second)
			}
			h.waitFor("the gap", eventually, func() bool { return len(h.batchesOf(src)) > n })
			h.advance(s, 2*time.Minute, 5*time.Second) // more empty answers
			got := h.batchesOf(src)[n:]
			if len(got) != 1 || !got[0].GetGap() || len(got[0].GetPages()) != 0 {
				t.Errorf("%d batches, want one that only reports the gap: %v", len(got), got)
			}
		})
	}
}

// The app-level token opens the socket, but what it announces is the connection's: without that consent no socket is opened,
// and the polls of the same source send nothing either.
func TestNoSocketWithoutConsent(t *testing.T) {
	h := newHarness(t)
	con := h.slackConnection(false)
	h.withdraw(con, store.Workspace)
	before := len(h.env.Requests(fakes.HostSlack))
	polled := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	only := h.source(con, "slack.message.changed", slackArgs(fakes.SlackGeneral))
	h.waitFor("the reasons", 10*time.Second, func() bool { return h.notPermitted(polled) && h.notPermitted(only) })
	h.advance(h.env.Slack.Script, 3*time.Minute, 5*time.Second)
	if n := len(h.env.Requests(fakes.HostSlack)) - before; n != 0 || h.env.Slack.Sockets() != 0 {
		t.Errorf("%d requests, %d sockets", n, h.env.Slack.Sockets())
	}
	if !h.notPermitted(polled) || !h.notPermitted(only) {
		t.Error("the reasons are gone")
	}

	if err := h.state.LocalDeleteCredential(context.Background(), con, "default"); err != nil { // the app-level token stays
		t.Fatal(err)
	}
	h.advance(h.env.Slack.Script, 3*time.Minute, 5*time.Second)
	if n := len(h.env.Requests(fakes.HostSlack)) - before; n != 0 || h.env.Slack.Sockets() != 0 || !h.notPermitted(only) {
		t.Errorf("without the bot token: %d requests, %d sockets", n, h.env.Slack.Sockets())
	}
}

// A source that leaves a stream which goes on is polled at its own pace again: at the slow one of an open stream its watch would
// say for minutes that all is well.
func TestSourceThatLeavesAStreamIsPolled(t *testing.T) {
	h := newHarness(t)
	planner := h.product()
	con := h.slackConnection(false)
	own := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	h.consumer = "app_1"
	app := h.source(con, slackKind, slackArgs(fakes.SlackGeneral))
	h.waitFor("the socket", 5*time.Second, func() bool { return h.env.Slack.Sockets() == 1 })
	h.streamGap(own)
	h.streamGap(app)
	h.advanceSettled(h.env.Slack.Script, time.Minute, 5*time.Second) // past the poll that was due before the stream opened
	h.withdraw(con, planner)
	h.sendSlack(fakes.SlackGeneral, "after the withdrawal", fakes.SlackUserID)
	h.waitFor("the others' event", latency, func() bool { return h.streamedHave(own, "after the withdrawal") })
	from := h.env.Clock.Now()
	h.advanceUntil(h.env.Slack.Script, 5*time.Second, "the reason", func() bool { return h.notPermitted(app) })
	if d := h.env.Clock.Now().Sub(from); d > time.Minute {
		t.Errorf("the reason took %s", d)
	}
}
