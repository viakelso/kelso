package streams_test

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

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
