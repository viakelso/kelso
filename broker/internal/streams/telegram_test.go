package streams_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/streams"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/watchwire"
)

const tgKind = "telegram.update.received"

func (h *harness) telegramConnection(token string) string {
	return h.connection("telegram", nil, []string{"telegram.*"}, map[string]string{"default": token})
}

// getUpdates returns the queries of the getUpdates requests the fake served.
func (h *harness) getUpdates() []url.Values {
	var out []url.Values
	for _, r := range h.env.Requests(fakes.HostTelegram) {
		if strings.HasSuffix(r.Path, "/getUpdates") {
			q, _ := url.ParseQuery(r.Query)
			out = append(out, q)
		}
	}
	return out
}

// TestTelegramLongPoll: the held getUpdates returns at the scripted change and the update arrives as a streamed
// batch for the source of its chat; an update of another chat is dropped and counted; the offset moves only after
// the gateway acked; the scheduler never polls the kind; the bot token appears in no page or receipt.
func TestTelegramLongPoll(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	src := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	tg := h.env.Telegram
	// The fixtures' pending updates come first (one in the supergroup, the others dropped).
	h.waitFor("the fixtures' update", 5*time.Second, func() bool { return len(h.batchesOf(src)) > 0 })
	h.waitFor("the confirming hold", 5*time.Second, func() bool {
		qs := h.getUpdates()
		return len(qs) >= 2 && qs[len(qs)-1].Get("offset") != ""
	})

	s := tg.Script
	sg, ch := strconv.Itoa(fakes.TelegramSupergroup), strconv.Itoa(fakes.TelegramChannel)
	start := time.Now()
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: ch, Data: map[string]any{"text": "channel post, unwatched"}},
		fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: sg, Data: map[string]any{"text": "supergroup hello"}})
	s.Tick()
	h.waitFor("the update", latency, func() bool { return h.pagesHave(src, "supergroup hello") })
	if d := time.Since(start); d > latency {
		t.Errorf("batch after %v", d)
	}
	if h.pagesHave(src, "unwatched") {
		t.Error("another chat's update in a batch")
	}
	if n := h.dropped(); n < 1 {
		t.Errorf("dropped %d", n)
	}
	for _, q := range h.getUpdates() {
		if q.Get("timeout") != "50" {
			t.Errorf("a getUpdates that is not the stream's: %v", q)
		}
	}
	for _, b := range h.batchesOf(src) {
		r := verifyReceipt(t, h, b.GetReceipt())
		if r.Op != "telegram.update.list@1" || r.Con != con || r.Src != src || r.St != 200 || len(b.GetStreamedPages()) != len(b.GetPages()) {
			t.Errorf("batch %v receipt %+v", b.GetStreamedPages(), r)
		}
		for _, p := range append(b.GetPages(), b.GetReceipt()) {
			if strings.Contains(string(p), fakes.TelegramBotToken) {
				t.Error("the bot token in a batch")
			}
		}
	}

	// The stream asks for the next update only once this one's batch is acked: with acks stopped before that, the
	// held-back update would never be read.
	h.waitFor("the update confirmed", 5*time.Second, func() bool { return len(tg.Pending()) == 0 })

	// Unacked, the offset stays: the stream waits for the ack before it confirms anything.
	h.gw.mu.Lock()
	h.gw.hold = true
	h.gw.mu.Unlock()
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: sg, Data: map[string]any{"text": "held back"}})
	s.Tick()
	h.waitFor("the held-back batch", latency, func() bool { return h.pagesHave(src, "held back") })
	ids := tg.Pending()
	if len(ids) == 0 {
		t.Fatal("the held-back update is not pending")
	}
	last := ids[len(ids)-1]
	time.Sleep(100 * time.Millisecond)
	if !slices.Contains(tg.Pending(), last) {
		t.Error("the held-back update was confirmed before the ack")
	}
	h.gw.mu.Lock()
	h.gw.hold = false
	h.gw.mu.Unlock()
	h.waitFor("confirmed after the ack", 5*time.Second, func() bool {
		// The next hold confirms; a change wakes it so the test doesn't wait out the 50 s hold.
		return len(tg.Pending()) == 0
	})
}

// A stream's receipt of version 4 says whether the read had anything for the source: one with an update doesn't say empty, one
// whose answer had only another chat's does. Reconcile knows a batch the gateway hides only by that.
func TestTelegramReceiptSaysEmpty(t *testing.T) {
	h := newHarness(t)
	h.rl.SetGatewayReads(grant.ReceiptV4)
	src := h.source(h.telegramConnection(fakes.TelegramBotToken), tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the fixtures' update", 5*time.Second, func() bool { return len(h.batchesOf(src)) > 0 })
	h.waitFor("the confirming hold", 5*time.Second, func() bool {
		qs := h.getUpdates()
		return len(qs) >= 2 && qs[len(qs)-1].Get("offset") != ""
	})
	s := h.env.Telegram.Script
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: strconv.Itoa(fakes.TelegramChannel), Data: map[string]any{"text": "unwatched"}})
	s.Tick()
	empty := func() (n int) {
		if err := h.st.View(func(tx *store.Tx) error {
			return tx.Entries(store.ReceiptLog, 1, func(_ uint64, val []byte) error {
				e, err := brokerlog.DecodeReceiptEntry(val)
				if err != nil || e.Receipt == nil {
					return err
				}
				if r := verifyReceipt(t, h, e.Receipt); r.V == grant.ReceiptV4 && r.Src == src && r.Out == "ok" && r.Empty {
					n++
				}
				return nil
			})
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	h.waitFor("the receipt of an answer without an update for the source", latency, func() bool { return empty() > 0 })
	for _, b := range h.batchesOf(src) {
		if r := verifyReceipt(t, h, b.GetReceipt()); r.V != grant.ReceiptV4 || r.Empty != (len(b.GetPages()) == 0) {
			t.Errorf("a batch of %d pages has the receipt %+v", len(b.GetPages()), r)
		}
	}
}

// TestTelegramMembershipStream (manifest 1.6.0): the account-wide membership kind's source has no arguments; its
// stream match takes only my_chat_member updates, of every chat, while the per-chat source of the same stream gets
// its chat's messages and no membership change of another chat. A membership change that came before the account-wide
// source was taken up is kept and replayed to it, without the messages kept beside it.
func TestTelegramMembershipStream(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	sgSrc := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the fixtures' update", 5*time.Second, func() bool { return len(h.batchesOf(sgSrc)) > 0 })
	h.waitFor("the confirming hold", 5*time.Second, func() bool {
		qs := h.getUpdates()
		return len(qs) >= 2 && qs[len(qs)-1].Get("offset") != ""
	})
	for _, q := range h.getUpdates() {
		if !strings.Contains(q.Get("allowed_updates"), `"my_chat_member"`) {
			t.Errorf("the stream doesn't ask for membership changes: %v", q)
		}
	}

	// Before the account-wide source exists: the bot is added to a group nobody watches, beside a message there.
	s := h.env.Telegram.Script
	sg, foreign, group := strconv.Itoa(fakes.TelegramSupergroup), strconv.Itoa(fakes.TelegramForeign), strconv.Itoa(fakes.TelegramGroup)
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeUpdate, Target: foreign, Data: map[string]any{"bot_status": "member", "from": fakes.TelegramCarol}},
		fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: group, Data: map[string]any{"text": "kept group message"}})
	s.Tick()
	h.waitFor("the early updates confirmed", latency, func() bool { return len(h.env.Telegram.Pending()) == 0 })

	// Its event class is activity (a 300 s cap), so its source proposes that cap, as a gateway does.
	mem := h.sourceAt(con, "telegram.update.membership_changed", map[string]any{}, usrA, 300, brokerlocal.Cadence{MinS: 1, MaxS: 24})
	h.waitFor("the replayed membership change", latency, func() bool { return h.pagesHave(mem, `"my_chat_member"`) })
	if h.pagesHave(mem, "kept group message") {
		t.Error("a kept message was replayed to the membership source")
	}

	// Live: a message in the watched supergroup and the bot leaving the group.
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: sg, Data: map[string]any{"text": "supergroup hello"}},
		fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeUpdate, Target: group, Data: map[string]any{"bot_status": "left", "from": fakes.TelegramCarol}})
	s.Tick()
	h.waitFor("the message", latency, func() bool { return h.pagesHave(sgSrc, "supergroup hello") })
	h.waitFor("the bot leaving", latency, func() bool { return h.pagesHave(mem, `"status":"left"`) })
	if h.pagesHave(mem, "supergroup hello") {
		t.Error("a message in the membership source's batches")
	}
	if h.pagesHave(sgSrc, `"my_chat_member"`) {
		t.Error("another chat's membership change in the per-chat source's batches")
	}
	for _, b := range h.batchesOf(mem) {
		if r := verifyReceipt(t, h, b.GetReceipt()); r.Op != "telegram.bot.membership.list@1" || r.Src != mem {
			t.Errorf("membership receipt %+v", r)
		}
	}
}

// TestTelegramMembershipOfAWatchedChatReplayed: a membership change of a chat a per-chat source already watches,
// confirmed before the account-wide source is taken up, is kept though that source got it, and replayed to the
// account-wide source; the per-chat source doesn't get it again. Before, only an update no source matched was kept,
// so the new watch lost it without a gap.
func TestTelegramMembershipOfAWatchedChatReplayed(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	sgSrc := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the fixtures' update", 5*time.Second, func() bool { return len(h.batchesOf(sgSrc)) > 0 })
	s := h.env.Telegram.Script
	sg := strconv.Itoa(fakes.TelegramSupergroup)
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeUpdate, Target: sg,
		Data: map[string]any{"bot_status": "administrator", "from": fakes.TelegramCarol}})
	s.Tick()
	h.waitFor("the change delivered to the per-chat source", latency, func() bool { return h.pagesHave(sgSrc, `"my_chat_member"`) })
	h.waitFor("the change confirmed", latency, func() bool { return len(h.env.Telegram.Pending()) == 0 })
	mem := h.sourceAt(con, "telegram.update.membership_changed", map[string]any{}, usrA, 300, brokerlocal.Cadence{MinS: 1, MaxS: 24})
	h.waitFor("the replayed membership change", latency, func() bool { return h.pagesHave(mem, `"status":"administrator"`) })
	n := 0
	for _, b := range h.batchesOf(sgSrc) {
		for _, p := range b.GetPages() {
			n += strings.Count(string(p), `"my_chat_member"`)
		}
	}
	if n != 1 {
		t.Errorf("the per-chat source got the membership change %d times, want once", n)
	}
}

// TestTelegramGuardAndConflicts: while the stream holds the bot's updates an op request on getUpdates is refused
// with conflict before sending; a second connection of the same bot gets no stream (stream_account_in_use); a
// webhook (another consumer) makes the source failing with bot_token_in_use.
func TestTelegramGuardAndConflicts(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	src := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the hold", 5*time.Second, func() bool { return len(h.getUpdates()) > 0 })

	rec, _, _ := h.state.Record(con)
	m, _ := h.state.Manifests().Get("telegram", 1)
	_, err := h.guard.Do(context.Background(), verify.Call{Record: rec, Manifest: m, Slot: "default", Method: http.MethodGet,
		URL: "https://" + fakes.HostTelegram + "/getUpdates?chat_id=1&timeout=0", Header: http.Header{}})
	var oe *verify.OutboundError
	if !errors.As(err, &oe) || oe.Code != grant.RefusalConflict || oe.Sent {
		t.Errorf("guard: %v", err)
	}
	// A file step never runs on the connect route (the executor matched it to a file route; this is the guard's
	// own check).
	onConnect := verify.Call{Record: rec, Manifest: m, Slot: "default", Method: http.MethodGet,
		URL: "https://" + fakes.HostTelegram + "/getUpdates", Header: http.Header{}}
	if _, err := h.guard.Download(context.Background(), verify.FileCall{Call: onConnect}); !errors.As(err, &oe) ||
		oe.Code != grant.RefusalConflict || oe.Sent {
		t.Errorf("download on the connect route: %v", err)
	}
	// Another route passes the guard.
	if _, err := h.guard.Do(context.Background(), verify.Call{Record: rec, Manifest: m, Slot: "default", Method: http.MethodGet,
		URL: "https://" + fakes.HostTelegram + "/getMe", Header: http.Header{}, MaxResponseBytes: 1 << 20}); err != nil {
		t.Errorf("getMe: %v", err)
	}
	for _, q := range h.getUpdates() {
		if q.Get("timeout") != "50" {
			t.Errorf("the refused getUpdates was sent: %v", q)
		}
	}

	con2 := h.telegramConnection(fakes.TelegramBotToken)
	src2 := h.source(con2, tgKind, map[string]any{"chat_id": int64(fakes.TelegramGroup)})
	h.waitFor("the second connection refused", 5*time.Second, func() bool {
		st, reason := h.status(src2)
		return st == watch.StateFailing && reason == streams.ReasonAccountInUse
	})

	h.env.Telegram.SetWebhook("https://example.org/hook")
	s := h.env.Telegram.Script
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: strconv.Itoa(fakes.TelegramSupergroup), Data: map[string]any{"text": "wake"}})
	for i := 0; i < 80; i++ {
		if st, reason := h.status(src); st == watch.StateFailing && reason == streams.ReasonBotTokenInUse {
			return
		}
		h.advance(s, 5*time.Second, 5*time.Second)
	}
	st, reason := h.status(src)
	t.Fatalf("with a webhook: %s %s", st, reason)
}

// tgSay scripts a message in a chat and applies it.
func tgSay(s *fakes.Script, chat int64, text string) {
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: strconv.FormatInt(chat, 10), Data: map[string]any{"text": text}})
	s.Tick()
}

// TestTelegramRemovedSourceDoesNotStall: a source removed while its streamed batch is unacked no longer
// holds the bot's long-poll; the other source of the bot keeps getting its updates.
func TestTelegramRemovedSourceDoesNotStall(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	gone := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	kept := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramChannel)})
	s := h.env.Telegram.Script
	h.waitFor("the confirming hold", 5*time.Second, func() bool {
		qs := h.getUpdates()
		return len(qs) >= 2 && qs[len(qs)-1].Get("offset") != ""
	})

	h.holdSource(gone, true)
	tgSay(s, fakes.TelegramSupergroup, "never acked")
	h.waitFor("the unacked batch", 5*time.Second, func() bool { return h.pagesHave(gone, "never acked") })
	unacked := h.env.Telegram.Pending()
	h.removeSource(con, gone)

	tgSay(s, fakes.TelegramChannel, "after the removal")
	h.waitFor("the other source's update", 5*time.Second, func() bool { return h.pagesHave(kept, "after the removal") })
	// The removed source's update is confirmed with the rest: the stream moved past it.
	h.waitFor("the offset confirmed", 5*time.Second, func() bool {
		return !slices.Contains(h.env.Telegram.Pending(), unacked[len(unacked)-1])
	})
}

// TestTelegramGapAfterLongOutage: a resume point older than the service keeps updates, left by an
// earlier run, gives every source a gap batch at the restart even when no update is waiting; once the new offset is
// stored the gap is not reported again.
func TestTelegramGapAfterLongOutage(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	tg := h.env.Telegram
	ids := tg.Pending()
	if len(ids) == 0 {
		t.Fatal("no fixture updates")
	}
	// The previous run confirmed every fixture update and stopped more than a day ago.
	old, _ := json.Marshal(map[string]any{"offset": strconv.FormatInt(ids[len(ids)-1]+1, 10),
		"at": h.env.Clock.Now().Add(-streams.UpdateRetention - time.Hour).Unix()})
	if err := h.st.Update(func(tx *store.Tx) error {
		return tx.PutMeta("streams/offset/"+con+"\x00telegram.updates", old)
	}); err != nil {
		t.Fatal(err)
	}
	src := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	gapped := func() bool {
		for _, b := range h.batchesOf(src) {
			if b.GetGap() {
				return true
			}
		}
		return false
	}
	// The gap comes with the first answer, here the end of an empty hold.
	h.waitFor("the hold", 5*time.Second, func() bool { return len(h.getUpdates()) > 0 })
	for i := 0; i < 20 && !gapped(); i++ {
		h.advance(tg.Script, 5*time.Second, 5*time.Second)
	}
	h.waitFor("the gap batch", 5*time.Second, gapped)
	if h.pagesHave(src, `"update_id"`) {
		t.Error("a confirmed update delivered again")
	}
	n := len(h.batchesOf(src))
	tgSay(tg.Script, fakes.TelegramSupergroup, "after the restart")
	h.waitFor("the next update", 5*time.Second, func() bool { return h.pagesHave(src, "after the restart") })
	for _, b := range h.batchesOf(src)[n:] {
		if b.GetGap() {
			t.Error("the gap reported twice")
		}
	}
}

// TestTelegramUnauthorizedAndRetryAfter: a 401 makes the bot's sources failing with unauthorized until the next
// try; a 429 degrades them with retry_after and the stream waits the body's parameters.retry_after (no
// Retry-After header) before it holds again.
func TestTelegramUnauthorizedAndRetryAfter(t *testing.T) {
	h := newHarness(t)
	h.env.Inject(fakes.HostTelegram, fakes.Fault{Status: http.StatusUnauthorized,
		Body: `{"ok":false,"error_code":401,"description":"Unauthorized"}`})
	con := h.telegramConnection(fakes.TelegramBotToken)
	src := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	s := h.env.Telegram.Script
	h.waitFor("unauthorized", 5*time.Second, func() bool {
		st, reason := h.status(src)
		return st == watch.StateFailing && reason == streams.ReasonUnauthorized
	})
	// The status is reported before the stream arms its wait: the clock moves once the wait is armed.
	h.armed(s, streams.RetryRefused, "the wait after unauthorized")
	h.advance(s, streams.RetryRefused, 30*time.Second)
	h.waitFor("recovered", 5*time.Second, func() bool { st, _ := h.status(src); return st == watch.StateOK })

	const wait = 40 * time.Second
	h.env.Inject(fakes.HostTelegram, fakes.Fault{Status: http.StatusTooManyRequests,
		Body: `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 40","parameters":{"retry_after":40}}`})
	tgSay(s, fakes.TelegramSupergroup, "ends the hold") // the next hold gets the 429
	h.waitFor("retry_after", 5*time.Second, func() bool {
		st, reason := h.status(src)
		return st == watch.StateDegraded && reason == streams.ReasonRetryAfter
	})
	h.armed(s, wait, "the wait for retry_after")
	n := len(h.getUpdates())
	h.advance(s, wait-5*time.Second, 5*time.Second)
	if m := len(h.getUpdates()); m != n {
		t.Errorf("%d getUpdates before retry_after passed", m-n)
	}
	h.advance(s, 10*time.Second, 5*time.Second)
	h.waitFor("the hold after retry_after", 5*time.Second, func() bool { return len(h.getUpdates()) > n })
	h.waitFor("the held message", 5*time.Second, func() bool { return h.pagesHave(src, "ends the hold") })
}

// TestTelegramStreamUnavailable: a long-poll source, which only its stream reads, is failing with
// stream_unavailable while its connection has no credential for the stream, and recovers once one is set.
func TestTelegramStreamUnavailable(t *testing.T) {
	h := newHarness(t)
	con := h.connection("telegram", nil, []string{"telegram.*"}, nil)
	src := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("stream_unavailable", 5*time.Second, func() bool {
		st, reason := h.status(src)
		return st == watch.StateFailing && reason == streams.ReasonStreamUnavailable
	})
	if _, err := h.state.LocalSetCredential(context.Background(), state.Commit{Connection: con, Slot: "default",
		Kind: store.KindToken, Secret: []byte(fakes.TelegramBotToken)}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		if st, _ := h.status(src); st == watch.StateOK {
			return
		}
		h.advance(h.env.Telegram.Script, 5*time.Second, 5*time.Second)
	}
	st, reason := h.status(src)
	t.Fatalf("with a credential: %s %s", st, reason)
}

// TestTelegramOversizedAnswerHalvesLimit: an answer over the page limit is not retried as is in a hot
// loop: the next hold asks for half as many updates.
func TestTelegramOversizedAnswerHalvesLimit(t *testing.T) {
	h := newHarness(t)
	big := `{"ok":true,"result":[{"update_id":1,"pad":"` + strings.Repeat("x", watchwire.MaxPageBytes) + `"}]}`
	h.env.Inject(fakes.HostTelegram, fakes.Fault{Status: http.StatusOK, Body: big})
	con := h.telegramConnection(fakes.TelegramBotToken)
	src := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the oversized answer", 20*time.Second, func() bool { return len(h.getUpdates()) >= 1 })
	// The stream backs off MinBackoff before it asks again: move the clock only once that timer is armed (an
	// advance before it would pass unseen, and nothing would move the clock again).
	h.advanceArmed(h.env.Telegram.Script, streams.MinBackoff, "the retry", func() bool { return len(h.getUpdates()) >= 2 })
	qs := h.getUpdates()
	first, second := qs[0].Get("limit"), qs[1].Get("limit")
	n1, _ := strconv.Atoi(first)
	n2, _ := strconv.Atoi(second)
	if n1 < 2 || n2 != n1/2 {
		t.Errorf("limits %q then %q", first, second)
	}
	h.waitFor("the fixtures' update", 20*time.Second, func() bool { return len(h.batchesOf(src)) > 0 })
}

// TestTelegramNewChatWindow: a source applied while the bot's getUpdates is held, before the host hands it to the
// stream, gets the update sent right after it (the gateway already shows it active). The held answer matches no
// source the stream has, but it matches the stored new one: the stream leaves the answer unconfirmed and reads it
// again once its sources change, instead of dropping the update and confirming its offset.
func TestTelegramNewChatWindow(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the confirming hold", 5*time.Second, func() bool {
		qs := h.getUpdates()
		return len(qs) >= 2 && qs[len(qs)-1].Get("offset") != ""
	})

	// Hold the stored sources back from the stream until the update has been answered.
	release := make(chan struct{})
	var once sync.Once
	open := func() { h.host.SetReconcileGate(nil); once.Do(func() { close(release) }) }
	t.Cleanup(open)
	h.host.SetReconcileGate(func() { <-release })
	added := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramChannel)})
	tgSay(h.env.Telegram.Script, fakes.TelegramChannel, "right after the watch")
	h.waitFor("the update queued", 5*time.Second, func() bool { return len(h.env.Telegram.Pending()) > 0 })
	// The answer is read and held back (before the fix it was confirmed): nothing confirmed it since.
	h.waitFor("the answer held back", 5*time.Second, func() bool { return h.host.HeldBack() > 0 })
	if len(h.env.Telegram.Pending()) == 0 {
		t.Fatal("the new chat's update was confirmed before the stream took up its source")
	}
	open()
	h.waitFor("the new source's update", 5*time.Second, func() bool { return h.pagesHave(added, "right after the watch") })
}

// TestTelegramNewChatWindowIsBounded: a stored source the stream doesn't take up within streams.PendingWindow no
// longer holds the answer back: it is confirmed, so the bot's other chats keep moving, and the update is kept for the
// source, which gets it once the stream takes it up within streams.ReplayWindow (with no gap: nothing was lost).
func TestTelegramNewChatWindowIsBounded(t *testing.T) {
	h, late, open := lateSource(t, "kept for the late source")
	open()
	h.waitFor("the late source's first batch", 5*time.Second, func() bool { return len(h.batchesOf(late)) > 0 })
	if b := h.batchesOf(late); b[0].GetGap() || !h.pagesHave(late, "kept for the late source") {
		t.Fatalf("the late source's first batch: gap %v, has the kept update %v", b[0].GetGap(), h.pagesHave(late, "kept for the late source"))
	}
}

// TestTelegramLateSourcePastReplayWindow: a source the stream takes up only after streams.ReplayWindow no longer gets
// the update it was owed; its first batch reports the gap, so the loss is not silent.
func TestTelegramLateSourcePastReplayWindow(t *testing.T) {
	h, late, open := lateSource(t, "never taken up")
	h.env.Telegram.Script.Advance(streams.ReplayWindow + time.Second)
	open()
	tgSay(h.env.Telegram.Script, fakes.TelegramChannel, "after the gap")
	h.advanceArmed(h.env.Telegram.Script, streams.MinBackoff, "the late source's first batch",
		func() bool { return len(h.batchesOf(late)) > 0 })
	if b := h.batchesOf(late); !b[0].GetGap() || h.pagesHave(late, "never taken up") {
		t.Fatalf("the late source's first batch: gap %v, has the dropped update %v", b[0].GetGap(), h.pagesHave(late, "never taken up"))
	}
}

// lateSource stores a source for the channel while the stream can't take it up, has the channel say text, and
// waits past streams.PendingWindow until the answer is confirmed. open lets the stream take the source up.
func lateSource(t *testing.T, text string) (*harness, string, func()) {
	t.Helper()
	h, late, open := lateSources(t, text, usrA)
	return h, late[0], open
}

// lateSources is lateSource with a source for each root (one chat, several watchers).
func lateSources(t *testing.T, text string, roots ...string) (*harness, []string, func()) {
	t.Helper()
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the confirming hold", 5*time.Second, func() bool {
		qs := h.getUpdates()
		return len(qs) >= 2 && qs[len(qs)-1].Get("offset") != ""
	})
	release := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { h.host.SetReconcileGate(nil); close(release) }) }
	t.Cleanup(open)
	h.host.SetReconcileGate(func() { <-release })
	var late []string
	for _, root := range roots {
		late = append(late, h.sourceAs(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramChannel)}, root))
	}
	tgSay(h.env.Telegram.Script, fakes.TelegramChannel, text)
	h.waitFor("the update queued", 5*time.Second, func() bool { return len(h.env.Telegram.Pending()) > 0 })
	h.waitFor("the answer held back", 5*time.Second, func() bool { return h.host.HeldBack() > 0 })
	if len(h.env.Telegram.Pending()) == 0 {
		t.Fatal("confirmed at once")
	}
	h.advanceArmed(h.env.Telegram.Script, streams.PendingWindow+2*streams.MinBackoff, "the answer confirmed past the window",
		func() bool { return len(h.env.Telegram.Pending()) == 0 })
	for _, l := range late {
		if h.pagesHave(l, text) {
			t.Fatal("the update confirmed past the window was delivered before the stream took up its source")
		}
	}
	return h, late, open
}

// TestTelegramKeptUpdateReachesEverySource: a kept update goes to every source taken up within its
// window that matches it, not only the first: two watchers of one chat, stored before the message and taken up
// together, both get it as their first batch, with no gap.
func TestTelegramKeptUpdateReachesEverySource(t *testing.T) {
	h, late, open := lateSources(t, "owed to both", usrA, usrB)
	open()
	for _, src := range late {
		h.waitFor("the kept update for "+src, 5*time.Second, func() bool { return h.pagesHave(src, "owed to both") })
		if b := h.batchesOf(src); b[0].GetGap() {
			t.Errorf("%s: its first batch reports a gap", src)
		}
	}
}

// TestTelegramKeptUpdateReachesALaterSource: sources on one chat stored after the answer, one after
// the other, each get the kept update once.
func TestTelegramKeptUpdateReachesALaterSource(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	first := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the confirming hold", 5*time.Second, func() bool {
		qs := h.getUpdates()
		return len(qs) >= 2 && qs[len(qs)-1].Get("offset") != ""
	})
	tgSay(h.env.Telegram.Script, fakes.TelegramChannel, "before both sources")
	tgSay(h.env.Telegram.Script, fakes.TelegramSupergroup, "the watched chat")
	h.waitFor("the answer confirmed", 5*time.Second, func() bool {
		return len(h.env.Telegram.Pending()) == 0 && h.pagesHave(first, "the watched chat")
	})
	a := h.sourceAs(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramChannel)}, usrA)
	h.waitFor("the kept update for the first", 5*time.Second, func() bool { return h.pagesHave(a, "before both sources") })
	b := h.sourceAs(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramChannel)}, usrB)
	h.waitFor("the kept update for the second", 5*time.Second, func() bool { return h.pagesHave(b, "before both sources") })
	tgSay(h.env.Telegram.Script, fakes.TelegramChannel, "after both")
	h.waitFor("the live update for both", 5*time.Second, func() bool {
		return h.pagesHave(a, "after both") && h.pagesHave(b, "after both")
	})
	for _, src := range []string{a, b} {
		n := 0
		for _, bt := range h.batchesOf(src) {
			for _, p := range bt.GetPages() {
				n += strings.Count(string(p), "before both sources")
			}
		}
		if n != 1 {
			t.Errorf("%s got the kept update %d times", src, n)
		}
	}
}

// TestTelegramReplayGoesBeforeLiveBatches: when the stream takes up a source while an answer with
// a live update for it waits, the replay of the older kept update is the source's first batch and the live one
// comes after it.
func TestTelegramReplayGoesBeforeLiveBatches(t *testing.T) {
	h, late, open := lateSource(t, "kept, older")
	tgSay(h.env.Telegram.Script, fakes.TelegramChannel, "live, newer")
	h.waitFor("the live update held back", 5*time.Second, func() bool { return h.host.HeldBack() > 1 })
	open()
	h.waitFor("both updates", 5*time.Second, func() bool {
		return h.pagesHave(late, "kept, older") && h.pagesHave(late, "live, newer")
	})
	b := h.batchesOf(late)
	if first := string(b[0].GetPages()[0]); !strings.Contains(first, "kept, older") || strings.Contains(first, "live, newer") {
		t.Fatalf("the first batch isn't the replay alone: %s", first)
	}
}

// TestTelegramKeptUpdatesExpireOnAQuietBot: an unwatched chat's update is kept for
// streams.ReplayWindow and then dropped, though no later answer comes to prune it.
func TestTelegramKeptUpdatesExpireOnAQuietBot(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the confirming hold", 5*time.Second, func() bool {
		qs := h.getUpdates()
		return len(qs) >= 2 && qs[len(qs)-1].Get("offset") != ""
	})
	before := h.host.Kept() // the fixtures' update, delivered to the source and kept for a later one
	tgSay(h.env.Telegram.Script, fakes.TelegramChannel, "nobody watches this")
	h.waitFor("the update kept", 5*time.Second, func() bool { return h.host.Kept() == before+1 })
	h.advanceArmed(h.env.Telegram.Script, streams.ReplayWindow, "the kept update dropped", func() bool { return h.host.Kept() == 0 })
}

// TestTelegramSourceStoredAfterTheAnswer: a message sent before the broker stores the new watch's source (the
// gateway proposes it a moment after the watch is created) is confirmed with no source to hold it back, and still
// reaches the source once it is stored: the stream kept it (streams.ReplayWindow). Before, it was gone.
func TestTelegramSourceStoredAfterTheAnswer(t *testing.T) {
	h := newHarness(t)
	con := h.telegramConnection(fakes.TelegramBotToken)
	first := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramSupergroup)})
	h.waitFor("the confirming hold", 5*time.Second, func() bool {
		qs := h.getUpdates()
		return len(qs) >= 2 && qs[len(qs)-1].Get("offset") != ""
	})
	tgSay(h.env.Telegram.Script, fakes.TelegramChannel, "before the source")
	tgSay(h.env.Telegram.Script, fakes.TelegramSupergroup, "the watched chat")
	h.waitFor("the answer confirmed", 5*time.Second, func() bool {
		return len(h.env.Telegram.Pending()) == 0 && h.pagesHave(first, "the watched chat")
	})
	added := h.source(con, tgKind, map[string]any{"chat_id": int64(fakes.TelegramChannel)})
	h.waitFor("the kept update", 5*time.Second, func() bool { return h.pagesHave(added, "before the source") })
	tgSay(h.env.Telegram.Script, fakes.TelegramChannel, "after the source")
	h.waitFor("the live update", 5*time.Second, func() bool { return h.pagesHave(added, "after the source") })
	b := h.batchesOf(added)
	if b[0].GetGap() || !strings.Contains(string(b[0].GetPages()[0]), "before the source") {
		t.Fatalf("the new source's first batch: gap %v, pages %q", b[0].GetGap(), b[0].GetPages())
	}
	if h.pagesHave(first, "before the source") {
		t.Fatal("the kept update went to the other chat's source")
	}
}
