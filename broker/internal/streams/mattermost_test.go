package streams_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/streams"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/watchwire"
)

const mmKind = "mattermost.post.created"

// dropped sums the stream messages dropped in every summary sent so far, after flushing them.
func (h *harness) dropped() int {
	h.sch.Summaries().FlushAll()
	h.gw.mu.Lock()
	defer h.gw.mu.Unlock()
	n := 0
	for _, s := range h.gw.summaries {
		n += int(s.GetStreamDropped())
	}
	return n
}

// TestMattermostWebSocket: the WebSocket opens with the connection's token; a new post of the watched channel
// arrives as a streamed batch within a second; a typing event is no change (the event-type filter) and is neither
// passed on nor counted; an edit, which no source here takes, and a post of another channel the user is in are dropped
// and counted.
func TestMattermostWebSocket(t *testing.T) {
	h := newHarness(t)
	con := h.connection("mattermost", map[string]string{"host": fakes.HostMattermost}, []string{"mattermost.*"},
		map[string]string{"default": fakes.MattermostToken})
	src := h.source(con, mmKind, map[string]any{"channel_id": fakes.MattermostTownSquare})
	mm := h.env.Mattermost
	h.waitFor("the socket", 5*time.Second, func() bool { return mm.Sockets() == 1 })
	h.waitFor("stream up", 5*time.Second, func() bool { st, _ := h.status(src); return st == watch.StateOK })

	s := mm.Script
	now := s.Clock().Now()
	start := time.Now()
	s.At(fakes.Change{At: now, Kind: fakes.ChangeComment, Target: fakes.MattermostTownSquare, Data: map[string]any{"event": "typing"}},
		fakes.Change{At: now, Kind: fakes.ChangeMessage, Target: fakes.MattermostPrivate, ID: "kelsopost00000000000000301", Data: map[string]any{"message": "private, unwatched"}},
		fakes.Change{At: now, Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare, ID: "kelsopost00000000000000302", Data: map[string]any{"message": "town square post"}},
		fakes.Change{At: now, Kind: fakes.ChangeUpdate, Target: fakes.MattermostTownSquare, ID: "kelsopost00000000000000302", Data: map[string]any{"message": "edited"}})
	s.Tick()
	h.waitFor("the streamed post", latency, func() bool { return h.pagesHave(src, "town square post") })
	if d := time.Since(start); d > latency {
		t.Errorf("batch after %v", d)
	}
	// The private channel's post and the edit, which only the change kinds take; typing is no event of the stream.
	h.waitFor("the dropped post and edit counted", 5*time.Second, func() bool { return h.dropped() == 2 })
	for _, b := range h.batchesOf(src) {
		for _, i := range b.GetStreamedPages() {
			p := string(b.GetPages()[i])
			if !strings.Contains(p, `"event":"posted"`) || !strings.Contains(p, fakes.MattermostTownSquare) || strings.Contains(p, "unwatched") {
				t.Errorf("streamed page %s", p)
			}
		}
	}
	// The token went in the upgrade's Authorization header and nowhere into a page.
	for _, b := range h.batchesOf(src) {
		for _, p := range b.GetPages() {
			if strings.Contains(string(p), fakes.MattermostToken) {
				t.Error("the token is in a page")
			}
		}
	}
}

// mmConnection is a Mattermost connection with the fakes' token.
func (h *harness) mmConnection() string {
	return h.connection("mattermost", map[string]string{"host": fakes.HostMattermost}, []string{"mattermost.*"},
		map[string]string{"default": fakes.MattermostToken})
}

// TestMattermostCanaryRedacted: a post that quotes the connection's token reaches the source with the
// token replaced, like every other response the broker passes on.
func TestMattermostCanaryRedacted(t *testing.T) {
	h := newHarness(t)
	con := h.mmConnection()
	src := h.source(con, mmKind, map[string]any{"channel_id": fakes.MattermostTownSquare})
	mm := h.env.Mattermost
	h.waitFor("the socket", 5*time.Second, func() bool { return mm.Sockets() == 1 })
	h.waitFor("stream up", 5*time.Second, func() bool { st, _ := h.status(src); return st == watch.StateOK })
	s := mm.Script
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare,
		Data: map[string]any{"message": "canary " + fakes.MattermostToken + " end"}})
	s.Tick()
	h.waitFor("the streamed canary", 5*time.Second, func() bool { return h.streamedHave(src, "canary ") })
	for _, b := range h.batchesOf(src) {
		for _, p := range b.GetPages() {
			if strings.Contains(string(p), fakes.MattermostToken) {
				t.Errorf("the token is in a page: %s", p)
			}
		}
	}
}

// TestMattermostSlowSourceIsolated: a source whose batches the gateway doesn't ack fills only its own
// queue; another channel's posts on the same WebSocket keep arriving, and the slow source's overflow becomes a gap
// it reports once acks resume, never a silent loss.
func TestMattermostSlowSourceIsolated(t *testing.T) {
	h := newHarness(t)
	con := h.mmConnection()
	var slow, fast string
	h.together(func() {
		slow = h.source(con, mmKind, map[string]any{"channel_id": fakes.MattermostTownSquare})
		fast = h.source(con, mmKind, map[string]any{"channel_id": fakes.MattermostPrivate})
	})
	mm := h.env.Mattermost
	h.waitFor("the socket", 20*time.Second, func() bool { return mm.Sockets() == 1 })
	h.waitFor("stream up", 20*time.Second, func() bool {
		a, _ := h.status(slow)
		b, _ := h.status(fast)
		return a == watch.StateOK && b == watch.StateOK
	})
	gapped := func(src string) bool {
		return slices.ContainsFunc(h.batchesOf(src), func(b *brokerv1.WatchBatch) bool { return b.GetGap() })
	}
	h.waitFor("the connect's gaps", 20*time.Second, func() bool { return gapped(slow) && gapped(fast) })
	h.holdSource(slow, true)
	// The overflow's gap rides on the first batch emitted after it, which may come before the hold is released (a
	// window-filling emit) or as soon as an ack frees the window: look from the hold on, never from the release.
	slowBefore := len(h.batchesOf(slow))
	before := len(h.batchesOf(fast))
	s := mm.Script
	n := streams.QueueLen + watchwire.MaxUnacked + 20
	for i := 0; i < n; i++ {
		s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare,
			Data: map[string]any{"message": fmt.Sprintf("slow post %d", i)}})
	}
	s.Tick()
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.MattermostPrivate,
		Data: map[string]any{"message": "fast post"}})
	s.Tick()
	h.waitFor("the other channel's post", 20*time.Second, func() bool { return h.streamedHave(fast, "fast post") })

	h.holdSource(slow, false)
	h.waitFor("the slow source's gap", 20*time.Second, func() bool {
		return slices.ContainsFunc(h.batchesOf(slow)[slowBefore:], func(b *brokerv1.WatchBatch) bool { return b.GetGap() })
	})
	for _, b := range h.batchesOf(fast)[before:] {
		if b.GetGap() {
			t.Error("the fast source has a gap")
		}
	}
}

// streamedHave reports whether a streamed page of the source's batches contains s.
func (h *harness) streamedHave(src, s string) bool {
	for _, b := range h.batchesOf(src) {
		for _, i := range b.GetStreamedPages() {
			if strings.Contains(string(b.GetPages()[i]), s) {
				return true
			}
		}
	}
	return false
}

// TestMattermostAccountWide (chat actors): an account-wide kind takes no arguments and its stream match names no
// target. The connection's own WebSocket brings a direct message to the DM source within a second, and a team
// channel's post doesn't reach it (the match's channel_type filter); the mention source, whose match passes every
// post, gets both, for its normaliser to filter by name.
func TestMattermostAccountWide(t *testing.T) {
	h := newHarness(t)
	con := h.mmConnection()
	var dm, mention string
	h.together(func() {
		dm = h.source(con, "mattermost.post.dm_created", map[string]any{})
		mention = h.source(con, "mattermost.post.mention_created", map[string]any{})
	})
	mm := h.env.Mattermost
	h.waitFor("the socket", 20*time.Second, func() bool { return mm.Sockets() == 1 })
	h.waitFor("stream up", 20*time.Second, func() bool {
		a, _ := h.status(dm)
		b, _ := h.status(mention)
		return a == watch.StateOK && b == watch.StateOK
	})
	s := mm.Script
	start := time.Now()
	s.At(fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.MattermostTownSquare,
		ID: "kelsopost00000000000000311", Data: map[string]any{"message": "team post @kelso-mm"}},
		fakes.Change{At: s.Clock().Now(), Kind: fakes.ChangeMessage, Target: fakes.MattermostDirect,
			ID: "kelsopost00000000000000312", Data: map[string]any{"message": "direct hello"}})
	s.Tick()
	h.waitFor("the streamed direct message", latency, func() bool { return h.streamedHave(dm, "direct hello") })
	if d := time.Since(start); d > latency {
		t.Errorf("batch after %v", d)
	}
	h.waitFor("both posts on the mention source", latency, func() bool {
		return h.streamedHave(mention, "direct hello") && h.streamedHave(mention, "team post")
	})
	if h.streamedHave(dm, "team post") {
		t.Error("a team channel's post reached the DM source")
	}
}
