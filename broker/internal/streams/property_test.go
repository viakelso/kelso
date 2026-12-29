package streams_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
)

const usrB = "usr_bbbbbbbbbbbbbbbbbbbbbbbbbb"

// TestPropertyTargetFilter: for random sources (channel and root), a random narrowing of the ceiling's root
// principals and a random stream of posts, typing events and edits over the channels the socket's user sees, no
// streamed page is of a channel its source doesn't watch or of a source the ceiling no longer allows, every post
// some allowed source watches arrives, and every post none does is counted as dropped, once.
func TestPropertyTargetFilter(t *testing.T) {
	channels := []string{fakes.MattermostTownSquare, fakes.MattermostPrivate, fakes.MattermostDirect}
	roots := []string{usrA, usrB}
	for iter := range 4 {
		t.Run(fmt.Sprint(iter), func(t *testing.T) {
			h := newHarness(t)
			con := h.connection("mattermost", map[string]string{"host": fakes.HostMattermost}, []string{"mattermost.*"},
				map[string]string{"default": fakes.MattermostToken})
			type src struct{ id, channel, root string }
			var srcs []src
			for _, ch := range channels {
				for _, root := range roots {
					if intN(2) == 0 {
						continue
					}
					id := h.sourceAs(con, mmKind, map[string]any{"channel_id": ch}, root)
					srcs = append(srcs, src{id, ch, root})
				}
			}
			if len(srcs) == 0 {
				id := h.sourceAs(con, mmKind, map[string]any{"channel_id": channels[0]}, usrA)
				srcs = append(srcs, src{id, channels[0], usrA})
			}
			// Narrow the ceiling to a random set of roots (none: every root).
			var allowed []string
			for _, r := range roots {
				if intN(2) == 0 {
					allowed = append(allowed, r)
				}
			}
			rec, _, _ := h.state.Record(con)
			ceil := rec.Ceiling
			ceil.RootPrincipals = allowed
			if _, err := h.state.LocalEditConnection(context.Background(), con, state.LocalEdit{Ceiling: &ceil}); err != nil {
				t.Fatal(err)
			}
			t.Logf("sources %v, roots allowed %v", srcs, allowed) // the case, should it fail
			ok := func(root string) bool { return len(allowed) == 0 || slices.Contains(allowed, root) }
			mm := h.env.Mattermost
			h.waitFor("the socket", 5*time.Second, func() bool { return mm.Sockets() == 1 })
			time.Sleep(50 * time.Millisecond)

			s := mm.Script
			now := s.Clock().Now()
			wantDropped := 0
			want := map[string][]string{} // source → posts it must get
			for i := range 25 {
				ch := channels[intN(len(channels))]
				switch intN(5) {
				case 0:
					s.At(fakes.Change{At: now, Kind: fakes.ChangeComment, Target: ch, Data: map[string]any{"event": "typing"}})
					continue
				}
				text := fmt.Sprintf("post-%d-%d", iter, i)
				s.At(fakes.Change{At: now, Kind: fakes.ChangeMessage, Target: ch, ID: fmt.Sprintf("kelsoprop%017d", iter*100+i),
					Data: map[string]any{"message": text}})
				matched := false
				for _, x := range srcs {
					if x.channel == ch && ok(x.root) {
						want[x.id] = append(want[x.id], text)
						matched = true
					}
				}
				if !matched {
					wantDropped++
				}
			}
			s.Tick()
			h.waitFor("every expected post", 5*time.Second, func() bool {
				for id, texts := range want {
					for _, text := range texts {
						if !h.pagesHave(id, `\"message\":\"`+text+`\"`) {
							return false
						}
					}
				}
				return true
			})
			h.waitFor(fmt.Sprintf("%d dropped", wantDropped), 5*time.Second, func() bool { return h.dropped() >= wantDropped })
			time.Sleep(50 * time.Millisecond)
			if got := h.dropped(); got != wantDropped {
				t.Errorf("dropped %d, want %d", got, wantDropped)
			}
			for _, x := range srcs {
				for _, b := range h.batchesOf(x.id) {
					for _, i := range b.GetStreamedPages() {
						p := string(b.GetPages()[i])
						if !ok(x.root) || !strings.Contains(p, `"channel_id":"`+x.channel+`"`) {
							t.Errorf("source %s (%s, %s) got %s", x.id, x.channel, x.root, p)
						}
					}
				}
			}
		})
	}
}

// intN returns a random number in [0, n) (n small; the modulo bias doesn't matter here).
func intN(n int) int {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return int(b[0]) % n
}
