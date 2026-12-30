package tunnelhub

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"connectrpc.com/connect"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

func noTx(context.Context, core.WorkspaceID, func(*store.Queries) error) error {
	return errors.New("no store")
}

// What is said last isn't what is true now: the attempts of a broker end, and a session reports, in any order.
func TestRefusalsCountInTheOrderOfTheAttempts(t *testing.T) {
	refused := func(n uint64) func(h *Hub, p peer) {
		return func(h *Hub, p peer) {
			h.noteRefusal(t.Context(), p, n, connect.NewError(connect.CodeFailedPrecondition, errors.New([]string{"", "first", "second", "third"}[n])))
		}
	}
	accepted := func(n uint64) func(h *Hub, p peer) {
		return func(h *Hub, p peer) { h.accepted(&session{wsp: p.wsp, brk: p.brk, attempt: n}) }
	}
	for name, c := range map[string]struct {
		steps []func(h *Hub, p peer)
		want  string
	}{
		"an old refusal after a newer acceptance":         {[]func(h *Hub, p peer){accepted(2), refused(1)}, ""},
		"an old refusal after a newer one":                {[]func(h *Hub, p peer){refused(2), refused(1)}, "second"},
		"an old session's report after a newer refusal":   {[]func(h *Hub, p peer){refused(2), accepted(1)}, "second"},
		"an old session's second report":                  {[]func(h *Hub, p peer){accepted(1), refused(2), accepted(1)}, "second"},
		"an acceptance between":                           {[]func(h *Hub, p peer){refused(1), refused(3), accepted(2)}, "third"},
		"accepted at first, then refused":                 {[]func(h *Hub, p peer){accepted(1), refused(1)}, "first"},
		"accepted after the refusal":                      {[]func(h *Hub, p peer){refused(1), accepted(2)}, ""},
		"an old session's report after a newer session's": {[]func(h *Hub, p peer){accepted(3), accepted(1), refused(2)}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := &Hub{cfg: Config{Log: slog.New(slog.DiscardHandler), Tx: noTx}, refusals: map[sessionKey]*refusal{}}
			p := peer{wsp: "wsp_01", brk: "brk_aaaa"}
			for _, step := range c.steps {
				step(h, p)
			}
			if got := h.Refused(p.wsp, p.brk); got != c.want {
				t.Errorf("refused for %q, want %q", got, c.want)
			}
		})
	}
}
