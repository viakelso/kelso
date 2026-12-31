package mcpserver

import (
	"context"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
)

// A request with little time left gets its answer without a look, and the next one looks.
func TestNoLookWithLittleTimeLeft(t *testing.T) {
	looks := 0
	s := &Server{cfg: Config{Clock: testkit.NewClock(time.Now()), OwnAccess: func(context.Context, core.Principal) (*core.AccessEnd, error) {
		looks++
		return nil, nil
	}}}
	sess := &session{s: s, p: core.Principal{Access: "fam_x", ID: "agt_x", AccessEnds: time.Now().Add(48 * time.Hour)}}
	for i, left := range []time.Duration{endWait, time.Minute} {
		ctx, stop := context.WithTimeout(t.Context(), left)
		if res := (&mcp.CallToolResult{}); sess.withOwnEnd(ctx, res) != res || looks != i {
			t.Errorf("%s left: %d looks", left, looks)
		}
		stop()
	}
}
