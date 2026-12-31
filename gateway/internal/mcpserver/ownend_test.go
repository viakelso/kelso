package mcpserver_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/mcpserver"
)

// An agent hears in an answer that its own access ends soon and what its person can do, once a day and for clients that read
// either part of a result. It hears nothing while the end is far, when its use moves it, and when the access is not its own; and
// an end that can't be read costs it no answer.
func TestAnAgentHearsThatItsAccessEnds(t *testing.T) {
	clock := testkit.NewClock(time.Now())
	end := func(in time.Duration) *core.AccessEnd {
		at := clock.Now().Add(in)
		return &core.AccessEnd{At: &at, Soon: true}
	}
	var own *core.AccessEnd
	var fail error
	looks := 0
	w := newWorld(t, func(c *mcpserver.Config) {
		c.Clock = clock
		c.OwnAccess = func(context.Context, core.Principal) (*core.AccessEnd, error) { looks++; return own, fail }
	})
	p := w.principal()
	p.ID, p.Kind = core.PrincipalID(ids.New(ids.PrefixAgent)), ids.KindAgent
	p.Chain.IDs = append(p.Chain.IDs, p.ID)
	call := func(p core.Principal, ends time.Duration) string {
		t.Helper()
		p.AccessEnds = clock.Now().Add(ends)
		res, err := w.client(p, mcpserver.Revision, nil).CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolSessionInfo})
		if err != nil || res.IsError {
			t.Fatalf("%v %+v", err, res)
		}
		if structured(t, res)["tools"] == nil {
			t.Fatalf("the answer is gone: %+v", res)
		}
		notice, _ := structured(t, res)["notice"].(string)
		last := res.Content[len(res.Content)-1].(*mcp.TextContent).Text
		if notice != "" && last != notice || notice == "" && strings.Contains(last, "Notice from kelso") {
			t.Fatalf("text %q, structured %q", last, notice)
		}
		return notice
	}
	const near = 5 * 24 * time.Hour
	own = end(near)
	p.Access = core.FamilyID(ids.New(ids.PrefixFamily))
	if got := call(p, 8*24*time.Hour); got != "" || looks != 0 {
		t.Errorf("a far end: %q after %d looks", got, looks)
	}
	if got := call(p, near); !strings.Contains(got, own.At.UTC().Format("2 January 2006, 15:04 UTC")) || !strings.Contains(got, origin+"/connect") {
		t.Errorf("a near end: %q", got)
	}
	clock.Advance(23 * time.Hour)
	if got := call(p, near); got != "" || looks != 1 {
		t.Errorf("again on the same day: %q after %d looks", got, looks)
	}
	clock.Advance(2 * time.Hour)
	if call(p, near) == "" {
		t.Error("nothing on the next day")
	}
	for what, c := range map[string]struct {
		own  *core.AccessEnd
		fail error
	}{"moved by use": {own: &core.AccessEnd{At: own.At, Soon: true, UnlessUsed: true}}, "not its own": {}, "unreadable": {fail: errors.New("no database")}} {
		own, fail = c.own, c.fail
		p.Access = core.FamilyID(ids.New(ids.PrefixFamily))
		if got := call(p, near); got != "" {
			t.Errorf("%s: %q", what, got)
		}
		before := looks
		if call(p, near); looks != before {
			t.Errorf("%s: each call looks", what)
		}
	}
	own, fail = end(near), nil
	app := w.principal()
	app.App, app.Access = "app_x", p.Access // the look of an agent that works with the app's access isn't the app's
	if got := call(app, near); !strings.Contains(got, "connect the app again") {
		t.Errorf("an app: %q", got)
	}
}

// A database that doesn't answer costs a finished answer no more than a moment. The client would else give up on it, and do a write
// again that is already done.
func TestAFinishedAnswerDoesNotWaitForTheNotice(t *testing.T) {
	looks := 0
	w := newWorld(t, func(c *mcpserver.Config) {
		c.OwnAccess = func(ctx context.Context, _ core.Principal) (*core.AccessEnd, error) {
			looks++
			<-ctx.Done()
			return nil, ctx.Err()
		}
	})
	p := w.principal()
	p.Access, p.AccessEnds = core.FamilyID(ids.New(ids.PrefixFamily)), time.Now().Add(48*time.Hour)
	c := w.client(p, mcpserver.Revision, nil)
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	res, err := c.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolSessionInfo})
	if err != nil || res.IsError || structured(t, res)["tools"] == nil {
		t.Fatalf("the answer is gone: %v %+v", err, res)
	}
	if looks != 1 {
		t.Errorf("%d looks", looks)
	}
}
