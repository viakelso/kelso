package mcpserver

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/gateway/internal/core"
)

const (
	// nearAccessEnd is before the longest notice of an end (core.AccessEnd.Soon), so most calls look no further.
	nearAccessEnd = 7 * 24 * time.Hour
	// endLook spares the calls of an access with a near end the query, endTold is how long the sentence isn't repeated.
	endLook = time.Hour
	endTold = 24 * time.Hour
	// endWait bounds the look: the answer is there, perhaps of a write, and a client that gives up on it would do the write again.
	endWait = 200 * time.Millisecond
)

// endLooks says when to look next at the end of an access, by its holder: what is lent from an access looks for itself.
type endLooks struct {
	mu   sync.Mutex
	next map[endHolder]time.Time
}

type endHolder struct {
	access core.FamilyID
	who    core.PrincipalID
}

// due reports whether to look now, and takes the look.
func (l *endLooks) due(h endHolder, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.next[h]) {
		return false
	}
	maps.DeleteFunc(l.next, func(_ endHolder, at time.Time) bool { return !now.Before(at) })
	if l.next == nil {
		l.next = map[endHolder]time.Time{}
	}
	l.next[h] = now.Add(endLook)
	return true
}

func (l *endLooks) told(h endHolder, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.next[h] = now.Add(endTold)
}

// withOwnEnd adds to a result that the caller's own access ends soon, once a day, for the agent to pass on: its person may look
// at neither the page nor the CLI (05 The clock). An end that use moves isn't worth a word: this call has just moved it.
func (sess *session) withOwnEnd(ctx context.Context, res *mcp.CallToolResult) *mcp.CallToolResult {
	p, s := sess.p, sess.s
	now := s.cfg.Clock.Now()
	if res == nil || s.cfg.OwnAccess == nil || p.AccessEnds.IsZero() || p.AccessEnds.Sub(now) > nearAccessEnd {
		return res
	}
	if by, ok := ctx.Deadline(); ok && time.Until(by) < 5*endWait {
		return res
	}
	h := endHolder{p.Access, p.ID}
	if !s.ends.due(h, now) {
		return res
	}
	look, stop := context.WithTimeout(ctx, endWait)
	defer stop()
	end, err := s.cfg.OwnAccess(look, p)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "mcp: the end of the caller's access can't be read", "err", err)
		return res
	}
	if end == nil || end.At == nil || !end.Soon || end.UnlessUsed {
		return res
	}
	s.ends.told(h, now)
	text := "Notice from kelso: this access ends on " + end.At.UTC().Format("2 January 2006, 15:04 UTC") +
		", used or not. Tell the person you work for: to go on after that, they " + s.wayOn(p)
	res.Content = append(res.Content, &mcp.TextContent{Text: text})
	// Some clients show the model only the structured content.
	if raw, ok := res.StructuredContent.(json.RawMessage); ok {
		var sc map[string]json.RawMessage
		if json.Unmarshal(raw, &sc) == nil && sc != nil {
			sc["notice"], _ = json.Marshal(text)
			if b, err := json.Marshal(sc); err == nil {
				res.StructuredContent = json.RawMessage(b)
			}
		}
	}
	return res
}

// wayOn is what the person does to give p an access again.
func (s *Server) wayOn(p core.Principal) string {
	switch {
	case p.App != "":
		return "connect the app again, from the app."
	case strings.HasPrefix(string(p.ID), "agt_"):
		return "make a new login for this agent at " + s.origin + "/connect."
	}
	return "run kelso login on this device again."
}
