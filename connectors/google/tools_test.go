package google_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
)

// byTool runs op as for a caller whom a provider's rule keeps off the API, and returns the calls it made: the tool and what is
// asked of a message.
func (e *env) byTool(op kit.AnyOp, input string, unfiltered bool) (any, []string, error) {
	e.t.Helper()
	if e.b.Tools == nil {
		e.b.Tools = fakes.GoogleTools{Env: e.fakes}
	}
	c := e.ctx(op)
	c.Tools, c.Unfiltered = true, unfiltered
	out, err := op.Invoke(c, json.RawMessage(input))
	var calls []string
	for _, s := range c.Sent {
		if s.Method != conformance.MethodTool {
			e.t.Errorf("%s: sent %s %s", op.Definition().ID, s.Method, s.URL)
			continue
		}
		b, _ := json.Marshal(s.Body)
		var call struct {
			Tool      string `json:"tool"`
			Arguments struct {
				MessageFormat, Query string
				IncludeTrash         bool
			} `json:"arguments"`
		}
		_ = json.Unmarshal(b, &call)
		calls = append(calls, strings.TrimSpace(call.Tool+" "+call.Arguments.MessageFormat+call.Arguments.Query))
	}
	if len(c.Violations) > 0 {
		e.t.Errorf("%s: %q", op.Definition().ID, c.Violations)
	}
	return out, calls, err
}

func (e *env) byAPI(op kit.AnyOp, input string) any {
	e.t.Helper()
	out, err := op.Invoke(e.ctx(op), json.RawMessage(input))
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// The connection's own sign-in belongs to an app that Google doesn't want at its MCP servers: they take the other one, and the first
// one's fence doesn't reach them.
func TestMCPServersTakeTheirOwnSignIn(t *testing.T) {
	m := loadManifest(t)
	for _, s := range m.MCP {
		if slot := s.CredentialSlot(); slot != "mcp" {
			t.Errorf("%s takes slot %s", s.ID, slot)
		}
		if slices.Contains(m.Fence["default"], s.URL) {
			t.Errorf("the connection's own sign-in may go to %s", s.URL)
		}
	}
}
