package google_test

import (
	"encoding/json"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
)

// byTool runs op as for a caller whom a provider's rule keeps off the API, and returns the tools it called.
func (e *env) byTool(op kit.AnyOp, input string) (any, []string, error) {
	e.t.Helper()
	e.b.Tools = fakes.GoogleTools{Env: e.fakes}
	c := e.ctx(op)
	c.Tools = true
	out, err := op.Invoke(c, json.RawMessage(input))
	var calls []string
	for _, s := range c.Sent {
		if s.Method != conformance.MethodTool {
			e.t.Errorf("%s: sent %s %s", op.Definition().ID, s.Method, s.URL)
			continue
		}
		b, _ := json.Marshal(s.Body)
		var call struct {
			Tool string `json:"tool"`
		}
		_ = json.Unmarshal(b, &call)
		calls = append(calls, call.Tool)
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
