package pipeline_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reach"
)

// A call that sends something is one use of its caller's access, by whichever way it came. One that policy denies or that
// waits for a person sent nothing of its own and is none: an agent on a timer would stay alive by it.
func TestWhichCallsAreUse(t *testing.T) {
	for _, tc := range []struct {
		name string
		as   core.Outcome
		uses int
		call func(w *world) (pipeline.CallResponse, error)
	}{
		{"an op", core.OutcomeAllow, 1, func(w *world) (pipeline.CallResponse, error) { return w.callOn(w.p, "github.repo.get", repoIn) }},
		{"a raw request", core.OutcomeAllow, 1, func(w *world) (pipeline.CallResponse, error) {
			return w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api"})
		}},
		// The tool's definition is read first, by a run of its own that isn't use.
		{"a service's tool", core.OutcomeAllow, 1, func(w *world) (pipeline.CallResponse, error) {
			return w.callTool("get_me", `{}`, core.ScopeOpsRead, core.ScopeOpsWrite)
		}},
		{"denied", core.OutcomeDeny, 0, func(w *world) (pipeline.CallResponse, error) { return w.callOn(w.p, "github.repo.get", repoIn) }},
		{"held", core.OutcomeAsk, 0, func(w *world) (pipeline.CallResponse, error) { return w.callOn(w.p, "github.repo.get", repoIn) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.mcpServer(`{"result":{"content":[]}}`)
			w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
				return core.Decision{Outcome: tc.as, Rules: []string{"r"}}
			}
			var used []core.PrincipalID
			w.p = w.with(func(c *pipeline.Config) {
				c.RawConnections, c.RawClassifier, c.Patterns, c.MCPServers, c.Pins = w.cat, w.rt, w.patterns, w.rt, w.pins
				c.Used = func(_ context.Context, p core.Principal) { used = append(used, p.ID) }
			})
			_, err := tc.call(w)
			if (err != nil) != (tc.as == core.OutcomeDeny) || err != nil && kelso.CodeOf(err) != problem.PolicyDenied {
				t.Fatalf("answered %v", err)
			}
			if len(used) != tc.uses || tc.uses > 0 && used[0] != w.principal().ID {
				t.Errorf("used by %v, want %d uses", used, tc.uses)
			}
		})
	}
}
