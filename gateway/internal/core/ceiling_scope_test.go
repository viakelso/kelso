package core

import (
	"strings"
	"testing"
)

// Another login helps whoever lacks a scope, but never an agent of the workspace that wants to watch: the refusal says so, and only there.
func TestMissingScopeOfAnAgentOfTheWorkspace(t *testing.T) {
	agent := Principal{Workspace: "ws_a", ID: "agt_a", Kind: "agent", Chain: Chain{IDs: []PrincipalID{"agt_a"}}}
	persons := Principal{Workspace: "ws_a", ID: "agt_b", Kind: "agent", Chain: Chain{IDs: []PrincipalID{"usr_a", "agt_b"}}}
	for _, c := range []struct {
		p     Principal
		scope string
		says  bool
	}{{agent, ScopeEventsWatch, true}, {agent, ScopeEventsRead, true}, {agent, ScopeOpsWrite, false}, {persons, ScopeEventsWatch, false}} {
		e := MissingScope(c.p, c.scope)
		if !strings.HasPrefix(e.Detail, c.scope) || strings.Contains(e.Detail, "agent of the workspace") != c.says {
			t.Errorf("%s of %s: %q", c.scope, c.p.Root(), e.Detail)
		}
	}
}
