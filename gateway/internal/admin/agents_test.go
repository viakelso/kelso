package admin

import (
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

func demoAgentRule() catalog.AgentRule {
	return catalog.AgentRule{Rule: &manifest.ProviderRule{Use: grant.UseAgent, Way: manifest.WayTool, From: "2027-02-01T00:00:00Z", Provider: "Demo", URL: "https://demo.example/terms"},
		Known: true, Server: &manifest.MCP{ID: "mail", Client: manifest.MCPClientOwn, OneClient: "one_app"}, Raw: true,
		APIOnly: []core.OpDef{{Op: core.OpRef{ID: "demo.file.get"}, Title: "Get a file"}}}
}

// The connection says whose rule it is, what agents lose and, only if the sign-in is known to be missing, the next step that works there.
func TestConnectionAgents(t *testing.T) {
	signed, silent := demoAgentRule(), demoAgentRule()
	signed.SignedIn, signed.ByTool = true, true
	silent.Known = false
	for name, c := range map[string]struct {
		r       catalog.AgentRule
		config  map[string]string
		managed bool
		next    string
		way     gen.ConnectionAgentsWay
	}{
		"missing":          {r: demoAgentRule(), next: "--slot mcp_app --client-id CLIENT_ID", way: gen.ConnectionAgentsWayApi},
		"missing, one app": {r: demoAgentRule(), config: map[string]string{"one_app": "yes"}, next: "sign in (kelso connections oauth work).", way: gen.ConnectionAgentsWayApi},
		"missing, managed": {r: demoAgentRule(), managed: true, next: "pool oauth-app for-agents", way: gen.ConnectionAgentsWayApi},
		"missing, managed, one app": {r: demoAgentRule(), config: map[string]string{"one_app": "yes"}, managed: true, next: "The account has to be connected again.",
			way: gen.ConnectionAgentsWayApi},
		"signed in": {r: signed, way: gen.ConnectionAgentsWayTool},
		"not known": {r: silent, way: gen.ConnectionAgentsWayApi},
	} {
		got := connectionAgents(c.r, "work", c.config, c.managed)
		next := ""
		if got.NextStep != nil {
			next = *got.NextStep
		}
		if (next == "") != (c.next == "") || !strings.Contains(next, c.next) || got.Way != c.way || (got.SignedIn == nil) == c.r.Known {
			t.Errorf("%s: %q, %+v", name, next, got)
		}
		if !strings.Contains(got.Detail, "Demo's rule (https://demo.example/terms), not a setting of kelso") || !strings.Contains(got.Detail, "can't check") ||
			len(got.ApiOnly) != 1 || got.ApiOnly[0].Op != "demo.file.get" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Health warns until the rule's date of a sign-in that agents will need. After it, a connection that no agent uses isn't in
// need of attention for good.
func TestHealthOfAMissingAgentSignIn(t *testing.T) {
	c := store.Connection{ID: "con_a", Label: "work", Connector: "demo", Status: "active", Health: "ok"}
	later, signed := demoAgentRule(), demoAgentRule()
	later.InForce, signed.SignedIn = true, true
	for name, x := range map[string]struct {
		r       catalog.AgentRule
		managed bool
		want    gen.ConnectionHealthIssueSeverity
	}{"before": {demoAgentRule(), false, gen.Warning}, "after": {later, false, gen.Info}, "signed in": {signed, false, ""},
		"nobody here can add it": {demoAgentRule(), true, ""}} {
		r := report(healthInput{conn: c, now: time.Now(), online: true, agents: &x.r, managed: x.managed})
		i := slices.IndexFunc(r.Issues, func(i gen.ConnectionHealthIssue) bool {
			return i.Code == gen.ConnectionHealthIssueCodeAgentSignInMissing
		})
		if (i < 0) != (x.want == "") || i >= 0 && (r.Issues[i].Severity != x.want || r.Issues[i].Help == nil) {
			t.Errorf("%s: %+v", name, r.Issues)
		}
	}
}
