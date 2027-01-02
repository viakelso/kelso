package admin

import (
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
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
	narrow := signed
	narrow.Lacks = narrow.APIOnly
	for name, c := range map[string]struct {
		r       catalog.AgentRule
		config  map[string]string
		managed bool
		stated  bool // by the host, of its OAuth app
		next    string
		way     gen.ConnectionAgentsWay
	}{
		"missing":                  {r: demoAgentRule(), next: "--slot mcp_app --client-id CLIENT_ID", way: gen.ConnectionAgentsWayApi},
		"missing, one app":         {r: demoAgentRule(), config: map[string]string{"one_app": "yes"}, next: "sign in (kelso connections oauth work).", way: gen.ConnectionAgentsWayApi},
		"missing, managed":         {r: demoAgentRule(), managed: true, next: "pool oauth-app for-agents", way: gen.ConnectionAgentsWayApi},
		"missing, managed, stated": {r: demoAgentRule(), managed: true, stated: true, next: "The account's person connects it again in the product", way: gen.ConnectionAgentsWayApi},
		"lacks, managed":           {r: narrow, managed: true, stated: true, next: "connects it again in the product, with a way to sign in that asks for these", way: gen.ConnectionAgentsWayTool},
		"signed in":                {r: signed, way: gen.ConnectionAgentsWayTool},
		"not known":                {r: silent, way: gen.ConnectionAgentsWayApi},
		"lacks":                    {r: narrow, next: "signs in again (kelso connections oauth work --slot mcp) and ticks every permission", way: gen.ConnectionAgentsWayTool},
	} {
		got := connectionAgents(c.r, core.ToolSignIn{Label: "work", Hosted: c.managed}, c.config, c.stated)
		next := ""
		if got.NextStep != nil {
			next = *got.NextStep
		}
		if c.managed && (strings.Contains(next, "kelso connections") || strings.Contains(next, "for-agents") == c.stated) {
			t.Errorf("%s: what nobody there can do, or the host has done: %q", name, next)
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

// The sign-in for the service's MCP servers has an issue and a command of its own. A later check of the connection's own sign-in says
// nothing about it; a new one in its slot ends it.
func TestHealthOfTheToolsSignIn(t *testing.T) {
	now := time.Date(2027, 2, 3, 12, 0, 0, 0, time.UTC)
	failed, checked := now.Add(-time.Hour), now.Add(-time.Minute)
	brk, acct := "brk_a", "1234"
	rule := demoAgentRule()
	rule.SignedIn = true
	sign := core.ToolSignIn{Label: "work", Slot: "mcp", OwnApp: true, Rule: rule.Rule}
	for name, c := range map[string]struct {
		refusal string
		slot    string // "mcp" when empty
		stored  time.Time
		worked  bool // a call since, which may have gone by the API
		managed bool
		code    gen.ConnectionHealthIssueCode
		cmd     string
	}{
		"expired":                        {refusal: grant.RefusalOAuthRefreshRejected, stored: failed.Add(-time.Hour), code: gen.ConnectionHealthIssueCodeSignInExpired, cmd: "kelso connections oauth work --slot mcp"},
		"expired, the API answers":       {refusal: grant.RefusalOAuthRefreshRejected, stored: failed.Add(-time.Hour), worked: true, code: gen.ConnectionHealthIssueCodeSignInExpired, cmd: "kelso connections oauth work --slot mcp"},
		"expired, signed in since":       {refusal: grant.RefusalOAuthRefreshRejected, stored: failed.Add(time.Minute)},
		"expired, no report, one worked": {refusal: grant.RefusalOAuthRefreshRejected, worked: true},
		"the app was refused":            {refusal: grant.RefusalOAuthClientRejected, stored: failed.Add(-time.Hour), code: gen.ConnectionHealthIssueCodeCredentialRejected, cmd: "kelso connections credential work --slot mcp_app --client-id CLIENT_ID"},
		"refused by the server":          {refusal: grant.RefusalUpstreamError, stored: failed.Add(-time.Hour), code: gen.ConnectionHealthIssueCodeCredentialRejected, cmd: "kelso connections oauth work --slot mcp"},
		"refused, set right since":       {refusal: grant.RefusalUpstreamError, stored: failed.Add(-time.Hour), worked: true},
		"refused, one app":               {refusal: grant.RefusalUpstreamError, slot: "default", code: gen.ConnectionHealthIssueCodeCredentialRejected, cmd: "kelso connections oauth work"},
		"refused, managed":               {refusal: grant.RefusalUpstreamError, slot: "default", managed: true, code: gen.ConnectionHealthIssueCodeCredentialRejected},
	} {
		t.Run(name, func(t *testing.T) {
			said := sign
			said.Hosted = c.managed
			if c.slot != "" {
				said.Slot, said.OwnApp = c.slot, false
			}
			detail := said.Broken(c.refusal)
			in := healthInput{now: now, online: true, oauth: true, managed: c.managed, agents: &rule, mcpSlot: "mcp", mcpOwnApp: true, mcpStored: c.stored,
				conn: store.Connection{ID: "con_a", Label: "work", Connector: "demo", Status: "active", Health: "ok", HealthCheckedAt: &checked, BrokerID: &brk, AccountID: &acct},
				activity: &store.ConnectionActivity{CredentialSource: credentialOAuth, LastErrorAt: &failed, LastErrorCode: string(problem.BrokerRefused),
					LastErrorRefusal: c.refusal, LastErrorDetail: detail[:min(len(detail), 200)]}} // as the pipeline cuts it
			if c.worked {
				in.activity.LastOkAt = &checked
			}
			r := report(in)
			if c.code == "" {
				if len(r.Issues) != 0 {
					t.Fatalf("%+v", r.Issues)
				}
				return
			}
			if len(r.Issues) != 1 || r.Issues[0].Code != c.code || r.Issues[0].Help == nil ||
				(r.Issues[0].Fix.Command == nil) != (c.cmd == "") || c.cmd != "" && *r.Issues[0].Fix.Command != c.cmd {
				t.Fatalf("%+v", r.Issues)
			}
			if c.managed && (strings.Contains(*r.Issues[0].Help, "kelso connections") || !strings.Contains(*r.Issues[0].Help, "The host of kelso")) {
				t.Errorf("help that nobody there can follow: %s", *r.Issues[0].Help)
			}
			if r.Credential.State != gen.ConnectionHealthCredentialStateOk {
				t.Errorf("the connection's own sign-in is %s", r.Credential.State)
			}
		})
	}
}
