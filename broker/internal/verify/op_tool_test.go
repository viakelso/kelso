package verify_test

import (
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

const (
	readByTool  = "github.ticket.get@1"
	writeByTool = "github.ticket.create@1"
	ticketArgs  = `{"owner":"kelso","repo":"api","issue_number":7}`
)

// newOpToolWorld is newMCPWorld with two operations carried out by tools. Neither tool is a read by the patterns, and the
// writing one has a critical effect, so only the operation can give the class.
func newOpToolWorld(t *testing.T, alter ...func(*manifest.Manifest)) *mcpWorld {
	w := newMCPWorld(t, func(m *manifest.Manifest) {
		for _, f := range alter {
			f(m)
		}
		m.Patterns = nil
		m.RateGroups = map[string]manifest.RateGroup{"tools": {RPS: 0.1, Burst: 10}}
		m.Ops = append(m.Ops,
			manifest.Op{ID: "github.ticket.get", Version: 1, Kind: manifest.KindRead, Risk: 1, RateCost: 2, Scopes: []string{"issues:read"}, Routes: []manifest.Route{{RateGroup: "tools",
				Tool: &manifest.ToolRoute{Name: fakes.MCPToolRead, Returns: map[string]string{"number": "integer"},
					Hints: map[string]bool{"readOnlyHint": true}}}}},
			manifest.Op{ID: "github.ticket.create", Version: 1, Kind: manifest.KindWrite, Risk: 3, Effects: []string{manifest.EffectOutward}, Scopes: []string{"issues:write"},
				Idempotency: manifest.IdempotencyAtMostOnce, Routes: []manifest.Route{{Tool: &manifest.ToolRoute{Name: fakes.MCPToolWrite}}}})
	})
	exec, err := verify.New(verify.Config{BrokerID: w.brokerID, Workspace: workspace, Boot: w.clock.Now().Add(-time.Minute),
		Now: w.clock.Now, Keys: w.keys, State: w.state, Limiter: w.limiter, Groups: ceiling.NewGroups(), Outbound: w.out,
		Scanner: testScanner{}, Credentials: w.state, Receipts: w.receipts})
	if err != nil {
		t.Fatal(err)
	}
	w.harness.exec = exec
	w.setAnswer("integer")
	return w
}

// setAnswer gives the read tool an output schema whose "number" has type typ.
func (w *mcpWorld) setAnswer(typ string) {
	tool, _ := w.env.GitHubMCP.Tool(fakes.MCPToolRead)
	tool.OutputSchema = map[string]any{"type": "object", "properties": map[string]any{"number": map[string]any{"type": typ}}}
	w.env.GitHubMCP.SetTool(tool)
}

func (w *mcpWorld) execOp(con, op, tool, args string, edit func(*grant.Grant)) verify.Result {
	w.t.Helper()
	ah, err := grant.JSONHash([]byte(args))
	if err != nil {
		w.t.Fatal(err)
	}
	kind, eff := manifest.KindRead, []grant.Effect{}
	if op == writeByTool {
		kind, eff = manifest.KindWrite, []grant.Effect{grant.EffectOutward}
	}
	g := w.baseGrant(con, op, issueGet())
	g.Act = grant.Action{K: grant.ActionMCP, Op: op, Srv: fakes.ServiceGitHub, Tool: tool, Egress: kind, AH: ah}
	g.Cls = grant.Class{Kind: kind, Eff: eff, Crit: len(eff) > 0}
	if edit != nil {
		edit(&g)
	}
	c := &brokerv1.McpCall{Server: g.Act.Srv, Tool: g.Act.Tool, Egress: g.Act.Egress, ToolDefinitionHash: g.Act.TDH, Arguments: []byte(args)}
	return w.harness.exec.Exec(w.ctx, &brokerv1.ExecRequest{ExecId: "o-" + tool, Grant: w.sign(w.gk, g),
		Action: &brokerv1.ExecRequest_Mcp{Mcp: c}}, nil)
}

// TestOpTool: an operation's tool runs without a pin and where the connection allows no tool of the server as such, and
// its receipt names the operation.
func TestOpTool(t *testing.T) {
	w := newOpToolWorld(t)
	res := w.execOp(w.cons["deny"], readByTool, fakes.MCPToolRead, ticketArgs, nil)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if out := string(res.Frame.GetMcp().GetResult()); !strings.Contains(out, `"structuredContent"`) {
		t.Errorf("answer %s", out)
	}
	rc, err := grant.VerifyReceipt(res.Frame.GetReceipt(), w.idPub)
	if err != nil || rc.Op != readByTool {
		t.Errorf("receipt op %q, %v", rc.Op, err)
	}
	args := `{"owner":"kelso","repo":"api","title":"x"}`
	expectStatus(t, w.execOp(w.cons["deny"], writeByTool, fakes.MCPToolWrite, args, nil), brokerv1.ExecResult_OK, "")
	if n := len(w.env.GitHubMCP.Calls()); n != 2 {
		t.Errorf("%d calls", n)
	}
}

// TestOpToolRefused: step 8 holds the grant to the operation's entry in the broker's own manifest, before anything is sent.
func TestOpToolRefused(t *testing.T) {
	w := newOpToolWorld(t)
	sent := w.out.count()
	con := w.cons["allow"]
	for name, c := range map[string]struct {
		op, tool string
		edit     func(*grant.Grant)
	}{
		"another tool":               {readByTool, fakes.MCPToolUnknown, nil},
		"the listing":                {readByTool, manifest.ToolsList, nil},
		"an operation without tools": {"github.issue.get@1", fakes.MCPToolRead, nil},
		"an unknown operation":       {"github.ticket.drop@1", fakes.MCPToolRead, nil},
		"a server not the connector's": {readByTool, fakes.MCPToolRead, func(g *grant.Grant) {
			g.Act.Srv = "files"
		}},
		"a write as a read": {writeByTool, fakes.MCPToolWrite, func(g *grant.Grant) {
			g.Cls, g.Act.Egress = grant.Class{Kind: manifest.KindRead, Eff: []grant.Effect{}}, manifest.KindRead
		}},
		"an effect left out": {writeByTool, fakes.MCPToolWrite, func(g *grant.Grant) {
			g.Cls = grant.Class{Kind: manifest.KindWrite, Eff: []grant.Effect{}}
		}},
		"more egress than the class": {readByTool, fakes.MCPToolRead, func(g *grant.Grant) {
			g.Act.Egress = manifest.KindWrite
		}},
	} {
		t.Run(name, func(t *testing.T) {
			expectStatus(t, w.execOp(con, c.op, c.tool, ticketArgs, c.edit), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch)
		})
	}
	if n := w.out.count(); n != sent {
		t.Errorf("%d requests sent", n-sent)
	}
}

// TestOpToolChanged: a tool that no longer fits the operation isn't called, and the refusal says what is missing in the
// manifest's words. A change the operation doesn't notice stops nothing.
func TestOpToolChanged(t *testing.T) {
	w := newOpToolWorld(t)
	tool, _ := w.env.GitHubMCP.Tool(fakes.MCPToolRead)
	tool.Description = "Reworded."
	w.env.GitHubMCP.SetTool(tool)
	expectStatus(t, w.execOp(w.cons["deny"], readByTool, fakes.MCPToolRead, ticketArgs, nil), brokerv1.ExecResult_OK, "")
	w.setAnswer("string")
	res := w.execOp(w.cons["deny"], readByTool, fakes.MCPToolRead, ticketArgs, nil)
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalDefinitionChanged)
	if d := res.Frame.GetRefusalDetail(); d != "its answer no longer has number (integer)" {
		t.Errorf("detail %q", d)
	}
	if n := len(w.env.GitHubMCP.Calls()); n != 1 {
		t.Errorf("%d calls, want the first alone", n)
	}
}

// TestOpToolLostArguments: a tool that declares none of its arguments any more is not called with them: it would ignore what
// kelso narrows the call down with.
func TestOpToolLostArguments(t *testing.T) {
	w := newOpToolWorld(t)
	tool, _ := w.env.GitHubMCP.Tool(fakes.MCPToolRead)
	tool.InputSchema = map[string]any{"type": "object"}
	w.env.GitHubMCP.SetTool(tool)
	expectStatus(t, w.execOp(w.cons["deny"], readByTool, fakes.MCPToolRead, ticketArgs, nil),
		brokerv1.ExecResult_REFUSED, grant.RefusalDefinitionChanged)
	if n := len(w.env.GitHubMCP.Calls()); n != 0 {
		t.Errorf("%d calls", n)
	}
}

// TestOpToolScopes: whether a credential may be used is asked with the operation's scopes for each request of the session, so
// a product that agreed to less than the credential holds can use what it agreed to. A call of a tool as such names no scopes.
func TestOpToolScopes(t *testing.T) {
	w := newOpToolWorld(t)
	if _, err := w.state.SetHostList(brokerlocal.HostList{Hosted: true, Products: []brokerlocal.Product{{ID: "planner", Apps: []string{"app_1"}}}}); err != nil {
		t.Fatal(err)
	}
	cred := store.Credential{Connection: w.cons["allow"], Slot: "default", Kind: store.KindOAuth2, Scopes: []string{"issues:read", "issues:write"},
		Consents: []store.Consent{{Consumer: store.Consumer{Kind: store.ConsumerProduct, ID: "planner"}, Scopes: []string{"issues:read"}, Generation: 1}}}
	send := w.out.answer
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		whom, scopes := c.Asks()
		if err := w.state.Permit(cred, whom, scopes); err != nil {
			return nil, verify.NotPermitted(err)
		}
		return send(c, secret)
	}
	planner := func(g *grant.Grant) { g.Act.Consumer = "app_1" }
	expectStatus(t, w.execOp(w.cons["allow"], readByTool, fakes.MCPToolRead, ticketArgs, planner), brokerv1.ExecResult_OK, "")
	expectStatus(t, w.execOp(w.cons["allow"], writeByTool, fakes.MCPToolWrite, `{"owner":"kelso","repo":"api","title":"x"}`, planner),
		brokerv1.ExecResult_REFUSED, grant.RefusalUseNotPermitted)
	expectStatus(t, w.execAs("app_1", w.cons["allow"], fakes.MCPToolRead, w.toolHash(fakes.MCPToolRead), ticketArgs),
		brokerv1.ExecResult_REFUSED, grant.RefusalUseNotPermitted)
	if n := len(w.env.GitHubMCP.Calls()); n != 1 {
		t.Errorf("%d calls, want the permitted read alone", n)
	}
}

// TestOpToolRateGroup: the call draws its cost from the group of its route, so an operation costs its service's limit
// whichever way it goes.
func TestOpToolRateGroup(t *testing.T) {
	w := newOpToolWorld(t)
	for range 5 {
		expectStatus(t, w.execOp(w.cons["deny"], readByTool, fakes.MCPToolRead, ticketArgs, nil), brokerv1.ExecResult_OK, "")
	}
	expectStatus(t, w.execOp(w.cons["deny"], readByTool, fakes.MCPToolRead, ticketArgs, nil), brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
}

// execAs calls tool as such, a write by default, for the app signed as consumer.
func (w *mcpWorld) execAs(consumer, con, tool string, tdh []byte, args string) verify.Result {
	w.t.Helper()
	ah, err := grant.JSONHash([]byte(args))
	if err != nil {
		w.t.Fatal(err)
	}
	g := w.baseGrant(con, "x", issueGet())
	g.Act = grant.Action{K: grant.ActionMCP, Srv: fakes.ServiceGitHub, Tool: tool, Egress: manifest.KindWrite, TDH: tdh, AH: ah, Consumer: consumer}
	g.Cls = grant.Class{Kind: manifest.KindWrite, Eff: []grant.Effect{}}
	c := &brokerv1.McpCall{Server: g.Act.Srv, Tool: tool, Egress: g.Act.Egress, ToolDefinitionHash: tdh, Arguments: []byte(args)}
	return w.harness.exec.Exec(w.ctx, &brokerv1.ExecRequest{ExecId: "a-" + tool, Grant: w.sign(w.gk, g),
		Action: &brokerv1.ExecRequest_Mcp{Mcp: c}}, nil)
}

// TestProviderRule: once a rule of the service holds, the broker refuses an agent's request to the API by its own manifest and
// clock, whatever the gateway asked for, and sends nothing. A grant that says nothing of its use is an agent's.
func TestProviderRule(t *testing.T) {
	start := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC) // half a day after the harness's clock
	w := newOpToolWorld(t, func(m *manifest.Manifest) {
		m.ProviderRules = []manifest.ProviderRule{{Use: grant.UseAgent, Way: manifest.WayTool, From: start.Format(time.RFC3339),
			Provider: "Demo", URL: "https://demo.example/terms"}}
	})
	toTool := w.out.answer
	api := func(op, use string) verify.Result {
		w.out.answer = nil
		defer func() { w.out.answer = toTool }()
		g := w.baseGrant(w.con, op, issueGet())
		g.Act.Use = use
		return w.execHTTP(w.sign(w.gk, g), issueGet())
	}
	expectStatus(t, api("github.issue.get@1", grant.UseAgent), brokerv1.ExecResult_OK, "")
	w.clock.Set(start)
	sent := w.out.count()
	for _, op := range []string{"github.issue.get@1", "http.raw"} {
		for _, use := range []string{grant.UseAgent, ""} {
			r := api(op, use)
			expectStatus(t, r, brokerv1.ExecResult_REFUSED, grant.RefusalProviderRule)
			if d := r.Frame.GetRefusalDetail(); !strings.Contains(d, "Demo's rule (https://demo.example/terms)") {
				t.Errorf("detail %q", d)
			}
		}
	}
	if n := w.out.count() - sent; n != 0 {
		t.Errorf("%d requests sent", n)
	}
	expectStatus(t, api("github.issue.get@1", grant.UseWithoutAgent), brokerv1.ExecResult_OK, "")
	expectStatus(t, w.execOp(w.cons["deny"], readByTool, fakes.MCPToolRead, ticketArgs, nil), brokerv1.ExecResult_OK, "")
}
