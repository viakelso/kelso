package app

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/conformance/testkit/canary"
)

func mcpToolsFixture(h *harness) {
	hash := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	read := gen.MCPTool{Name: "get_issue", DefinitionHash: hash("a"), Pin: gen.MCPToolPinPinned, Known: true,
		Definition: map[string]any{"name": "get_issue", "title": "Get an issue", "annotations": map[string]any{"readOnlyHint": true}}}
	read.Class.Kind, read.Class.By, read.Class.Risk, read.Class.Effects = gen.MCPToolClassKindRead, gen.Pattern, 1, []string{}
	p := "github.mcp.read"
	read.Class.Pattern = &p
	ph := hash("0")
	changed := gen.MCPTool{Name: "create_issue", DefinitionHash: hash("b"), Pin: gen.MCPToolPinChanged, PinnedHash: &ph,
		Definition: map[string]any{"name": "create_issue"}}
	changed.Class.Kind, changed.Class.By, changed.Class.Risk, changed.Class.Effects = gen.MCPToolClassKindWrite, gen.Pattern, 2, []string{"outward"}
	unknown := gen.MCPTool{Name: "rotate_deploy_keys", DefinitionHash: hash("c"), Pin: gen.MCPToolPinUnpinned,
		Definition: map[string]any{"name": "rotate_deploy_keys", "annotations": map[string]any{"readOnlyHint": true}}}
	unknown.Class.Kind, unknown.Class.By, unknown.Class.Risk, unknown.Class.Effects = gen.MCPToolClassKindWrite, gen.Default, 2, []string{}
	h.g.MCPToolLists = map[string]gen.MCPToolList{conID: {Connection: conID, Servers: []gen.MCPServerListed{{Url: "https://api.githubcopilot.com/mcp/"}},
		Tools: []gen.MCPTool{read, changed, unknown}}}
}

// kelso mcp tools lists the server's tools with kelso's pin state and class, the server's hints apart; kelso mcp
// pin writes the definition hashes into the connection's permission settings (a loosening: step-up); kelso mcp
// call sends the tool and its arguments.
func TestMCPToolsPinAndCall(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withGitHubAccount(h)
	mcpToolsFixture(h)
	h.g.StepUpAfter = 1

	r := h.run("mcp", "tools", "github", "--plain")
	if r.code != 0 || !strings.Contains(r.out, "rotate_deploy_keys") || !strings.Contains(r.out, "unknown write") ||
		!strings.Contains(r.out, "read (github.mcp.read)") || !strings.Contains(r.out, "readOnly") {
		t.Fatalf("tools: %d %s %s", r.code, r.out, r.err)
	}

	// A server that didn't answer is named, so that nobody takes the list for whole.
	l := h.g.MCPToolLists[conID]
	id, down := "files", "transient"
	h.g.MCPToolLists[conID] = gen.MCPToolList{Connection: l.Connection, Tools: l.Tools,
		Servers: append(slices.Clone(l.Servers), gen.MCPServerListed{Id: &id, Url: "https://files.example.com/mcp", Error: &down})}
	if r = h.run("mcp", "tools", "github", "--plain"); r.code != 0 || !strings.Contains(r.err, "files") || !strings.Contains(r.err, "missing: transient") {
		t.Fatalf("tools with a server down: %d %s %s", r.code, r.out, r.err)
	}
	h.g.MCPToolLists[conID] = l

	// So is one whose tools are closed; the JSON has it as it is, without a note.
	yes := true
	h.g.MCPToolLists[conID] = gen.MCPToolList{Connection: l.Connection, Tools: l.Tools, Servers: []gen.MCPServerListed{{Url: l.Servers[0].Url, Closed: &yes}}}
	if r = h.run("mcp", "tools", "github", "--plain"); r.code != 0 || !strings.Contains(r.err, "The tools of the server are closed") || !strings.Contains(r.out, "get_issue") {
		t.Fatalf("closed tools: %d %s %s", r.code, r.out, r.err)
	}
	if r = h.run("mcp", "tools", "github", "--json"); r.code != 0 || strings.Contains(r.err, "are closed") || !strings.Contains(r.out, `"closed"`) {
		t.Fatalf("closed tools as JSON: %d %s %s", r.code, r.out, r.err)
	}
	h.g.MCPToolLists[conID] = l

	// One left out by the limits of the whole list says so in words, before "all" are pinned too.
	late, slow := gen.ServerTimeout, h.g.MCPToolLists[conID]
	slow.Servers = append(slices.Clone(l.Servers), gen.MCPServerListed{Id: &id, Url: "https://files.example.com/mcp", Error: &down, Reason: &late})
	h.g.MCPToolLists[conID] = slow
	r = h.run("mcp", "pin", "github", "--changed")
	if r.code != 0 || len(h.g.StepUpRequests) != 1 || !strings.Contains(r.err, "missing: it didn't answer in the time") {
		t.Fatalf("pin --changed: %d %s %s", r.code, r.out, r.err)
	}
	h.g.MCPToolLists[conID] = l
	put := h.g.Perms.Puts[len(h.g.Perms.Puts)-1]
	tools := (*put.Services)[conID].Tools
	if tools == nil || len(*tools) != 1 || (*tools)["create_issue"] != "sha256:"+strings.Repeat("b", 64) {
		t.Fatalf("pins sent: %+v", put.Services)
	}

	r = h.run("mcp", "pin", "github", "--all")
	if r.code != 0 || len(h.g.StepUpRequests) != 2 {
		t.Fatalf("pin --all: %d %s %s", r.code, r.out, r.err)
	}
	if tools := (*h.g.Perms.Puts[len(h.g.Perms.Puts)-1].Services)[conID].Tools; tools == nil || len(*tools) != 3 {
		t.Fatalf("pin --all sent: %+v", tools)
	}

	// Unpinning tightens: no step-up.
	r = h.run("mcp", "pin", "github", "--unpin", "rotate_deploy_keys")
	if r.code != 0 || len(h.g.StepUpRequests) != 2 {
		t.Fatalf("unpin: %d %s %s", r.code, r.out, r.err)
	}
	if tools := (*h.g.Perms.Puts[len(h.g.Perms.Puts)-1].Services)[conID].Tools; tools == nil || len(*tools) != 2 {
		t.Fatalf("unpin sent: %+v", tools)
	}

	for _, bad := range [][]string{{"mcp", "pin", "github"}, {"mcp", "pin", "github", "nope"}, {"mcp", "pin", "github", "--all", "--unpin"}} {
		if r := h.run(bad...); r.code == 0 {
			t.Errorf("%v ran", bad)
		}
	}

	r = h.run("mcp", "call", "github", "get_issue", "--arg", "owner=acme", "--arg", "issue_number=7", "--json")
	if r.code != 0 || len(h.g.MCPCalls) != 1 {
		t.Fatalf("call: %d %s %s", r.code, r.out, r.err)
	}
	c := h.g.MCPCalls[0]
	if c.Connection != conID || c.Body.Tool != "get_issue" || (*c.Body.Arguments)["owner"] != "acme" ||
		(*c.Body.Arguments)["issue_number"] != float64(7) {
		t.Fatalf("call sent: %+v", c)
	}
}

// The pin-all step after a stored credential pins the definitions it showed: a tool the server changes between that
// listing and the confirmation is not pinned on its new definition. That the tools are closed is said before.
func TestCredentialPinToolsPinsTheShownDefinitions(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	h.g.Connections[0].Label = "work"
	mcpToolsFixture(h)
	yes := true
	h.g.MCPToolLists[conID].Servers[0].Closed = &yes
	h.g.StepUpAfter = 1
	b := newBroker(t, h.g)
	h.g.SealTarget = b.target
	h.g.MCPToolListed = func() {
		l := h.g.MCPToolLists[conID]
		l.Tools = append([]gen.MCPTool(nil), l.Tools...)
		l.Tools[2].DefinitionHash = "sha256:" + strings.Repeat("e", 64)
		h.g.MCPToolLists[conID] = l
	}
	r := h.runIn(canary.New("credential")+"\n", "connections", "credential", conID, "--sas", sasFor(t, b), "--pin-tools")
	if r.code != 0 || len(h.g.Perms.Puts) == 0 {
		t.Fatalf("credential --pin-tools: %d %s %s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.err, "are closed") {
		t.Errorf("the offer doesn't say that the tools are closed: %s", r.err)
	}
	tools := (*h.g.Perms.Puts[len(h.g.Perms.Puts)-1].Services)[conID].Tools
	if tools == nil || (*tools)["rotate_deploy_keys"] != "sha256:"+strings.Repeat("c", 64) {
		t.Fatalf("pinned: %+v", tools)
	}
}

// kelso mcp call --wait prints the tool's answer once the held call ran, as an unheld call does.
func TestMCPCallWaitPrintsTheAnswer(t *testing.T) {
	h := newHarness(t)
	h.login()
	withGitHubAccount(h)
	const apr = "apr_cccccccccccccccccccccccccc"
	h.g.MCPResult = func(gen.CallMCPToolRequestObject) gen.CallMCPToolResponseObject {
		var ar gen.CallMCPTool202JSONResponse
		ar.Status = "approval_required"
		ar.Approval.Id, ar.Approval.Summary = apr, "MCP add_issue_comment"
		return ar
	}
	a := approval(apr, "x")
	a.Status = gen.ApprovalStatusExecuted
	var data any = map[string]any{"result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "comment 7584169290"}}}}
	h.g.WaitResult[apr] = gen.ApprovalWait{Approval: *a, Result: &gen.CallResult{Status: gen.CallResultStatusOk, Data: &data}}
	for _, mode := range []string{"--json", "--plain"} {
		r := h.run("mcp", "call", "github", "add_issue_comment", "--arg", "body=hi", "--wait", mode)
		if r.code != 0 || !strings.Contains(r.out, "comment 7584169290") {
			t.Fatalf("%s: exit %d, out %q, err %q", mode, r.code, r.out, r.err)
		}
	}
}

// A vendor tool the server answered as failed (status tool_error) prints its answer and exits non-zero.
func TestMCPCallToolErrorExitsNonZero(t *testing.T) {
	h := newHarness(t)
	h.login()
	withGitHubAccount(h)
	h.g.MCPResult = func(gen.CallMCPToolRequestObject) gen.CallMCPToolResponseObject {
		var data any = map[string]any{"result": map[string]any{"isError": true,
			"content": []any{map[string]any{"type": "text", "text": "no permission via API token"}}}}
		return gen.CallMCPTool200JSONResponse(gen.CallResult{Call: "call_x", Status: gen.CallResultStatusToolError, Data: &data})
	}
	r := h.run("mcp", "call", "github", "get_me", "--json")
	if r.code == 0 || !strings.Contains(r.out, "no permission via API token") || !strings.Contains(r.err, "tool_error") {
		t.Fatalf("exit %d, out %q, err %q", r.code, r.out, r.err)
	}
}

// A question of the service's tool exits non-zero and says that nobody answered it.
func TestMCPCallQuestionExitsNonZero(t *testing.T) {
	h := newHarness(t)
	h.login()
	withGitHubAccount(h)
	h.g.MCPResult = func(gen.CallMCPToolRequestObject) gen.CallMCPToolResponseObject {
		var data any = map[string]any{"input_required": map[string]any{"questions": []any{map[string]any{"message": "Go on?"}}}}
		return gen.CallMCPTool200JSONResponse(gen.CallResult{Call: "call_x", Status: gen.CallResultStatusToolError, Data: &data})
	}
	r := h.run("mcp", "call", "github", "get_me", "--json")
	if r.code == 0 || !strings.Contains(r.out, "Go on?") || !strings.Contains(r.err, "kelso sent no answer") {
		t.Fatalf("exit %d, out %q, err %q", r.code, r.out, r.err)
	}
}

// The screening note counts what kelso changed: a field only marked as the service's text (injection base) is no
// "filtered" value.
func TestScreeningNoteCountsWhatChanged(t *testing.T) {
	rule := "no-issues"
	for _, c := range []struct {
		name  string
		field gen.ScreeningField
		want  string
	}{
		{"marked base", gen.ScreeningField{Path: "result.content[0].text"}, ""},
		{"masked", gen.ScreeningField{Path: "result.content[0].text", Actions: &[]gen.ScreeningAction{{Kind: "secret", Action: "mask", Count: 1}}}, "1 value changed by kelso"},
		{"left out", gen.ScreeningField{Path: "title", Actions: &[]gen.ScreeningAction{{Kind: "read_not_allowed", Action: "withhold", Count: 1, Rule: &rule}}},
			"left out of the answer, because reading it isn't allowed (no-issues): title"},
		{"high", gen.ScreeningField{Path: "result.content[0].text"}, "1 value may hold instructions"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.login()
			withGitHubAccount(h)
			f := c.field
			level := gen.ScreeningFieldInjectionLevelBase
			if c.name == "high" {
				level = gen.ScreeningFieldInjectionLevelHigh
			}
			f.Injection = &struct {
				Level   gen.ScreeningFieldInjectionLevel `json:"level"`
				Reasons []string                         `json:"reasons"`
			}{Level: level, Reasons: []string{"untrusted_author"}}
			h.g.MCPResult = func(gen.CallMCPToolRequestObject) gen.CallMCPToolResponseObject {
				var data any = map[string]any{"result": map[string]any{"content": []any{}}}
				return gen.CallMCPTool200JSONResponse(gen.CallResult{Status: gen.CallResultStatusOk, Data: &data,
					Screening: &gen.Screening{Pipeline: "p", Fields: []gen.ScreeningField{f}, Unscreened: []string{}}})
			}
			r := h.run("mcp", "call", "github", "get_me", "--json")
			if r.code != 0 || strings.Contains(r.err, "filtered") || c.want == "" && strings.Contains(r.err, "value") ||
				!strings.Contains(r.err, c.want) {
				t.Fatalf("exit %d, err %q, want %q", r.code, r.err, c.want)
			}
		})
	}
}
