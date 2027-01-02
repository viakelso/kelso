package mcpserver_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/mcpserver"
)

func toolNamed(t *testing.T, l *mcp.ListToolsResult, name string) *mcp.Tool {
	t.Helper()
	for _, tl := range l.Tools {
		if tl.Name == name {
			return tl
		}
	}
	t.Fatalf("no tool %s", name)
	return nil
}

func schemaOf(v any) map[string]any {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

// TestSeveralAccountsTakeAnAccountArgument (24 Accounts in MCP): with two usable accounts the tool asks which, as an
// enum of references listing their identities, required without a default; the argument picks the connection and
// doesn't reach the op's input; omitted, the call is refused with the choices, never guessed; every result names
// its account with chosen_by.
func TestSeveralAccountsTakeAnAccountArgument(t *testing.T) {
	w := newWorld(t)
	home := connection("home-github")
	w.conns.add(home)
	w.ids = map[core.ConnectionID]string{home.Ref.ID: "octo"}
	w.router.Func = okRepo
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	ctx := t.Context()
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	tool := toolNamed(t, tools, "github_repo_get")
	in := schemaOf(tool.InputSchema)
	arg := in["properties"].(map[string]any)["account"].(map[string]any)
	if !slices.Equal(arg["enum"].([]any), []any{"github@home-github", "github@work-github"}) ||
		!slices.Contains(in["required"].([]any), any("account")) ||
		!strings.Contains(arg["description"].(string), "github@home-github = octo") ||
		!strings.Contains(arg["description"].(string), "Required") {
		t.Fatalf("input schema %v", in)
	}
	if tool.OutputSchema != nil {
		t.Fatal("a direct tool is compact: no outputSchema")
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "github_repo_get", Arguments: map[string]any{"owner": "acme", "name": "api"}})
	if err != nil || !res.IsError {
		t.Fatalf("without account: %v %+v", err, res)
	}
	p := structured(t, res)["problem"].(map[string]any)
	if p["code"] != "account_ambiguous" || p["reached_service"] != "no" || len(p["choices"].([]any)) != 2 ||
		!strings.Contains(texts(res)[0], "github@home-github (octo), github@work-github") {
		t.Fatalf("without account: %v %q", p, texts(res))
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "github_repo_get",
		Arguments: map[string]any{"owner": "acme", "name": "api", "account": "github@home-github"}})
	if err != nil || res.IsError {
		t.Fatalf("with account: %v %+v", err, res)
	}
	acct := structured(t, res)["account"].(map[string]any)
	if acct["ref"] != "github@home-github" || acct["id"] != string(home.Ref.ID) || acct["identity"] != "octo" ||
		acct["chosen_by"] != "explicit" {
		t.Fatalf("account %v", acct)
	}
	reqs := w.router.Requests
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	if !strings.Contains(string(reqs[0].Exec.GetGrant()), string(home.Ref.ID)) {
		t.Fatal("the call didn't go to the chosen connection")
	}
	// A label works too; an unknown account is refused with the choices.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "github_repo_get",
		Arguments: map[string]any{"owner": "acme", "name": "api", "account": "work-github"}})
	if err != nil || res.IsError || structured(t, res)["account"].(map[string]any)["ref"] != "github@work-github" {
		t.Fatalf("by label: %v %+v", err, res)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "github_repo_get",
		Arguments: map[string]any{"owner": "acme", "name": "api", "account": "elsewhere"}})
	if err != nil || !res.IsError {
		t.Fatalf("unknown account: %v %+v", err, res)
	}
	if p := structured(t, res)["problem"].(map[string]any); p["code"] != "account_unknown" || len(p["choices"].([]any)) != 2 {
		t.Fatalf("unknown account: %v", p)
	}
}

// TestOneAccountTakesNoArgument: a service with one usable account has no account argument; results name it.
func TestOneAccountTakesNoArgument(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okRepo
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	tool := toolNamed(t, tools, "github_repo_get")
	if _, ok := schemaOf(tool.InputSchema)["properties"].(map[string]any)["account"]; ok ||
		!strings.Contains(tool.Description, "Account: github@work-github") {
		t.Fatalf("tool %+v", tool)
	}
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "github_repo_get",
		Arguments: map[string]any{"owner": "acme", "name": "api"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	if a := structured(t, res)["account"].(map[string]any); a["ref"] != "github@work-github" || a["chosen_by"] != "only" {
		t.Fatalf("account %v", a)
	}
}

// TestLargeCatalogsSwitchToDiscovery: above the tool limit, ops are found with search and describe and called
// through one tool per class; a class tool refuses an op of another class.
func TestLargeCatalogsSwitchToDiscovery(t *testing.T) {
	w := newWorld(t, func(c *mcpserver.Config) { c.ToolLimit = 5 })
	w.router.Func = okRepo
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	ctx := t.Context()
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	want := []string{mcpserver.ToolApprovalWait, mcpserver.ToolOpCritical, mcpserver.ToolOpDescribe, mcpserver.ToolOpRead,
		mcpserver.ToolOpWrite, mcpserver.ToolOpsSearch, mcpserver.ToolSessionInfo}
	slices.Sort(names)
	if !slices.Equal(names, want) {
		t.Fatalf("tools %v", names)
	}
	// True for every policy: one that allows critical ops runs them without asking anybody.
	if d := toolNamed(t, tools, mcpserver.ToolOpCritical).Description; strings.Contains(d, "always") || !strings.Contains(d, "may run the call, hold it for approval or refuse it") {
		t.Errorf("the critical tool promises more than the policy does: %q", d)
	}
	if a := toolNamed(t, tools, mcpserver.ToolOpCritical).Annotations; a.DestructiveHint == nil || !*a.DestructiveHint {
		t.Fatalf("critical annotations %+v", a)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolOpsSearch, Arguments: map[string]any{"query": "repo GET"}})
	if err != nil || res.IsError {
		t.Fatalf("search: %v %+v", err, res)
	}
	// Every GET op of a repository's own route matches (github.repo.get and, since 1.10.0,
	// github.repo.collaborator.permission); each is called through the read tool.
	items := structured(t, res)["items"].([]any)
	found := false
	for _, it := range items {
		m := it.(map[string]any)
		if m["tool"] != mcpserver.ToolOpRead || !strings.HasPrefix(m["op"].(string), "github.repo.") {
			t.Fatalf("search %v", items)
		}
		found = found || m["op"] == "github.repo.get"
	}
	if !found || len(items) != 2 {
		t.Fatalf("search %v", items)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolOpDescribe, Arguments: map[string]any{"op": "github.pull.merge"}})
	if err != nil || res.IsError {
		t.Fatalf("describe: %v %+v", err, res)
	}
	if d := structured(t, res); d["class"] != "critical" || d["tool"] != mcpserver.ToolOpCritical || d["input_schema"] == nil {
		t.Fatalf("describe %v", d)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolOpRead,
		Arguments: map[string]any{"op": "github.repo.get", "input": map[string]any{"owner": "acme", "name": "api"}}})
	if err != nil || res.IsError || structured(t, res)["status"] != "ok" {
		t.Fatalf("read: %v %+v", err, res)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolOpRead,
		Arguments: map[string]any{"op": "github.pull.merge", "input": map[string]any{"owner": "acme", "name": "api", "number": 1}}})
	if err != nil || !res.IsError || !strings.Contains(texts(res)[0], mcpserver.ToolOpCritical) {
		t.Fatalf("merge through the read tool: %v %+v", err, res)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolOpRead, Arguments: map[string]any{"op": "github.nope"}})
	if err != nil || !res.IsError || structured(t, res)["problem"].(map[string]any)["code"] != "not_found" {
		t.Fatalf("unknown op: %v %+v", err, res)
	}
	if len(w.router.Requests) != 1 {
		t.Fatalf("%d requests", len(w.router.Requests))
	}
}

func TestSessionInfo(t *testing.T) {
	w := newWorld(t)
	p := w.principal()
	ws, err := w.sessions.CreateSession(t.Context(), p, core.SessionRequest{Taint: core.TaintBase, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	p.Session = ws.ID
	cs := w.client(p, mcpserver.Revision, nil)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolSessionInfo})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	if s := structured(t, res)["session"].(map[string]any); s["id"] != string(ws.ID) || s["taint"] != "base" ||
		structured(t, res)["tools"].(map[string]any)["mode"] != "direct" {
		t.Fatalf("session %v", s)
	}
	none := w.client(w.principal(), mcpserver.Revision, nil)
	res, err = none.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolSessionInfo})
	if err != nil || res.IsError || structured(t, res)["session"] != nil {
		t.Fatalf("no session: %v %+v", err, res)
	}
}

// TestContentReleaseIsHiddenWithoutAReleaser: when the gateway can't release withheld content, the tool isn't offered
// at all, rather than offered and always refused.
func TestContentReleaseIsHiddenWithoutAReleaser(t *testing.T) {
	w := newWorld(t)
	cs := w.client(w.principal(core.ScopeOpsRead, core.ScopeContentRelease), mcpserver.Revision, nil)
	_, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolContentRelease,
		Arguments: map[string]any{"withheld_id": ids.New(ids.PrefixWithheld)}})
	if err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Fatalf("content release without a releaser: %v", err)
	}
}

func TestContentReleaseIsAnApproval(t *testing.T) {
	var got core.WithheldID
	w := newWorld(t, func(c *mcpserver.Config) {
		c.ContentRelease = func(_ context.Context, p core.Principal, id core.WithheldID) (core.Approval, error) {
			got = id
			return core.Approval{ID: "apr_release", Summary: "Release withheld item", ExpiresAt: time.Now().Add(time.Hour)}, nil
		}
	})
	cs := w.client(w.principal(core.ScopeContentRelease), mcpserver.Revision, nil)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolContentRelease,
		Arguments: map[string]any{"withheld_id": "w_9f2k"}})
	if err != nil || res.IsError || got != "w_9f2k" {
		t.Fatalf("%v %+v", err, res)
	}
	if sc := structured(t, res); sc["status"] != "approval_required" || sc["approval_id"] != "apr_release" {
		t.Fatalf("result %v", sc)
	}
}

// TestBuiltinArgumentsAreChecked: wrong types and missing fields are invalid_input naming the field, never the
// value.
func TestBuiltinArgumentsAreChecked(t *testing.T) {
	w := newWorld(t)
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	for _, tc := range []struct {
		tool string
		args any
	}{
		{mcpserver.ToolApprovalWait, map[string]any{}},
		{mcpserver.ToolApprovalWait, map[string]any{"approval_id": "apr_x", "timeout_s": "soon"}},
		{mcpserver.ToolApprovalWait, map[string]any{"approval_id": "apr_x", "timeout_s": -1}},
		{mcpserver.ToolOpsSearch, map[string]any{"limit": 500}},
		{mcpserver.ToolOpDescribe, map[string]any{"op": 7}},
	} {
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: tc.tool, Arguments: tc.args})
		if err != nil || !res.IsError || structured(t, res)["problem"].(map[string]any)["code"] != "invalid_input" {
			t.Fatalf("%s %v: %v %+v", tc.tool, tc.args, err, res)
		}
		if strings.Contains(texts(res)[1], "soon") {
			t.Fatal("value echoed")
		}
	}
	// An approval of someone else, or none at all, is not found.
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
		Arguments: map[string]any{"approval_id": "apr_unknown", "timeout_s": 0}})
	if err != nil || !res.IsError || structured(t, res)["problem"].(map[string]any)["code"] != "not_found" {
		t.Fatalf("unknown approval: %v %+v", err, res)
	}
}

// The account enum offers github@me and github@bot when one account is a person and one a bot
// (06 Identity probe), says who each is, and a call naming one runs on that account.
func TestMeAndBotReferences(t *testing.T) {
	bot := connection("work-github")
	bot.AccountKind = "bot"
	w := newWorldOn(t, registry(t), bot)
	home := connection("home-github")
	home.AccountKind = "person"
	home.SharedPersonAllowed = true // a shared person's account, which the workspace allows (person_token_shared)
	w.conns.add(home)
	w.ids = map[core.ConnectionID]string{home.Ref.ID: "octo"}
	w.router.Func = okRepo
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	ctx := t.Context()
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	arg := schemaOf(toolNamed(t, tools, "github_repo_get").InputSchema)["properties"].(map[string]any)["account"].(map[string]any)
	desc := arg["description"].(string)
	if !slices.Equal(arg["enum"].([]any), []any{"github@home-github", "github@work-github", "github@me", "github@bot"}) ||
		!strings.Contains(desc, "github@me: you (github@home-github, octo); messages are sent as you.") ||
		!strings.Contains(desc, "github@bot: the bot (github@work-github).") {
		t.Fatalf("account argument %v", arg)
	}
	for named, want := range map[string]catalog.Connection{"github@me": home, "github@bot": bot} {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "github_repo_get",
			Arguments: map[string]any{"owner": "acme", "name": "api", "account": named}})
		if err != nil || res.IsError {
			t.Fatalf("%s: %v %+v", named, err, res)
		}
		if a := structured(t, res)["account"].(map[string]any); a["id"] != string(want.Ref.ID) || a["kind"] != want.AccountKind {
			t.Fatalf("%s: account %v", named, a)
		}
	}
}
