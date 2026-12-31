package mcpserver_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/system"
)

// Conformance (see the package doc): these tests run the official MCP Go SDK's client against the endpoint at the
// pinned revision and at the previous one (initialize handshake, stateless). The same SDK is the endpoint's protocol
// layer, so a misreading of the spec shared by both would pass here; the official MCP conformance suite, which
// doesn't share it, runs against a real gateway in `make mcp-conformance` (conformance/mcp).

func TestRevisionIsTheOneDiscoveryAnnounces(t *testing.T) {
	if mcpserver.Revision != system.MCPRevision {
		t.Fatalf("mcpserver.Revision %s, discovery announces %s", mcpserver.Revision, system.MCPRevision)
	}
}

func TestOfficialClientListsAndCallsTools(t *testing.T) {
	for _, version := range []string{mcpserver.Revision, "2025-11-25", "2025-06-18"} {
		t.Run(version, func(t *testing.T) {
			w := newWorld(t)
			w.router.Func = okRepo
			cs := w.client(w.principal(), version, nil)
			ctx := t.Context()
			// A client of a revision kelso serves gets that revision back (MCP version negotiation), not the newest
			// legacy one.
			if got := cs.InitializeResult(); version != mcpserver.Revision && (got == nil || got.ProtocolVersion != version) {
				t.Fatalf("asked for %s, answered %+v", version, got)
			}
			if got := cs.InitializeResult(); got == nil || got.ServerInfo == nil || got.ServerInfo.Name != "kelso" ||
				!strings.Contains(got.Instructions, "[kelso:") || got.Capabilities.Tools == nil ||
				// Only the pinned revision has a stream that carries list_changed (subscriptions/listen).
				got.Capabilities.Tools.ListChanged != (version == mcpserver.Revision) {
				t.Fatalf("server info %+v", got)
			}
			tools, err := cs.ListTools(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			byName := map[string]*mcp.Tool{}
			for _, tl := range tools.Tools {
				byName[tl.Name] = tl
			}
			for _, name := range []string{"github_repo_get", "github_issue_comment_create", "github_pull_merge",
				mcpserver.ToolApprovalWait, mcpserver.ToolOpsSearch, mcpserver.ToolOpDescribe, mcpserver.ToolSessionInfo} {
				if byName[name] == nil {
					t.Fatalf("tool %s missing from %d tools", name, len(tools.Tools))
				}
			}
			if byName[mcpserver.ToolContentRelease] != nil {
				t.Fatal("content release listed without content:release")
			}
			get := byName["github_repo_get"]
			if get.Annotations == nil || !get.Annotations.ReadOnlyHint || get.Annotations.OpenWorldHint == nil ||
				!*get.Annotations.OpenWorldHint || get.Meta["kelso/op"] != "github.repo.get@1" {
				t.Fatalf("read tool %+v", get)
			}
			merge := byName["github_pull_merge"]
			if merge.Annotations == nil || merge.Annotations.ReadOnlyHint || merge.Annotations.DestructiveHint == nil {
				t.Fatalf("write tool annotations %+v", merge.Annotations)
			}
			if get.OutputSchema != nil { // compact direct tools (24 The shape)
				t.Fatalf("read tool output schema %+v", get.OutputSchema)
			}

			res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "github_repo_get",
				Arguments: map[string]any{"owner": "acme", "name": "api"}})
			if err != nil || res.IsError {
				t.Fatalf("call: %v %+v", err, res)
			}
			sc := structured(t, res)
			data, _ := sc["data"].(map[string]any)
			if sc["status"] != "ok" || data["full_name"] != "acme/api" || sc["screening"] == nil ||
				!strings.HasPrefix(sc["call"].(string), "call_") || sc["account"].(map[string]any)["chosen_by"] != "only" {
				t.Fatalf("structured %v", sc)
			}
			if tx := texts(res); len(tx) != 1 || !strings.Contains(tx[0], `"full_name":"acme/api"`) {
				t.Fatalf("text %v", tx)
			}
			if version == mcpserver.Revision {
				// This revision has no ping: the protocol layer answers method not found, as a JSON-RPC error with
				// an HTTP status (the SDK client's Ping, which still sends one, is refused for its missing _meta).
				r := w.post(`{"jsonrpc":"2.0","id":9,"method":"ping","params":{`+meta+`}}`,
					append(w.as(w.principal()), "Mcp-Method", "ping")...)
				if r.code != 404 || r.json()["error"].(map[string]any)["code"] != float64(-32601) {
					t.Fatalf("ping %d %s", r.code, r.body)
				}
			} else if err := cs.Ping(ctx, nil); err != nil {
				t.Fatalf("ping: %v", err)
			}
		})
	}
}

// TestMCPSession is a whole MCP session: list tools, call a read, a dry run and a write, an invalid call, an unknown
// method; only the allowed read reaches the service, and the token never shows.
func TestMCPSession(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okRepo
	me := w.principal()
	hdr := w.as(me)
	tok := hdr[1][len("DPoP "):]

	// tools/list
	r := w.post(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{`+meta+`}}`,
		append(hdr, "Mcp-Method", "tools/list")...)
	if r.code != 200 {
		t.Fatalf("list: %d %s", r.code, r.body)
	}
	var list struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(r.body, &list)
	if len(list.Result.Tools) < 12 {
		t.Fatalf("tools %s", r.body)
	}
	// a read
	body, h := call(3, "github_repo_get", map[string]any{"owner": "acme", "name": "api"})
	r = w.post(body, append(hdr, h...)...)
	if sc := result(t, r)["structuredContent"].(map[string]any); sc["status"] != "ok" {
		t.Fatalf("read %s", r.body)
	}
	// a dry run of a write: the outcome without an approval or a request
	body = strings.Replace(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{`+meta+`,"name":"github_issue_comment_create",`+
		`"arguments":{"owner":"acme","name":"api","number":7,"body":"LGTM"}}}`,
		`"io.modelcontextprotocol/clientCapabilities":{}`, `"io.modelcontextprotocol/clientCapabilities":{},"kelso/dry_run":true`, 1)
	r = w.post(body, append(hdr, "Mcp-Method", "tools/call", "Mcp-Name", "github_issue_comment_create")...)
	sc := result(t, r)["structuredContent"].(map[string]any)
	if dec, _ := sc["decision"].(map[string]any); sc["status"] != "dry_run" || dec["outcome"] != "ask" || dec["descriptor_hash"] == nil {
		t.Fatalf("dry run %s", r.body)
	}
	// an invalid write: a typed error result with the problem JSON
	body, h = call(5, "github_issue_comment_create", map[string]any{"owner": "acme", "name": "api", "number": "seven"})
	r = w.post(body, append(hdr, h...)...)
	res := result(t, r)
	content := res["content"].([]any)
	var pr map[string]any
	_ = json.Unmarshal([]byte(content[1].(map[string]any)["text"].(string)), &pr)
	if res["isError"] != true || pr["code"] != "invalid_input" || !strings.HasPrefix(content[0].(map[string]any)["text"].(string), "Invalid input") {
		t.Fatalf("invalid %s", r.body)
	}
	// a write: held, nothing sent
	body, h = call(6, "github_issue_comment_create", map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"})
	r = w.post(body, append(hdr, h...)...)
	res = result(t, r)
	if sc := res["structuredContent"].(map[string]any); res["isError"] == true || sc["status"] != "approval_required" ||
		!strings.HasPrefix(sc["approval_id"].(string), "apr_") {
		t.Fatalf("write %s", r.body)
	}
	// an unknown method
	r = w.post(`{"jsonrpc":"2.0","id":7,"method":"nope","params":{`+meta+`}}`, append(hdr, "Mcp-Method", "nope")...)
	var e struct {
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(r.body, &e)
	if e.Error.Code != -32601 {
		t.Fatalf("unknown method %d %s", r.code, r.body)
	}
	if len(w.router.Requests) != 1 {
		t.Fatalf("%d requests reached the broker, want only the read", len(w.router.Requests))
	}
	for _, en := range append(w.audit.Entries(), w.refusals.Entries()...) {
		b, _ := json.Marshal(en)
		if strings.Contains(string(b), tok) {
			t.Fatal("token in the audit log")
		}
	}
}

// result returns the result object of a JSON-RPC response.
func result(t *testing.T, r resp) map[string]any {
	t.Helper()
	if r.code != 200 {
		t.Fatalf("status %d %s", r.code, r.body)
	}
	m := r.json()
	res, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %s", r.body)
	}
	return res
}

// TestHeldCallRunsAfterApproval: a write is held (approval_required, not an error), a person approves, the gateway
// executes it, and kelso_approval_wait returns the result to the requester once (08 Agent experience).
func TestHeldCallRunsAfterApproval(t *testing.T) {
	used := 0
	w := newWorld(t, func(c *mcpserver.Config) { c.Used = func(context.Context, core.Principal) { used++ } })
	w.router.Func = okComment
	me := w.principal()
	cs := w.client(me, mcpserver.Revision, nil)
	ctx := t.Context()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "github_issue_comment_create",
		Arguments: map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"}})
	if err != nil || res.IsError {
		t.Fatalf("call: %v %+v", err, res)
	}
	sc := structured(t, res)
	id, _ := sc["approval_id"].(string)
	if sc["status"] != "approval_required" || id == "" || sc["summary"] == "" {
		t.Fatalf("held %v", sc)
	}
	if tx := texts(res); !strings.Contains(tx[0], "Held for a person's approval "+id) ||
		!strings.Contains(tx[0], mcpserver.ToolApprovalWait) || !strings.Contains(tx[0], "Do not call the tool again") {
		t.Fatalf("text %v", tx)
	}
	if len(w.router.Requests) != 0 {
		t.Fatal("a held write was sent")
	}
	// Still pending: the wait says so and asks to call again.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait, Arguments: map[string]any{"approval_id": id, "timeout_s": 0}})
	if err != nil || res.IsError || structured(t, res)["status"] != "approval_pending" {
		t.Fatalf("pending wait: %v %+v", err, res)
	}
	if used != 0 {
		t.Fatal("waiting is use")
	}
	// A person approves; the gateway executes the approved call.
	approver := w.principal()
	if _, err := w.approvals.Decide(ctx, approver, core.DecisionInput{IDs: []core.ApprovalID{core.ApprovalID(id)},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.pipe.ExecuteApproved(ctx, w.wsp, core.ApprovalID(id)); err != nil {
		t.Fatal(err)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait, Arguments: map[string]any{"approval_id": id, "timeout_s": 1}})
	if err != nil || res.IsError {
		t.Fatalf("wait: %v %+v", err, res)
	}
	sc = structured(t, res)
	if data, _ := sc["data"].(map[string]any); sc["status"] != "ok" || data["body"] != "LGTM" {
		t.Fatalf("result %v", sc)
	}
	if used != 1 { // what a client that only fetches results lives by
		t.Fatalf("handing out the result was %d uses", used)
	}
	if len(w.router.Requests) != 1 {
		t.Fatalf("ran %d times", len(w.router.Requests))
	}
	// The write resolved repo_id at the call's Describe and again before the approved call ran.
	if n := w.repos.lookupCount(); n != 2 {
		t.Fatalf("%d repo_id lookups, want 2", n)
	}
	// Reading the result doesn't use it up: a second wait gets it again while the gateway keeps it.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait, Arguments: map[string]any{"approval_id": id, "timeout_s": 0}})
	if sc := structured(t, res); err != nil || res.IsError || sc["status"] != "ok" {
		t.Fatalf("second wait: %v %+v", err, res)
	}
}

// Once the gateway no longer keeps a failed call's error, its wait still says that the service may have been reached.
func TestFailedApprovalWithoutItsErrorWarns(t *testing.T) {
	w := newWorld(t)
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 422}}, Body: []byte(`{}`)}, nil
	}
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "github_issue_comment_create",
		Arguments: map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"}})
	if err != nil || res.IsError {
		t.Fatalf("call: %v %+v", err, res)
	}
	id := core.ApprovalID(structured(t, res)["approval_id"].(string))
	if _, err := w.approvals.Decide(t.Context(), w.principal(), core.DecisionInput{IDs: []core.ApprovalID{id},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.pipe.ExecuteApproved(t.Context(), w.wsp, id); err == nil {
		t.Fatal("executed")
	}
	_, _, _ = w.results.Take(w.wsp, id) // the gateway forgets the error
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
		Arguments: map[string]any{"approval_id": string(id), "timeout_s": 0}})
	if err != nil || !res.IsError {
		t.Fatalf("wait: %v %+v", err, res)
	}
	if sc := structured(t, res); sc["result_code"] != "invalid_input" || sc["reached_service"] != "unknown" ||
		!strings.Contains(texts(res)[0], "check its effect before calling again") {
		t.Fatalf("wait %v %q", sc, texts(res))
	}
}

func TestDeniedApprovalIsAnErrorResult(t *testing.T) {
	w := newWorld(t)
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	ctx := t.Context()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "github_issue_comment_create",
		Arguments: map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"}})
	if err != nil {
		t.Fatal(err)
	}
	id := structured(t, res)["approval_id"].(string)
	if _, err := w.approvals.Decide(ctx, w.principal(), core.DecisionInput{IDs: []core.ApprovalID{core.ApprovalID(id)}, Verdict: "deny"}); err != nil {
		t.Fatal(err)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait, Arguments: map[string]any{"approval_id": id}})
	if err != nil || !res.IsError {
		t.Fatalf("wait: %v %+v", err, res)
	}
	pr := structured(t, res)["problem"].(map[string]any)
	if pr["code"] != "approval_closed" || pr["detail"] != "denied" || pr["approval"] != id {
		t.Fatalf("problem %v", pr)
	}
}

// TestToolListChangedReachesListeners: a client of the pinned revision that asks for tool-list notifications gets
// notifications/tools/list_changed on its subscriptions/listen stream when the catalog changes.
func TestToolListChangedReachesListeners(t *testing.T) {
	w := newWorld(t)
	changed := make(chan struct{}, 4)
	cs := w.client(w.principal(), mcpserver.Revision, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { changed <- struct{}{} }})
	ctx := t.Context()
	// The client opens its listen stream in the background: wait until the server watches it, so the stream's
	// tools are those before the change.
	for deadline := time.Now().Add(10 * time.Second); mcpserver.Listening(w.mcp) < 1; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the listen stream never started watching")
		}
	}
	before, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A second connection: the op tools now take an account argument. One change, one notification.
	w.conns.add(connection("home-github"))
	w.mcp.CatalogChanged()
	select {
	case <-changed:
	case <-time.After(10 * time.Second):
		t.Fatal("no notifications/tools/list_changed")
	}
	after, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	find := func(l *mcp.ListToolsResult, name string) *mcp.Tool {
		for _, tl := range l.Tools {
			if tl.Name == name {
				return tl
			}
		}
		return nil
	}
	schema := func(tl *mcp.Tool) string { b, _ := json.Marshal(tl.InputSchema); return string(b) }
	if strings.Contains(schema(find(before, "github_repo_get")), `"account"`) ||
		!strings.Contains(schema(find(after, "github_repo_get")), `"enum":["github@home-github","github@work-github"]`) {
		t.Fatalf("before %s\nafter %s", schema(find(before, "github_repo_get")), schema(find(after, "github_repo_get")))
	}
}

// TestToolListChangedBeforeTheListenAck reproduces the race the listen stream's change signal closes: the catalog
// changes after the stream's session read its tools but before the stream is acknowledged (its subscription
// registered). The stream must still announce it, once, and the client then reads the new tools.
func TestToolListChangedBeforeTheListenAck(t *testing.T) {
	// The default poll (30 s) is longer than the test waits: only the change signal can announce the change.
	w := newWorld(t)
	var once sync.Once
	mcpserver.OnListenRead(w.mcp, func() {
		once.Do(func() {
			// A second connection: the op tools now take an account argument.
			w.conns.add(connection("home-github"))
			w.mcp.CatalogChanged()
		})
	})
	changed := make(chan struct{}, 4)
	cs := w.client(w.principal(), mcpserver.Revision, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { changed <- struct{}{} }})
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("a change before the listen ack was never announced")
	}
	after, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var schema string
	for _, tl := range after.Tools {
		if tl.Name == "github_repo_get" {
			b, _ := json.Marshal(tl.InputSchema)
			schema = string(b)
		}
	}
	if !strings.Contains(schema, `"enum":["github@home-github","github@work-github"]`) {
		t.Fatalf("tools after the change: %s", schema)
	}
	// One change, one notification.
	select {
	case <-changed:
		t.Fatal("a second notifications/tools/list_changed for one change")
	case <-time.After(500 * time.Millisecond):
	}
}

// TestToolListChangedOncePerSlowRefresh: one catalog change is one notifications/tools/list_changed, sent once the
// stream's tools are all installed, however long the refresh takes. The protocol layer announces its tool changes
// 10 ms after the last one; a refresh that adds tool after tool slower than that (a loaded machine, -race) was
// announced mid-way, and again at its end: a second notification, and a client that listed on the first saw half
// the change.
func TestToolListChangedOncePerSlowRefresh(t *testing.T) {
	w := newWorld(t)
	mcpserver.OnInstallStep(w.mcp, func() { time.Sleep(25 * time.Millisecond) })
	changed := make(chan struct{}, 8)
	cs := w.client(w.principal(), mcpserver.Revision, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { changed <- struct{}{} }})
	for deadline := time.Now().Add(10 * time.Second); mcpserver.Listening(w.mcp) < 1; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the listen stream never started watching")
		}
	}
	// A second connection: every op tool takes an account argument now, so the refresh replaces each one.
	w.conns.add(connection("home-github"))
	w.mcp.CatalogChanged()
	select {
	case <-changed:
	case <-time.After(30 * time.Second):
		t.Fatal("no notifications/tools/list_changed")
	}
	// What a client lists on the notification is the whole change: the tools don't change after it.
	first, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
		t.Fatal("a second notifications/tools/list_changed for one change")
	case <-time.After(time.Second):
	}
	final, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(first.Tools)
	b, _ := json.Marshal(final.Tools)
	if string(a) != string(b) {
		t.Fatalf("the tools listed on the notification aren't the change's:\n%s\nlater:\n%s", a, b)
	}
	if !strings.Contains(string(b), `"enum":["github@home-github","github@work-github"]`) {
		t.Fatalf("the change isn't in the tools: %s", b)
	}
}
