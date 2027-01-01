package verify_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A server without sessions is reached with the same checks: the tool runs only as pinned, a refused call isn't sent,
// and a question ends the call unanswered.
func TestRemoteMCPStateless(t *testing.T) {
	w := newMCPWorld(t, nil)
	srv := w.env.GitHubMCP
	srv.SetStateless()
	res := w.exec(w.cons["read"], manifest.ToolsList, manifest.KindRead, nil, `{}`)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if out := string(res.Frame.GetMcp().GetResult()); strings.Count(out, `"inputSchema"`) != 3 {
		t.Fatalf("tools %s", out)
	}
	args := `{"owner":"kelso","repo":"api","title":"Grüße"}`
	tool, _ := srv.Tool(fakes.MCPToolWrite)
	tool.InputSchema["properties"].(map[string]any)["title"] = map[string]any{"type": "string", "x-mcp-header": "Title"}
	srv.SetTool(tool)
	pin := w.toolHash(fakes.MCPToolWrite)
	expectStatus(t, w.exec(w.cons["read"], fakes.MCPToolWrite, manifest.KindWrite, pin, args), brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied)
	res = w.exec(w.cons["allow"], fakes.MCPToolWrite, manifest.KindWrite, pin, args)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if out := string(res.Frame.GetMcp().GetResult()); !strings.Contains(out, "Created issue") || strings.Contains(out, w.secret) {
		t.Fatalf("result %s", out)
	}

	tool.Ask = "Really open an issue in public?"
	srv.SetTool(tool)
	res = w.exec(w.cons["allow"], fakes.MCPToolWrite, manifest.KindWrite, pin, args)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if out := string(res.Frame.GetMcp().GetResult()); !strings.HasPrefix(out, `{"error":`) || !strings.Contains(out, "-32021") {
		t.Fatalf("a server that keeps to what the client can do: %s", out)
	}
	tool.AskAnyway = true
	srv.SetTool(tool)
	res = w.exec(w.cons["allow"], fakes.MCPToolWrite, manifest.KindWrite, pin, args)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if out := string(res.Frame.GetMcp().GetResult()); !strings.HasPrefix(out, `{"input_required":`) || !strings.Contains(out, tool.Ask) || strings.Contains(out, "fake-state") {
		t.Fatalf("question %s", out)
	}

	tool.Ask, tool.Description = "", tool.Description+" Now different."
	srv.SetTool(tool)
	expectStatus(t, w.exec(w.cons["allow"], fakes.MCPToolWrite, manifest.KindWrite, pin, args), brokerv1.ExecResult_REFUSED, grant.RefusalDefinitionChanged)
	if n := srv.CallCount(fakes.MCPToolWrite); n != 1 {
		t.Fatalf("the tool ran %d times, want once", n)
	}
}

// An answer the broker can't read after a write was sent leaves the outcome unknown; for a read the call has failed.
func TestRemoteMCPStatelessUnreadableAnswer(t *testing.T) {
	w := newMCPWorld(t, nil)
	w.env.GitHubMCP.SetStateless()
	next := w.out.answer
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		resp, err := next(c, secret)
		if err == nil && c.Header.Get("Mcp-Method") == "tools/call" {
			resp.Body = resp.Body[:len(resp.Body)/2] // the stream broke off
		}
		return resp, err
	}
	expectStatus(t, w.exec(w.cons["allow"], fakes.MCPToolWrite, manifest.KindWrite, w.toolHash(fakes.MCPToolWrite), `{"title":"x"}`),
		brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalUpstreamError)
	expectStatus(t, w.exec(w.cons["read"], fakes.MCPToolRead, manifest.KindRead, w.toolHash(fakes.MCPToolRead), `{"issue_number":1}`),
		brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError)
	for _, tool := range []string{fakes.MCPToolWrite, fakes.MCPToolRead} {
		if n := w.env.GitHubMCP.CallCount(tool); n != 1 {
			t.Errorf("%s ran %d times, want once", tool, n)
		}
	}
}

// The negotiated version is kept with the connection: modern calls no longer repeat discovery, and legacy sessions
// keep their original initialize/initialized path. Definition checks still list the tools on every action.
func TestRemoteMCPRemembersTheProtocolPerConnection(t *testing.T) {
	for _, stateless := range []bool{false, true} {
		name := "legacy"
		if stateless {
			name = "stateless"
		}
		t.Run(name, func(t *testing.T) {
			w := newMCPWorld(t, nil)
			if stateless {
				w.env.GitHubMCP.SetStateless()
			}
			next := w.out.answer
			methods := map[string]int{}
			w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
				var m struct {
					Method string `json:"method"`
				}
				if len(c.Body) > 0 {
					if err := json.Unmarshal(c.Body, &m); err != nil {
						t.Fatal(err)
					}
					methods[m.Method]++
				}
				return next(c, secret)
			}
			for range 2 {
				expectStatus(t, w.exec(w.cons["read"], manifest.ToolsList, manifest.KindRead, nil, `{}`), brokerv1.ExecResult_OK, "")
			}
			wantInit, wantDiscover, wantNotify := 2, 1, 2
			if stateless {
				wantInit, wantDiscover, wantNotify = 0, 1, 0
			}
			if methods["initialize"] != wantInit || methods["server/discover"] != wantDiscover || methods["notifications/initialized"] != wantNotify || methods["tools/list"] != 4 {
				t.Fatalf("methods %v; want initialize=%d discover=%d initialized=%d and two two-page tool listings", methods, wantInit, wantDiscover, wantNotify)
			}
		})
	}
}

// A stale modern cache entry at an unchanged legacy endpoint is repaired before the tool call. No tool dispatch
// is repeated to learn a protocol, and the repaired cache works for the following action too.
func TestRemoteMCPRepairsAStaleModernVersionBeforeCalling(t *testing.T) {
	w := newMCPWorld(t, nil)
	con := w.cons["allow"]
	if err := w.st.PutMCPProtocol(con, fakes.ServiceGitHub, mcpURL, "2026-07-28"); err != nil {
		t.Fatal(err)
	}
	res := w.exec(con, fakes.MCPToolWrite, manifest.KindWrite, w.toolHash(fakes.MCPToolWrite), `{"title":"synthetic"}`)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if count := w.env.GitHubMCP.CallCount(fakes.MCPToolWrite); count != 1 {
		t.Fatalf("tool dispatches: %d", count)
	}
	version, err := w.st.MCPProtocol(con, fakes.ServiceGitHub, mcpURL)
	if err != nil || version != "2025-06-18" {
		t.Fatalf("repaired cache: %q, %v", version, err)
	}
	expectStatus(t, w.exec(con, manifest.ToolsList, manifest.KindRead, nil, `{}`), brokerv1.ExecResult_OK, "")
}

// A server blocked in first negotiation must not hold up the first use of another connection.
func TestRemoteMCPNegotiatesUnrelatedConnectionsIndependently(t *testing.T) {
	w := newMCPWorld(t, nil)
	next := w.out.answer
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		var request struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(c.Body, &request)
		if c.Record.ID == w.cons["read"] && (request.Method == "initialize" || request.Method == "server/discover") {
			once.Do(func() { close(entered); <-release })
		}
		return next(c, secret)
	}
	first := make(chan verify.Result, 1)
	second := make(chan verify.Result, 1)
	go func() { first <- w.exec(w.cons["read"], manifest.ToolsList, manifest.KindRead, nil, `{}`) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("first negotiation did not start")
	}
	go func() { second <- w.exec(w.cons["allow"], manifest.ToolsList, manifest.KindRead, nil, `{}`) }()
	select {
	case result := <-second:
		expectStatus(t, result, brokerv1.ExecResult_OK, "")
	case <-time.After(3 * time.Second):
		t.Error("unrelated connection waited for the blocked server")
	}
	close(release)
	expectStatus(t, <-first, brokerv1.ExecResult_OK, "")
}

// A valid endpoint can exceed the optional cache's own storage bound. Failure to read or write that hint must not
// prevent its otherwise authorized action.
func TestRemoteMCPWorksWhenItsProtocolCannotBeCached(t *testing.T) {
	endpoint := mcpURL + "?padding=" + strings.Repeat("x", 4096)
	w := newMCPWorld(t, func(m *manifest.Manifest) { m.MCP[0].URL = endpoint })
	next := w.out.answer
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		if c.URL != endpoint {
			t.Error("unexpected endpoint")
		}
		c.URL = mcpURL
		return next(c, secret)
	}
	expectStatus(t, w.exec(w.cons["allow"], fakes.MCPToolWrite, manifest.KindWrite, w.toolHash(fakes.MCPToolWrite), `{"title":"synthetic"}`), brokerv1.ExecResult_OK, "")
	if count := w.env.GitHubMCP.CallCount(fakes.MCPToolWrite); count != 1 {
		t.Fatalf("tool dispatches: %d", count)
	}
}

// Once a tools/call was dispatched, even a version refusal is its result, never a reason to probe or dispatch again.
func TestRemoteMCPDoesNotRelearnAfterTheToolWasSent(t *testing.T) {
	w := newMCPWorld(t, nil)
	w.env.GitHubMCP.SetStateless()
	con := w.cons["allow"]
	if err := w.st.PutMCPProtocol(con, fakes.ServiceGitHub, mcpURL, "2026-07-28"); err != nil {
		t.Fatal(err)
	}
	next := w.out.answer
	methods := map[string]int{}
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		var request struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(c.Body, &request)
		methods[request.Method]++
		if request.Method == "tools/call" {
			return &verify.Response{Status: 400, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: []byte(`{"jsonrpc":"2.0","id":` + string(request.ID) + `,"error":{"code":-32022,"message":"unsupported protocol"}}`)}, nil
		}
		return next(c, secret)
	}
	result := w.exec(con, fakes.MCPToolWrite, manifest.KindWrite, w.toolHash(fakes.MCPToolWrite), `{"title":"synthetic"}`)
	expectStatus(t, result, brokerv1.ExecResult_OK, "")
	if methods["tools/call"] != 1 || methods["initialize"] != 0 || methods["server/discover"] != 0 || result.Frame.GetCallsSent() != 1 {
		t.Fatalf("post-dispatch methods: %v", methods)
	}
	if !strings.Contains(string(result.Frame.GetMcp().GetResult()), `"error"`) {
		t.Fatal("lost the service's known refusal")
	}
}

// A server replacing a remembered legacy endpoint with a modern-only one is found during the pre-call handshake.
func TestRemoteMCPRepairsALegacyVersionBeforeCalling(t *testing.T) {
	w := newMCPWorld(t, nil)
	w.env.GitHubMCP.SetStateless()
	con := w.cons["read"]
	if err := w.st.PutMCPProtocol(con, fakes.ServiceGitHub, mcpURL, "2025-06-18"); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, w.exec(con, fakes.MCPToolRead, manifest.KindRead, w.toolHash(fakes.MCPToolRead), `{"issue_number":1}`), brokerv1.ExecResult_OK, "")
	if count := w.env.GitHubMCP.CallCount(fakes.MCPToolRead); count != 1 {
		t.Fatalf("tool dispatches: %d", count)
	}
	if got, err := w.st.MCPProtocol(con, fakes.ServiceGitHub, mcpURL); err != nil || got != "2026-07-28" {
		t.Fatalf("repaired cache: %q, %v", got, err)
	}
}

// Relearning is bounded to one attempt in an action, even when the new listing refuses the version again.
func TestRemoteMCPPreflightRecoveryIsBounded(t *testing.T) {
	w := newMCPWorld(t, nil)
	con := w.cons["allow"]
	if err := w.st.PutMCPProtocol(con, fakes.ServiceGitHub, mcpURL, "2026-07-28"); err != nil {
		t.Fatal(err)
	}
	next := w.out.answer
	listings := 0
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		var request struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(c.Body, &request)
		if request.Method == "tools/list" {
			listings++
			return &verify.Response{Status: 400}, nil
		}
		return next(c, secret)
	}
	result := w.exec(con, fakes.MCPToolWrite, manifest.KindWrite, w.toolHash(fakes.MCPToolWrite), `{"title":"synthetic"}`)
	expectStatus(t, result, brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError)
	if listings != 2 || result.Frame.GetCallsSent() != 0 || w.env.GitHubMCP.CallCount(fakes.MCPToolWrite) != 0 {
		t.Fatalf("preflight retry: %d listings, %d tool calls", listings, result.Frame.GetCallsSent())
	}
}

// A refused cached-era listing consumes the same action's response budget. Recovery gets only what remains, and
// an exhausted allowance must never become an unlimited zero-budget session that can dispatch the write.
func TestRemoteMCPRecoveryKeepsTheResponseBudget(t *testing.T) {
	const limit = 1 << 20
	for _, firstSize := range []int{limit - 792, limit} {
		t.Run(fmt.Sprint(firstSize), func(t *testing.T) {
			w := newMCPWorld(t, nil)
			w.harness.exec.SetMaxResponse(limit)
			con := w.cons["allow"]
			if err := w.st.PutMCPProtocol(con, fakes.ServiceGitHub, mcpURL, "2026-07-28"); err != nil {
				t.Fatal(err)
			}
			next := w.out.answer
			first := true
			consumed := int64(0)
			w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
				if c.MaxResponseBytes > limit-consumed {
					t.Errorf("response allowance reset: %d bytes left, request allowed %d", limit-consumed, c.MaxResponseBytes)
				}
				var request struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				_ = json.Unmarshal(c.Body, &request)
				if first && request.Method == "tools/list" {
					first = false
					prefix := `{"jsonrpc":"2.0","id":` + string(request.ID) + `,"error":{"code":-32022,"message":"`
					suffix := `"}}`
					body := []byte(prefix + strings.Repeat("x", firstSize-len(prefix)-len(suffix)) + suffix)
					consumed += int64(len(body))
					return &verify.Response{Status: 400, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: body}, nil
				}
				response, err := next(c, secret)
				if response != nil {
					if int64(len(response.Body)) > c.MaxResponseBytes {
						response.Body = response.Body[:c.MaxResponseBytes]
						response.Truncated = true
					}
					consumed += int64(len(response.Body))
				}
				return response, err
			}
			result := w.exec(con, fakes.MCPToolWrite, manifest.KindWrite, w.toolHash(fakes.MCPToolWrite), `{"title":"synthetic"}`)
			expectStatus(t, result, brokerv1.ExecResult_REFUSED, grant.RefusalResponseTooLarge)
			if result.Frame.GetCallsSent() != 0 || w.env.GitHubMCP.CallCount(fakes.MCPToolWrite) != 0 {
				t.Fatal("recovery dispatched a write after its allowance ran out")
			}
			if consumed > limit {
				t.Fatalf("consumed %d response bytes, limit %d", consumed, limit)
			}
		})
	}
}
