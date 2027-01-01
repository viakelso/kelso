package verify_test

import (
	"encoding/json"
	"strings"
	"testing"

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
			wantInit, wantDiscover, wantNotify := 2, 0, 2
			if stateless {
				wantInit, wantDiscover, wantNotify = 1, 1, 0
			}
			if methods["initialize"] != wantInit || methods["server/discover"] != wantDiscover || methods["notifications/initialized"] != wantNotify || methods["tools/list"] != 4 {
				t.Fatalf("methods %v; want initialize=%d discover=%d initialized=%d and two two-page tool listings", methods, wantInit, wantDiscover, wantNotify)
			}
		})
	}
}
