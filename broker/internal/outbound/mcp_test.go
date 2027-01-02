package outbound_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// mcpExec sends one mcp action on the connector's remote MCP server (tool manifest.ToolsList lists the tools).
func (w *world) mcpExec(con, srv, tool, kind string, tdh []byte, args string) verify.Result {
	w.t.Helper()
	if tdh == nil {
		tdh = make([]byte, 32)
	}
	return w.mcpExecOp(con, "", srv, tool, kind, tdh, args)
}

// mcpExecOp calls tool for the operation op, or as such if op is "".
func (w *world) mcpExecOp(con, op, srv, tool, kind string, tdh []byte, args string) verify.Result {
	return w.mcpExecReply(con, op, srv, tool, kind, tdh, args, nil)
}

func (w *world) mcpExecReply(con, op, srv, tool, kind string, tdh []byte, args string, reply []byte) verify.Result {
	w.t.Helper()
	ah, err := grant.JSONHash([]byte(args))
	if err != nil {
		w.t.Fatal(err)
	}
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	ch, _ := grant.ChainHash(usrA, agent)
	now := uint64(time.Now().Unix())
	g := grant.Grant{V: 1, Kid: w.gk.Kid, Iss: "https://kelso.example.org", Aud: w.brokerID, Wsp: workspace, Gid: gid,
		Iat: now, Exp: now + 60, Call: "call_mcp", Con: con,
		Act:   grant.Action{K: grant.ActionMCP, Op: op, Srv: srv, Tool: tool, Egress: kind, TDH: tdh, AH: ah},
		Cls:   grant.Class{Kind: kind, Eff: []grant.Effect{}},
		Chain: grant.Chain{Root: usrA, Leaf: agent, H: ch},
		Dec:   grant.Decision{Out: "allow", PV: bytes.Repeat([]byte{7}, 32), Rules: []string{}}}
	if len(reply) != 0 {
		g.Act.Reply, err = grant.JSONHash(reply)
		if err != nil {
			w.t.Fatal(err)
		}
	}
	b, err := grant.Sign(w.ctx, w.gk, g)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.exec.Exec(w.ctx, &brokerv1.ExecRequest{ExecId: "mcp", Grant: b, Action: &brokerv1.ExecRequest_Mcp{
		Mcp: &brokerv1.McpCall{Server: srv, Tool: tool, Egress: kind, ToolDefinitionHash: tdh, Arguments: []byte(args), Reply: reply, CanAsk: true}}}, nil)
}

func (w *world) mcpConnection(connector string, config map[string]string) string {
	w.t.Helper()
	c := wide
	c.MCP = brokerlocal.TierAllow
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: connector, Major: 1, Config: config,
		Ceiling: &c, AllowSharedAccount: true})
	if err != nil {
		w.t.Fatal(err)
	}
	return rec.ID
}

// TestRemoteMCPOutbound (tier 2r): with the first-party GitHub manifest, the broker reaches GitHub's remote MCP
// server through the outbound: the server is in the connection's fence, the token goes as a bearer token, the MCP
// protocol headers reach the server, and the leak scan covers the answer.
func TestRemoteMCPOutbound(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	con := w.mcpConnection("github", nil)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	r := w.mcpExec(con, "github", manifest.ToolsList, "read", nil, `{}`)
	expect(t, r, brokerv1.ExecResult_OK, "")
	var list struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(r.Frame.GetMcp().GetResult(), &list); err != nil || len(list.Tools) != 3 {
		t.Fatalf("tools %s", r.Frame.GetMcp().GetResult())
	}
	var tdh []byte
	for _, tl := range list.Tools {
		if strings.Contains(string(tl), `"name":"`+fakes.MCPToolRead+`"`) {
			tdh, _ = manifest.ToolDefinitionHash(tl)
		}
	}
	r = w.mcpExec(con, "github", fakes.MCPToolRead, "read", tdh, `{"owner":"kelso-test","repo":"widgets","issue_number":1}`)
	expect(t, r, brokerv1.ExecResult_OK, "")
	if !strings.Contains(string(r.Frame.GetMcp().GetResult()), "Deploy fails") {
		t.Fatalf("result %s", r.Frame.GetMcp().GetResult())
	}
	reqs := w.env.Requests(fakes.HostGitHubMCP)
	if len(reqs) == 0 {
		t.Fatal("nothing reached the MCP server")
	}
	deletes := 0
	for _, rq := range reqs {
		// The session's end (DELETE) asks for no content, so it carries no Accept.
		if rq.Method == http.MethodDelete {
			deletes++
		}
		if rq.Header.Get("Authorization") != "Bearer "+fakes.GitHubToken || rq.Path != fakes.GitHubMCPPath ||
			(rq.Method != http.MethodDelete && !strings.Contains(rq.Header.Get("Accept"), "text/event-stream")) {
			t.Fatalf("request %s %s: %v", rq.Method, rq.Path, rq.Header)
		}
		if rq.Header.Get("X-Github-Api-Version") != "" {
			t.Fatal("the REST API's fixed headers went to the MCP server")
		}
	}
	if deletes == 0 {
		t.Fatal("the session wasn't ended with a DELETE")
	}
	// The connection's own server only: another server name is a tier-2 server, which this broker doesn't run.
	r = w.mcpExec(con, "elsewhere", fakes.MCPToolRead, "read", tdh, `{}`)
	expect(t, r, brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError)
}

// TestRemoteMCPVariantRefused: Atlassian's remote MCP server is Cloud only, so the Jira manifest sends only the
// Cloud API token there (mcp.variants); a Data Center connection's token is refused before anything is sent.
func TestRemoteMCPVariantRefused(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	// Atlassian's server resolves (to loopback here), so only the variant check stands between the token and it.
	const atlassianMCP = "mcp.atlassian.com"
	w := newWorldManifests(t, ms, func(c *outbound.Config) {
		c.Dialer.Resolver.(netguard.StaticResolver)[atlassianMCP] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		c.Dialer.AllowPrivate = append(c.Dialer.AllowPrivate, atlassianMCP)
	})
	con := w.mcpConnection("atlassian", map[string]string{"host": fakes.HostJiraServer})
	if _, err := w.token(con, fakes.JiraServerToken); err != nil {
		t.Fatal(err)
	}
	before := len(w.env.Requests(""))
	r := w.mcpExec(con, "atlassian", manifest.ToolsList, "read", nil, `{}`)
	expect(t, r, brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch)
	if len(w.env.Requests("")) != before {
		t.Fatal("a request was sent")
	}
}

// TestRemoteMCPEmptySlot: a connection whose MCP slot holds no credential is refused before anything is
// sent, with credential_missing (only an admin filling the slot fixes it), not a transient upstream_error.
func TestRemoteMCPEmptySlot(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	con := w.mcpConnection("github", nil)
	r := w.mcpExec(con, "github", manifest.ToolsList, "read", nil, `{}`)
	expect(t, r, brokerv1.ExecResult_REFUSED, grant.RefusalCredentialMissing)
	if len(w.env.Requests(fakes.HostGitHubMCP)) != 0 {
		t.Fatal("a request reached the MCP server")
	}
}

// At a server without sessions the credential goes out as ever, and a write whose connection breaks before the answer
// is an unknown outcome that isn't sent again.
func TestRemoteMCPStatelessLostAnswer(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	srv := w.env.GitHubMCP
	srv.SetStateless()
	con := w.mcpConnection("github", nil)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	tool, _ := srv.Tool(fakes.MCPToolWrite)
	tool.Answer = func(map[string]any) (string, map[string]any, bool) { panic(http.ErrAbortHandler) }
	srv.SetTool(tool)
	def, _ := json.Marshal(tool)
	tdh, err := manifest.ToolDefinitionHash(def)
	if err != nil {
		t.Fatal(err)
	}
	r := w.mcpExec(con, "github", fakes.MCPToolWrite, "write", tdh, `{"owner":"kelso-test","repo":"widgets","title":"x"}`)
	expect(t, r, brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalUpstreamError)
	if n := srv.CallCount(fakes.MCPToolWrite); n != 1 {
		t.Fatalf("the write reached the server %d times", n)
	}
	for _, rq := range w.env.Requests(fakes.HostGitHubMCP) {
		if rq.Method != http.MethodPost || rq.Header.Get("Authorization") != "Bearer "+fakes.GitHubToken || rq.Header.Get("Mcp-Session-Id") != "" {
			t.Fatalf("request %s: %v", rq.Method, rq.Header)
		}
	}
}
