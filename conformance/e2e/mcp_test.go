package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"viakelso.com/kelso/conformance/testkit/stack"
)

// mcpRevision is the MCP revision the gateway pins (mcpserver.Revision): no initialize handshake, the client's
// capabilities in every request's _meta.
const mcpRevision = "2026-07-28"

// mcpClient is an MCP client on stdio talking to `kelso mcp`, which relays to the gateway's /mcp with the CLI's
// DPoP-bound token (audience <origin>/mcp, obtained from the CLI's sign-in).
type mcpClient struct {
	w      *world
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Scanner
	stderr *stack.SyncBuffer
	id     int
	tools  map[string]map[string]any // name -> tool, from the last tools/list
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// mcp starts `kelso mcp` with the CLI configuration in cfgDir.
func (w *world) mcp(cfgDir string) *mcpClient {
	w.t.Helper()
	cmd := exec.Command(bins.cli, "mcp") //nolint:gosec // G204: the CLI this test built
	cmd.Env = append(w.baseEnv(cfgDir), "KELSO_CONFIG_DIR="+cfgDir, "KELSO_KEYSTORE=file")
	in, err := cmd.StdinPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	m := &mcpClient{w: w, cmd: cmd, in: in, out: bufio.NewScanner(out), stderr: &stack.SyncBuffer{}}
	m.out.Buffer(make([]byte, 64<<10), 8<<20)
	cmd.Stderr = m.stderr
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(m.close)
	return m
}

func (m *mcpClient) close() {
	if m.cmd.Process == nil || m.cmd.ProcessState != nil {
		return
	}
	_ = m.in.Close()
	done := make(chan error, 1)
	go func() { done <- m.cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			m.w.t.Errorf("kelso mcp: %v\nstderr: %s", err, m.stderr.String())
		}
	case <-time.After(10 * time.Second):
		_ = m.cmd.Process.Kill()
		m.w.t.Errorf("kelso mcp didn't end when its stdin closed")
	}
	if strings.Contains(m.stderr.String(), "KELSOCANARY") {
		m.w.t.Error("kelso mcp printed a secret")
	}
}

// request sends one JSON-RPC request with the revision's _meta and returns its answer (skipping notifications).
func (m *mcpClient) request(method string, params map[string]any) map[string]any {
	m.w.t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	params["_meta"] = map[string]any{
		"io.modelcontextprotocol/protocolVersion":    mcpRevision,
		"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "kelso-e2e", "version": "1"},
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}
	return m.plainRequest(method, params)
}

// notify sends one JSON-RPC notification as it is.
func (m *mcpClient) notify(method string) {
	m.w.t.Helper()
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	if err != nil {
		m.w.t.Fatal(err)
	}
	if _, err := m.in.Write(append(b, '\n')); err != nil {
		m.w.t.Fatalf("kelso mcp stdin: %v\nstderr: %s", err, m.stderr.String())
	}
}

// plainRequest sends one JSON-RPC request with params as they are (no _meta added: a client of a revision with the
// initialize handshake) and returns its answer (skipping notifications).
func (m *mcpClient) plainRequest(method string, params map[string]any) map[string]any {
	m.w.t.Helper()
	m.id++
	msg := map[string]any{"jsonrpc": "2.0", "id": m.id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	b, err := json.Marshal(msg)
	if err != nil {
		m.w.t.Fatal(err)
	}
	if _, err := m.in.Write(append(b, '\n')); err != nil {
		m.w.t.Fatalf("kelso mcp stdin: %v\nstderr: %s", err, m.stderr.String())
	}
	for {
		if !m.out.Scan() {
			m.w.t.Fatalf("kelso mcp ended before answering %s: %v\nstderr: %s", method, m.out.Err(), m.stderr.String())
		}
		var a map[string]any
		if err := json.Unmarshal(m.out.Bytes(), &a); err != nil {
			m.w.t.Fatalf("kelso mcp printed %q", m.out.Text())
		}
		if a["method"] != nil {
			continue // a notification
		}
		if id, _ := a["id"].(float64); int(id) == m.id {
			return a
		}
	}
}

// listTools runs tools/list and remembers the tools.
func (m *mcpClient) listTools() map[string]map[string]any {
	m.w.t.Helper()
	r := m.request("tools/list", nil)
	res, _ := r["result"].(map[string]any)
	list, _ := res["tools"].([]any)
	if len(list) == 0 {
		m.w.t.Fatalf("tools/list: %v", r)
	}
	m.tools = map[string]map[string]any{}
	for _, t := range list {
		tool, _ := t.(map[string]any)
		name, _ := tool["name"].(string)
		m.tools[name] = tool
	}
	return m.tools
}

// mcpResult is a tools/call result: whether it is an error, its structured content and its text.
type mcpResult struct {
	isError bool
	sc      map[string]any
	text    string
	raw     string
}

// callTool runs tools/call and fails the test on a JSON-RPC error (a refusal is an isError result, not one).
func (m *mcpClient) callTool(name string, args map[string]any) mcpResult {
	m.w.t.Helper()
	r := m.request("tools/call", map[string]any{"name": name, "arguments": args})
	raw, _ := json.Marshal(r)
	res, ok := r["result"].(map[string]any)
	if !ok {
		m.w.t.Fatalf("tools/call %s: %s", name, raw)
	}
	out := mcpResult{raw: string(raw)}
	out.isError, _ = res["isError"].(bool)
	out.sc, _ = res["structuredContent"].(map[string]any)
	content, _ := res["content"].([]any)
	for _, c := range content {
		if cm, _ := c.(map[string]any); cm["type"] == "text" {
			s, _ := cm["text"].(string)
			out.text += s
		}
	}
	return out
}

// op calls an op the way an MCP client finds it: its own tool (github.issue.get is github_issue_get) when the
// surface lists one per op, else the class tool of the discovery surface (kelso_op_read, kelso_op_write). The
// account is named by the connection's label (the account argument takes a reference, a label or an id).
func (m *mcpClient) op(op, class, connection string, input map[string]any) mcpResult {
	m.w.t.Helper()
	if m.tools == nil {
		m.listTools()
	}
	name := strings.ReplaceAll(op, ".", "_")
	if tool, ok := m.tools[name]; ok {
		args := map[string]any{}
		for k, v := range input {
			args[k] = v
		}
		if schema, _ := tool["inputSchema"].(map[string]any); schema != nil {
			if props, _ := schema["properties"].(map[string]any); props["account"] != nil {
				args["account"] = connection
			}
		}
		return m.callTool(name, args)
	}
	cls := "kelso_op_" + class
	if _, ok := m.tools[cls]; !ok {
		m.w.t.Fatalf("no tool for %s (and no %s) in %v", op, cls, keysOf(m.tools))
	}
	return m.callTool(cls, map[string]any{"op": op, "account": connection, "input": input})
}

func (r mcpResult) String() string { return fmt.Sprintf("isError=%v %s", r.isError, tail(r.raw, 3000)) }
