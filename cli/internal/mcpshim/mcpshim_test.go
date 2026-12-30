package mcpshim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/pkg/tunnelwire"
	kelso "viakelso.com/kelso/sdk/go"
)

// upstream is a fake /mcp endpoint; handle answers one POSTed message.
type upstream struct {
	mu      sync.Mutex
	headers []http.Header
	handle  func(w http.ResponseWriter, msg map[string]any)
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
		!strings.Contains(r.Header.Get("Accept"), "text/event-stream") || !strings.Contains(r.Header.Get("Accept"), "application/json") {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	u.mu.Lock()
	u.headers = append(u.headers, r.Header.Clone())
	u.mu.Unlock()
	var msg map[string]any
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	u.handle(w, msg)
}

func jsonReply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func result(msg map[string]any, res any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": res}
}

// run feeds in to a shim in front of h and returns stdout lines (parsed) and stderr.
func run(t *testing.T, h http.Handler, in string) ([]map[string]any, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	var out, log bytes.Buffer
	s := &Shim{HTTP: srv.Client(), Endpoint: srv.URL + "/mcp", In: strings.NewReader(in), Out: &out, Log: &log}
	if err := s.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	var msgs []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("stdout line is not one JSON message: %q", line)
		}
		msgs = append(msgs, m)
	}
	return msgs, log.String()
}

func byID(msgs []map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, m := range msgs {
		b, _ := json.Marshal(m["id"])
		out[string(b)] = m
	}
	return out
}

func errCode(m map[string]any) float64 {
	e, _ := m["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return c
}

func TestRelaysJSONAndSSE(t *testing.T) {
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		switch msg["method"] {
		case "tools/list":
			jsonReply(w, result(msg, map[string]any{"tools": []any{map[string]any{"name": "kelso_call"}}}))
		case "tools/call":
			w.Header().Set("Content-Type", "text/event-stream")
			b, _ := json.Marshal(result(msg, map[string]any{"content": []any{}}))
			_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\n"+
				"data:  \"params\":{\"progress\":1}}\n\n: comment\nid: 1\ndata: "+string(b)+"\n\n")
		default: // notifications
			w.WriteHeader(http.StatusAccepted)
		}
	}}
	msgs, log := run(t, u, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n"+
		"\n"+
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9}}`+"\r\n"+
		`  {"jsonrpc":"2.0","id":"two","method":"tools/call","params":{"name":"kelso_call"}}`)
	if log != "" {
		t.Fatalf("stderr: %s", log)
	}
	if len(msgs) != 3 {
		t.Fatalf("%d messages: %v", len(msgs), msgs)
	}
	ids := byID(msgs)
	if ids["1"]["result"] == nil || ids[`"two"`]["result"] == nil || ids["null"]["method"] != "notifications/progress" {
		t.Fatalf("%v", msgs)
	}
	if n := len(u.headers); n != 3 {
		t.Fatalf("%d posts", n)
	}
}

func TestGatewayErrors(t *testing.T) {
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		switch msg["method"] {
		case "html":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html>")
		case "garbage":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "{not json")
		default:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"type":"https://viakelso.com/errors/scope_denied","code":"scope_denied","status":403,"title":"Scope denied"}`)
		}
	}}
	msgs, log := run(t, u, strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"html"}`,
		`{"jsonrpc":"2.0","id":3,"method":"garbage"}`,
		`{not json`,
		`[1,2]`,
		`{"id":4,"method":"x"}`,
	}, "\n"))
	ids := byID(msgs)
	e1, _ := ids["1"]["error"].(map[string]any)
	data, _ := e1["data"].(map[string]any)
	if errCode(ids["1"]) != CodeGateway || data["code"] != "scope_denied" || !strings.Contains(e1["message"].(string), "scope_denied") {
		t.Fatalf("problem: %v", ids["1"])
	}
	if errCode(ids["2"]) != CodeGateway || errCode(ids["4"]) != CodeInvalidRequest {
		t.Fatalf("%v", msgs)
	}
	if errCode(ids["3"]) != CodeGateway {
		t.Fatalf("a request answered with a body that is not JSON got %v", ids["3"])
	}
	var parse, invalid int
	for _, m := range msgs {
		switch {
		case m["id"] == nil && errCode(m) == CodeParseError:
			parse++
		case m["id"] == nil && errCode(m) == CodeInvalidRequest:
			invalid++
		}
	}
	if parse != 1 || invalid != 1 {
		t.Fatalf("parse %d invalid %d: %v", parse, invalid, msgs)
	}
	if !strings.Contains(log, "scope_denied") || !strings.Contains(log, "not JSON") {
		t.Fatalf("stderr: %s", log)
	}
}

func TestOversizeLineIsRefusedAndReadingGoesOn(t *testing.T) {
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) { jsonReply(w, result(msg, map[string]any{})) }}
	big := `{"jsonrpc":"2.0","id":1,"method":"x","params":{"p":"` + strings.Repeat("a", MaxMessage) + `"}}`
	msgs, _ := run(t, u, big+"\n"+`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n"+big)
	if len(msgs) != 3 {
		t.Fatalf("%d messages", len(msgs))
	}
	ids := byID(msgs)
	if ids["2"]["result"] == nil || errCode(ids["null"]) != CodeInvalidRequest {
		t.Fatalf("%v", msgs)
	}
	if len(u.headers) != 1 {
		t.Fatal("an oversize message was forwarded")
	}
}

func TestLearnsVersionAndSession(t *testing.T) {
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		if msg["method"] == "initialize" {
			w.Header().Set("Mcp-Session-Id", "sess-1")
			jsonReply(w, result(msg, map[string]any{"protocolVersion": "2025-11-25"}))
			return
		}
		jsonReply(w, result(msg, map[string]any{}))
	}}
	srv := httptest.NewServer(u)
	defer srv.Close()
	pr, pw := io.Pipe()
	var out lockedBuffer
	s := &Shim{HTTP: srv.Client(), Endpoint: srv.URL, In: pr, Out: &out}
	done := make(chan error)
	go func() { done <- s.Run(t.Context()) }()
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	waitFor(t, func() bool { return strings.Contains(out.String(), "2025-11-25") })
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	h := u.headers[1]
	if h.Get("MCP-Protocol-Version") != "2025-11-25" || h.Get("Mcp-Session-Id") != "sess-1" {
		t.Fatalf("%v", h)
	}
	if u.headers[0].Get("MCP-Protocol-Version") != "" {
		t.Fatal("a version was sent before one was negotiated")
	}
}

func TestRequestsRunConcurrently(t *testing.T) {
	release := make(chan struct{})
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		if msg["method"] == "slow" {
			<-release
		} else {
			close(release) // the second request got through while the slow call was still running
		}
		jsonReply(w, result(msg, map[string]any{}))
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		msgs, _ := run(t, u, `{"jsonrpc":"2.0","id":1,"method":"slow"}`+"\n"+`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
		if len(msgs) != 2 {
			t.Errorf("%v", msgs)
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a slow request blocked the next one")
	}
}

func TestUnreachableGateway(t *testing.T) {
	var out, log bytes.Buffer
	s := &Shim{HTTP: &http.Client{}, Endpoint: "http://127.0.0.1:1/mcp", Out: &out, Log: &log,
		In: strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}` + "\n" + `{"jsonrpc":"2.0","method":"notifications/x"}`)}
	if err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || errCode(m) != CodeGateway || m["id"] != float64(7) {
		t.Fatalf("%s", out.String())
	}
	if !strings.Contains(log.String(), "cannot reach") {
		t.Fatalf("stderr: %s", log.String())
	}
}

// FuzzShim: whatever arrives on stdin, every stdout line is exactly one JSON-RPC message.
func FuzzShim(f *testing.F) {
	f.Add(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	f.Add("{\"jsonrpc\":\"2.0\",\"id\":[1],\"method\":\"x\"}\n[]\n\x00\n{")
	f.Add(`{"jsonrpc":"2.0","id":null,"method":"initialize"}` + "\n\"str\"\n1e999")
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		if _, ok := msg["id"]; !ok {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		jsonReply(w, result(msg, map[string]any{"echo": msg["params"]}))
	}}
	srv := httptest.NewServer(u)
	f.Cleanup(srv.Close)
	f.Fuzz(func(t *testing.T, in string) {
		var out bytes.Buffer
		s := &Shim{HTTP: srv.Client(), Endpoint: srv.URL, In: strings.NewReader(in), Out: &out, Log: io.Discard}
		if err := s.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
			if line == "" {
				continue
			}
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) != nil || m["jsonrpc"] != "2.0" {
				t.Fatalf("bad stdout line %q", line)
			}
		}
	})
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}

// TestEveryRequestIsAnswered: whatever the gateway's reply, each request gets exactly one answer with its id.
func TestEveryRequestIsAnswered(t *testing.T) {
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		switch msg["method"] {
		case "huge-json": // past what the gateway's response size of 1 MiB allows
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(tunnelwire.Header, "1048576")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"p":"`+
				strings.Repeat("a", int(tunnelwire.EncodedLimit(1<<20)))+`"}}`)
		case "huge-event":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set(tunnelwire.Header, "1048576")
			_, _ = io.WriteString(w, "data: "+strings.Repeat("a", int(tunnelwire.EncodedLimit(1<<20))+10)+"\n\n")
		case "cut-stream":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, `data: {"jsonrpc":"2.0","method":"notifications/progress","params":{}}`+"\n\n")
		case "accepted":
			w.WriteHeader(http.StatusAccepted)
		case "wrong-id":
			jsonReply(w, map[string]any{"jsonrpc": "2.0", "id": 999, "result": map[string]any{}})
		}
	}}
	methods := []string{"huge-json", "huge-event", "cut-stream", "accepted", "wrong-id"}
	var in strings.Builder
	for i, m := range methods {
		fmt.Fprintf(&in, `{"jsonrpc":"2.0","id":%d,"method":%q}`+"\n", i+1, m)
	}
	msgs, _ := run(t, u, in.String())
	answered := map[float64]int{}
	for _, m := range msgs {
		if id, ok := m["id"].(float64); ok && errCode(m) == CodeGateway {
			answered[id]++
		}
	}
	for i, m := range methods {
		if answered[float64(i+1)] != 1 {
			t.Errorf("%s: %d error answers (stdout %d messages)", m, answered[float64(i+1)], len(msgs))
		}
	}
}

const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
	`"io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`

// TestHeadersMirrorTheBody: on the pinned revision every request carries MCP-Protocol-Version (from its _meta),
// Mcp-Method, and Mcp-Name where the method names something; values that can't be header values are left out.
func TestHeadersMirrorTheBody(t *testing.T) {
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) { jsonReply(w, result(msg, map[string]any{})) }}
	msgs, log := run(t, u, strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{` + meta + `,"name":"github_repo_get","NAME":"x","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{` + meta + `,"uri":"kelso://a"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{` + meta + `,"name":"p"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{` + meta + `}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{` + meta + `,"name":"caf\u00e9\r\nX-Evil: 1"}}`,
	}, "\n"))
	if log != "" || len(msgs) != 5 {
		t.Fatalf("%v %s", msgs, log)
	}
	got := map[string]http.Header{}
	for _, h := range u.headers {
		got[h.Get("Mcp-Method")+" "+h.Get("Mcp-Name")] = h
	}
	for _, want := range []string{"tools/call github_repo_get", "resources/read kelso://a", "prompts/get p", "tools/list ",
		"tools/call "} {
		h, ok := got[want]
		if !ok {
			t.Fatalf("no request with %q: %v", want, u.headers)
		}
		if h.Get("MCP-Protocol-Version") != "2026-07-28" || h.Get("X-Evil") != "" {
			t.Fatalf("%q: %v", want, h)
		}
	}
}

// TestRelaysJSONRPCErrorsWithAnErrorStatus: the protocol layer's JSON-RPC errors arrive with a 4xx status and are
// relayed unchanged; a problem (application/problem+json) still becomes the shim's own error.
func TestRelaysJSONRPCErrorsWithAnErrorStatus(t *testing.T) {
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		switch msg["method"] {
		case "tools/call":
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"],
				"error": map[string]any{"code": -32020, "message": "header mismatch"}})
		case "other/id":
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 99,
				"error": map[string]any{"code": -32600, "message": "x"}})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"],
				"error": map[string]any{"code": -32601, "message": "Method not found"}})
		}
	}}
	msgs, _ := run(t, u, strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{` + meta + `,"name":"t"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/list","params":{` + meta + `}}`,
		`{"jsonrpc":"2.0","id":3,"method":"other/id","params":{` + meta + `}}`,
	}, "\n"))
	ids := byID(msgs)
	if errCode(ids["1"]) != -32020 || errCode(ids["2"]) != -32601 {
		t.Fatalf("%v", msgs)
	}
	// An error for another id is relayed, and this request still gets its answer.
	if errCode(ids["99"]) != -32600 || errCode(ids["3"]) != CodeGateway {
		t.Fatalf("%v", msgs)
	}
}

// TestPingOnThePinnedRevision: the pinned revision has no ping, so the shim answers it; a client of an earlier
// revision (after initialize) still pings the server.
func TestPingOnThePinnedRevision(t *testing.T) {
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		if msg["method"] == "initialize" {
			jsonReply(w, result(msg, map[string]any{"protocolVersion": "2025-11-25"}))
			return
		}
		jsonReply(w, result(msg, map[string]any{"from": "server"}))
	}}
	msgs, _ := run(t, u, `{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"+
		`{"jsonrpc":"2.0","id":2,"method":"ping","params":{`+meta+`}}`)
	ids := byID(msgs)
	for _, id := range []string{"1", "2"} {
		if r, ok := ids[id]["result"].(map[string]any); !ok || len(r) != 0 {
			t.Fatalf("ping %s: %v", id, ids[id])
		}
	}
	if len(u.headers) != 0 {
		t.Fatal("a ping of the pinned revision was forwarded")
	}

	srv := httptest.NewServer(u)
	defer srv.Close()
	pr, pw := io.Pipe()
	var out lockedBuffer
	s := &Shim{HTTP: srv.Client(), Endpoint: srv.URL, In: pr, Out: &out}
	done := make(chan error)
	go func() { done <- s.Run(t.Context()) }()
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	waitFor(t, func() bool { return strings.Contains(out.String(), "2025-11-25") })
	_, _ = io.WriteString(pw, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"from":"server"`) {
		t.Fatalf("legacy ping not forwarded: %s", out.String())
	}
}

// failingTransport fails every request with err, as the kelso transport does when it can't get a /mcp token.
type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// TestTokenErrorsAreNotUnreachable: when the /mcp token can't be had, the client is told why (the authorization
// server's error, or signed out), never that the gateway can't be reached.
func TestTokenErrorsAreNotUnreachable(t *testing.T) {
	for _, c := range []struct {
		err        error
		code, want string
	}{
		{&kelso.OAuthError{Status: 400, Code: "invalid_target", Description: "the family is for /v1"}, "invalid_target", "can't be used for /mcp (invalid_target); run `kelso login` again: the family is for /v1"},
		{&kelso.OAuthError{Status: 400, Code: "invalid_dpop_proof"}, "invalid_dpop_proof", "refused this login for /mcp (invalid_dpop_proof)"},
		{&kelso.OAuthError{Status: 400, Code: "invalid_scope"}, "invalid_scope", "none of the scopes /mcp serves"},
		{&kelso.OAuthError{Status: 500, Code: "server_error"}, "server_error", "refused a token for /mcp: server_error"},
		{&kelso.OAuthError{Status: 429, Code: "rate_limited", RetryAfter: ptrInt(7)}, "rate_limited", "retry in 7 s"},
		{kelso.ErrSignedOut, "unauthenticated", "run `kelso login`"},
		{errors.New("keychain locked"), "client_error", "keychain locked"},
	} {
		var out, log bytes.Buffer
		s := &Shim{HTTP: &http.Client{Transport: failingTransport{c.err}}, Endpoint: "http://gw.example/mcp", Out: &out, Log: &log,
			In: strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n")}
		if err := s.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		var m struct {
			Error struct {
				Message string
				Data    struct{ Code string }
			}
		}
		if err := json.Unmarshal(out.Bytes(), &m); err != nil {
			t.Fatalf("%v: %s", c.err, out.String())
		}
		if m.Error.Data.Code != c.code || !strings.Contains(m.Error.Message, c.want) || strings.Contains(m.Error.Message, "cannot reach") {
			t.Errorf("%v: %+v", c.err, m.Error)
		}
	}
}

// TestLostAnswerOfAToolCall: a tool call whose answer was lost may have written, so the agent is told to check first;
// one that never left, and a request that can't write, aren't.
func TestLostAnswerOfAToolCall(t *testing.T) {
	for _, c := range []struct {
		name, method string
		err          error
		check        bool
	}{
		{"timed out", "tools/call", context.DeadlineExceeded, true},
		{"cut", "tools/call", io.EOF, true},
		{"reset", "tools/call", &net.OpError{Op: "read", Err: errors.New("connection reset by peer")}, true},
		{"never sent", "tools/call", &net.OpError{Op: "dial", Err: errors.New("connection refused")}, false},
		{"signed out", "tools/call", kelso.ErrSignedOut, false},
		{"list", "tools/list", io.EOF, false},
	} {
		var out, log bytes.Buffer
		s := &Shim{HTTP: &http.Client{Transport: failingTransport{c.err}}, Endpoint: "http://gw.example/mcp", Out: &out, Log: &log,
			In: strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"` + c.method + `","params":{"name":"x"}}` + "\n")}
		if err := s.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), clierr.CheckChange); got != c.check {
			t.Errorf("%s: %s", c.name, out.String())
		}
		if strings.Contains(out.String(), "cannot reach") != (c.name == "never sent") {
			t.Errorf("%s: %s", c.name, out.String())
		}
	}
	// The gateway took the call and its answer broke off.
	for ct, body := range map[string]string{"application/json": `{"jsonrpc"`, "text/event-stream": ": open\n\n"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", ct)
			w.Header().Set("Content-Length", "1000")
			_, _ = io.WriteString(w, body)
		}))
		var out, log bytes.Buffer
		s := &Shim{HTTP: srv.Client(), Endpoint: srv.URL, Out: &out, Log: &log,
			In: strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}` + "\n")}
		if err := s.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		srv.Close()
		if !strings.Contains(out.String(), clierr.CheckChange) {
			t.Errorf("%s: %s", ct, out.String())
		}
	}
}

// TestRequestWithoutRevisionIsThePinnedRevisions: a request that names no revision in _meta, before any initialize,
// goes out with the pinned revision's header, so the gateway answers it as a malformed request of that revision
// (the official conformance suite's server-stateless checks) and not as a legacy request. initialize, and a
// notification, go without a header (a negotiated revision: TestLearnsVersionAndSession).
func TestRequestWithoutRevisionIsThePinnedRevisions(t *testing.T) {
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		if msg["method"] == "initialize" {
			jsonReply(w, result(msg, map[string]any{"protocolVersion": "2025-11-25"}))
			return
		}
		if msg["id"] == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		jsonReply(w, result(msg, map[string]any{}))
	}}
	_, _ = run(t, u, strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9}}`,
	}, "\n"))
	byMethod := map[string]string{}
	for _, h := range u.headers {
		byMethod[h.Get("Mcp-Method")] = h.Get("MCP-Protocol-Version")
	}
	if v := byMethod["server/discover"]; v != statelessRevision {
		t.Fatalf("server/discover without _meta went out as %q, want %q", v, statelessRevision)
	}
	if v := byMethod["notifications/cancelled"]; v != "" {
		t.Fatalf("a notification without _meta went out as %q", v)
	}
}

// TestRequestsWaitForTheHandshake: a client of a revision with the initialize handshake negotiates the version once,
// at initialize, and sends no _meta afterwards. When it writes its next messages before the initialize answer is
// back (a piped session, a client that doesn't wait), they wait for it and go out with the negotiated version, not
// as requests of the stateless revision that lack their _meta. A request with its own _meta doesn't wait.
func TestRequestsWaitForTheHandshake(t *testing.T) {
	release := make(chan struct{})
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		switch msg["method"] {
		case "initialize":
			<-release
			jsonReply(w, result(msg, map[string]any{"protocolVersion": "2025-11-25"}))
			return
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		}
		jsonReply(w, result(msg, map[string]any{"tools": []any{}}))
	}}
	srv := httptest.NewServer(u)
	defer srv.Close()
	released := false
	defer func() {
		if !released {
			close(release) // a failed check: let the held initialize end, so the server closes
		}
	}()
	pr, pw := io.Pipe()
	var out lockedBuffer
	s := &Shim{HTTP: srv.Client(), Endpoint: srv.URL, In: pr, Out: &out}
	done := make(chan error)
	go func() { done <- s.Run(t.Context()) }()
	_, _ = io.WriteString(pw, strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{"` + MetaProtocolVersion + `":"2026-07-28"}}}`,
	}, "\n")+"\n")
	waitFor(t, func() bool { return strings.Contains(out.String(), `"id":3`) })
	if strings.Contains(out.String(), `"id":2`) {
		t.Fatal("tools/list was answered before initialize")
	}
	close(release)
	released = true
	waitFor(t, func() bool { return strings.Contains(out.String(), `"id":2`) })
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, h := range u.headers {
		want := "2025-11-25"
		switch h.Get("Mcp-Method") {
		case "initialize":
			want = ""
		case "tools/list":
			if h.Get("MCP-Protocol-Version") == "2026-07-28" {
				continue // the request that named its revision
			}
		}
		if got := h.Get("MCP-Protocol-Version"); got != want {
			t.Errorf("%s went out as %q, want %q", h.Get("Mcp-Method"), got, want)
		}
	}
	if len(u.headers) != 4 {
		t.Fatalf("%d requests", len(u.headers))
	}
}

func ptrInt(v int) *int { return &v }

// A /mcp token the gateway rate limits is rate_limited with its retry_after in the error's problem, as the
// gateway's own 429 on /mcp carries it, so a client can back off.
func TestRateLimitedTokenCarriesRetryAfter(t *testing.T) {
	var out, log bytes.Buffer
	s := &Shim{HTTP: &http.Client{Transport: failingTransport{&kelso.OAuthError{Status: 429, Code: "rate_limited",
		RetryAfter: ptrInt(7)}}}, Endpoint: "http://gw.example/mcp", Out: &out, Log: &log,
		In: strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n")}
	if err := s.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	var m struct {
		Error struct {
			Data struct {
				Code    string
				Problem struct {
					Code       string `json:"code"`
					RetryAfter *int   `json:"retry_after"`
				}
			}
		}
	}
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatalf("%s", out.String())
	}
	if p := m.Error.Data.Problem; m.Error.Data.Code != "rate_limited" || p.Code != "rate_limited" || p.RetryAfter == nil || *p.RetryAfter != 7 {
		t.Fatalf("%s", out.String())
	}
}

// TestResponseLimitFollowsTheGateway: the shim reads as much of a response as the gateway's response size (named in
// tunnelwire.Header) allows its MCP endpoint to send, not a size of its own: an answer larger than 32 MiB from a
// gateway set to 2 MiB arrives whole, while one past that gateway's limit fails with response_too_large.
func TestResponseLimitFollowsTheGateway(t *testing.T) {
	const size = 2 << 20
	limit := int(tunnelwire.EncodedLimit(size))
	u := &upstream{handle: func(w http.ResponseWriter, msg map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(tunnelwire.Header, strconv.Itoa(size))
		n := 33 << 20
		if msg["method"] == "over" {
			n = limit
		}
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"p":"%s"}}`, msg["id"], strings.Repeat("a", n))
	}}
	msgs, _ := run(t, u, `{"jsonrpc":"2.0","id":1,"method":"big"}`+"\n"+`{"jsonrpc":"2.0","id":2,"method":"over"}`+"\n")
	got := map[float64]map[string]any{}
	for _, m := range msgs {
		if id, ok := m["id"].(float64); ok {
			got[id] = m
		}
	}
	if r, ok := got[1]["result"].(map[string]any); !ok || len(r["p"].(string)) != 33<<20 {
		t.Fatal("the 33 MiB answer did not arrive whole")
	}
	e, _ := got[2]["error"].(map[string]any)
	if d, _ := e["data"].(map[string]any); d["code"] != "response_too_large" ||
		!strings.Contains(e["message"].(string), strconv.Itoa(limit)) {
		t.Fatalf("over the limit: %v", got[2])
	}
}
