package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func (s *server) methods() []string {
	var out []string
	for _, r := range s.requests {
		var m struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(r.Body, &m)
		out = append(out, m.Method)
	}
	return out
}

func status(code int, body string) func(id, _ json.RawMessage) *Response {
	return func(id, _ json.RawMessage) *Response {
		return &Response{Status: code, Header: http.Header{"Content-Type": {"application/json"}},
			Body: []byte(strings.ReplaceAll(body, "ID", string(id)))}
	}
}

func result(body string) func(id, _ json.RawMessage) *Response {
	return func(id, _ json.RawMessage) *Response { return jsonAnswer(id, body) }
}

func newStateless(t *testing.T) *server {
	s := newServer(t)
	s.answers["initialize"] = status(400, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32020,"message":"Mcp-Method is missing"}}`)
	s.answers["server/discover"] = result(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},
		"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"new"}}}`)
	return s
}

// A fresh endpoint is probed without sessions first. Access/rate refusals, transport failures and recognized modern
// errors stand; other answered probes let the legacy handshake speak for itself.
func TestVersionPerServer(t *testing.T) {
	refused := `{"jsonrpc":"2.0","id":ID,"error":{"code":-32601,"message":"no such method"}}`
	for name, tc := range map[string]struct {
		initialize, discover func(id, p json.RawMessage) *Response
		initializeSent       bool
		reason               string
		status               int
	}{
		"needs a sign-in":          {discover: status(401, ``), reason: "server/discover answered", status: 401},
		"down":                     {initialize: status(503, ``), discover: status(503, ``), initializeSent: true, reason: "initialize answered", status: 503},
		"old, refuses":             {status(400, ``), status(400, ``), true, "initialize answered", 400},
		"old, refuses in JSON-RPC": {status(200, refused), status(200, refused), true, "initialize refused", 0},
		"not an MCP server":        {initialize: status(404, ``), discover: status(200, `<html>`), initializeSent: true, reason: "initialize answered", status: 404},
		"only later versions":      {discover: result(`{"resultType":"complete","supportedVersions":["2099-01-01"]}`), reason: "protocol version not supported"},
		"refuses the version":      {discover: status(400, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32022,"message":"no","data":{"supported":["2099-01-01"]}}}`), reason: "protocol version not supported"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := newServer(t)
			srv.answers["server/discover"] = tc.discover
			if tc.initialize != nil {
				srv.answers["initialize"] = tc.initialize
			}
			_, _, err := Open(t.Context(), srv.do, Options{ClientName: "c", ClientVersion: "1"})
			e, ok := errors.AsType[*Error](err)
			if !ok || e.Reason != tc.reason || e.Status != tc.status {
				t.Fatalf("refusal: %v", err)
			}
			if got := slices.Contains(srv.methods(), "initialize"); got != tc.initializeSent {
				t.Fatalf("methods %v", srv.methods())
			}
		})
	}
}

// Each request carries the version, the client and its capabilities, the headers repeat the body, and nothing of a
// session is sent, not even when the server names one.
func TestStatelessRequests(t *testing.T) {
	s := newStateless(t)
	s.answers["tools/list"] = func(id, p json.RawMessage) *Response {
		if strings.Contains(string(p), `"cursor":""`) { // an empty cursor is a page like any other
			return jsonAnswer(id, `{"resultType":"complete","tools":[{"name":"bad","inputSchema":{"properties":{"n":{"type":"number","x-mcp-header":"N"}}}}]}`)
		}
		r := jsonAnswer(id, `{"resultType":"complete","nextCursor":"","tools":[{"name":"a","inputSchema":{"type":"object","properties":{
			"region":{"type":"string","x-mcp-header":"Region"},"none":{"type":"string","x-mcp-header":"None"},
			"in":{"type":"object","properties":{"n":{"type":"integer","x-mcp-header":"N"}}}}}}]}`)
		r.Header.Set(HeaderSession, "sess-1")
		return r
	}
	s.answers["tools/call"] = func(id, _ json.RawMessage) *Response {
		return sseAnswer(id, `{"resultType":"complete","content":[]}`)
	}
	ctx := context.Background()
	sess, info, err := Open(ctx, s.do, Options{ClientName: "kelso-broker", ClientVersion: "1", Budget: 0})
	if err != nil || info.ProtocolVersion != "2026-07-28" || info.ServerName != "new" {
		t.Fatalf("open: %+v %v", info, err)
	}
	tools, err := sess.ListTools(ctx)
	if err != nil || len(tools) != 1 || !slices.Equal(sess.Dropped, []string{"bad"}) {
		t.Fatalf("a tool with an unusable header must be dropped, the other kept: %s %v", tools, err)
	}
	if out, err := sess.CallTool(ctx, "a", json.RawMessage(`{"region":"Zürich","in":{"n":42.0}}`), true); err != nil || !strings.Contains(string(out), `"result"`) {
		t.Fatalf("call: %s %v", out, err)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if want := []string{"server/discover", "tools/list", "tools/list", "tools/call"}; !slices.Equal(s.methods(), want) {
		t.Fatalf("requests %v", s.methods())
	}
	for i, r := range s.requests {
		var m struct {
			Method string `json:"method"`
			Params struct {
				Meta map[string]any `json:"_meta"`
			} `json:"params"`
		}
		if err := json.Unmarshal(r.Body, &m); err != nil {
			t.Fatal(err)
		}
		can, ok := m.Params.Meta["io.modelcontextprotocol/clientCapabilities"].(map[string]any)
		if m.Params.Meta["io.modelcontextprotocol/protocolVersion"] != "2026-07-28" || !ok || len(can) != 0 {
			t.Errorf("%s _meta %v", m.Method, m.Params.Meta)
		}
		if r.Header.Get("Mcp-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Method") != m.Method || r.Header.Get(HeaderSession) != "" {
			t.Errorf("%s headers %v", m.Method, r.Header)
		}
		if r.Write != (i == 3) {
			t.Errorf("%s write=%v", m.Method, r.Write)
		}
	}
	h := s.requests[3].Header
	_, none := h["Mcp-Param-None"]
	if h.Get("Mcp-Name") != "a" || h.Get("Mcp-Param-Region") != "=?base64?WsO8cmljaA==?=" || h.Get("Mcp-Param-N") != "42" || none {
		t.Errorf("call headers %v", h)
	}
}

// What a stateless server may answer a call with, and what isn't taken for a result.
func TestStatelessAnswers(t *testing.T) {
	for name, tc := range map[string]struct {
		answer func(id, p json.RawMessage) *Response
		want   string // "" is an error
	}{
		"no type":   {result(`{"content":[]}`), `{"result":{"content":[]}}`},
		"no object": {result(`[]`), ""},
		"unknown":   {result(`{"resultType":"task","content":[]}`), ""},
		"question": {result(`{"resultType":"input_required","requestState":"STATE","inputRequests":{
			"b":{"method":"elicitation/create","params":{"mode":"url","message":"Sign in","url":"https://example.org/secret"}},
			"a":{"method":"elicitation/create","params":{"message":"Delete 3 files?","requestedSchema":{}}}}}`),
			`{"input_required":{"questions":[{"method":"elicitation/create","mode":"form","message":"Delete 3 files?"},{"method":"elicitation/create","mode":"url","message":"Sign in"}]}}`},
		"only the message is the server's": {result(`{"resultType":"input_required","requestState":"FOREIGN","inputRequests":{
			"FOREIGN1":{"method":"FOREIGN","params":{"mode":"form","message":"FOREIGN"}},
			"FOREIGN2":{"method":"elicitation/create","params":{"mode":"FOREIGN","message":"FOREIGN"}},
			"FOREIGN3":{"method":"elicitation/create","params":{"mode":["FOREIGN"],"message":"FOREIGN"}},
			"FOREIGN4":{"method":"elicitation/create","FOREIGN":1,"params":{"message":"ok?","FOREIGN":"FOREIGN","requestedSchema":{"FOREIGN":1}}}}}`),
			`{"input_required":{"questions":[{"method":"unsupported"},{"method":"unsupported"},{"method":"unsupported"},{"method":"elicitation/create","mode":"form","message":"ok?"}]}}`},
		"question without text": {result(`{"resultType":"input_required","requestState":"STATE"}`), `{"input_required":{"questions":[]}}`},
		"error with 400": {status(400, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32021,"message":"needs sampling"}}`),
			`{"error":{"code":-32021,"message":"needs sampling"}}`},
		"400 of a proxy":       {status(400, `{"message":"bad"}`), ""},
		"result with 404":      {status(404, `{"jsonrpc":"2.0","id":ID,"result":{}}`), ""},
		"error with 500":       {status(500, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32603,"message":"x"}}`), ""},
		"stream without a end": {func(json.RawMessage, json.RawMessage) *Response { r := sseAnswer([]byte("99"), `{}`); return r }, ""},
	} {
		s := newStateless(t)
		s.answers["tools/call"] = tc.answer
		sess, _, err := Open(context.Background(), s.do, Options{ClientName: "c", ClientVersion: "1", Budget: 0})
		if err != nil {
			t.Fatal(err)
		}
		out, err := sess.CallTool(context.Background(), "a", nil, true)
		if string(out) != tc.want || (err != nil) != (tc.want == "") || err != nil && !IsError(err) {
			t.Errorf("%s: %s %v", name, out, err)
		}
		if n := len(s.requests); n != 2 {
			t.Errorf("%s: %d requests, the call must go out once", name, n)
		}
	}
	s := newStateless(t)
	s.answers["tools/list"] = result(`{"resultType":"input_required","inputRequests":{}}`)
	sess, _, _ := Open(context.Background(), s.do, Options{ClientName: "c", ClientVersion: "1", Budget: 0})
	if _, err := sess.ListTools(context.Background()); !IsError(err) {
		t.Errorf("a listing answered with a question: %v", err)
	}
}

func TestMirroredArgs(t *testing.T) {
	for schema, ok := range map[string]bool{
		`{"properties":{"x-mcp-header":{},"other":{}},"dependentRequired":{"x-mcp-header":["other"]}}`:              true,
		`{"properties":{"x-mcp-header":{},"other":{}},"dependencies":{"x-mcp-header":["other"]}}`:                   true,
		`{"properties":{"a":{"type":"string","x-mcp-header":"A"},"b":{"type":"boolean","x-mcp-header":"B"}}}`:       true,
		`{"properties":{"x-mcp-header":{"type":"object"}}}`:                                                         true, // a property of that name
		`{"properties":{"a":{"type":"object","default":{"x-mcp-header":"A"}}}}`:                                     true, // a value
		`{"properties":{"a":{"type":"string","x-mcp-header":"A"},"b":{"type":"string","x-mcp-header":"a"}}}`:        false,
		`{"properties":{"a":{"type":"string","x-mcp-header":""}}}`:                                                  false,
		`{"properties":{"a":{"type":"string","x-mcp-header":"A\r\nAuthorization"}}}`:                                false,
		`{"properties":{"a":{"type":"object","x-mcp-header":"A"}}}`:                                                 false,
		`{"x-mcp-header":"A","type":"string"}`:                                                                      false,
		`{"properties":{"a":{"type":"array","items":{"type":"string","x-mcp-header":"A"}}}}`:                        false,
		`{"anyOf":[{"properties":{"a":{"type":"string","x-mcp-header":"A"}}}]}`:                                     false,
		`{"$defs":{"a":{"properties":{"a":{"type":"string","x-mcp-header":"A"}}}},"properties":{"b":{"$ref":"a"}}}`: false,
	} {
		if _, err := mirroredArgs(json.RawMessage(`{"name":"a","inputSchema":` + schema + `}`)); (err == nil) != ok {
			t.Errorf("%s: %v", schema, err)
		}
	}
}

// The specification's own examples.
func TestHeaderValue(t *testing.T) {
	for in, want := range map[string]string{
		"us-west1": "us-west1", "Hello, 世界": "=?base64?SGVsbG8sIOS4lueVjA==?=", " padded ": "=?base64?IHBhZGRlZCA=?=",
		"line1\nline2": "=?base64?bGluZTEKbGluZTI=?=", "=?base64?literal?=": "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=",
	} {
		if got := headerValue(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// A protocol learned for this endpoint is enough for its later stateless calls. Discovery is not repeated.
func TestRememberedStatelessVersionNeedsNoHandshake(t *testing.T) {
	s := newStateless(t)
	s.answers["tools/list"] = result(`{"resultType":"complete","tools":[]}`)
	sess, info, err := Open(t.Context(), s.do, Options{ClientName: "client", ClientVersion: "1", Protocol: "2026-07-28"})
	if err != nil || info.ProtocolVersion != "2026-07-28" {
		t.Fatalf("open: %+v %v", info, err)
	}
	if _, err := sess.ListTools(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := s.methods(); !slices.Equal(got, []string{"tools/list"}) {
		t.Fatalf("sent %v", got)
	}
}

// An unknown cached version is never put on the wire as though this client could speak it.
func TestUnknownRememberedVersionIsNotUsedOnTheWire(t *testing.T) {
	srv := newStateless(t)
	_, _, err := Open(t.Context(), srv.do, Options{Protocol: "2099-01-01"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range srv.requests {
		if r.Header.Get(HeaderProtocol) == "2099-01-01" {
			t.Fatal("used an unknown cached protocol")
		}
	}
}
