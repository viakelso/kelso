package mcpclient

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// server is a scripted transport: each method answers with the function given for it.
type server struct {
	t        *testing.T
	answers  map[string]func(id json.RawMessage, params json.RawMessage) *Response
	requests []Request
}

func (s *server) do(_ context.Context, r Request) (*Response, error) {
	s.requests = append(s.requests, r)
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if r.Method == http.MethodDelete {
		return &Response{Status: http.StatusNoContent, Header: http.Header{}}, nil
	}
	if err := json.Unmarshal(r.Body, &m); err != nil {
		s.t.Fatal(err)
	}
	if m.ID == nil {
		return &Response{Status: http.StatusAccepted, Header: http.Header{}}, nil
	}
	f, ok := s.answers[m.Method]
	if !ok {
		s.t.Fatalf("unexpected %s", m.Method)
	}
	return f(m.ID, m.Params), nil
}

func jsonAnswer(id json.RawMessage, result string) *Response {
	return &Response{Status: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: []byte(`{"jsonrpc":"2.0","id":` + string(id) + `,"result":` + result + `}`)}
}

func sseAnswer(id json.RawMessage, result string) *Response {
	body := "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n" +
		": a comment\n" +
		"data: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":" + string(id) + ",\"result\":" + result + "}\n\n"
	return &Response{Status: 200, Header: http.Header{"Content-Type": {"text/event-stream; charset=utf-8"}}, Body: []byte(body)}
}

func newServer(t *testing.T) *server {
	s := &server{t: t, answers: map[string]func(id, p json.RawMessage) *Response{}}
	s.answers["server/discover"] = status(404, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32601,"message":"no such method"}}`)
	s.answers["initialize"] = func(id, _ json.RawMessage) *Response {
		r := jsonAnswer(id, `{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"x"}}`)
		r.Header.Set(HeaderSession, "sess-1")
		return r
	}
	return s
}

func TestSessionListsAndCalls(t *testing.T) {
	s := newServer(t)
	s.answers["tools/list"] = func(id, p json.RawMessage) *Response {
		if strings.Contains(string(p), `"cursor":"2"`) {
			return sseAnswer(id, `{"tools":[{"name":"c"}]}`)
		}
		return jsonAnswer(id, `{"tools":[{"name":"a"},{"name":"b"}],"nextCursor":"2"}`)
	}
	s.answers["tools/call"] = func(id, _ json.RawMessage) *Response {
		return sseAnswer(id, `{"content":[{"type":"text","text":"hi"}],"isError":false}`)
	}
	ctx := context.Background()
	sess, info, err := Open(ctx, s.do, Options{ClientName: "kelso-broker", ClientVersion: "1", Budget: 0})
	if err != nil || info.ProtocolVersion != "2025-06-18" || info.ServerName != "x" {
		t.Fatalf("open: %+v %v", info, err)
	}
	tools, err := sess.ListTools(ctx)
	if err != nil || len(tools) != 3 {
		t.Fatalf("list: %d %v", len(tools), err)
	}
	out, err := sess.CallTool(ctx, "a", json.RawMessage(`{"x":1}`), true)
	if err != nil || !strings.Contains(string(out), `"result":{"content"`) {
		t.Fatalf("call: %s %v", out, err)
	}
	// Every request after initialize carries the session and the negotiated version; only the call may write.
	for i, r := range s.requests {
		if i > 1 && (r.Header.Get(HeaderSession) != "sess-1" || r.Header.Get(HeaderProtocol) != "2025-06-18") {
			t.Errorf("request %d headers %v", i, r.Header)
		}
		if r.Write != (i == len(s.requests)-1) {
			t.Errorf("request %d write=%v", i, r.Write)
		}
		if r.Header.Get("Accept") != "application/json, text/event-stream" {
			t.Errorf("accept %q", r.Header.Get("Accept"))
		}
	}
}

func TestSessionRefusals(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(s *server){
		"version": func(s *server) {
			s.answers["initialize"] = func(id, _ json.RawMessage) *Response {
				return jsonAnswer(id, `{"protocolVersion":"1999-01-01","capabilities":{}}`)
			}
		},
		"status": func(s *server) {
			s.answers["initialize"] = func(json.RawMessage, json.RawMessage) *Response {
				return &Response{Status: 401, Header: http.Header{}}
			}
		},
		"other id": func(s *server) {
			s.answers["initialize"] = func(json.RawMessage, json.RawMessage) *Response {
				return jsonAnswer(json.RawMessage(`99`), `{"protocolVersion":"2025-06-18"}`)
			}
		},
		"media type": func(s *server) {
			s.answers["initialize"] = func(id, _ json.RawMessage) *Response {
				r := jsonAnswer(id, `{"protocolVersion":"2025-06-18"}`)
				r.Header.Set("Content-Type", "text/html")
				return r
			}
		},
		"session id": func(s *server) {
			s.answers["initialize"] = func(id, _ json.RawMessage) *Response {
				r := jsonAnswer(id, `{"protocolVersion":"2025-06-18"}`)
				r.Header.Set(HeaderSession, "bad id")
				return r
			}
		},
	}
	for name, setup := range cases {
		s := newServer(t)
		setup(s)
		if _, _, err := Open(ctx, s.do, Options{ClientName: "c", ClientVersion: "1", Budget: 0}); !IsError(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A server repeating a page cursor ends the listing.
	s := newServer(t)
	s.answers["tools/list"] = func(id, _ json.RawMessage) *Response {
		return jsonAnswer(id, `{"tools":[{"name":"a"}],"nextCursor":"again"}`)
	}
	sess, _, err := Open(ctx, s.do, Options{ClientName: "c", ClientVersion: "1", Budget: 0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.ListTools(ctx); !IsError(err) {
		t.Errorf("repeated cursor: %v", err)
	}
	// The budget bounds every answer of a session together.
	s = newServer(t)
	s.answers["tools/list"] = func(id, _ json.RawMessage) *Response {
		return jsonAnswer(id, `{"tools":[{"name":"`+strings.Repeat("a", 500)+`"}]}`)
	}
	sess, _, err = Open(ctx, s.do, Options{ClientName: "c", ClientVersion: "1", Budget: 300})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.ListTools(ctx); !IsError(err) {
		t.Errorf("over budget: %v", err)
	}
	// A refused call is an error object, not a failure.
	s = newServer(t)
	s.answers["tools/call"] = func(id, _ json.RawMessage) *Response {
		return &Response{Status: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: []byte(`{"jsonrpc":"2.0","id":` + string(id) + `,"error":{"code":-32602,"message":"unknown tool"}}`)}
	}
	sess, _, _ = Open(ctx, s.do, Options{ClientName: "c", ClientVersion: "1", Budget: 0})
	out, err := sess.CallTool(ctx, "x", nil, false)
	if err != nil || !strings.Contains(string(out), `"error":{"code":-32602`) {
		t.Errorf("refused call: %s %v", out, err)
	}
}

// Close ends a session the server gave an id with a DELETE carrying the id and the version, once; a session without
// an id sends nothing, and a server that doesn't let clients end sessions (405) is no error.
func TestSessionClose(t *testing.T) {
	s := newServer(t)
	ctx := context.Background()
	sess, _, err := Open(ctx, s.do, Options{ClientName: "kelso-broker", ClientVersion: "1", Budget: 0})
	if err != nil {
		t.Fatal(err)
	}
	n := len(s.requests)
	if err := sess.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if len(s.requests) != n+1 {
		t.Fatalf("%d requests after close", len(s.requests)-n)
	}
	d := s.requests[n]
	if d.Method != http.MethodDelete || d.Header.Get(HeaderSession) != "sess-1" || d.Header.Get(HeaderProtocol) != "2025-06-18" || d.Body != nil {
		t.Fatalf("close request %+v", d)
	}
	if err := sess.Close(ctx); err != nil || len(s.requests) != n+1 {
		t.Fatalf("a second close sent again: %v", err)
	}
	// No session id: nothing to end.
	s = newServer(t)
	s.answers["initialize"] = func(id, _ json.RawMessage) *Response {
		return jsonAnswer(id, `{"protocolVersion":"2025-06-18","capabilities":{}}`)
	}
	sess, _, _ = Open(ctx, s.do, Options{ClientName: "kelso-broker", ClientVersion: "1", Budget: 0})
	n = len(s.requests)
	if err := sess.Close(ctx); err != nil || len(s.requests) != n {
		t.Fatalf("close without an id: %v, %d requests", err, len(s.requests)-n)
	}
	// 405: the server keeps its sessions; not an error. Another status is.
	for status, wantErr := range map[int]bool{http.StatusMethodNotAllowed: false, http.StatusInternalServerError: true} {
		sess := &Session{id: "x", t: func(context.Context, Request) (*Response, error) {
			return &Response{Status: status, Header: http.Header{}}, nil
		}}
		if err := sess.Close(ctx); (err != nil) != wantErr {
			t.Fatalf("status %d: %v", status, err)
		}
	}
}

// A server chooses the newest version both sides speak: offering an older version can hide a newer transport.
// A first probe selects the era; initialize then offers the newest supported legacy revision.
func TestOpenOffersNewestVersion(t *testing.T) {
	s := newServer(t)
	_, _, err := Open(t.Context(), s.do, Options{ClientName: "client", ClientVersion: "1", Budget: 0})
	if err != nil {
		t.Fatal(err)
	}
	var init struct {
		Params struct {
			Version string `json:"protocolVersion"`
		} `json:"params"`
	}
	if err := json.Unmarshal(s.requests[1].Body, &init); err != nil {
		t.Fatal(err)
	}
	if init.Params.Version != "2025-11-25" {
		t.Fatalf("offered %q, want newest supported version", init.Params.Version)
	}
	if got := s.methods(); !slices.Equal(got, []string{"server/discover", "initialize", "notifications/initialized"}) {
		t.Fatalf("legacy path: %v", got)
	}
}
