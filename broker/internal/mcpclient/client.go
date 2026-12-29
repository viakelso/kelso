// Package mcpclient is the broker's MCP client for remote vendor MCP servers (tier 2r; 09 Three tiers, 31 Custom MCP
// servers): MCP's Streamable HTTP transport, as much of it as a client needs that lists tools and calls one. It sends
// nothing itself: every HTTP request goes through a Transport, which the executor backs with the outbound (fence,
// address checks, credential injection, OAuth renewal, size limits) and step 12's body checks, so a tool call reaches
// the server only as any other request of the connection does.
//
// One Session is one MCP session: initialize, the initialized notification, then requests. A session lives for one
// broker action (a tool listing or a tool call); the broker keeps no MCP state between actions, and ends a session
// the server gave an id with an HTTP DELETE (Close), so the server can let its state go at once.
package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strings"
)

// ProtocolVersion is the MCP version the broker asks for.
const ProtocolVersion = "2025-06-18"

// supported are the versions the broker accepts from a server: the methods it uses (initialize, tools/list,
// tools/call) are alike in all of them.
var supported = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

// Headers the transport carries.
const (
	HeaderSession  = "Mcp-Session-Id"
	HeaderProtocol = "Mcp-Protocol-Version"
)

// ResponseHeaders are the response headers a Transport must keep for the client.
var ResponseHeaders = []string{"Content-Type", HeaderSession}

// Request is one HTTP request of the transport: a POST of a JSON-RPC message to the server's endpoint, or the
// DELETE that ends a session (Method, with no body).
type Request struct {
	Method string // "" is POST; http.MethodDelete ends the session
	Body   []byte
	Header http.Header // the protocol's headers: Accept, Content-Type, the session and version
	// Write says the request may change something at the service: a tool call the broker classified as a write.
	Write bool
}

// Response is the server's answer.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Transport sends one request. Its errors pass through unchanged (the executor's OutboundError).
type Transport func(ctx context.Context, r Request) (*Response, error)

// Error is a failure of the protocol: an answer that isn't a valid MCP message, an unexpected status, a version the
// broker doesn't speak. Sent says the request reached the server.
type Error struct {
	Sent   bool
	Status int
	Reason string
}

func (e *Error) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("mcp: %s (status %d)", e.Reason, e.Status)
	}
	return "mcp: " + e.Reason
}

// Session is one MCP session with a server.
type Session struct {
	t       Transport
	id      string // Mcp-Session-Id, when the server gave one
	version string
	next    int
	// Budget bounds the bytes of every answer of the session together (the broker's response limit); 0 means none.
	Budget int64
	used   int64
}

// Info is what the server said in its initialize answer.
type Info struct {
	ProtocolVersion string
	ServerName      string
}

// Open starts a session: initialize and the initialized notification.
func Open(ctx context.Context, t Transport, client, version string, budget int64) (*Session, Info, error) {
	s := &Session{t: t, Budget: budget}
	params := map[string]any{"protocolVersion": ProtocolVersion, "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": client, "version": version}}
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	raw, hdr, err := s.request(ctx, "initialize", params, false)
	if err != nil {
		return nil, Info{}, err
	}
	if raw.Error != nil {
		return nil, Info{}, &Error{Sent: true, Reason: "initialize refused"}
	}
	if err := json.Unmarshal(raw.Result, &res); err != nil {
		return nil, Info{}, &Error{Sent: true, Reason: "initialize answer"}
	}
	if !slices.Contains(supported, res.ProtocolVersion) {
		return nil, Info{}, &Error{Sent: true, Reason: "protocol version not supported"}
	}
	s.version = res.ProtocolVersion
	if id := hdr.Get(HeaderSession); id != "" {
		if !visibleASCII(id) {
			return nil, Info{}, &Error{Sent: true, Reason: "session id"}
		}
		s.id = id
	}
	if err := s.notify(ctx, "notifications/initialized"); err != nil {
		return nil, Info{}, err
	}
	return s, Info{ProtocolVersion: s.version, ServerName: res.ServerInfo.Name}, nil
}

// Close ends the session at the server: a DELETE with the session id, as the Streamable HTTP transport asks of a
// client that no longer needs a session. A session without an id has nothing to end. A server that doesn't let
// clients end sessions answers 405, which is not an error; any other failure is returned for the caller to ignore
// or note (the action's outcome doesn't depend on it).
func (s *Session) Close(ctx context.Context) error {
	if s == nil || s.id == "" {
		return nil
	}
	h := s.header()
	h.Del("Content-Type")
	h.Del("Accept")
	resp, err := s.t(ctx, Request{Method: http.MethodDelete, Header: h})
	s.id = ""
	if err != nil {
		return err
	}
	switch resp.Status {
	case http.StatusOK, http.StatusAccepted, http.StatusNoContent, http.StatusNotFound, http.StatusMethodNotAllowed:
		return nil
	}
	return &Error{Sent: true, Status: resp.Status, Reason: "session end answered"}
}

// ListTools returns every tool the server lists, following its pages. A page cursor the server repeats ends with an
// error, so a server can't keep the broker listing; the session's budget bounds the rest.
func (s *Session) ListTools(ctx context.Context) ([]json.RawMessage, error) {
	var tools []json.RawMessage
	seen := map[string]bool{}
	cursor := ""
	for {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, _, err := s.request(ctx, "tools/list", params, false)
		if err != nil {
			return nil, err
		}
		if raw.Error != nil {
			return nil, &Error{Sent: true, Reason: "tools/list refused"}
		}
		var page struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor string            `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw.Result, &page); err != nil {
			return nil, &Error{Sent: true, Reason: "tools/list answer"}
		}
		tools = append(tools, page.Tools...)
		if page.NextCursor == "" {
			return tools, nil
		}
		if seen[page.NextCursor] {
			return nil, &Error{Sent: true, Reason: "tools/list repeats a page"}
		}
		seen[page.NextCursor] = true
		cursor = page.NextCursor
	}
}

// CallTool calls a tool and returns the JSON-RPC answer without its envelope: {"result": …} or {"error": …}. A tool
// that failed (isError) is a result; a refusal of the call (an unknown tool, invalid arguments) is an error.
func (s *Session) CallTool(ctx context.Context, name string, args json.RawMessage, write bool) (json.RawMessage, error) {
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	raw, _, err := s.request(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, write)
	if err != nil {
		return nil, err
	}
	out := map[string]json.RawMessage{}
	if raw.Error != nil {
		out["error"] = raw.Error
	} else {
		out["result"] = raw.Result
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, &Error{Sent: true, Reason: "answer"}
	}
	return b, nil
}

// message is a JSON-RPC message as servers send it.
type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

func (s *Session) header() http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/event-stream")
	if s.version != "" {
		h.Set(HeaderProtocol, s.version)
	}
	if s.id != "" {
		h.Set(HeaderSession, s.id)
	}
	return h
}

func (s *Session) request(ctx context.Context, method string, params any, write bool) (*message, http.Header, error) {
	s.next++
	id := s.next
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, nil, &Error{Reason: "request"}
	}
	resp, err := s.t(ctx, Request{Body: body, Header: s.header(), Write: write})
	if err != nil {
		return nil, nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, nil, &Error{Sent: true, Status: resp.Status, Reason: method + " answered"}
	}
	if s.Budget > 0 {
		s.used += int64(len(resp.Body))
		if s.used > s.Budget {
			return nil, nil, &Error{Sent: true, Reason: "answers larger than the limit"}
		}
	}
	m, err := answer(resp, id)
	if err != nil {
		return nil, nil, err
	}
	return m, resp.Header, nil
}

func (s *Session) notify(ctx context.Context, method string) error {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	if err != nil {
		return &Error{Reason: "notification"}
	}
	resp, err := s.t(ctx, Request{Body: body, Header: s.header()})
	if err != nil {
		return err
	}
	if resp.Status != http.StatusAccepted && resp.Status != http.StatusOK && resp.Status != http.StatusNoContent {
		return &Error{Sent: true, Status: resp.Status, Reason: method + " answered"}
	}
	return nil
}

// answer finds the answer to request id in a response: one JSON message, or a server-sent event stream whose events
// carry messages (the server may send notifications first; they are skipped).
func answer(resp *Response, id int) (*message, error) {
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch mt {
	case "application/json":
		var m message
		if err := json.Unmarshal(resp.Body, &m); err != nil {
			return nil, &Error{Sent: true, Reason: "answer is not a JSON-RPC message"}
		}
		if !isAnswer(&m, id) {
			return nil, &Error{Sent: true, Reason: "answer to another request"}
		}
		return &m, nil
	case "text/event-stream":
		for _, data := range events(resp.Body) {
			var m message
			if json.Unmarshal(data, &m) != nil {
				continue
			}
			if isAnswer(&m, id) {
				return &m, nil
			}
		}
		return nil, &Error{Sent: true, Reason: "no answer in the event stream"}
	}
	return nil, &Error{Sent: true, Reason: "answer media type"}
}

func isAnswer(m *message, id int) bool {
	if m.JSONRPC != "2.0" || m.Method != "" || (m.Result == nil) == (m.Error == nil) {
		return false
	}
	var got json.Number
	d := json.NewDecoder(bytes.NewReader(m.ID))
	d.UseNumber()
	if d.Decode(&got) != nil {
		return false
	}
	return got.String() == fmt.Sprint(id)
}

// events returns the data of each event of a server-sent event stream (the data lines of an event joined by "\n").
func events(body []byte) [][]byte {
	var out [][]byte
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			out = append(out, []byte(strings.Join(cur, "\n")))
			cur = nil
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64*1024), max(len(body), 64*1024)+1)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "data:"):
			cur = append(cur, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	flush()
	return out
}

func visibleASCII(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// IsError reports whether err is a protocol Error.
func IsError(err error) bool {
	var e *Error
	return errors.As(err, &e)
}
