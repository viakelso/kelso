// Package mcpclient is the broker's MCP client for remote vendor MCP servers (tier 2r; 09 Three tiers, 31 Custom MCP
// servers): MCP's Streamable HTTP transport, as much of it as a client needs that lists tools and calls one. It sends
// nothing itself: every HTTP request goes through a Transport, which the executor backs with the outbound (fence,
// address checks, credential injection, OAuth renewal, size limits) and step 12's body checks, so a tool call reaches
// the server only as any other request of the connection does.
//
// One Session is one MCP session: initialize, the initialized notification, then requests. A session lives for one
// broker action (a tool listing or a tool call); the broker remembers the negotiated protocol between actions, and ends a session
// the server gave an id with an HTTP DELETE (Close), so the server can let its state go at once.
//
// Open probes an unknown endpoint with server/discover to choose the newest era. A legacy-only server then opens
// a session; a remembered stateless version skips both requests. A Session stands for one broker action
// all the same, with nothing to end at the server.
package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"slices"
	"strings"
)

// ProtocolVersion is the MCP version the broker asks for.
const ProtocolVersion = StatelessVersion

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
	Write  bool
	Call   bool // the tool call or the answer to its service question
	Stream bool // retain a legacy tool response while a person answers a nested request
}

// Response is the server's answer.
type Response struct {
	Status      int
	Header      http.Header
	Body        []byte
	BodyStream  io.ReadCloser // owned by the session, only for a requested event stream
	StreamBytes int64         // transport bound on this response, in addition to the session budget
}

// Transport sends one request. Its errors pass through unchanged (the executor's OutboundError).
type Transport func(ctx context.Context, r Request) (*Response, error)

// Error is a failure of the protocol: an answer that isn't a valid MCP message, an unexpected status, a version the
// broker doesn't speak. Sent says the request reached the server.
type Error struct {
	LiveEnded     bool // the original stream ended or the server cancelled its question
	ResponseLimit bool // the bounded live response exhausted its byte allowance
	Confirmation  bool // a refused service question; Reason is a fixed client diagnostic, never service text
	Sent          bool
	Status        int
	Reason        string
	Code          int // JSON-RPC code, when a refusal supplies one; never the server's text
}

func (e *Error) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("mcp: %s (status %d)", e.Reason, e.Status)
	}
	return "mcp: " + e.Reason
}

func rpcFailure(reason string, raw json.RawMessage, status int) *Error {
	var value struct {
		Code int `json:"code"`
	}
	_ = json.Unmarshal(raw, &value)
	if status < 400 {
		status = 0
	}
	return &Error{Sent: true, Status: status, Reason: reason, Code: value.Code}
}

// VersionRejected identifies a pre-call refusal where learning again is safe. It is never a reason to repeat tools/call.
func VersionRejected(err error) bool {
	e, ok := errors.AsType[*Error](err)
	return ok && (e.Code == codeUnsupportedVersion || e.Status == http.StatusBadRequest || e.Status == http.StatusNotFound)
}

// Session is one MCP session with a server.
type Session struct {
	t       Transport
	id      string // Mcp-Session-Id, when the server gave one
	version string
	next    int

	stateless    bool
	live         bool
	held         *liveCall
	confirmation *ConfirmationLimits
	client       map[string]any
	mirror       map[string][]mirrored // by tool, from the last listing
	// Budget bounds the bytes of every answer of the session together (the broker's response limit); 0 means none.
	Budget int64
	used   int64
	// Dropped names the tools ListTools left out for an x-mcp-header the client can't follow, in the server's words.
	Dropped []string
}

// Info is what the server said in its initialize answer.
type Info struct {
	ProtocolVersion string
	ServerName      string
}

// Options are the client identity, response budget and protocol already learned for the connection's endpoint.
// An empty or unrecognized Protocol learns the newest version both sides speak.
type Options struct {
	ClientName    string
	ClientVersion string
	Protocol      string
	Budget        int64
	// Confirmations is set only by a caller that can hold the call and obtain a person's bound answer. It enables
	// finite-choice form elicitation for the stateless protocol. LiveConfirmations separately retains legacy requests.
	Confirmations *ConfirmationLimits
	// LiveConfirmations requires a broker that retains the original response stream, without replaying the call.
	LiveConfirmations bool
}

// Open starts one action's session. A remembered stateless version needs no initialize or discovery request;
// a legacy version still initializes the action's session, offering the newest supported legacy revision.
func Open(ctx context.Context, t Transport, opts Options) (*Session, Info, error) {
	var confirmations *ConfirmationLimits
	if opts.Confirmations != nil {
		limits := *opts.Confirmations
		if limits.Bytes <= 0 || limits.Questions <= 0 || limits.Choices <= 0 {
			return nil, Info{}, &Error{Reason: "invalid confirmation limits"}
		}
		confirmations = &limits
	}
	if opts.LiveConfirmations && (confirmations == nil || opts.Budget <= 0) {
		return nil, Info{}, &Error{Reason: "live confirmations require bounded person answering"}
	}
	s := &Session{t: t, Budget: opts.Budget, confirmation: confirmations, live: opts.LiveConfirmations, client: map[string]any{"name": opts.ClientName, "version": opts.ClientVersion},
		mirror: map[string][]mirrored{}}
	if opts.Protocol == StatelessVersion {
		s.version, s.stateless, s.live = opts.Protocol, true, false
		return s, Info{ProtocolVersion: opts.Protocol}, nil
	}
	knownLegacy := slices.Contains(supported, opts.Protocol)
	if !knownLegacy {
		info, modern, err := s.discover(ctx)
		if modern {
			return s, info, err
		}
		if err != nil {
			return nil, Info{}, err
		}
		s.version, s.stateless = "", false
	}
	// An initialize selects legacy semantics even at a dual-era endpoint. Offer its newest legacy revision; a strict
	// server that rejects that offer still gets the revision the client used before negotiation was cached.
	candidates := []string{supported[0], "2025-06-18"}
	if knownLegacy && !slices.Contains(candidates, opts.Protocol) {
		candidates = append(candidates, opts.Protocol)
	}
	var raw *message
	var hdr http.Header
	var err error
	for i, preferred := range candidates {
		capabilities := map[string]any{}
		if s.live {
			capabilities["elicitation"] = map[string]any{"form": map[string]any{}}
		}
		params := map[string]any{"protocolVersion": preferred, "capabilities": capabilities, "clientInfo": s.client}
		raw, hdr, err = s.request(ctx, "initialize", params, false)
		if i == len(candidates)-1 || !initializeRejected(raw, err) {
			break
		}
	}
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	if err != nil {
		return nil, Info{}, err
	}
	if raw.Error != nil {
		return nil, Info{}, rpcFailure("initialize refused", raw.Error, raw.status)
	}
	if err := json.Unmarshal(raw.Result, &res); err != nil {
		return nil, Info{}, &Error{Sent: true, Reason: "initialize answer"}
	}
	if !slices.Contains(supported, res.ProtocolVersion) {
		return nil, Info{}, &Error{Sent: true, Reason: "protocol version not supported"}
	}
	s.version = res.ProtocolVersion
	s.live = s.live && (s.version == "2025-11-25" || s.version == "2025-06-18")
	if id := hdr.Get(HeaderSession); id != "" {
		if !visibleASCII(id) {
			return nil, Info{}, &Error{Sent: true, Reason: "session id"}
		}
		s.id = id
	}
	if err := s.notify(ctx, "notifications/initialized", nil); err != nil {
		return nil, Info{}, err
	}
	return s, Info{ProtocolVersion: s.version, ServerName: res.ServerInfo.Name}, nil
}

// Close ends the session at the server: a DELETE with the session id, as the Streamable HTTP transport asks of a
// client that no longer needs a session. A session without an id has nothing to end. A server that doesn't let
// clients end sessions answers 405, which is not an error; any other failure is returned for the caller to ignore
// or note (the action's outcome doesn't depend on it).
func (s *Session) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if s.held != nil { // the tool still runs: a server may keep on after the stream is gone
		_ = s.notify(ctx, "notifications/cancelled", map[string]any{"requestId": s.held.request})
	}
	s.dropLive()
	if s.id == "" {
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
	var cursor *string
	for {
		params := map[string]any{}
		if cursor != nil {
			params["cursor"] = *cursor
		}
		raw, _, err := s.request(ctx, "tools/list", params, false)
		if err != nil {
			return nil, err
		}
		if raw.Error != nil {
			return nil, rpcFailure("tools/list refused", raw.Error, raw.status)
		}
		var page struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor *string           `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw.Result, &page); err != nil {
			return nil, &Error{Sent: true, Reason: "tools/list answer"}
		}
		tools = append(tools, page.Tools...)
		// Without sessions an empty cursor is one like any other.
		if page.NextCursor == nil || *page.NextCursor == "" && !s.stateless {
			if s.stateless {
				tools = s.keepTools(tools)
			}
			return tools, nil
		}
		if seen[*page.NextCursor] {
			return nil, &Error{Sent: true, Reason: "tools/list repeats a page"}
		}
		seen[*page.NextCursor] = true
		cursor = page.NextCursor
	}
}

// CallTool calls a tool and returns the JSON-RPC answer without its envelope: {"result": …} or {"error": …}. A tool
// that failed (isError) is a result; a refusal of the call (an unknown tool, invalid arguments) is an error. A question a
// stateless server asks instead of finishing is {"input_required": {"questions": …}}; nothing answers it, and the call isn't
// sent again.
func (s *Session) CallTool(ctx context.Context, name string, args json.RawMessage, write bool) (json.RawMessage, error) {
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	raw, _, err := s.request(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, write)
	if err != nil {
		return nil, err
	}
	out := map[string]json.RawMessage{}
	switch {
	case raw.Error != nil:
		out["error"] = raw.Error
	case raw.asked:
		if out[AnswerInputRequired], err = questions(raw.Result); err != nil {
			return nil, err
		}
	default:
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

	status int  // HTTP status of the decoded answer
	asked  bool // a stateless server's result is a question (input_required)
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

func (s *Session) request(ctx context.Context, method string, params map[string]any, write bool) (*message, http.Header, error) {
	s.chargeLive()
	if s.live && s.Budget > 0 && s.used >= s.Budget {
		return nil, nil, streamLimit()
	}
	s.next++
	id := s.next
	h := s.header()
	if s.stateless {
		h.Set(headerMethod, method)
		if args, ok := params["arguments"].(json.RawMessage); ok {
			name, _ := params["name"].(string)
			more, err := s.callHeaders(name, args)
			if err != nil {
				return nil, nil, err
			}
			maps.Copy(h, more)
		}
		params["_meta"] = s.meta()
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, nil, &Error{Reason: "request"}
	}
	resp, err := s.t(ctx, Request{Body: body, Header: h, Write: write, Call: method == "tools/call", Stream: s.live && method == "tools/call"})
	if err != nil {
		return nil, nil, err
	}
	if resp.BodyStream != nil {
		if !s.live || method != "tools/call" || resp.Status != http.StatusOK {
			_ = resp.BodyStream.Close()
			return nil, nil, &Error{Sent: true, Reason: "unexpected response stream"}
		}
		m, err := s.startLive(ctx, resp, id)
		return m, resp.Header, err
	}
	refused := &Error{Sent: true, Status: resp.Status, Reason: method + " answered"}
	// A stateless server sends its JSON-RPC errors about a request with these two.
	withError := s.stateless && (resp.Status == http.StatusBadRequest || resp.Status == http.StatusNotFound)
	if resp.Status != http.StatusOK && !withError {
		return nil, nil, refused
	}
	if s.Budget > 0 {
		s.used += int64(len(resp.Body))
		if s.used > s.Budget {
			return nil, nil, &Error{Sent: true, ResponseLimit: true, Reason: "answers larger than the limit"}
		}
	}
	m, err := answer(resp, id)
	if withError && (err != nil || m.Error == nil) {
		return nil, nil, refused
	}
	if err != nil {
		return nil, nil, err
	}
	m.status = resp.Status
	if s.stateless && m.Error == nil {
		rt, err := resultType(m.Result)
		if err != nil {
			return nil, nil, err
		}
		if m.asked = rt == resultInputRequired; m.asked && method != "tools/call" {
			return nil, nil, &Error{Sent: true, Reason: method + " answered with a question"}
		}
	}
	return m, resp.Header, nil
}

func (s *Session) notify(ctx context.Context, method string, params map[string]any) error {
	m := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		m["params"] = params
	}
	body, err := json.Marshal(m)
	if err != nil {
		return &Error{Reason: "notification"}
	}
	resp, err := s.t(ctx, Request{Body: body, Header: s.header()})
	if err != nil {
		return err
	}
	if !accepted(resp.Status) {
		return &Error{Sent: true, Status: resp.Status, Reason: method + " answered"}
	}
	return nil
}

// accepted reports whether a status acknowledges a notification or an answer. The transport asks for 202; servers also
// send 200 and 204, and some a body.
func accepted(status int) bool {
	return status == http.StatusAccepted || status == http.StatusOK || status == http.StatusNoContent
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
		if m.JSONRPC == "2.0" && m.Method == "elicitation/create" && m.ID != nil {
			return nil, &Error{Sent: true, Confirmation: true, Reason: "live-session elicitation is not supported"}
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
			if m.JSONRPC == "2.0" && m.Method == "elicitation/create" && m.ID != nil {
				return nil, &Error{Sent: true, Confirmation: true, Reason: "live-session elicitation is not supported"}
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
