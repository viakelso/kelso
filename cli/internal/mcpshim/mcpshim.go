// Package mcpshim is `kelso mcp`: a stdio MCP server that relays every message to the gateway's /mcp endpoint
// (streamable HTTP) with the CLI's DPoP-bound token (13 Surfaces, 05 DPoP). Local agents that can't do DPoP talk to
// it instead of holding a bearer token.
//
// The shim is a transparent relay. It doesn't interpret tools or results (except deliver "path" on download tools
// and local files for staged-file fields, stage.go,
// files.go, and the profile notice it adds to the instructions and to kelso_session_info, local.go), so it follows the gateway's pinned MCP
// revision (2026-07-28: no initialize handshake, no protocol sessions, no ping) and also works with earlier
// revisions. Streamable HTTP needs headers that mirror the body, and the shim derives them from each message:
// MCP-Protocol-Version from the request's _meta protocol version (2026-07-28 and later) or, for earlier revisions,
// from the initialize result (a message read while initialize is unanswered waits for its answer; a request other
// than initialize that names no revision when none was negotiated is sent as the pinned revision's); Mcp-Method from the method; Mcp-Name from params.name (tools/call, prompts/get) or
// params.uri (resources/read). It echoes an Mcp-Session-Id if the server sets one. A ping on the pinned revision,
// which no longer has one, is answered by the shim itself, so stdio clients that check liveness keep working.
//
// The gateway answers protocol errors as JSON-RPC errors, some with a 4xx status (a header that doesn't match the
// body, an unknown method); the shim relays those as they are. Only an RFC 9457 problem (the gateway's own
// refusals: authentication, scope, rate) becomes a JSON-RPC error made by the shim.
//
// Framing on stdio is one JSON-RPC message per line (MCP stdio transport). Requests run concurrently, so a long
// tools/call doesn't hold up a ping or a cancellation; writes to stdout are serialised, one message per line, and
// nothing but MCP messages is ever written there. Errors of the gateway become JSON-RPC errors for requests and a line
// on stderr for notifications. Every request gets exactly one answer: when the gateway's reply ends without the
// response for its id (a body too large or not JSON, a stream cut short, a 202), the shim answers with an error.
package mcpshim

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/pkg/tunnelwire"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/view"
)

// Limits.
const (
	MaxMessage    = 4 << 20 // one stdio line
	maxConcurrent = 16
)

// responseLimit is the most the shim reads of one HTTP response of the gateway: what the gateway's response size
// allows its MCP endpoint to send (tunnelwire.EncodedLimit), as the response names it (tunnelwire.Header). A
// gateway that names none is one before the setting, which assembled at most tunnelwire.LegacyMaxResponse.
func responseLimit(h http.Header) int64 {
	n, err := strconv.ParseUint(h.Get(tunnelwire.Header), 10, 64)
	if err != nil {
		n = 0
	}
	return int64(tunnelwire.EncodedLimit(tunnelwire.Announced(n))) //nolint:gosec // G115: at most about 18 GiB
}

// JSON-RPC error codes the shim produces.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeGateway        = -32000 // the gateway answered with a problem; data carries it
)

// Shim relays between stdio and the gateway.
type Shim struct {
	HTTP     *http.Client // authenticates for the /mcp resource (kelso.Client.HTTPClient(kelso.ResourceMCP))
	Endpoint string       // "<gateway>/mcp"
	In       io.Reader
	Out      io.Writer
	Log      io.Writer
	Files    *FileDelivery // accepts deliver "path" on download tools when set (files.go)
	// View is the encoded Kelso-View sent on every request (24 The view): the profile's focus, account
	// defaults, pins, budget and note, resolved as the CLI resolves them. "" sends none.
	View string
	// Local is what the shim adds to the instructions and to kelso_session_info (local.go); nil adds nothing.
	Local *Local
	// Accounts translates account references between the gateway and the profile's aliases (accounts.go); nil
	// keeps the gateway's.
	Accounts *Accounts
	// LoadAccounts, when set, builds Accounts on first use (it lists the connections at the gateway). Until it
	// succeeds the shim serves the gateway's references and tries again at most every accountsRetry.
	LoadAccounts func(context.Context) (*Accounts, error)

	outMu   sync.Mutex
	mu      sync.Mutex
	version string // MCP-Protocol-Version learned from an initialize result
	// handshake is closed when the client's latest initialize has been answered (or failed); nil before any.
	// Messages read after an initialize wait for it (awaitHandshake).
	handshake chan struct{}
	session   string // Mcp-Session-Id, for servers on revisions that still have sessions
	// ownAccount names the tools whose "account" property is the op's input (the gateway renamed its argument).
	ownAccount map[string]bool
	// stageFields names each tool's staged-file fields (stage.go): learned from tools/list, and per op from
	// FileDelivery.StageFields.
	stageFields map[string]map[string]bool
	// listens ends the client's open subscriptions/listen streams, by request id.
	listens                map[string]*context.CancelFunc
	listenEvery, listenMax time.Duration // 0: the constants
	// accountsTried is when LoadAccounts last failed; loading clears LoadAccounts.
	accountsTried time.Time
}

type envelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	file    *pathCall       // a deliver "path" call (files.go)
	// listening is the stream a subscriptions/listen request is answered with (listen.go).
	listening *listening
}

// kelsoView is the view header (sdk/go/view.Header).
const kelsoView = view.Header

// MetaProtocolVersion is the per-request _meta key that carries the protocol version (2026-07-28 and later).
const MetaProtocolVersion = "io.modelcontextprotocol/protocolVersion"

// statelessRevision is the first revision without the initialize handshake and without ping.
const statelessRevision = "2026-07-28"

// mcpHeaders are the streamable HTTP headers that mirror a message's body.
type mcpHeaders struct {
	version, method, name string
}

// headersFor derives the headers of msg. Keys match exactly, as the server's decoder matches them; a value that
// can't be a header value (control characters, non-ASCII, too long) is left out, and the server then answers why.
func (s *Shim) headersFor(env envelope) mcpHeaders {
	var h mcpHeaders
	if headerSafe(env.Method) {
		h.method = env.Method
	}
	var params map[string]json.RawMessage
	_ = json.Unmarshal(env.Params, &params)
	var meta map[string]json.RawMessage
	_ = json.Unmarshal(params["_meta"], &meta)
	var v string
	if json.Unmarshal(meta[MetaProtocolVersion], &v) == nil && headerSafe(v) && len(v) < 64 {
		h.version = v
	} else {
		s.mu.Lock()
		h.version = s.version
		s.mu.Unlock()
		// A request that names no revision, before any initialize negotiated one, is a request of the pinned
		// revision that lacks its _meta: sent with the pinned revision's header, the gateway answers it as such
		// (invalid params) rather than as a request of a revision with sessions. initialize itself goes without one.
		if h.version == "" && env.Method != "initialize" && len(env.ID) > 0 && string(env.ID) != "null" {
			h.version = statelessRevision
		}
	}
	key := ""
	switch env.Method {
	case "tools/call", "prompts/get":
		key = "name"
	case "resources/read":
		key = "uri"
	}
	if key != "" {
		var n string
		if json.Unmarshal(params[key], &n) == nil && headerSafe(n) {
			h.name = n
		}
	}
	return h
}

// headerSafe reports a non-empty value that can go into an HTTP header as is: printable ASCII, bounded.
func headerSafe(v string) bool {
	if v == "" || len(v) > 2048 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// Run relays until In ends or ctx is cancelled, then waits for requests in flight.
func (s *Shim) Run(ctx context.Context) error {
	r := bufio.NewReaderSize(s.In, 64<<10)
	sem := make(chan struct{}, maxConcurrent)
	var wg sync.WaitGroup
	defer wg.Wait()
	listenCtx, endListening := context.WithCancel(ctx) // with the client gone, nothing else ends a stream
	defer endListening()
	for {
		line, err := readLine(r)
		if msg := bytes.TrimSpace(line); errors.Is(err, errTooLong) {
			s.writeError(nil, CodeInvalidRequest, "message too large", nil)
		} else if len(msg) > 0 {
			var env envelope
			switch {
			case !json.Valid(msg):
				s.writeError(nil, CodeParseError, "parse error", nil)
			case msg[0] != '{' || json.Unmarshal(msg, &env) != nil || env.JSONRPC != "2.0":
				s.writeError(idOf(msg), CodeInvalidRequest, "invalid request", nil)
			case env.Method == methodCancelled && s.cancelListening(env):
			default:
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return ctx.Err()
				}
				// The handshake is started here, in read order, so a message read after it waits for its answer.
				var handshake chan struct{}
				if env.Method == "initialize" && len(env.ID) > 0 {
					handshake = make(chan struct{})
					s.mu.Lock()
					s.handshake = handshake
					s.mu.Unlock()
				}
				rctx, end := ctx, func() {}
				isListen := env.Method == methodListen && len(env.ID) > 0
				if isListen {
					rctx, end = s.startListening(listenCtx, env)
				}
				wg.Add(1)
				go func(msg []byte, env envelope) {
					defer wg.Done()
					defer func() { <-sem }()
					defer end()
					if handshake != nil {
						defer close(handshake)
					} else {
						s.awaitHandshake(rctx, env)
					}
					if isListen {
						s.listen(rctx, msg, env)
						return
					}
					s.forward(rctx, msg, env)
				}(bytes.Clone(msg), env)
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil && !errors.Is(err, errTooLong) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// awaitHandshake holds a message read while the client's initialize is unanswered until the answer is back, so the
// message goes out with the revision initialize negotiated (MCP: the version is negotiated once, at initialize, and
// a client of such a revision sends no per-request _meta). Without the wait a client that writes its next messages
// before reading the answer (a piped session) had them sent as requests of the stateless revision, which the gateway
// refuses for their missing _meta. A message that names its own revision in _meta doesn't wait.
func (s *Shim) awaitHandshake(ctx context.Context, env envelope) {
	s.mu.Lock()
	ch := s.handshake
	s.mu.Unlock()
	if ch == nil || namesRevision(env) {
		return
	}
	select {
	case <-ch:
	case <-ctx.Done():
	}
}

// namesRevision reports whether a message carries the per-request protocol version in its _meta.
func namesRevision(env envelope) bool {
	var params map[string]json.RawMessage
	_ = json.Unmarshal(env.Params, &params)
	var meta map[string]json.RawMessage
	_ = json.Unmarshal(params["_meta"], &meta)
	_, ok := meta[MetaProtocolVersion]
	return ok
}

var errTooLong = errors.New("mcpshim: line too long")

// readLine reads one line of at most MaxMessage bytes. A longer line is consumed to its end and reported with
// errTooLong (joined with io.EOF when the input ended).
func readLine(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf)+len(chunk) <= MaxMessage {
			buf = append(buf, chunk...)
		} else {
			tooLong = true
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if tooLong {
			if err == nil {
				return nil, errTooLong
			}
			return nil, errors.Join(errTooLong, err)
		}
		return buf, err
	}
}

func idOf(msg []byte) json.RawMessage {
	var env envelope
	if json.Unmarshal(msg, &env) == nil && len(env.ID) > 0 {
		return env.ID
	}
	return nil
}

func (s *Shim) forward(ctx context.Context, msg []byte, env envelope) {
	isRequest := env.Method != "" && len(env.ID) > 0
	msg, env = s.mapRequest(msg, env)
	if s.Files != nil && isRequest {
		var done bool
		if msg, env, done = s.pathRequest(ctx, msg, env); done {
			return
		}
		defer env.file.close()
	}
	h := s.headersFor(env)
	if isRequest && env.Method == "ping" && (h.version == "" || h.version >= statelessRevision) {
		// The pinned revision has no ping; the stdio side still may, and the shim is alive.
		s.writeLine(append(append([]byte(`{"jsonrpc":"2.0","id":`), compact(env.ID)...), `,"result":{}}`...))
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint, bytes.NewReader(msg))
	if err != nil {
		s.fail(env, isRequest, "unavailable", "cannot build the request", nil)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if h.version != "" {
		req.Header.Set("MCP-Protocol-Version", h.version)
	}
	if h.method != "" {
		req.Header.Set("Mcp-Method", h.method)
	}
	if h.name != "" {
		req.Header.Set("Mcp-Name", h.name)
	}
	if s.View != "" {
		req.Header.Set(kelsoView, s.View)
	}
	s.mu.Lock()
	if s.session != "" {
		req.Header.Set("Mcp-Session-Id", s.session)
	}
	s.mu.Unlock()
	resp, err := s.httpClient(env).Do(req)
	if err != nil {
		code, msg := transportError(err)
		oe := &kelso.OAuthError{} // stays so for any other failure
		errors.As(err, &oe)
		if env.listening.interrupted(oe.Status, code, oe.RetryAfter) {
			return
		}
		if code == "unavailable" && clierr.MaybeSent(err) {
			msg += checkFirst(env)
		}
		s.fail(env, isRequest, code, msg, oauthProblem(err))
		return
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" && len(sid) < 256 {
		s.mu.Lock()
		s.session = sid
		s.mu.Unlock()
	}
	switch {
	case resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent:
		if isRequest {
			s.fail(env, isRequest, "upstream_error", "the gateway accepted the request without a response", nil)
		}
		return
	case resp.StatusCode >= 300:
		s.refused(resp, env, isRequest)
		return
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	limit := responseLimit(resp.Header)
	body := io.LimitReader(resp.Body, limit+1)
	switch ct {
	case "text/event-stream":
		answered, lost, why := s.relayEvents(body, env, int(limit))
		if lost && env.listening.interrupted(0, "unavailable", nil) {
			return
		}
		if isRequest && !answered {
			s.fail(env, isRequest, "upstream_error", why+checkFirst(env), nil)
		}
	case "application/json":
		b, err := io.ReadAll(body)
		switch {
		case err != nil:
			s.fail(env, isRequest, "unavailable", "the response was cut off"+checkFirst(env), nil)
		case int64(len(b)) > limit:
			s.fail(env, isRequest, "response_too_large", fmt.Sprintf("the gateway's response is larger than its "+
				"response size allows (%d bytes)", limit), nil)
		case !s.emit(b, env) && isRequest:
			s.fail(env, isRequest, "upstream_error", "the gateway's response has no answer for this request", nil)
		}
	default:
		s.fail(env, isRequest, "upstream_error", "unexpected response type", nil)
	}
}

// refused handles an answer with an error status. A JSON-RPC message (application/json) is the protocol layer's
// error and is relayed as is; anything else is the gateway's problem, which becomes a JSON-RPC error.
func (s *Shim) refused(resp *http.Response, env envelope, isRequest bool) {
	limit := responseLimit(resp.Header)
	body, _ := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if ct == "application/json" && int64(len(body)) <= limit && isJSONRPC(body) {
		if !s.emit(body, env) && isRequest {
			s.fail(env, isRequest, "upstream_error", "the gateway's response has no answer for this request", nil)
		}
		return
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	p := kelso.ParseProblem(resp)
	if env.listening.interrupted(p.Status, p.Code, p.RetryAfter) {
		return
	}
	s.fail(env, isRequest, p.Code, describe(p.Code), p)
}

func isJSONRPC(b []byte) bool {
	var m struct {
		JSONRPC string `json:"jsonrpc"`
	}
	return json.Unmarshal(b, &m) == nil && m.JSONRPC == "2.0"
}

func compact(b []byte) []byte {
	var out bytes.Buffer
	if json.Compact(&out, b) != nil {
		return []byte("null")
	}
	return out.Bytes()
}

// relayEvents writes the data of each server-sent event as one message. It reports whether the response to env's
// request was among them, and if not, whether the connection was lost before it, and why.
func (s *Shim) relayEvents(r io.Reader, env envelope, maxEvent int) (answered, lost bool, why string) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxEvent)
	var data []string
	flush := func() {
		if len(data) > 0 && s.emit([]byte(strings.Join(data, "\n")), env) {
			answered = true
		}
		data = data[:0]
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if err := sc.Err(); errors.Is(err, bufio.ErrTooLong) {
		s.logf("kelso mcp: the gateway's event stream broke off: an event is too large")
		return answered, false, "the gateway's event stream broke off"
	} else if err != nil {
		if env.listening == nil { // a stream says it once (listen), and one that the client ended is no fault
			s.logf("kelso mcp: the gateway's event stream broke off: the connection was lost")
		}
		return answered, !answered, "the gateway's event stream broke off"
	}
	flush()
	return answered, !answered, "the gateway's event stream ended without a response"
}

// emit writes one message from the gateway: compacted to a single line; a body that is not JSON is dropped. It
// reports whether the message is the response (result or error) to env's request.
func (s *Shim) emit(b []byte, env envelope) bool {
	var out bytes.Buffer
	if err := json.Compact(&out, b); err != nil {
		s.logf("kelso mcp: the gateway sent a message that is not JSON; dropped")
		return false
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	_ = json.Unmarshal(out.Bytes(), &msg)
	isResponse := len(env.ID) > 0 && (msg.Result != nil || msg.Error != nil) && sameID(msg.ID, env.ID)
	if env.Method == "initialize" && isResponse {
		var res struct {
			Result struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"result"`
		}
		if json.Unmarshal(out.Bytes(), &res) == nil && res.Result.ProtocolVersion != "" && len(res.Result.ProtocolVersion) < 64 {
			s.mu.Lock()
			s.version = res.Result.ProtocolVersion
			s.mu.Unlock()
		}
	}
	line := out.Bytes()
	if env.listening != nil {
		if line = env.listening.take(msg.Method, line, isResponse && msg.Error == nil); line == nil || env.listening.isOver() {
			return isResponse
		}
	}
	if isResponse && s.Files != nil {
		line = s.fileResponse(env, line)
	}
	if isResponse {
		line = s.localize(env, s.mapResponse(env, line))
	}
	s.writeLine(line)
	return isResponse
}

func sameID(a, b json.RawMessage) bool {
	var ca, cb bytes.Buffer
	return json.Compact(&ca, a) == nil && json.Compact(&cb, b) == nil && bytes.Equal(ca.Bytes(), cb.Bytes())
}

func (s *Shim) fail(env envelope, isRequest bool, code, msg string, p *kelso.Problem) {
	if env.listening.isOver() {
		return // cancelled by the client, which expects no answer
	}
	if !isRequest {
		s.logf("kelso mcp: %s (%s)", msg, code)
		return
	}
	data := map[string]any{"code": code}
	if p != nil {
		data["problem"] = p
	}
	s.writeError(env.ID, CodeGateway, msg, data)
}

// oauthProblem is the problem of a refused /mcp token whose answer says when to retry (rate_limited and its
// retry_after, as a gateway problem carries them), so a client backs off as it would on the gateway's own 429;
// nil for any other failure.
func oauthProblem(err error) *kelso.Problem {
	var oe *kelso.OAuthError
	if !errors.As(err, &oe) || oe.Code != "rate_limited" && oe.RetryAfter == nil {
		return nil
	}
	return &kelso.Problem{Code: oe.Code, Status: oe.Status, Title: oe.Description, RetryAfter: oe.RetryAfter}
}

// checkFirst is what a tool call without an answer adds to its error, so that an agent doesn't repeat a write.
func checkFirst(env envelope) string {
	if env.Method != "tools/call" {
		return ""
	}
	return "; " + clierr.CheckChange
}

// transportError names why the request got no answer from /mcp. Getting the /mcp token can fail at the authorization
// server (no /mcp access for this login, a refused exchange): that is reported as the server's OAuth error, never as
// an unreachable gateway, which is kept for failures to connect.
func transportError(err error) (code, msg string) {
	var oe *kelso.OAuthError
	var ne net.Error
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // the http.Client's wrapper is a net.Error whatever it wraps
	}
	switch {
	case errors.Is(err, kelso.ErrSessionEnded): // before ErrSignedOut, which it is too
		return "session_ended", describe("session_ended")
	case errors.Is(err, kelso.ErrSignedOut):
		return "unauthenticated", describe("unauthenticated")
	case errors.As(err, &oe):
		msg := "the kelso gateway refused a token for /mcp: " + oe.Code
		switch oe.Code {
		case "invalid_target":
			msg = "this kelso login can't be used for /mcp (invalid_target); run `kelso login` again"
		case "invalid_grant", "invalid_dpop_proof", "invalid_client":
			msg = "the kelso gateway refused this login for /mcp (" + oe.Code + "); run `kelso login` again"
		case "invalid_scope":
			msg = "this kelso login has none of the scopes /mcp serves (invalid_scope)"
		case "rate_limited":
			msg = "the kelso gateway is limiting token requests for /mcp (rate_limited); retry later"
			if oe.RetryAfter != nil {
				msg = "the kelso gateway is limiting token requests for /mcp (rate_limited); retry in " +
					strconv.Itoa(*oe.RetryAfter) + " s"
			}
		}
		if oe.Description != "" {
			msg += ": " + oe.Description
		}
		return oe.Code, msg
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "unavailable", "the request to the kelso gateway was cancelled or timed out"
	case errors.Is(err, kelso.ErrOtherOrigin):
		return "upstream_error", "the gateway redirected to another origin"
	case errors.As(err, &ne) && !clierr.MaybeSent(err):
		return "unavailable", describe("unavailable")
	case errors.As(err, &ne), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "unavailable", "no answer from the kelso gateway"
	}
	return "client_error", "kelso mcp could not send the request: " + err.Error()
}

func describe(code string) string {
	switch code {
	case "unauthenticated", "invalid_dpop":
		return "not signed in to kelso; run `kelso login`"
	case "session_ended":
		return "the work session of this kelso login has ended, and only a person can start another one; ask whoever set it up for a new login"
	case "unavailable":
		return "cannot reach the kelso gateway"
	case "rate_limited", "transient":
		return "the kelso gateway asks to retry later"
	}
	return "the kelso gateway refused the request: " + code
}

func (s *Shim) writeError(id json.RawMessage, code int, msg string, data any) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	b, err := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   any             `json:"error"`
	}{"2.0", id, struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    any    `json:"data,omitempty"`
	}{code, msg, data}})
	if err != nil {
		return
	}
	s.writeLine(b)
}

func (s *Shim) writeLine(b []byte) {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	_, _ = s.Out.Write(append(b, '\n'))
}

func (s *Shim) logf(format string, a ...any) {
	if s.Log != nil {
		s.outMu.Lock()
		defer s.outMu.Unlock()
		_, _ = fmt.Fprintf(s.Log, format+"\n", a...)
	}
}
