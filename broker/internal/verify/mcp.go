package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/mcpclient"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/mcpwire"
)

// Remote vendor MCP servers (tier 2r; 31 Custom MCP servers). An mcp action whose server is one the connection's
// connector names (manifest.MCPServerNamed) is for that remote MCP server, and the broker is its MCP client: it lists the
// server's tools and calls one itself, each HTTP request through the outbound (steps 10 and 11) with the
// connection's credential. Any other server name is a tier-2 sandboxed server (Config.MCP).
//
// Step 8 classifies the call with the signed manifest's patterns (ClassifyTool, without the owner's: the broker
// doesn't know them) and refuses a read grant for a tool the manifest doesn't make a read; the call's egress is its
// class. A tool listing is an mcp action naming manifest.ToolsList: a read, with the zero definition hash and no arguments.
//
// Before a tool call runs, the broker lists the server's tools and refuses the call (definition_changed) unless the
// tool's definition hashes to the grant's tdh: the gateway pinned what its owner reviewed, and a tool the server has
// changed since never runs under that review. A call that carries out an op (the grant's op) has no pin: the tool is a route
// of the op in the signed manifest, and has to fit what the op needs of it (manifest.Op.ToolFits).

// mcpClientName is the clientInfo the broker sends in initialize.
const mcpClientName = "kelso-broker"

// remoteMCP returns the remote MCP server of the connection's connector that an mcp action names, or nil.
func remoteMCP(ck *checked, c *brokerv1.McpCall) *manifest.MCP {
	if ck.m == nil || c == nil {
		return nil
	}
	srv, _ := ck.m.Manifest.MCPServerNamed(c.GetServer())
	return srv
}

// listArgs is the arguments of a tool listing.
var listArgs = []byte(`{}`)

// matchTool is step 8 for a remote MCP action.
func (e *Executor) matchTool(c *brokerv1.McpCall, srv *manifest.MCP, ck *checked) *refusal {
	if r := noFileStep(ck.g); r != nil {
		return r
	}
	bad := refusedCode(8, grant.RefusalRouteMismatch)
	g, m := ck.g, &ck.m.Manifest
	slot := srv.SlotFor(ck.rec.Config)
	if !slices.Contains(ck.rec.Slots, slot) {
		if srv.Client == manifest.MCPClientOwn { // a connection from before the connector had this sign-in
			return refusedCode(8, grant.RefusalCredentialMissing)
		}
		return bad
	}
	ck.slot = slot
	if own := m.SignInSlot(srv); own != "" && own != slot && srv.Client != manifest.MCPClientOwn && slices.Contains(ck.rec.Slots, own) {
		// The server takes the connection's credential and has a sign-in of its own: that slot first, while filled.
		ck.signIn = own
	}
	if g.Act.Op != "" {
		return matchOpTool(c, srv, ck)
	}
	if c.GetTool() == manifest.ToolsList {
		if g.Cls.Kind != manifest.KindRead || g.Act.Egress != manifest.KindRead ||
			!bytes.Equal(c.GetToolDefinitionHash(), make([]byte, 32)) || !jsonEqual(c.GetArguments(), listArgs) {
			return bad
		}
		return nil
	}
	if !manifest.ValidToolName(c.GetTool()) {
		return bad
	}
	class := m.ClassifyTool(manifest.ToolAddress(srv.ID, c.GetTool()), nil)
	if class.Kind == manifest.KindWrite && g.Cls.Kind != manifest.KindWrite || g.Act.Egress != g.Cls.Kind {
		return bad
	}
	ck.write = g.Cls.Kind == manifest.KindWrite || class.Kind == manifest.KindWrite
	return nil
}

// opTool is the op a tool call carries out and its route for the tool.
type opTool struct {
	op    manifest.Op
	route manifest.Route
}

// matchOpTool is step 8 for an op's tool: the op names the tool of this server as a route, and the grant's class is no
// weaker than the op's. The tool's own patterns don't count.
func matchOpTool(c *brokerv1.McpCall, srv *manifest.MCP, ck *checked) *refusal {
	bad := refusedCode(8, grant.RefusalRouteMismatch)
	g := ck.g
	op, ok := ck.m.Router.Op(g.Act.Op)
	if !ok {
		return bad
	}
	rt, ok := manifest.OpTool(op, manifest.ToolAddress(srv.ID, c.GetTool()))
	if !ok {
		return bad
	}
	eff := make([]string, len(g.Cls.Eff))
	for i, x := range g.Cls.Eff {
		eff[i] = string(x)
	}
	if manifest.NotWeaker(manifest.OpClass(op), g.Cls.Kind, eff, g.Cls.Crit) != nil || g.Act.Egress != g.Cls.Kind {
		return bad
	}
	ck.write = g.Cls.Kind == manifest.KindWrite
	ck.group, ck.cost = ck.m.Manifest.CallRateGroup(op, rt), manifest.CallRateCost(op, rt)
	ck.tool = &opTool{op: op, route: rt}
	return nil
}

func jsonEqual(a, b []byte) bool {
	ha, err1 := grant.JSONHash(a)
	hb, err2 := grant.JSONHash(b)
	return err1 == nil && err2 == nil && bytes.Equal(ha, hb)
}

// responseLimit is the response limit of a call (each answer of a remote MCP action included): the manifest's, the
// grant's, at most the gateway's (MaxResponse).
func (e *Executor) responseLimit(ck *checked) int64 {
	maxb := e.MaxResponse()
	if l := ck.m.Manifest.Limits; l != nil && l.MaxResponseBytes > 0 {
		maxb = min(maxb, l.MaxResponseBytes)
	}
	if lim := ck.g.Lim; lim != nil && lim.MaxB != nil {
		if *lim.MaxB < uint64(maxb) { //nolint:gosec // G115: maxb is positive
			maxb = int64(*lim.MaxB) //nolint:gosec // G115: below maxb
		}
	}
	return maxb
}

// errDefinitionChanged is the tool's definition no longer hashing to the grant's tdh.
var errDefinitionChanged = errors.New("tool definition changed")

// executeRemoteMCP runs a remote MCP action that passed steps 1–9, then step 12 (the leak scan over the answer) and
// step 13.
func (e *Executor) executeRemoteMCP(ctx context.Context, c *brokerv1.McpCall, srv *manifest.MCP, ck *checked, frame *brokerv1.ExecResult, t0 time.Time) Result {
	maxb := e.responseLimit(ck)
	remaining := e.MaxResponse() // recovery shares the action's allowance, including refused replies
	var injected [][]byte
	defer func() {
		for _, s := range injected {
			clear(s)
		}
	}()
	var status uint
	writeSent := false // a request that may write reached the service
	var called uint32  // how often the tool's own request went out
	frame.CallsSent = &called
	var limited time.Duration // the server's last answer was 429: how long to wait
	acct := ck.rec.Account
	// The slot the session's requests use: the server's sign-in slot while it holds a credential, else the slot the
	// server takes (the connection's own credential, of a variant the server accepts). Decided by the first request,
	// which fails before anything is sent when its slot is empty. Later requests never change to the
	// other sign-in, for they would run as another client: if the credential goes meanwhile, they fail. That fails the
	// action too, unless only the end of the session is left.
	slot, variants := ck.slot, srv.Variants
	if ck.signIn != "" {
		slot, variants = ck.signIn, nil
	}
	var scopes []string // of each request, the first ones included: a session is opened for one call
	if ck.tool != nil {
		scopes = ck.tool.op.Scopes
	}
	if reply, err := mcpwire.ReadReply(c.GetReply()); err == nil {
		release := e.c.State.Store().ProtectMCPContinuation(ck.g.Con, reply.Continuation)
		defer release()
	}
	q, kept, prepareErr := e.prepareQuestion(ctx, c, ck, srv)
	defer q.clear()
	if q != nil {
		slot, variants = q.record.Binding.Slot, nil
		frame.CredentialSlot = slot
	}
	if kept != nil {
		frame.Status, frame.Refusal, frame.RefusalDetail = kept.Status, kept.Refusal, kept.Detail
		delivered := kept.Result
		if int64(len(delivered)) > maxb {
			frame.Status, frame.Refusal, frame.RefusalDetail = brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalServiceQuestionResultUnavailable, "mcp_response_max_bytes"
			delivered = nil
		}
		if delivered != nil {
			frame.Mcp = &brokerv1.McpResult{Result: delivered}
		}
		if !manifest.PinChecked(ck.m.Manifest, slot) {
			acct = ""
		}
		e.sign(ctx, frame, ck, t0, 0, delivered, 0, acct)
		return Result{Frame: frame}
	}
	live := &liveSession{connection: ck.g.Con}
	if prepareErr == nil && q != nil && q.record.Binding.Protocol != mcpclient.StatelessVersion {
		live, prepareErr = e.takeLive(ctx, q.record.ID, ck.g.Con)
		if live == nil {
			live = &liveSession{connection: ck.g.Con}
		}
	}
	defer func() {
		if live.life != nil && !live.retained {
			live.life.end()
			live.clearSecrets()
		}
	}()
	for _, secret := range live.secrets {
		injected = append(injected, bytes.Clone(secret))
	}
	var usedLineage [32]byte
	var usedGeneration uint64
	first := true
	transport := func(ctx context.Context, r mcpclient.Request) (*mcpclient.Response, error) {
		if q != nil && r.Call && !e.c.Now().Before(time.UnixMilli(q.record.Deadline)) {
			return nil, questionRefusal(grant.RefusalServiceQuestionExpired)
		}
		if remaining <= 0 {
			return nil, &OutboundError{Code: grant.RefusalResponseTooLarge}
		}
		limit := min(maxb, remaining)
		method := http.MethodPost
		if r.Method != "" {
			method = r.Method
		}
		var expected [32]byte
		if q != nil {
			expected = q.record.Binding.Lineage
		}
		var onWire func()
		late := func() bool { return false }
		if q != nil && r.Call {
			ctx, onWire, late = untilOnWire(ctx, time.UnixMilli(q.record.Deadline).Sub(e.c.Now()))
		}
		do := func() (*Response, error) {
			requestContext := ctx
			if r.Stream {
				if live.life == nil {
					live.life = newLiveLifetime(ctx)
				}
				requestContext = live.life.ctx
			}
			return e.c.Outbound.Do(requestContext, Call{RateGroup: ck.group, Grant: ck.g, Record: ck.rec, Manifest: ck.m, Scopes: scopes, Slot: slot,
				Method: method, URL: srv.URL, Header: r.Header, Body: r.Body, Write: r.Write,
				MaxResponseBytes: limit, ExpectedMCPLineage: expected, TrackMCPLineage: e.serviceQuestions.Load() && r.Call, NoRetry: q != nil && r.Call, ProtocolStream: r.Stream, OnWire: onWire, Protocol: true, Inject: srv.Header, Variants: variants,
				KeepResponse: append([]string{"Retry-After"}, mcpclient.ResponseHeaders...)})
		}
		resp, err := do()
		var empty *OutboundError
		if q == nil && first && err != nil && slot != ck.slot && errors.As(err, &empty) && empty.Code == grant.RefusalCredentialMissing && !empty.Sent {
			slot, variants = ck.slot, srv.Variants // the sign-in slot is empty: the connection's own credential
			resp, err = do()
		}
		first = false
		var oe *OutboundError
		if late() && errors.As(err, &oe) && !oe.Sent {
			return nil, questionRefusal(grant.RefusalServiceQuestionExpired)
		}
		if err == nil || !errors.As(err, &oe) || oe.Sent || oe.Repeated {
			frame.CredentialSlot = slot
		}
		if r.Call {
			called += timesSent(resp, err)
		}
		if r.Write {
			var oe *OutboundError
			// Any answer counts, a 401 too: nothing says that a server checks the sign-in before it runs the tool.
			writeSent = err == nil || !errors.As(err, &oe) || oe.Sent || oe.Repeated
		}
		if resp != nil {
			if r.Call {
				usedLineage, usedGeneration = resp.MCPLineage, resp.MCPGeneration
			}
			injected = append(injected, resp.Injected...)
			resp.Injected = nil
			if method == http.MethodPost { // the session's end doesn't change the action's status
				status, limited = uint(max(resp.Status, 0)), 0
				if resp.Status == http.StatusTooManyRequests {
					limited = retryAfter(resp.Header, e.c.Now())
				}
			}
			if resp.Account != "" {
				acct = resp.Account
			}
		}
		if err != nil {
			return nil, err
		}
		if resp.BodyStream != nil {
			return &mcpclient.Response{Status: resp.Status, Header: resp.Header, BodyStream: resp.BodyStream, StreamBytes: limit}, nil
		}
		if resp.Truncated || int64(len(resp.Body)) > limit {
			remaining = 0
			return nil, &OutboundError{Code: grant.RefusalResponseTooLarge, Sent: true}
		}
		body, code := decodeBody(resp.Header, resp.Body, limit, ck.m.Manifest.Limits != nil && ck.m.Manifest.Limits.Decompress)
		if code != "" {
			remaining = 0
			return nil, &OutboundError{Code: code, Sent: true}
		}
		remaining -= int64(len(body))
		return &mcpclient.Response{Status: resp.Status, Header: resp.Header, Body: body}, nil
	}
	clean := func(body []byte) bool {
		_, scanned, n := e.c.Scanner.Scan(injected, nil, body)
		return n == 0 && bytes.Equal(scanned, body)
	}
	var out []byte
	err := prepareErr
	if err == nil {
		out, err = e.runRemoteMCP(ctx, transport, c, ck, srv, func() string { return slot }, clean, q, func() ([32]byte, uint64) { return usedLineage, usedGeneration }, func() [][]byte { return injected }, live)
	}
	var handedOut func(Delivery)
	if live.retained {
		handedOut = live.sent
	}
	if err == nil && live.session != nil && !live.retained && int64(len(out)) > maxb { // the stream kept the first request's bound
		err = &OutboundError{Code: grant.RefusalResponseTooLarge, Sent: true}
	}
	if !manifest.PinChecked(ck.m.Manifest, slot) {
		// The session ran on the server's own slot (its sign-in, or a token only it takes): no identity probe checked
		// whose that credential is, so the receipt names no account rather than the connection's pinned one, and
		// the audit can tell such a call from one made with the connection's own credential.
		acct = ""
	}
	if err != nil {
		code, sent := grant.RefusalUpstreamError, true
		var oe *OutboundError
		var me *mcpclient.Error
		detail := ""
		switch {
		case errors.Is(err, errLiveSessionLost):
			code, sent, detail = grant.RefusalServiceQuestionClosed, false, "service_question_no_response"
		case errors.Is(err, errDefinitionChanged):
			code, sent = grant.RefusalDefinitionChanged, false
			detail = grant.RefusalDetail(code, manifest.MisfitReason(err))
		case errors.As(err, &oe):
			code, sent = oe.Code, oe.Sent
			detail = oe.refusalDetail()
		case errors.As(err, &me):
			sent = me.Sent
			if me.Status == http.StatusUnauthorized || me.Status == http.StatusForbidden {
				detail = grant.DetailSignInRefused
			}
			if me.LiveEnded {
				code = grant.RefusalServiceQuestionClosed
				if q != nil && called == 0 {
					detail = "service_question_no_response"
				}
			}
			if me.ResponseLimit {
				code = grant.RefusalResponseTooLarge
			}
			if me.Confirmation {
				code = grant.RefusalServiceQuestionUnsupported
				detail = grant.RefusalDetail(code, me.Reason)
				for _, limit := range []string{"mcp_question_max_bytes", "mcp_question_max_questions", "mcp_question_max_choices"} {
					if me.Reason == limit+" exceeded" {
						code, detail = grant.RefusalServiceQuestionLimit, limit
						break
					}
				}
			}
		}
		switch {
		case errors.Is(err, errLiveSessionLost), me != nil && me.LiveEnded, writeSent || (q != nil || e.serviceQuestions.Load()) && called > 0:
			// The call may have changed something: whatever failed after it was sent leaves the outcome unknown.
			frame.Status, frame.Refusal, frame.RefusalDetail = brokerv1.ExecResult_UNKNOWN_OUTCOME, code, detail
		case q != nil && called == 0:
			frame.Status, frame.Refusal, frame.RefusalDetail = brokerv1.ExecResult_REFUSED, code, detail
		case code == grant.RefusalDefinitionChanged, code == grant.RefusalResponseTooLarge, code == grant.RefusalServiceQuestionUnsupported, code == grant.RefusalServiceQuestionLimit,
			!sent && code != grant.RefusalUpstreamError:
			frame.Status, frame.Refusal, frame.RefusalDetail = brokerv1.ExecResult_REFUSED, code, detail
		default:
			frame.Status, frame.Refusal, frame.RetryAfterMs = brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError, retryAfterMs(limited)
			if detail == grant.DetailSignInRefused {
				frame.RefusalDetail = detail
			}
		}
		e.sign(ctx, frame, ck, t0, status, nil, 0, acct)
		e.keepQuestionResult(ctx, q, frame)
		if handedOut != nil {
			handedOut(NotSent)
		}
		return Result{Frame: frame}
	}
	// Step 12 for tool answers: the leak scan over every secret of the connection.
	_, out, scrub := e.c.Scanner.Scan(injected, nil, out)
	frame.Status, frame.Mcp = brokerv1.ExecResult_OK, &brokerv1.McpResult{Result: out}
	e.sign(ctx, frame, ck, t0, status, out, uint(max(scrub, 0)), acct)
	e.keepQuestionResult(ctx, q, frame)
	return Result{Frame: frame, Sent: handedOut}
}

// untilOnWire is ctx that ends after left, a question's deadline, unless its answer is on the wire by then: an answer
// given in time has the call's ordinary time to finish. late reports whether the deadline came first.
func untilOnWire(ctx context.Context, left time.Duration) (_ context.Context, onWire func(), late func() bool) {
	ctx, cancel := context.WithCancel(ctx)
	var first sync.Once
	expired := false
	timer := time.AfterFunc(left, func() { first.Do(func() { expired = true; cancel() }) })
	onWire = func() { first.Do(func() {}) }
	return ctx, onWire, func() bool { timer.Stop(); onWire(); cancel(); return expired }
}

// timesSent is how many requests of one Outbound.Do reached the service, or may have.
func timesSent(resp *Response, err error) uint32 {
	var n uint32
	var oe *OutboundError
	failed := errors.As(err, &oe)
	if !failed || oe.Sent {
		n++
	}
	if (failed && oe.Repeated) || (resp != nil && resp.Repeated) {
		n++
	}
	return n
}

// retryAfter is how long a 429 asks to wait (Retry-After, in seconds or as a time), at least a second and at most a day; a
// minute when it doesn't say.
func retryAfter(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	wait := time.Minute
	if n, err := strconv.ParseUint(v, 10, 31); err == nil || errors.Is(err, strconv.ErrRange) { // out of range is the largest number
		wait = time.Duration(n) * time.Second
	} else if at, err := http.ParseTime(v); err == nil {
		wait = at.Sub(now)
	}
	return min(max(wait, time.Second), 24*time.Hour)
}

// runRemoteMCP opens a session and lists the tools ({"tools": […]}) or calls one ({"result": …} or {"error": …})
// once its definition still hashes to the pinned one, or still fits the op it carries out.
func (e *Executor) runRemoteMCP(ctx context.Context, t mcpclient.Transport, c *brokerv1.McpCall, ck *checked, srv *manifest.MCP, slot func() string, clean func([]byte) bool, q *remoteQuestion, identity func() ([32]byte, uint64), secrets func() [][]byte, live *liveSession) ([]byte, error) {
	var sess *mcpclient.Session
	var tools []json.RawMessage
	var err error
	if live.session != nil {
		sess = live.session
		if q == nil || sess.Protocol() != q.record.Binding.Protocol {
			return nil, errLiveSessionLost
		}
		err = sess.Rebind(t, e.responseLimit(ck))
		if err == nil {
			tools, err = sess.ListTools(ctx)
		}
		if err != nil {
			var protocolError *mcpclient.Error
			if errors.As(err, &protocolError) && protocolError.Status == http.StatusNotFound {
				if body := sess.LiveCloser(); body != nil {
					_ = body.Close()
				}
				return nil, errLiveSessionLost
			}
			_ = sess.Close(ctx)
			return nil, err
		}
	} else {
		for attempt := 0; attempt < 2; attempt++ {
			sess, err = e.openRemoteMCP(ctx, t, ck.g.Con, c.GetServer(), srv.URL, c.GetCanAsk() && c.GetTool() != manifest.ToolsList, attempt > 0)
			if err == nil {
				tools, err = sess.ListTools(ctx)
			}
			if err == nil {
				break
			}
			if sess != nil {
				_ = sess.Close(ctx)
			}
			if attempt > 0 || !mcpclient.VersionRejected(err) {
				return nil, err
			}
			_ = e.c.State.Store().ForgetMCPProtocol(ck.g.Con, c.GetServer(), srv.URL)
		}
	}
	// Recovery ends before a tool can be sent. A call error, including a version error, never enters this loop.
	defer func() {
		if !live.retained {
			_ = sess.Close(ctx)
		}
	}()
	if c.GetTool() == manifest.ToolsList {
		for _, name := range sess.Dropped {
			if manifest.ValidToolName(name) {
				e.c.Log.Warn("tool left out: its definition has an invalid x-mcp-header", "connection", ck.g.Con, "tool", name)
			}
		}
		if tools == nil {
			tools = []json.RawMessage{}
		}
		return json.Marshal(map[string]any{"tools": tools})
	}
	if t := ck.tool; t != nil {
		if err := t.op.ToolFits(t.route, tools, c.GetArguments()); err != nil {
			return nil, fmt.Errorf("%w: %w", errDefinitionChanged, err)
		}
	} else if !pinned(tools, c.GetTool(), c.GetToolDefinitionHash()) {
		return nil, errDefinitionChanged
	}
	if sess.CanConfirm() {
		out, err := e.callWithQuestion(ctx, sess, tools, c, ck, srv, slot(), clean, q, identity)
		if err == nil && sess.HeldLive() {
			pending, readErr := mcpwire.ReadPending(out)
			if readErr != nil {
				return nil, readErr
			}
			// Nobody is asked what the service no longer waits for: the call ends as it ended there.
			if ended, overtaken, endErr := sess.Overtaken(ctx); overtaken {
				e.dropLiveRecord(ck.g.Con, pending.Continuation)
				return ended.Result, endErr
			}
			if live.session == nil {
				live.session = sess
				live.stream = sess.LiveCloser()
				live.ending = sess.LiveEnding()
			}
			live.clearSecrets()
			for _, secret := range secrets() {
				live.secrets = append(live.secrets, bytes.Clone(secret))
			}
			if err = e.holdLive(pending.Continuation, live, time.UnixMilli(pending.Deadline)); err != nil {
				e.dropLiveRecord(ck.g.Con, pending.Continuation)
				return nil, err
			}
		}
		return out, err
	}
	if q != nil {
		return nil, questionRefusal(grant.RefusalServiceQuestionClosed)
	}
	return sess.CallTool(ctx, c.GetTool(), c.GetArguments(), ck.write)
}

// pinned reports whether the server lists tool exactly once, with a definition hashing to tdh. The name is read
// from the definition's hashed part (manifest.ToolDefinition: the exact member "name"), never by a looser decoder.
func pinned(tools []json.RawMessage, tool string, tdh []byte) bool {
	n := 0
	ok := false
	for _, t := range tools {
		_, name, err := manifest.ToolDefinition(t)
		if err != nil || name != tool {
			continue
		}
		n++
		h, err := manifest.ToolDefinitionHash(t)
		ok = err == nil && grant.EqualHash(h, tdh)
	}
	return n == 1 && ok
}

// openRemoteMCP learns once per connection endpoint. A cached stateless server needs no handshake on later calls;
// legacy servers still initialize each action's session, as their protocol requires.
func (e *Executor) openRemoteMCP(ctx context.Context, t mcpclient.Transport, con, server, endpoint string, canAsk, fresh bool) (*mcpclient.Session, error) {
	st := e.c.State.Store()
	known := ""
	if !fresh {
		known, _ = st.MCPProtocol(con, server, endpoint)
	}
	opts := mcpclient.Options{ClientName: mcpClientName, ClientVersion: "1", Protocol: known, Budget: e.MaxResponse()}
	if e.serviceQuestions.Load() {
		opts.Confirmations = &questionBounds
		// Only a call whose gateway can hold it, and for which there is room, gets a person's answer.
		opts.LiveConfirmations = canAsk && e.liveRoom(con)
	}
	sess, info, err := mcpclient.Open(ctx, t, opts)
	if err != nil {
		return nil, err
	}
	if info.ProtocolVersion != known {
		_ = st.PutMCPProtocol(con, server, endpoint, info.ProtocolVersion)
	}
	return sess, nil
}
