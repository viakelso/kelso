package browsers

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/ratelimit"
	"viakelso.com/kelso/gateway/internal/store"
)

// AgentPath is where an agent's tool connects to its browser: a WebSocket for CDP, opened by the session's token
// (38-browser-host, Session tokens).
const AgentPath = "/v1/browser-sessions/{session}/cdp"

// maxCommand is the largest message of an agent.
const maxCommand = 16 << 20

// What one client may ask of AgentPath: each request takes a transaction of the database, and may wait for a profile's lock.
var agentLimit = ratelimit.Limit{Burst: 120, Every: 100 * time.Millisecond} // per address, as at /mcp

const (
	maxAttempts = 4 // agents that are being let in to one session at once
	// pingEvery is how often a quiet connection says something, or a proxy in between would cut it while its agent thinks.
	pingEvery = 20 * time.Second
)

// AgentHandler serves AgentPath.
func (s *Service) AgentHandler() http.Handler { return http.HandlerFunc(s.agent) }

func (s *Service) agent(w http.ResponseWriter, r *http.Request) {
	if ok, wait := s.requests.Allow(core.AddrGroup(core.ClientAddr(r, s.cfg.Proxies)), s.cfg.Clock.Now()); !ok {
		s.refuse(w, r, &kelso.Error{Code: problem.RateLimited, Detail: "requests", RetryAfter: wait})
		return
	}
	// A page that got hold of a token must not use it from a person's browser.
	if slices.ContainsFunc(r.Header.Values("Origin"), func(o string) bool { return o != s.cfg.Origin }) {
		s.refuse(w, r, kelso.New(problem.PolicyDenied, "another origin"))
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		w.Header().Set("Upgrade", "websocket")
		http.Error(w, "connect with a WebSocket", http.StatusUpgradeRequired)
		return
	}
	id, token := r.PathValue("session"), r.URL.Query().Get("token")
	if scheme, t, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "Bearer") {
		token = t
	}
	if ids.Check(ids.PrefixBrowserSession, id) != nil { // the database can't even take some of them
		s.refuse(w, r, errNoToken)
		return
	}
	letIn, ok := s.attempts.Acquire(id)
	if !ok {
		s.refuse(w, r, &kelso.Error{Code: problem.RateLimited, Detail: "too many connections to this browser at once", RetryAfter: time.Second})
		return
	}
	defer letIn()
	a, err := s.byToken(r.Context(), id, token, nil)
	if err != nil {
		s.refuse(w, r, err)
		return
	}
	st, err := s.line(a.host).open(r.Context(), &v1.Open{Kind: v1.Open_KIND_CDP,
		Profile: &v1.Held{ProfileId: a.con, Number: uint64(a.number)}}) //nolint:gosec // never negative: a CHECK
	if err != nil {
		s.refuse(w, r, err)
		return
	}
	defer st.Close(v1.Closed_REASON_ENDED)
	// Again, now that a change finds the stream and ends it: one from before found nothing to end.
	if _, err := s.byToken(r.Context(), id, token, func(p *profile) error { return p.stillAt(st) }); err != nil {
		s.refuse(w, r, err)
		return
	}
	if !s.drives(st) {
		s.refuse(w, r, kelso.New(problem.Transient, "the gateway restarts"))
		return
	}
	defer s.driven(st)
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true}) // the origin is checked above
	if err != nil {
		return // it has answered
	}
	connected := false
	// Nothing of it passes before. If control has changed since the check, the stream has ended.
	if err := s.change(r.Context(), a.con, func(p *profile) error {
		if p.cur == nil || p.cur.ID != id || p.row.Number != a.number {
			return nil
		}
		connected = true
		return p.agentConnected(a)
	}); err != nil {
		s.cfg.Log.ErrorContext(r.Context(), "browser session: an agent's connection", "session", id, "err", err.Error())
		connected = false
		st.Close(v1.Closed_REASON_FAULT)
	}
	letIn()
	if connected {
		defer s.agentGone(r.Context(), id, a.con)
	}
	s.pass(conn, st, id)
}

// drives notes the stream of an agent's connection, for StopAgents. It reports false once that was called.
func (s *Service) drives(st *Stream) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return false
	}
	s.agents[st] = struct{}{}
	s.driving.Add(1)
	return true
}

func (s *Service) driven(st *Stream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.agents, st)
	s.driving.Done()
}

// StopAgents ends the agents' connections before the process ends, and returns once the log has that, or with ctx. An
// http.Server's Shutdown knows nothing of a WebSocket.
func (s *Service) StopAgents(ctx context.Context) {
	s.mu.Lock()
	s.stopping = true
	for st := range s.agents {
		st.Close(v1.Closed_REASON_ENDED)
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.driving.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// refuse answers with an RFC 9457 problem, as the API does.
func (s *Service) refuse(w http.ResponseWriter, r *http.Request, err error) {
	ke := core.AnswerOf(err)
	code, detail := ke.Code, ke.Detail
	info, ok := problem.Lookup(code)
	if !ok || code == problem.Internal {
		s.cfg.Log.ErrorContext(r.Context(), "browser session: an agent's connection", "session", r.PathValue("session"), "err", err.Error())
		code, detail = problem.Internal, ""
		info, _ = problem.Lookup(code)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	if ke.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(int64((ke.RetryAfter+time.Second-1)/time.Second), 10))
	}
	if code == problem.Unauthenticated {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(info.Status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "https://viakelso.com/errors/" + string(code), "title": info.Title, "status": info.Status,
		"code": code, "detail": detail})
}

// stillAt refuses a stream that is on an older connection of the host.
func (p *profile) stillAt(st *Stream) error {
	if p.hostConnection != st.connection {
		return kelso.New(problem.Transient, "the browser host connected anew")
	}
	return nil
}

// agentConnected notes that the agent uses its session from now on.
func (p *profile) agentConnected(a access) error {
	if p.cur.ActiveAt == nil {
		p.cur.ActiveAt, p.cur.State = &p.now, stateActive
		if err := p.save(p.cur); err != nil {
			return err
		}
	}
	return p.s.audit(p.ctx, p.q, core.AuditConfig, EventAgentConnected, map[string]any{"session": p.cur.ID, "connection": a.con, "host": a.host})
}

// agentGone writes down that an agent's connection has ended.
func (s *Service) agentGone(ctx context.Context, id, con string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := s.tx(ctx, func(q *store.Queries) error {
		return s.audit(ctx, q, core.AuditConfig, EventAgentDisconnected, map[string]any{"session": id, "connection": con})
	}); err != nil {
		s.cfg.Log.ErrorContext(ctx, "browser session: the end of an agent's connection isn't in the audit log", "session", id, "err", err.Error())
	}
}

// said is what the agent of a session hears when its connection ends: whether to wait, to connect again or to open another
// session.
func (s *Service) said(id string, why v1.Closed_Reason) (websocket.StatusCode, string) {
	s.mu.Lock()
	stopping := s.stopping
	s.mu.Unlock()
	switch {
	case why == v1.Closed_REASON_LIMIT:
		return websocket.StatusMessageTooBig, "a message is too large"
	case why == v1.Closed_REASON_FAULT:
		return websocket.StatusInternalError, "a fault in the connection to the browser"
	case stopping:
		return websocket.StatusServiceRestart, "the gateway restarts; connect again"
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.lookLimit)
	defer cancel()
	var b store.BrowserSession
	person := false
	if err := s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserSessionGet(ctx, string(s.cfg.Workspace), id)
		if err != nil || len(rows) != 1 {
			return errors.Join(err, notFound("browser session"))
		}
		b = rows[0]
		at, err := q.BrowserProfileGet(ctx, string(s.cfg.Workspace), b.ConnectionID)
		if err != nil || len(at) != 1 {
			return errors.Join(err, notFound("browser profile"))
		}
		run, err := runningOf(at[0])
		person = run != nil && run.GetSessionId() == id && run.GetAgent() == nil
		return err
	}); err != nil {
		return websocket.StatusGoingAway, "the connection to the browser ended"
	}
	switch {
	case b.State == stateEnding || b.State == stateEnded:
		return websocket.StatusPolicyViolation, endedBecause(deref(b.EndReason))
	case person:
		return websocket.StatusPolicyViolation, "a person took over; get a new address once they have given control back"
	case why == v1.Closed_REASON_NUMBER || why == v1.Closed_REASON_CONTROL:
		return websocket.StatusPolicyViolation, "control of the browser changed; get a new address"
	}
	return websocket.StatusGoingAway, "the connection to the browser ended; connect again"
}

// endedBecause says why a session ended, in at most the 123 bytes that a WebSocket takes.
func endedBecause(reason string) string {
	switch reason {
	case "closed":
		return "the session was closed"
	case "time_up", "longest_session":
		return "the session's time is up"
	case "idle", "not_used":
		return "the session ended because nobody used it"
	case "access_ended", "policy", "profile_off", "host_off", "provider_off", "workspace_closed":
		return "access to the browser was taken away"
	case "browser_gone", "browser_failed":
		return "the browser broke down, and the session ended"
	}
	return "the session ended"
}

// pings keeps a quiet connection open. No answer ends nothing: the library reads it only with the agent's messages, which may
// wait for the host. A network that is gone ends the connection when a ping can't be sent any more.
func pings(conn *websocket.Conn, st *Stream, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-st.ctx.Done():
			return
		case <-t.C:
		}
		// Not the stream's context: cancelling a write tears the connection down before it can say why.
		ctx, cancel := context.WithTimeout(context.Background(), every)
		_ = conn.Ping(ctx)
		cancel()
	}
}

// pass passes messages between an agent and its stream until either ends, and then tells the agent why.
func (s *Service) pass(conn *websocket.Conn, st *Stream, id string) {
	go pings(conn, st, s.ping)
	conn.SetReadLimit(maxCommand)
	done := make(chan struct{}, 2)
	go func() { st.Close(fromAgent(conn, st)); done <- struct{}{} }()
	go func() { st.Close(toAgent(conn, st)); done <- struct{}{} }()
	<-st.ctx.Done()
	why := closed(v1.Closed_REASON_ENDED)
	_ = errors.As(context.Cause(st.ctx), &why)
	code, text := s.said(id, v1.Closed_Reason(why))
	_ = conn.Close(code, text) // it waits for a few seconds at most, and the stream passes nothing any more
	<-done
	<-done
}

// fromAgent passes the agent's messages on, each in pieces, and returns why it stopped.
//
// A message that breaks off looks like one that ended. That is harmless: a part of a JSON object is none, so the worker
// refuses it.
func fromAgent(conn *websocket.Conn, st *Stream) v1.Closed_Reason {
	buf, in := make([]byte, piece), bufio.NewReader(nil)
	for {
		// Not the stream's context: cancelling a read tears the connection down before it can say why.
		typ, msg, err := conn.Reader(context.Background())
		if err != nil {
			return v1.Closed_REASON_ENDED
		}
		if typ != websocket.MessageText {
			return v1.Closed_REASON_FAULT
		}
		in.Reset(msg)
		for more := true; more; {
			n, err := io.ReadFull(in, buf)
			if err == nil {
				_, err = in.Peek(1)
			}
			switch {
			case err == nil:
			case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
				more = false
			case errors.Is(err, websocket.ErrMessageTooBig):
				return v1.Closed_REASON_LIMIT
			default:
				return v1.Closed_REASON_ENDED
			}
			if st.Send(&v1.CarryDown{Frame: &v1.CarryDown_Cdp{Cdp: &v1.Piece{Data: buf[:n], More: more}}}) != nil {
				return v1.Closed_REASON_ENDED
			}
		}
	}
}

// toAgent passes the browser's messages on, each piece as it comes, and returns why it stopped.
func toAgent(conn *websocket.Conn, st *Stream) v1.Closed_Reason {
	var msg io.WriteCloser
	for {
		f, err := st.Receive()
		if err != nil {
			return v1.Closed_REASON_ENDED // or what has ended the stream before
		}
		if msg == nil {
			// The stream's context: an agent that doesn't read must not keep a write going after the end.
			if msg, err = conn.Writer(st.ctx, websocket.MessageText); err != nil {
				return v1.Closed_REASON_ENDED
			}
		}
		if _, err := msg.Write(f.GetCdp().GetData()); err != nil {
			return v1.Closed_REASON_ENDED
		}
		if !f.GetCdp().GetMore() {
			if err := msg.Close(); err != nil {
				return v1.Closed_REASON_ENDED
			}
			msg = nil
		}
	}
}
