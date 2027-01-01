package browsers

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coder/websocket"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// AgentPath is where an agent's tool connects to its browser: a WebSocket for CDP, opened by the session's token
// (38-browser-host, Session tokens).
const AgentPath = "/v1/browser-sessions/{session}/cdp"

// maxCommand is the largest message of an agent.
const maxCommand = 16 << 20

// AgentHandler serves AgentPath.
func (s *Service) AgentHandler() http.Handler { return http.HandlerFunc(s.agent) }

func (s *Service) agent(w http.ResponseWriter, r *http.Request) {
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
	if _, err := s.byToken(r.Context(), id, token, func(p *profile) error { return p.agentConnected(a, st) }); err != nil {
		s.refuse(w, r, err)
		return
	}
	defer s.agentGone(r.Context(), id, a.con)
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true}) // the origin is checked above
	if err != nil {
		return // it has answered
	}
	pass(conn, st)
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
	if code == problem.Unauthenticated {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(info.Status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "https://viakelso.com/errors/" + string(code), "title": info.Title, "status": info.Status,
		"code": code, "detail": detail})
}

// agentConnected notes that the agent uses its session from now on, unless the stream is on an older connection of the host.
func (p *profile) agentConnected(a access, st *Stream) error {
	if p.hostConnection != st.connection {
		return kelso.New(problem.Transient, "the browser host connected anew")
	}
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

// pass passes messages between an agent and its stream until either ends, and then tells the agent why.
func pass(conn *websocket.Conn, st *Stream) {
	conn.SetReadLimit(maxCommand)
	done := make(chan struct{}, 2)
	go func() { st.Close(fromAgent(conn, st)); done <- struct{}{} }()
	go func() { st.Close(toAgent(conn, st)); done <- struct{}{} }()
	<-st.ctx.Done()
	why := closed(v1.Closed_REASON_ENDED)
	_ = errors.As(context.Cause(st.ctx), &why)
	code, text := websocket.StatusGoingAway, "the connection to the browser ended"
	switch v1.Closed_Reason(why) {
	case v1.Closed_REASON_NUMBER, v1.Closed_REASON_CONTROL:
		code, text = websocket.StatusPolicyViolation, "the session ended or control of the browser changed"
	case v1.Closed_REASON_LIMIT:
		code, text = websocket.StatusMessageTooBig, "a message is too large, or there are too many connections"
	case v1.Closed_REASON_FAULT:
		code, text = websocket.StatusInternalError, "a fault in the connection to the browser"
	}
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
