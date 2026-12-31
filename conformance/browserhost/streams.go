package browserhost

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"connectrpc.com/connect"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

// piece is the largest part of a message on a stream.
const piece = 1 << 20

// waiting is an Open that waits for its Attach or Refused.
type waiting struct {
	link     []byte
	attached chan *Stream
	refused  chan v1.Closed_Reason // closed: the connection ended
}

// Stream is a CDP stream as the gateway has it: the agent's side.
type Stream struct {
	s     *connect.BidiStream[v1.CarryUp, v1.CarryDown]
	done  chan struct{} // ends the Carry
	close sync.Once
}

// ErrRefused is an Open that the host refused, or didn't answer.
var ErrRefused = errors.New("browserhost: the stream was refused")

// OpenCDP asks the host for a CDP stream of a session, as the gateway does for an agent whose token it has checked.
func (g *FakeGateway) OpenCDP(session string) (*Stream, error) {
	g.mu.Lock()
	s := g.sessions[session]
	if s == nil || g.conn == nil {
		g.mu.Unlock()
		return nil, ErrRefused
	}
	p := g.profiles[s.profile]
	g.stream++
	w := &waiting{link: g.conn.link, attached: make(chan *Stream, 1), refused: make(chan v1.Closed_Reason, 1)}
	g.waiting[g.stream] = w
	g.say(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Open{Open: &v1.Open{StreamId: g.stream, Link: w.link,
		Profile: &v1.Held{ProfileId: s.profile, Number: p.want.GetNumber()}, Kind: v1.Open_KIND_CDP}}})
	id := g.stream
	g.mu.Unlock()
	select {
	case st := <-w.attached:
		return st, nil
	case why, ok := <-w.refused:
		if !ok {
			return nil, fmt.Errorf("%w: the connection ended", ErrRefused)
		}
		return nil, fmt.Errorf("%w: %v", ErrRefused, why)
	case <-time.After(15 * time.Second): // then it is given up, and a late Attach refused
		g.mu.Lock()
		delete(g.waiting, id)
		g.mu.Unlock()
		return nil, fmt.Errorf("%w: no answer", ErrRefused)
	}
}

// Carry is one stream of the host. Its Attach has to name an Open of the present Connect that waits.
func (g *FakeGateway) Carry(ctx context.Context, s *connect.BidiStream[v1.CarryUp, v1.CarryDown]) error {
	f, err := s.Receive()
	if err != nil {
		return err
	}
	a := f.GetAttach()
	g.mu.Lock()
	w := g.waiting[a.GetStreamId()]
	if a == nil || w == nil || g.conn == nil || !bytes.Equal(a.GetLink(), g.conn.link) {
		g.mu.Unlock()
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("no such stream"))
	}
	delete(g.waiting, a.GetStreamId())
	conn := g.conn.ctx
	g.mu.Unlock()
	st := &Stream{s: s, done: make(chan struct{})}
	w.attached <- st
	select {
	case <-ctx.Done():
	case <-conn.Done(): // every stream ends with its connection
	case <-st.done:
	}
	return nil
}

// Send sends one message of the agent.
func (st *Stream) Send(msg []byte) error {
	for {
		n := min(piece, len(msg))
		more := n < len(msg)
		if err := st.s.Send(&v1.CarryDown{Frame: &v1.CarryDown_Cdp{Cdp: &v1.Piece{Data: msg[:n], More: more}}}); err != nil {
			return err
		}
		msg = msg[n:]
		if !more {
			return nil
		}
	}
}

// Receive returns the next whole message of the browser, or why the host closed the stream.
func (st *Stream) Receive() ([]byte, error) {
	var msg []byte
	for {
		f, err := st.s.Receive()
		if err != nil {
			return nil, err
		}
		switch f := f.GetFrame().(type) {
		case *v1.CarryUp_Cdp:
			msg = append(msg, f.Cdp.GetData()...)
			if !f.Cdp.GetMore() {
				return msg, nil
			}
		case *v1.CarryUp_Closed:
			return nil, fmt.Errorf("browserhost: closed by the host: %v", f.Closed.GetReason())
		default:
			return nil, fmt.Errorf("browserhost: %T on a CDP stream", f)
		}
	}
}

// Close ends the stream from the gateway's side.
func (st *Stream) Close() { st.close.Do(func() { close(st.done) }) }
