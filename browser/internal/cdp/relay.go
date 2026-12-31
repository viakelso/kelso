package cdp

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/coder/websocket"
)

// MaxCommand is the largest message an agent may send; a larger one ends the relay. Scripts fit, and files of up to about
// 12 MB that a tool hands over by script in one piece. It limits a command, not a file: a script can take one in pieces.
const MaxCommand = 16 << 20

// ErrAgent marks the end of the agent's connection, as opposed to the browser's.
var ErrAgent = errors.New("cdp: the agent's connection ended")

// Agent is the agent's side of a relay: a WebSocket, or a stream that carries its messages.
type Agent interface {
	// Read returns the next whole message, and fails for one larger than MaxCommand.
	Read(ctx context.Context) (websocket.MessageType, []byte, error)
	// Write sends a whole message.
	Write(ctx context.Context, typ websocket.MessageType, p []byte) error
	// Writer sends a message as it is written: nothing else is sent until it is closed.
	Writer(ctx context.Context, typ websocket.MessageType) (io.WriteCloser, error)
}

// WebSocket is an agent that connected with a WebSocket of its own.
func WebSocket(c *websocket.Conn) Agent {
	c.SetReadLimit(MaxCommand)
	return c
}

// Relay copies messages between the agent's connection and the browser's until one of them ends or ctx does, and
// returns why (ctx's cause). One agent connection has one browser connection, so message ids and CDP sessions pass
// through unchanged, however many targets the agent attaches to.
//
// record is called for every command, blocked ones too, before it is sent or answered; when it fails, the command isn't
// sent and the relay ends: nothing runs that the journal doesn't have. It must return soon, because the end waits for a
// call in progress. Once Relay has returned, nothing is recorded or
// sent to the browser any more, so whoever gets control next has no command of the last holder arriving late.
//
// The browser's connection is closed when Relay returns. The agent's is still open, for the caller to close with a
// reason.
func Relay(ctx context.Context, agent Agent, browser *websocket.Conn, f *Filter, record func(Record) error) error {
	browser.SetReadLimit(-1) // streamed, never held (a screenshot can be large)

	r := &relay{agent: agent, browser: browser, filter: f, record: record}
	// Not ctx: a WebSocket whose read is cancelled is torn down without a close frame, and the agent would never
	// learn the reason.
	open := context.WithoutCancel(ctx)
	errs := make(chan error, 2)
	go func() { errs <- r.commands(open) }()
	go func() { errs <- r.events(open) }()
	var err error
	select {
	case err = <-errs:
	case <-ctx.Done():
	}
	_ = browser.CloseNow() // first: it ends a send that holds the lock
	r.mu.Lock()
	r.ended = true
	r.mu.Unlock()
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}

type relay struct {
	agent   Agent
	browser *websocket.Conn
	filter  *Filter
	record  func(Record) error

	mu    sync.Mutex // held while a command is recorded and sent
	ended bool
}

func (r *relay) commands(ctx context.Context) error {
	for {
		typ, msg, err := r.agent.Read(ctx)
		if err != nil {
			return errors.Join(ErrAgent, err)
		}
		if typ != websocket.MessageText {
			return ErrMessage
		}
		c, err := r.filter.check(msg)
		if err != nil {
			return err
		}
		if err := r.pass(ctx, c); err != nil {
			return err
		}
		if c.Blocked {
			if err := r.agent.Write(ctx, websocket.MessageText, c.reply); err != nil {
				return errors.Join(ErrAgent, err)
			}
		}
	}
}

// pass records a command and sends it, unless the relay has ended.
func (r *relay) pass(ctx context.Context, c command) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return errors.New("cdp: the relay has ended")
	}
	if err := r.record(c.Record); err != nil {
		return err
	}
	if c.Blocked {
		return nil
	}
	return r.browser.Write(ctx, websocket.MessageText, c.forward)
}

// events streams what the browser sends to the agent.
func (r *relay) events(ctx context.Context) error {
	for {
		typ, from, err := r.browser.Reader(ctx)
		if err != nil {
			return err
		}
		to, err := r.agent.Writer(ctx, typ)
		if err != nil {
			return errors.Join(ErrAgent, err)
		}
		if _, err := io.Copy(to, from); err != nil {
			return err
		}
		if err := to.Close(); err != nil {
			return errors.Join(ErrAgent, err)
		}
	}
}
