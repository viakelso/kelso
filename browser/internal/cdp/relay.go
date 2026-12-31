package cdp

import (
	"context"
	"errors"
	"io"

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

// Journal writes the agent's commands down before they are sent (package journal).
type Journal interface {
	// Command writes a command down and returns its number. After an error the command must not be sent.
	Command(Record) (int, error)
	// Unsent writes down that a command that was written down wasn't sent after all. Only that is certain: a command
	// without it may or may not have been sent, as after a crash between the two.
	Unsent(command int) error
}

// Relay copies messages between the agent's connection and the browser's until one of them ends or ctx does, and
// returns why (ctx's cause). One agent connection has one browser connection, so message ids and CDP sessions pass
// through unchanged, however many targets the agent attaches to.
//
// Every command, blocked ones too, is written to j before it is sent or answered; when that fails, the command isn't
// sent and the relay ends: nothing runs that the journal doesn't have. A command passes to the browser only through
// fence, in the same step as the fence's last check. Whoever closes the fence, as the host does when control moves, knows
// on its return that no command of this relay arrives any more; one that was written down by then is written down again
// as unsent. The journal is written outside the fence, so a slow disk doesn't hold up the one who closes it. Relay closes
// the fence when it returns.
//
// The browser's connection is closed when Relay returns. The agent's is still open, for the caller to close with a
// reason.
func Relay(ctx context.Context, agent Agent, browser *websocket.Conn, f *Filter, j Journal, fence *Fence) error {
	browser.SetReadLimit(-1) // streamed, never held (a screenshot can be large)
	defer fence.Close()
	if !fence.Cut(func() { _ = browser.CloseNow() }) {
		return errFenced
	}

	r := &relay{agent: agent, browser: browser, filter: f, journal: j, fence: fence}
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
	fence.Close() // it closes the browser's connection first, which ends a send that waits
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}

// errFenced ends a relay whose fence was closed.
var errFenced = errors.New("cdp: the fence is closed")

type relay struct {
	agent   Agent
	browser *websocket.Conn
	filter  *Filter
	journal Journal
	fence   *Fence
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

// pass writes a command down and sends it, unless the fence is closed by then.
func (r *relay) pass(ctx context.Context, c command) error {
	n, err := r.journal.Command(c.Record)
	if err != nil {
		return err
	}
	if c.Blocked {
		return nil
	}
	sent, err := r.fence.Pass(func() error { return r.browser.Write(ctx, websocket.MessageText, c.forward) })
	if !sent {
		_ = r.journal.Unsent(n) // after an error the session's journal ends, which says enough
		return errFenced
	}
	return err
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
