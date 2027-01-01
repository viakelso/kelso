package app

import (
	"io"
	"sync"
	"time"
)

type browserOutputChunk struct {
	out  io.Writer
	data []byte
	ack  chan error
}
type browserOutput struct {
	queue   chan browserOutputChunk
	done    chan struct{}
	stopped chan struct{}
	once    sync.Once
	mu      sync.RWMutex
}
type browserOutputWriter struct {
	output   *browserOutput
	out      io.Writer
	blocking bool
}

// Child output must not hold session cleanup behind a pipe whose reader went away. One forwarding goroutine and a
// bounded queue isolate the destination. Only child forwarding waits for space; CLI notes and cleanup never do.
func (inv *invocation) browserOutputs() {
	o := &browserOutput{queue: make(chan browserOutputChunk, 16), done: make(chan struct{}), stopped: make(chan struct{})}
	inv.env.Stdout = &browserOutputWriter{output: o, out: inv.env.Stdout}
	inv.env.Stderr = &browserOutputWriter{output: o, out: inv.env.Stderr}
	go func() {
		defer close(o.done)
		for c := range o.queue {
			var err error
			if c.out != nil {
				_, err = c.out.Write(c.data)
			}
			if c.ack != nil {
				c.ack <- err
			}
		}
	}()
	inv.finishOutput = func() {
		o.once.Do(func() { close(o.stopped); o.mu.Lock(); defer o.mu.Unlock(); close(o.queue) })
		timer := time.NewTimer(browserDrain)
		defer timer.Stop()
		select {
		case <-o.done:
		case <-timer.C:
		}
	}
}
func (w *browserOutputWriter) Write(p []byte) (int, error) {
	w.output.mu.RLock()
	defer w.output.mu.RUnlock()
	n := 0
	for len(p) > 0 {
		size := min(len(p), 32<<10)
		select {
		case <-w.output.stopped:
			return n, io.ErrClosedPipe
		default:
		}
		c := browserOutputChunk{out: w.out, data: append([]byte(nil), p[:size]...)}
		if w.blocking {
			c.ack = make(chan error, 1)
			select {
			case <-w.output.stopped:
				return n, io.ErrClosedPipe
			case <-w.output.done:
				return n, io.ErrClosedPipe
			case w.output.queue <- c:
			}
			select {
			case err := <-c.ack:
				if err != nil {
					return n, err
				}
			case <-w.output.stopped:
				return n, io.ErrClosedPipe
			case <-w.output.done:
				return n, io.ErrClosedPipe
			}
		} else {
			select {
			case <-w.output.done:
				return n, io.ErrClosedPipe
			case w.output.queue <- c:
			default:
				return n, io.ErrShortWrite
			}
		}
		n += size
		p = p[size:]
	}
	return n, nil
}

func browserChildOutput(w io.Writer) io.Writer {
	if q, ok := w.(*browserOutputWriter); ok {
		copy := *q
		copy.blocking = true
		return &copy
	}
	return w
}
