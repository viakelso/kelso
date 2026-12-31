// Package deadline keeps the end of a browser's lease in processes that run without kelso-browserd (38 Leases): the
// egress proxy and the first process in the browser container.
//
// kelso-browserd passes on each answer of the gateway as a point in time on the machine's clock since boot: when it
// asked, plus the time it was given. So an answer that arrives late, twice or in the wrong order never gives more time
// than the gateway did.
package deadline

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The bounds of a lease (38 Leases). The gateway names one within them in its Settings, Default if it names none. Max is
// the longest: an answer that reaches further ahead is a fault and ends the lease.
const (
	Min     = time.Minute
	Default = 2 * time.Minute
	Max     = 10 * time.Minute
)

// tick bounds how late an expired deadline is noticed when the machine slept, because Go's timers stand still then.
// Held notices it at once.
const tick = time.Second

var (
	// ErrEnded is the answer that comes after the end: an ended lease stays ended.
	ErrEnded = errors.New("deadline: the lease has ended")
	// ErrAnswer is an answer that can't be one.
	ErrAnswer = errors.New("deadline: not an answer")
)

// Deadline is a lease that ends by itself. Only Move with a later time prolongs it, and nothing revives it.
type Deadline struct {
	now  func() time.Duration
	done chan struct{}

	mu    sync.Mutex
	until time.Duration
	ended bool
}

// Start begins a lease that runs until the given time since boot (Now).
func Start(until time.Duration) (*Deadline, error) { return start(until, Now) }

func start(until time.Duration, now func() time.Duration) (*Deadline, error) {
	d := &Deadline{now: now, done: make(chan struct{}), until: until}
	switch left := until - now(); {
	case left <= 0:
		return nil, ErrEnded
	case left > Max:
		return nil, ErrAnswer
	}
	go d.watch()
	return d, nil
}

// Follow starts a lease with the first answer in r, waiting for it, and moves it with every further one. Each answer
// is a line written by Send. The lease ends at once when r does, or when a line isn't an answer: after that, no answer
// can come any more.
func Follow(r *bufio.Reader) (*Deadline, error) {
	until, err := next(r)
	if err != nil {
		return nil, err
	}
	d, err := Start(until)
	if err != nil {
		return nil, err
	}
	go func() {
		defer d.End()
		for {
			until, err := next(r)
			if err != nil || d.Move(until) != nil {
				return
			}
		}
	}()
	return d, nil
}

func next(r *bufio.Reader) (time.Duration, error) {
	line, err := r.ReadSlice('\n') // bounded by the reader's buffer
	if err != nil {
		return 0, fmt.Errorf("deadline: no answer: %w", err)
	}
	n, err := strconv.ParseInt(strings.TrimSuffix(string(line), "\n"), 10, 64)
	if err != nil || n < 0 {
		return 0, ErrAnswer
	}
	return time.Duration(n), nil
}

// Send passes an answer on to a process that follows w.
func Send(w io.Writer, until time.Duration) error {
	_, err := fmt.Fprintf(w, "%d\n", until)
	return err
}

// Move prolongs the lease. An earlier time than the present one changes nothing. One further ahead than Max is
// refused and never cut down: Follow then ends the lease, and kelso-browserd doesn't pass one on but ends the browser.
func (d *Deadline) Move(until time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.held() {
		return ErrEnded
	}
	if until-d.now() > Max {
		return ErrAnswer
	}
	d.until = max(d.until, until)
	return nil
}

// End ends the lease now.
func (d *Deadline) End() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.end()
}

// Held reports whether the lease still runs, by the clock and not by a timer.
func (d *Deadline) Held() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.held()
}

// Done is closed when the lease has ended.
func (d *Deadline) Done() <-chan struct{} { return d.done }

func (d *Deadline) held() bool {
	if !d.ended && d.now() >= d.until {
		d.end()
	}
	return !d.ended
}

func (d *Deadline) end() {
	if !d.ended {
		d.ended = true
		close(d.done)
	}
}

func (d *Deadline) watch() {
	for d.Held() {
		d.mu.Lock()
		left := d.until - d.now()
		d.mu.Unlock()
		select {
		case <-d.done:
		case <-time.After(min(left, tick)):
		}
	}
}
