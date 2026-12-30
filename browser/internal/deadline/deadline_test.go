package deadline

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fake is a clock the test moves. Jumping ahead is what a suspended machine looks like from inside.
type fake struct{ atomic.Int64 }

func (f *fake) now() time.Duration    { return time.Duration(f.Load()) }
func (f *fake) sleep(d time.Duration) { f.Add(int64(d)) }

func over(t *testing.T, d *Deadline) {
	t.Helper()
	select {
	case <-d.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("the lease goes on")
	}
	if d.Held() {
		t.Error("ended, but still held")
	}
}

// Only a later answer moves the deadline: not one that was overtaken, not the same one again, and none after the end.
func TestOnlyANewAnswerMovesTheDeadline(t *testing.T) {
	c := &fake{}
	c.sleep(time.Hour)
	at := c.now()
	d, err := start(at+100*time.Second, c.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, until := range []time.Duration{at + 110*time.Second, at + 100*time.Second, at + 110*time.Second, at - time.Minute, 0} {
		if err := d.Move(until); err != nil {
			t.Fatal(err)
		}
	}
	c.sleep(110*time.Second - 1)
	if !d.Held() {
		t.Fatal("ended before the last answer's time")
	}
	c.sleep(1)
	if err := d.Move(at + 200*time.Second); !errors.Is(err, ErrEnded) {
		t.Errorf("an answer after the end: %v", err)
	}
	over(t, d)
}

func TestStartRefuses(t *testing.T) {
	c := &fake{}
	c.sleep(time.Hour)
	for until, want := range map[time.Duration]error{0: ErrEnded, c.now(): ErrEnded, c.now() + Max + 1: ErrAnswer} {
		if _, err := start(until, c.now); !errors.Is(err, want) {
			t.Errorf("a lease until %v: %v", until, err)
		}
	}
	d, err := start(c.now()+Max, c.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Move(c.now() + Max + 1); !errors.Is(err, ErrAnswer) {
		t.Errorf("a longer lease than there may be: %v", err)
	}
}

// Nobody asks and nobody answers any more: the lease ends all the same, also when the machine slept over its end.
func TestEndsByItself(t *testing.T) {
	d, err := Start(Now() + 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	over(t, d)

	c := &fake{}
	if d, err = start(Max, c.now); err != nil {
		t.Fatal(err)
	}
	c.sleep(time.Hour)
	if d.Held() {
		t.Error("held after a sleep past its end")
	}
	over(t, d)
}

func TestFollow(t *testing.T) {
	for name, line := range map[string]string{
		"the input ends":      "",
		"not a number":        "soon\n",
		"longer than allowed": "9223372036854775807\n",
		"half an answer":      "1",
	} {
		t.Run(name, func(t *testing.T) {
			r, w := io.Pipe()
			go func() {
				_ = Send(w, Now()+time.Minute)
				_ = Send(w, Now()+time.Minute)
				_, _ = io.WriteString(w, line)
				_ = w.Close()
			}()
			d, err := Follow(bufio.NewReader(r))
			if err != nil {
				t.Fatal(err)
			}
			over(t, d)
		})
	}
	for _, first := range []string{"", "0\n", "-1\n", "x\n", strings.Repeat("1", 5000)} {
		if _, err := Follow(bufio.NewReader(strings.NewReader(first))); err == nil {
			t.Errorf("a lease from %.10q", first)
		}
	}
}
