package memory

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

// first is the memory of a host that has just been enrolled.
func first(t *testing.T) *Memory {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "memory")
	if err := Create(dir); err != nil {
		t.Fatal(err)
	}
	return open(t, dir)
}

// open is a new process that the gateway has already talked to.
func open(t *testing.T, dir string) *Memory {
	t.Helper()
	m := unconfirmed(t, dir)
	if err := m.Confirm(0); err != nil {
		t.Fatal(err)
	}
	return m
}

func unconfirmed(t *testing.T, dir string) *Memory {
	t.Helper()
	m, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

// restart is a new process on the same disk.
func restart(t *testing.T, m *Memory) *Memory {
	t.Helper()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	return open(t, m.dir)
}

func running(profile string, number uint64, session string) *v1.Want {
	return &v1.Want{ProfileId: profile, Number: number, State: &v1.Want_Running{Running: &v1.Running{SessionId: session,
		Control: &v1.Running_Agent{Agent: &v1.Agent{}}, Hosts: []string{"shop.example"}, StartUrl: "https://shop.example/"}}}
}

func stopped(profile string, number uint64) *v1.Want {
	return &v1.Want{ProfileId: profile, Number: number, State: &v1.Want_Stopped{Stopped: &v1.Stopped{}}}
}

func moved(profile string) *v1.Event {
	return &v1.Event{ProfileId: profile, Event: &v1.Event_FileMoved{FileMoved: &v1.FileMoved{Size: 3}}}
}

func sequences(m *Memory) (out []uint64) {
	for _, e := range m.Events() {
		out = append(out, e.GetSequence())
	}
	return out
}

// Numbers, what they stand for and how it went outlive a restart. Also what only a newer gateway knows of a wanted state:
// without it the same number would seem to have another content, and the host would stop the browser.
func TestAfterARestart(t *testing.T) {
	m := first(t)
	newer := running("p", 7, "a")
	newer.GetRunning().ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	if err := errors.Join(m.Set(newer, true), m.Fail("p", 7, v1.Failure_FAILURE_GONE), m.Set(stopped("q", 2), false)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		p, ok := m.Profile("p")
		if !ok || !proto.Equal(p.Want, newer) || p.Failure != v1.Failure_FAILURE_GONE {
			t.Errorf("p: %+v", p)
		}
		if q, ok := m.Profile("q"); !ok || !proto.Equal(q.Want, stopped("q", 2)) || q.Failure != 0 {
			t.Errorf("q: %+v", q)
		}
		if got := m.Profiles(); !slices.Equal(got, []string{"p", "q"}) {
			t.Errorf("profiles %v", got)
		}
		m = restart(t, m)
	}
	// A new number starts without the failure of the one before.
	if err := m.Set(stopped("p", 8), false); err != nil {
		t.Fatal(err)
	}
	if p, _ := m.Profile("p"); p.Failure != 0 || p.Want.GetNumber() != 8 {
		t.Errorf("a new number: %+v", p)
	}
}

// A session's browser starts once, ever: not after others, not after a restart, and not in another profile.
func TestStartsOnce(t *testing.T) {
	m := first(t)
	for i := range 20 {
		if err := m.Set(running("p", uint64(i+1), fmt.Sprint("s", i)), true); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		for _, w := range []*v1.Want{running("p", 100, "s0"), running("p", 100, "s19"), running("q", 1, "s0")} {
			if err := m.Set(w, true); !errors.Is(err, ErrStarted) {
				t.Errorf("%v: %v", w, err)
			}
		}
		if !m.Started("s0") || m.Started("s20") {
			t.Error("the list of sessions is wrong")
		}
		if p, _ := m.Profile("p"); p.Want.GetNumber() != 20 {
			t.Errorf("a refused one is kept: %v", p.Want)
		}
		m = restart(t, m)
	}
	// A hand-over goes on with the browser that runs.
	if err := m.Set(running("p", 21, "s19"), false); err != nil {
		t.Error(err)
	}
}

// A number that isn't higher never replaces what is there, whoever asks for it.
func TestNumbersOnlyRise(t *testing.T) {
	m := first(t)
	if err := m.Set(stopped("p", 5), false); err != nil {
		t.Fatal(err)
	}
	for _, n := range []uint64{0, 4, 5} {
		if err := m.Set(running("p", n, "a"), true); !errors.Is(err, ErrInvalid) {
			t.Errorf("%d after 5", n)
		}
	}
	if err := m.Fail("p", 4, v1.Failure_FAILURE_GONE); err == nil {
		t.Error("a failure for an earlier number")
	}
	if p, _ := m.Profile("p"); !proto.Equal(p.Want, stopped("p", 5)) || p.Failure != 0 || m.Started("a") {
		t.Errorf("%+v", p)
	}
}

// Events are numbered without a gap and wait until the gateway has them. Their numbers never come again, also when none
// waits any more: the gateway would take a new event for one that it has.
func TestEvents(t *testing.T) {
	m := first(t)
	for i := range 3 {
		if e, err := m.Add(moved("p")); err != nil || e.GetSequence() != uint64(i+1) {
			t.Fatalf("%v, %v", e, err)
		}
	}
	if err := m.Confirm(2); err != nil {
		t.Fatal(err)
	}
	m = restart(t, m)
	if got := sequences(m); !slices.Equal(got, []uint64{3}) || m.Events()[0].GetFileMoved().GetSize() != 3 {
		t.Errorf("after two of three: %v", got)
	}
	if err := errors.Join(m.Confirm(3), m.Confirm(1)); err != nil {
		t.Fatal(err)
	}
	if got := sequences(m); len(got) != 0 {
		t.Errorf("after all: %v", got)
	}
	m = restart(t, m)
	if e, err := m.Add(moved("p")); err != nil || e.GetSequence() != 4 {
		t.Errorf("the next: %v, %v", e, err)
	}
	for n := uint64(4); n < 20; n++ {
		if err := m.Confirm(n); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Add(moved("p")); err != nil {
			t.Fatal(err)
		}
	}
	if got := sequences(restart(t, m)); !slices.Equal(got, []uint64{20}) {
		t.Errorf("confirmed ones come back: %v", got)
	}
}

// An old copy of the memory looks whole. The gateway gives it away when it has events that this host has never made: from
// then on no browser starts, also after a restart. What runs can still be stopped.
func TestOldCopy(t *testing.T) {
	m := first(t)
	if _, err := m.Add(moved("p")); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(running("p", 1, "a"), true); err != nil {
		t.Fatal(err)
	}
	if err := m.Confirm(2); !errors.Is(err, ErrLost) {
		t.Errorf("an event from the future: %v", err)
	}
	if err := m.Set(running("p", 2, "b"), true); !errors.Is(err, ErrLost) {
		t.Errorf("a new session: %v", err)
	}
	if err := m.Set(stopped("p", 3), false); err != nil {
		t.Errorf("the end: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(m.dir); !errors.Is(err, ErrLost) {
		t.Errorf("after a restart: %v", err)
	}
}

// Only the gateway can tell that a copy is the newest one. Until it has, in this process, nothing starts and no event takes a
// number that the gateway may have already. What is there can be read, and everything can be stopped.
func TestUnconfirmed(t *testing.T) {
	m := first(t)
	if err := m.Set(running("p", 1, "a"), true); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m = unconfirmed(t, m.dir)
	if err := m.Set(running("p", 2, "b"), true); !errors.Is(err, ErrUnconfirmed) || m.Started("b") {
		t.Errorf("a session: %v", err)
	}
	if _, err := m.Add(moved("p")); !errors.Is(err, ErrUnconfirmed) {
		t.Errorf("an event: %v", err)
	}
	if p, _ := m.Profile("p"); p.Want.GetNumber() != 1 || !m.Started("a") {
		t.Errorf("it knows %+v", p)
	}
	if err := errors.Join(m.Fail("p", 1, v1.Failure_FAILURE_GONE), m.Set(stopped("p", 2), false)); err != nil {
		t.Errorf("the end: %v", err)
	}
	if err := errors.Join(m.Confirm(0), m.Set(running("p", 3, "b"), true)); err != nil {
		t.Errorf("after the confirmation: %v", err)
	}
}

// A gateway that was itself restored from a backup knows fewer events than the host has made. The host isn't behind then: it
// goes on, still knows every session it has started, and sends what waits. It numbers on from its own last event.
func TestGatewayThatIsBehind(t *testing.T) {
	m := first(t)
	for range 3 {
		if _, err := m.Add(moved("p")); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(m.Set(running("p", 1, "a"), true), m.Confirm(2), m.Close()); err != nil {
		t.Fatal(err)
	}
	m = unconfirmed(t, m.dir)
	if err := m.Confirm(1); err != nil {
		t.Fatal(err)
	}
	if got := sequences(m); !slices.Equal(got, []uint64{3}) {
		t.Errorf("%v wait", got)
	}
	if err := m.Set(running("p", 2, "a"), true); !errors.Is(err, ErrStarted) {
		t.Errorf("a session of before: %v", err)
	}
	if err := m.Set(running("p", 2, "b"), true); err != nil {
		t.Errorf("a new session: %v", err)
	}
	if e, err := m.Add(moved("p")); err != nil || e.GetSequence() != 4 {
		t.Errorf("the next event: %v, %v", e, err)
	}
}

// An id is only what kelso makes: nothing that could be read as something else in a log or a path.
func TestIDs(t *testing.T) {
	m := first(t)
	for _, id := range []string{"", ".", "../p", "a/b", "a b", strings.Repeat("a", 65)} {
		if err := m.Set(stopped(id, 1), false); !errors.Is(err, ErrInvalid) {
			t.Errorf("profile %q", id)
		}
		if err := m.Set(running("p", 1, id), true); !errors.Is(err, ErrInvalid) {
			t.Errorf("session %q", id)
		}
	}
}

// A disk that hangs holds up what writes, and nobody who only asks: a browser must be stopped all the same.
func TestAskingDoesNotWait(t *testing.T) {
	m := first(t)
	if err := m.Set(running("p", 1, "a"), true); err != nil {
		t.Fatal(err)
	}
	m.disk.Lock()
	defer m.disk.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Profile("p")
		m.Profiles()
		m.Started("a")
		m.Events()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("it waits for the disk")
	}
}

// At a limit something new is refused. What is there stays and can still end.
func TestLimits(t *testing.T) {
	m := first(t)
	m.max = limits{profiles: 2, sessions: 2, events: 2, want: 200, event: 60}
	if err := errors.Join(m.Set(running("p", 1, "a"), true), m.Set(running("p", 2, "b"), true)); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(running("p", 3, "c"), true); !errors.Is(err, ErrFull) || m.Started("c") {
		t.Errorf("a third session: %v", err)
	}
	if err := errors.Join(m.Set(stopped("p", 3), false), m.Fail("p", 3, v1.Failure_FAILURE_START), m.Set(stopped("q", 1), false)); err != nil {
		t.Errorf("without a session: %v", err)
	}
	if err := m.Set(stopped("r", 1), false); !errors.Is(err, ErrFull) {
		t.Errorf("a third profile: %v", err)
	}
	long := running("p", 4, "b")
	long.GetRunning().StartUrl = strings.Repeat("a", 200)
	if err := m.Set(long, false); !errors.Is(err, ErrFull) {
		t.Errorf("a long wanted state: %v", err)
	}
	for range 2 {
		if _, err := m.Add(moved("p")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Add(moved("p")); !errors.Is(err, ErrFull) {
		t.Errorf("a third event: %v", err)
	}
	if err := m.Confirm(1); err != nil {
		t.Fatal(err)
	}
	big := moved("p")
	big.GetFileMoved().Sha256 = make([]byte, 60)
	if _, err := m.Add(big); !errors.Is(err, ErrFull) {
		t.Errorf("a large event: %v", err)
	}
	if e, err := m.Add(moved("p")); err != nil || e.GetSequence() != 3 {
		t.Errorf("after a confirmation: %v, %v", e, err)
	}
	if !m.Started("a") || !m.Started("b") {
		t.Error("a session is forgotten")
	}
}

// The address of a page can have something private in it. Only where it is from may stay.
func TestOrigins(t *testing.T) {
	m := first(t)
	for address, want := range map[string]string{
		"https://shop.example:8443/orders?token=x#y": "https://shop.example:8443",
		"https://user:pass@shop.example/":            "https://shop.example",
		"https://shop.example":                       "https://shop.example",
		"data:text/plain,private":                    "",
		"shop.example/orders":                        "",
		"https://a b/":                               "",
	} {
		e := moved("p")
		e.GetFileMoved().Origin = address
		if e, err := m.Add(e); err != nil || e.GetFileMoved().GetOrigin() != want {
			t.Errorf("%s: %v, %v", address, e, err)
		}
	}
}

// At the end of a workspace the wanted states, the sessions and the events that wait go, also after a restart. The numbers
// of events go on: the gateway has the ones before.
func TestForget(t *testing.T) {
	m := first(t)
	if err := errors.Join(m.Set(running("p", 1, "s"), true), m.Set(stopped("q", 1), false)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Add(moved("p")); err != nil {
		t.Fatal(err)
	}
	if err := m.Forget(); err != nil {
		t.Fatal(err)
	}
	m = restart(t, m)
	if got, events := m.Profiles(), m.Events(); len(got) != 0 || m.Started("s") || len(events) != 0 {
		t.Errorf("left: %v, %v, %v", got, m.Started("s"), events)
	}
	if e, err := m.Add(moved("p")); err != nil || e.GetSequence() != 2 {
		t.Errorf("the next event: %v, %v", e, err)
	}
}
