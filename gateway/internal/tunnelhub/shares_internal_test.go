package tunnelhub

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// A workspace alone may use all the response memory. Once it is used up, only a workspace that has its part is refused,
// and the refusal ends when memory comes back.
func TestResponseMemoryIsShared(t *testing.T) {
	m := newMemory(100)
	if !m.take("a", 90) || m.admit("a", 0) != nil || !m.take("a", 20) {
		t.Fatal("a workspace alone was refused below the limit")
	}
	err := m.admit("a", 0)
	if kelso.CodeOf(err) != problem.RateLimited {
		t.Fatalf("a call past the limit: %v", err)
	}
	if err := m.admit("b", 30); err != nil {
		t.Fatalf("a workspace that holds nothing: %v", err)
	}
	if err := m.admit("b", 0); err != nil {
		t.Fatalf("a workspace below its part: %v", err)
	}
	if m.admit("a", 0) == nil {
		t.Fatal("a workspace above its part got another call through")
	}
	// An answer to a call that was sent has more room, up to twice the limit.
	if !m.take("a", 50) || m.take("a", 20) {
		t.Fatal("the bound for answers is not twice the limit")
	}
	if !m.take("c", 300) || m.take("c", 1) {
		t.Fatal("a workspace that holds nothing gets one answer in, and one only")
	}
	m.give("c", 300)
	m.give("a", 160)
	m.give("b", 30)
	if m.all != 0 || len(m.held) != 0 || m.admit("a", 0) != nil {
		t.Fatalf("left behind: %d %v", m.all, m.held)
	}
}

// A small response size doesn't make the memory small: a streamed file counts the same whatever that size is, and a
// gateway with one workspace must not refuse its calls after a few downloads.
func TestResponseMemoryHasAFloor(t *testing.T) {
	for size, want := range map[uint64]uint64{1 << 20: 320 << 20, 20 << 20: 320 << 20, 100 << 20: 1600 << 20} {
		if got := responseMemory(size); got != want {
			t.Errorf("%d MiB for responses of %d MiB, want %d", got>>20, size>>20, want>>20)
		}
	}
}

// Two workspaces whose sessions differ by one leave it at that: a swap would only turn the difference around, and their
// brokers would push each other out for ever.
func TestSessionsAreNotSwapped(t *testing.T) {
	h := &Hub{cfg: Config{MaxSessions: 3}, sessions: map[sessionKey]*session{}}
	for _, k := range []sessionKey{{"a", "1"}, {"a", "2"}, {"b", "1"}} {
		h.sessions[k] = &session{wsp: k.wsp, brk: k.brk}
	}
	if out, ok := h.makeRoom("b"); ok || out != nil {
		t.Fatal("b pushed out a session of a and then has as many as a had")
	}
	if out, ok := h.makeRoom("c"); !ok || out == nil || out.wsp != "a" {
		t.Fatal("a new workspace gets no place from the largest")
	}
}
