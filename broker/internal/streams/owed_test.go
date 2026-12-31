package streams

import (
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/brokerlocal"
)

type openTicket struct {
	nothing
	done chan struct{}
}

func (t openTicket) Committed() <-chan struct{} { return t.done }

// A source that left its stream isn't waited for, so the offset may be stored while the batch that reports its gap is still
// unconfirmed. The gap is owed until the confirmation, once, on its own stream, and only to a source that still exists.
func TestOwedUntilConfirmed(t *testing.T) {
	on := streamKey{con: "con_1", stream: "updates"}
	h := &Host{dropped: map[string]lost{}, all: []brokerlocal.SourceRecord{{ID: "src_1"}, {ID: "src_2"}}}
	want := func(when string, ids ...string) {
		t.Helper()
		if got := h.owed(on); !slices.Equal(got, ids) {
			t.Errorf("%s: owed %v, want %v", when, got, ids)
		}
	}
	h.setDropped(on, "src_1")
	h.setDropped(streamKey{con: "con_2", stream: "updates"}, "src_2")
	want("dropped", "src_1")

	first := openTicket{done: make(chan struct{})}
	h.reportedDropped("src_1", first)
	h.restoreOwed(on, []string{"src_1", "src_gone"})
	want("reported, not confirmed", "src_1")
	if h.hasDropped("src_1") {
		t.Error("the gap would be reported twice")
	}
	h.setDropped(on, "src_1") // another one, which the first batch says nothing about
	close(first.done)
	want("dropped again", "src_1")

	second := openTicket{done: make(chan struct{})}
	h.reportedDropped("src_1", second)
	close(second.done)
	want("confirmed")
}
