package host

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/jpeg"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/conformance/browserhost"
)

func picture(t *testing.T, w, h int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, w, h)), nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func key(sym uint32) *v1.Input {
	return &v1.Input{Event: &v1.Input_Key_{Key: &v1.Input_Key{Keysym: sym, Down: true}}}
}

func pointer(x, y uint32) *v1.Input {
	return &v1.Input{Event: &v1.Input_Pointer_{Pointer: &v1.Input_Pointer{X: x, Y: y}}}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never:", what)
		}
	}
}

// watcher opens a viewer's stream, also while the host hasn't reached the gateway's newest number yet.
func watcher(t *testing.T, g *browserhost.FakeGateway, session, viewer string) *browserhost.Stream {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		st, err := g.OpenView(session, viewer, 0)
		if err == nil {
			return st
		}
		if !strings.Contains(err.Error(), "NUMBER") || time.Now().After(end) {
			t.Fatalf("no stream for %s: %v", viewer, err)
		}
	}
}

func closedBy(t *testing.T, st *browserhost.Stream, reason string) {
	t.Helper()
	for {
		_, err := st.Picture()
		if err == nil {
			continue
		}
		if !strings.Contains(err.Error(), reason) {
			t.Errorf("the stream ended with %v, want %s", err, reason)
		}
		return
	}
}

// A viewer sees the screen, again only when it changes; its input reaches Neko only while the gateway gives it control
// at the stream's number, and Neko gives control to that viewer alone. An ended viewer loses its stream and its account
// at Neko, and doesn't come back.
func TestViewStream(t *testing.T) {
	g, m := connected(t)
	n := m.neko
	n.SetPicture(picture(t, 64, 48))
	p, _ := g.Profiles()
	session := g.Open(p)
	until(t, g, session, browserhost.Agent)

	ann := watcher(t, g, session, "ann")
	first, err := ann.Picture()
	if err != nil {
		t.Fatal(err)
	}
	if first.GetWidth() != 64 || first.GetHeight() != 48 || first.GetCounter() != 1 {
		t.Errorf("the first picture is %dx%d, number %d", first.GetWidth(), first.GetHeight(), first.GetCounter())
	}
	asked := n.Asked()
	eventually(t, "the screen is looked at again", func() bool { return n.Asked() > asked+2 })
	n.SetPicture(picture(t, 32, 24))
	if next, err := ann.Picture(); err != nil || next.GetCounter() != 2 || next.GetWidth() != 32 {
		t.Fatalf("after a change: %v, %v; the same screen must not be sent again", next, err)
	}

	if err := ann.Input(key('a')); err != nil { // the agent has control
		t.Fatal(err)
	}
	bob := watcher(t, g, session, "bob")
	watcher(t, g, session, "cy")
	if _, err := g.OpenView(session, "dee", 0); !errors.Is(err, browserhost.ErrRefused) || !strings.Contains(err.Error(), "LIMIT") {
		t.Errorf("a fourth viewer: %v", err)
	}
	// A viewer's account is made once its stream is there, not before OpenView returns.
	eventually(t, "Neko has three viewers", func() bool { return len(n.Viewers()) == 3 })

	g.TakeOver(session, "ann")
	closedBy(t, ann, "NUMBER")
	closedBy(t, bob, "NUMBER")
	until(t, g, session, browserhost.Person)
	ann = watcher(t, g, session, "ann")
	bob = watcher(t, g, session, "bob")
	eventually(t, "Neko gives control to ann", func() bool { return n.Host() != "" })
	for _, in := range []*v1.Input{key('b'), pointer(32, 0)} { // the second is outside of the picture
		if err := bob.Input(in); err != nil {
			t.Fatal(err)
		}
		if err := ann.Input(in); err != nil {
			t.Fatal(err)
		}
	}
	if err := ann.Input(key('c')); err != nil {
		t.Fatal(err)
	}
	eventually(t, "ann types", func() bool { return len(n.Typed()) == 2 })
	for i, e := range n.Typed() {
		if e.Viewer != n.Host() || e.Event != "control/keydown" || string(e.Payload) != []string{`{"keysym":98}`, `{"keysym":99}`}[i] {
			t.Errorf("typed %+v", e)
		}
	}
	if d := n.Dropped(); len(d) != 0 {
		t.Errorf("input without control reached Neko: %+v", d)
	}

	g.HandBack(session)
	closedBy(t, ann, "NUMBER")
	closedBy(t, bob, "NUMBER")
	eventually(t, "Neko takes control back", func() bool { return n.Host() == "" })
	until(t, g, session, browserhost.Agent)

	bob = watcher(t, g, session, "bob")
	g.EndView("bob")
	closedBy(t, bob, "VIEWER")
	eventually(t, "bob's account is gone", func() bool { return len(n.Viewers()) == 2 })
	if _, err := g.OpenView(session, "bob", 0); !errors.Is(err, browserhost.ErrRefused) || !strings.Contains(err.Error(), "VIEWER") {
		t.Errorf("an ended viewer: %v", err)
	}

	cy := watcher(t, g, session, "cy")
	g.End(session)
	closedBy(t, cy, "ENDED")
	next := g.Open(p)
	until(t, g, next, browserhost.Agent)
	if _, err := g.OpenView(next, "cy", 0); !errors.Is(err, browserhost.ErrRefused) || !strings.Contains(err.Error(), "VIEWER") {
		t.Errorf("a viewer of another session: %v", err)
	}
}

// A viewer's stream comes only after its first lease; a refusal, or no answer within the time the gateway waits, ends
// the viewer, and an answer for an earlier number gives nothing. A viewer belongs to its session.
func TestViewLeases(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	w.c.carry = func(context.Context) *connect.BidiStreamForClient[v1.CarryUp, v1.CarryDown] {
		panic("a stream without a lease")
	}
	open := func(id, number uint64, viewer string) {
		w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Open{Open: &v1.Open{StreamId: id, Kind: v1.Open_KIND_VIEW,
			ViewerId: viewer, Profile: &v1.Held{ProfileId: "p", Number: number}}}})
	}
	asked := func(viewer string, number uint64) uint64 {
		t.Helper()
		r := w.next("a question about a viewer", func(f *v1.HostFrame) bool { return f.GetRenew().GetViewerId() != "" }).GetRenew()
		if r.GetViewerId() != viewer || r.GetNumber() != number {
			t.Errorf("asked about %s at %d, want %s at %d", r.GetViewerId(), r.GetNumber(), viewer, number)
		}
		return r.GetRequestId()
	}
	refused := func(id uint64, want v1.Closed_Reason) {
		t.Helper()
		r := w.next("a refusal", func(f *v1.HostFrame) bool { return f.GetRefused() != nil }).GetRefused()
		if id != 0 && r.GetStreamId() != id || r.GetReason() != want {
			t.Errorf("refused %d with %v, want %d with %v", r.GetStreamId(), r.GetReason(), id, want)
		}
	}
	answer := func(q uint64, lease time.Duration) {
		w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: q, Lease: durationpb.New(lease)}}})
	}

	open(1, 1, "")
	refused(1, v1.Closed_REASON_FAULT)
	open(2, 2, "v")
	refused(2, v1.Closed_REASON_NUMBER)

	open(3, 1, "v")
	answer(asked("v", 1), 0)
	refused(3, v1.Closed_REASON_VIEWER)
	open(4, 1, "v")
	refused(4, v1.Closed_REASON_VIEWER) // ended for good

	open(5, 1, "slow")
	asked("slow", 1)
	w.clock.Advance(giveUp)
	w.h.Tick()
	refused(5, v1.Closed_REASON_VIEWER)
	open(6, 1, "slow") // without a lease it was never there
	asked("slow", 1)
	w.clock.Advance(giveUp)
	w.h.Tick()
	refused(6, v1.Closed_REASON_VIEWER)

	open(7, 1, "late")
	q := asked("late", 1)
	w.tell(want("p", 2, "a")) // the same session goes on at a higher number
	refused(7, v1.Closed_REASON_NUMBER)
	w.reached("p", 2, 0)
	answer(q, browserhost.Lease) // for the number before: it gives nothing

	open(8, 2, "late") // registered again, at the new number
	asked("late", 2)
	for i, v := range []string{"x", "y"} {
		open(uint64(9+i), 2, v)
		asked(v, 2)
	}
	open(11, 2, "z")
	refused(11, v1.Closed_REASON_LIMIT)

	w.tell(want("p", 3, "b")) // another session: what waited is refused, and never had a lease
	for range 3 {
		refused(0, v1.Closed_REASON_NUMBER)
	}
	w.tell(yes(w.question()))
	w.reached("p", 3, 0)
	open(12, 3, "x")
	asked("x", 3)

	open(13, 3, "long")
	answer(asked("long", 3), deadline.Default+time.Second) // longer than the lease of the connection
	refused(13, v1.Closed_REASON_VIEWER)
}
