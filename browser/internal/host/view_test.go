package host

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/browser/internal/screen/screentest"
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
	// A viewer's account is made once its stream is there, not before OpenView returns. Its WebSocket says that the
	// making is over: an account that Neko has but the host hasn't finished is removed once the take-over below ends its
	// stream, and the viewer gets another only with its next stream.
	eventually(t, "Neko has three viewers", func() bool {
		v := n.Viewers()
		return len(v) == 3 && n.Connected(v[0]) && n.Connected(v[1]) && n.Connected(v[2])
	})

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

// takenOver is a session under ann's control, with a key that she holds down at Neko.
func takenOver(t *testing.T) (g *browserhost.FakeGateway, m *machine, session string, ann *browserhost.Stream) {
	t.Helper()
	g, m = connected(t)
	m.neko.SetPicture(picture(t, 64, 48))
	p, _ := g.Profiles()
	session = g.Open(p)
	until(t, g, session, browserhost.Agent)
	g.TakeOver(session, "ann")
	until(t, g, session, browserhost.Person)
	ann = watcher(t, g, session, "ann")
	if _, err := ann.Picture(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "Neko gives control to ann", func() bool { return m.neko.Host() != "" })
	if err := ann.Input(key('a')); err != nil {
		t.Fatal(err)
	}
	eventually(t, "ann holds a key down", func() bool { return len(m.neko.Held()) == 1 })
	return g, m, session, ann
}

// The agent gets control back only once Neko has taken it from the person and let go of the keys she held down. If Neko
// doesn't, her account is removed; if that fails too, the browser ends.
func TestHandBackWaitsForNeko(t *testing.T) {
	t.Run("a slow reset", func(t *testing.T) {
		g, m, session, ann := takenOver(t)
		release := m.neko.Hold(screentest.Reset)
		g.HandBack(session)
		closedBy(t, ann, "NUMBER")
		eventually(t, "the host asks Neko to reset", func() bool { return m.neko.Waiting(screentest.Reset) })
		time.Sleep(50 * time.Millisecond) // too short only hides a fault, and never makes one up
		if s := g.State(session); s != browserhost.Person {
			t.Fatalf("the session is %s while Neko still gives control to the person", s)
		}
		release()
		until(t, g, session, browserhost.Agent)
		if h, held := m.neko.Host(), m.neko.Held(); h != "" || len(held) != 0 {
			t.Errorf("after the hand-back Neko gives control to %q, with keys %v held", h, held)
		}
	})
	t.Run("no reset", func(t *testing.T) {
		g, m, session, ann := takenOver(t)
		m.neko.Trouble(screentest.Reset, screentest.Refuse)
		g.HandBack(session)
		closedBy(t, ann, "NUMBER")
		until(t, g, session, browserhost.Agent)
		if h, v, held := m.neko.Host(), m.neko.Viewers(), m.neko.Held(); h != "" || len(v) != 0 || len(held) != 0 {
			t.Errorf("after the hand-back Neko gives control to %q, has the viewers %v, and keys %v held", h, v, held)
		}
	})
	t.Run("no reset, no removal", func(t *testing.T) {
		g, m, session, ann := takenOver(t)
		m.neko.Trouble(screentest.Reset, screentest.Refuse)
		m.neko.Trouble(screentest.Remove, screentest.Refuse)
		g.HandBack(session)
		closedBy(t, ann, "NUMBER")
		until(t, g, session, browserhost.Ended)
	})
}

// The viewer in control ends, by EndView or with its lease, and Neko doesn't reset: its account is removed, and the
// worker goes on with the session.
func TestTheViewerInControlEndsWithoutAReset(t *testing.T) {
	for _, how := range []string{"EndView", "lease"} {
		t.Run(how, func(t *testing.T) {
			g, m, session, ann := takenOver(t)
			m.neko.Trouble(screentest.Reset, screentest.Refuse)
			if how == "EndView" {
				g.EndView("ann")
			} else {
				h := m.real.host()
				h.mu.Lock()
				h.viewers["ann"].until = h.cfg.Now()
				h.mu.Unlock()
				m.real.Tick()
			}
			closedBy(t, ann, "VIEWER")
			eventually(t, "ann's account is gone", func() bool { return len(m.neko.Viewers()) == 0 })
			if h, held := m.neko.Host(), m.neko.Held(); h != "" || len(held) != 0 {
				t.Errorf("Neko gives control to %q, with keys %v held", h, held)
			}
			bob := watcher(t, g, session, "bob")
			if _, err := bob.Picture(); err != nil || g.State(session) != browserhost.Person {
				t.Fatalf("after that: %v, the session is %s", err, g.State(session))
			}
		})
	}
}

// Accounts of ended viewers that Neko doesn't remove count against a bound: once it is reached, no viewer is let in, and
// once Neko removes them again, viewers are.
func TestAccountsThatWaitForRemoval(t *testing.T) {
	g, m := connected(t)
	n := m.neko
	n.SetPicture(picture(t, 64, 48))
	p, _ := g.Profiles()
	session := g.Open(p)
	until(t, g, session, browserhost.Agent)
	n.Trouble(screentest.Remove, screentest.Refuse)
	live := watcher(t, g, session, "live")
	if _, err := live.Picture(); err != nil {
		t.Fatal(err)
	}
	for i := range maxPending {
		id := fmt.Sprintf("v%d", i)
		st := watcher(t, g, session, id)
		if _, err := st.Picture(); err != nil {
			t.Fatal(err)
		}
		g.EndView(id)
		closedBy(t, st, "VIEWER")
	}
	eventually(t, "Neko was asked to remove them", func() bool { return len(n.Viewers()) == maxPending+1 })
	if _, err := g.OpenView(session, "next", 0); !errors.Is(err, browserhost.ErrRefused) || !strings.Contains(err.Error(), "LIMIT") {
		t.Fatalf("a viewer while %d accounts wait: %v", maxPending, err)
	}
	n.SetPicture(picture(t, 32, 24))
	if _, err := live.Picture(); err != nil {
		t.Fatalf("a viewer that was there: %v", err)
	}
	n.Trouble(screentest.Remove, screentest.Fine)
	eventually(t, "the accounts are removed on a tick", func() bool {
		m.clock.Advance(tidyEvery)
		m.real.Tick()
		time.Sleep(10 * time.Millisecond)
		return len(n.Viewers()) == 1
	})
	next := watcher(t, g, session, "next")
	if _, err := next.Picture(); err != nil {
		t.Fatal(err)
	}
}

// An account at Neko whose making had no answer is removed once Neko answers again, and a viewer's next stream gets an
// account of its own.
func TestAccountOfUncertainMaking(t *testing.T) {
	g, m := connected(t)
	n := m.neko
	n.SetPicture(picture(t, 64, 48))
	p, _ := g.Profiles()
	session := g.Open(p)
	until(t, g, session, browserhost.Agent)
	n.Trouble(screentest.Create, screentest.Lose)
	n.Trouble(screentest.Remove, screentest.Refuse)
	ann := watcher(t, g, session, "ann")
	if _, err := ann.Picture(); err == nil {
		t.Fatal("a picture without an account")
	}
	if v := n.Viewers(); len(v) != 1 {
		t.Fatalf("viewers %v, want the one that was made", v)
	}
	n.Trouble(screentest.Remove, screentest.Fine) // nothing else happens that would make the host remove it
	eventually(t, "the account is removed on a tick", func() bool {
		m.clock.Advance(tidyEvery)
		m.real.Tick()
		time.Sleep(10 * time.Millisecond)
		return len(n.Viewers()) == 0
	})
	n.Trouble(screentest.Create, screentest.Fine)
	ann = watcher(t, g, session, "ann")
	if _, err := ann.Picture(); err != nil || len(n.Viewers()) != 1 {
		t.Fatalf("a new stream: %v, viewers %v", err, n.Viewers())
	}
}

// A viewer whose lease is over stays ended, also when an answer, an Open or a picture comes before the tick has seen
// that.
func TestAnEndedLeaseStaysEnded(t *testing.T) {
	for _, late := range []string{"answer", "open", "picture"} {
		t.Run(late, func(t *testing.T) {
			w := newWire(t, nil)
			w.runs("p", 1, "a")
			w.h.mu.Lock()
			now := w.h.cfg.Now()
			v := &viewer{id: "v", profile: "p", session: "a", number: 1, until: now - time.Millisecond, granted: time.Minute,
				questions: []question{{id: 99, at: now - 10*time.Second}}} // its answer would still count
			w.h.viewers[v.id] = v
			w.h.mu.Unlock()
			switch late {
			case "answer":
				w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Renewed{Renewed: &v1.RenewResult{RequestId: 99,
					Lease: durationpb.New(time.Minute)}}})
			case "open":
				w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Open{Open: &v1.Open{StreamId: 1, Kind: v1.Open_KIND_VIEW,
					ViewerId: v.id, Profile: &v1.Held{ProfileId: "p", Number: 1}}}})
				r := w.next("a refusal", func(f *v1.HostFrame) bool { return f.GetRefused() != nil }).GetRefused()
				if r.GetReason() != v1.Closed_REASON_VIEWER {
					t.Errorf("refused with %v", r.GetReason())
				}
			case "picture":
				if w.h.leased(v) {
					t.Error("a picture is sent after the lease")
				}
			}
			w.h.mu.Lock()
			defer w.h.mu.Unlock()
			if !v.ended || v.until != 0 {
				t.Errorf("the viewer goes on until %v", v.until)
			}
		})
	}
}

// A picture larger than a screen is dropped before it is sent on, whatever its file's size, and the next one comes.
func TestPictureTooLarge(t *testing.T) {
	g, m := connected(t)
	huge := picture(t, 16, 16)
	i := bytes.Index(huge, []byte{0xff, 0xc0}) // the frame's header: length, precision, height, width
	if i < 0 {
		t.Fatal("no frame header")
	}
	copy(huge[i+5:], []byte{0xff, 0xff, 0xff, 0xff})
	m.neko.SetPicture(huge)
	p, _ := g.Profiles()
	session := g.Open(p)
	until(t, g, session, browserhost.Agent)
	ann := watcher(t, g, session, "ann")
	asked := m.neko.Asked()
	eventually(t, "the screen is looked at", func() bool { return m.neko.Asked() > asked+1 })
	m.neko.SetPicture(picture(t, 64, 48))
	first, err := ann.Picture()
	if err != nil || first.GetWidth() != 64 || first.GetCounter() != 1 {
		t.Fatalf("the first picture: %dx%d, number %d, %v", first.GetWidth(), first.GetHeight(), first.GetCounter(), err)
	}
}

// Neko takes control away a few seconds after a viewer's WebSocket ended, unless another one came. A viewer in control
// whose stream is opened anew, or who takes over again at once after a hand-back, still types after that time.
func TestControlOutlastsAStream(t *testing.T) {
	const gone = 100 * time.Millisecond
	typesLater := func(t *testing.T, m *machine, ann *browserhost.Stream) {
		t.Helper()
		if _, err := ann.Picture(); err != nil { // the stream is there
			t.Fatal(err)
		}
		time.Sleep(3 * gone) // longer than Neko counts the WebSocket before as there
		if err := ann.Input(key('b')); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the key arrives", func() bool {
			return slices.ContainsFunc(m.neko.Typed(), func(e screentest.Event) bool { return string(e.Payload) == `{"keysym":98}` })
		})
	}
	t.Run("its stream is opened anew", func(t *testing.T) {
		g, m, session, ann := takenOver(t)
		m.neko.SetGone(gone)
		again := watcher(t, g, session, "ann")
		closedBy(t, ann, "ENDED")
		typesLater(t, m, again)
	})
	t.Run("it takes over again at once", func(t *testing.T) {
		g, m, session, ann := takenOver(t)
		m.neko.SetGone(gone)
		g.HandBack(session)
		closedBy(t, ann, "NUMBER")
		until(t, g, session, browserhost.Agent)
		g.TakeOver(session, "ann")
		until(t, g, session, browserhost.Person)
		typesLater(t, m, watcher(t, g, session, "ann"))
	})
}

// The keeper's sign-in isn't cut short when the stream it was made for ends: Neko may finish a cut one after a later
// one, and that ends the later one's session. The fake finishes one that waits in Hold also when it was cut.
func TestTheKeepersSignInOutlastsAStream(t *testing.T) {
	g, m := connected(t)
	m.neko.SetPicture(picture(t, 64, 48))
	p, _ := g.Profiles()
	session := g.Open(p)
	until(t, g, session, browserhost.Agent)
	release := m.neko.Hold(screentest.Login)
	ann := watcher(t, g, session, "ann")
	eventually(t, "the keeper signs in", func() bool { return m.neko.Waiting(screentest.Login) })
	g.EndView("ann") // its stream ends while the worker still waits for Neko
	for {
		if _, err := ann.Picture(); err != nil {
			break
		}
	}
	time.Sleep(50 * time.Millisecond) // too short only hides a fault, and never makes one up
	release()
	bob := watcher(t, g, session, "bob")
	if _, err := bob.Picture(); err != nil {
		t.Fatal(err)
	}
	if n := m.neko.SignIns(screentest.KeeperName); n != 1 { // a sign-in cut short is made again
		t.Errorf("the keeper signed in %d times", n)
	}
}

// A give that Neko refuses is asked again on a tick, on the same stream: the person in control would otherwise type into
// nothing without a word.
func TestARefusedGiveIsAskedAgain(t *testing.T) {
	g, m := connected(t)
	m.neko.SetPicture(picture(t, 64, 48))
	p, _ := g.Profiles()
	session := g.Open(p)
	until(t, g, session, browserhost.Agent)
	m.neko.Trouble(screentest.Give, screentest.Refuse)
	g.TakeOver(session, "ann")
	until(t, g, session, browserhost.Person)
	ann := watcher(t, g, session, "ann")
	if _, err := ann.Picture(); err != nil { // connected, and Neko was asked to give
		t.Fatal(err)
	}
	m.neko.Trouble(screentest.Give, screentest.Fine)
	eventually(t, "Neko gives control to ann on a tick", func() bool {
		m.clock.Advance(tidyEvery)
		m.real.Tick()
		time.Sleep(10 * time.Millisecond)
		return m.neko.Host() != ""
	})
	if err := ann.Input(key('b')); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the key arrives", func() bool {
		return slices.ContainsFunc(m.neko.Typed(), func(e screentest.Event) bool { return string(e.Payload) == `{"keysym":98}` })
	})
}

// A key held down is let go when control is given anew for a viewer's new stream, also when the old stream ends only after
// the new one is connected: here because its pictures wait for a gateway that doesn't read them.
func TestAKeyHeldIsLetGoOverANewStream(t *testing.T) {
	g, m, session, _ := takenOver(t)
	var noise [4][]byte // pictures that differ and don't shrink, so that the old stream's window fills
	for i := range noise {
		img := image.NewGray(image.Rect(0, 0, 1024, 768))
		_, _ = rand.Read(img.Pix)
		var b bytes.Buffer
		if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: 90}); err != nil {
			t.Fatal(err)
		}
		noise[i] = b.Bytes()
	}
	done := make(chan struct{})
	changing := make(chan struct{})
	go func() {
		defer close(changing)
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			case <-time.After(50 * time.Millisecond):
				m.neko.SetPicture(noise[i%len(noise)])
			}
		}
	}()
	time.Sleep(5 * time.Second) // ann's first stream reads nothing
	again := watcher(t, g, session, "ann")
	close(done)
	<-changing
	if _, err := again.Picture(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the key that ann held is let go", func() bool { return len(m.neko.Held()) == 0 })
}
