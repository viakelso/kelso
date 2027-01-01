package screen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/browser/internal/screen/screentest"
)

func key(sym uint32, down bool) *v1.Input {
	return &v1.Input{Event: &v1.Input_Key_{Key: &v1.Input_Key{Keysym: sym, Down: down}}}
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("never:", what)
}

// Only the viewer that was given control types, also when another one sends input over its own WebSocket; a removed
// viewer can do nothing any more.
func TestViewers(t *testing.T) {
	n := screentest.New(t)
	ctx := t.Context()
	if _, err := Login(ctx, n.Dial, screentest.KeeperName, "wrong"); !errors.Is(err, ErrNeko) {
		t.Fatalf("a wrong password: %v", err)
	}
	k, err := Login(ctx, n.Dial, screentest.KeeperName, screentest.KeeperPassword)
	if err != nil {
		t.Fatal(err)
	}
	a, b := k.Account(), k.Account()
	for _, v := range []*Viewer{a, b} {
		if err := k.Make(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	if got := n.Viewers(); len(got) != 2 || a.Name() == b.Name() {
		t.Fatalf("viewers %v, names %q and %q", got, a.Name(), b.Name())
	}

	n.SetPicture([]byte("a picture"))
	if p, err := a.Picture(ctx); err != nil || string(p) != "a picture" {
		t.Fatalf("picture %q, %v", p, err)
	}
	n.SetPicture(bytes.Repeat([]byte("x"), MaxPicture+1))
	if _, err := a.Picture(ctx); !errors.Is(err, ErrNeko) {
		t.Fatalf("a picture that is too large: %v", err)
	}

	if err := a.Input(ctx, key('a', true)); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("input before its WebSocket: %v", err)
	}
	for _, v := range []*Viewer{a, b} {
		if _, err := v.Connect(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Input(ctx, key('a', true)); err != nil {
		t.Fatal(err)
	}
	until(t, "Neko drops input without control", func() bool { return len(n.Dropped()) == 1 })
	if err := k.Give(ctx, a); err != nil {
		t.Fatal(err)
	}
	for _, v := range []*Viewer{b, a} {
		if err := v.Input(ctx, key('b', true)); err != nil {
			t.Fatal(err)
		}
	}
	until(t, "the input of the viewer in control arrives", func() bool { return len(n.Typed()) == 1 })
	until(t, "the other's is dropped", func() bool { return len(n.Dropped()) == 2 })
	if e := n.Typed()[0]; e.Viewer != a.Name() || e.Event != "control/keydown" || string(e.Payload) != `{"keysym":98}` {
		t.Fatalf("typed %+v", e)
	}

	if err := k.Reset(ctx); err != nil || n.Host() != "" {
		t.Fatalf("reset: %v, host %q", err, n.Host())
	}
	if err := k.Remove(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := n.Viewers(); !slices.Equal(got, []string{b.Name()}) {
		t.Fatalf("viewers after a removal: %v", got)
	}
	if _, err := a.Picture(ctx); !errors.Is(err, ErrNeko) {
		t.Fatalf("a removed viewer's picture: %v", err)
	}
	if err := k.Give(ctx, a); !errors.Is(err, ErrNeko) {
		t.Fatalf("control for a removed viewer: %v", err)
	}
	a.Close()
	if err := a.Input(ctx, key('c', true)); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("a closed viewer's input: %v", err)
	}
	if _, err := a.Connect(ctx); err == nil {
		t.Fatal("a removed viewer connects again")
	}
}

// Neko ends the keeper's session when the keeper signs in again, also with a sign-in that it finished after a later
// one. The keeper then signs in anew, and what it asked is done.
func TestTheKeeperSignsInAgain(t *testing.T) {
	n := screentest.New(t)
	ctx := t.Context()
	k, err := Login(ctx, n.Dial, screentest.KeeperName, screentest.KeeperPassword)
	if err != nil {
		t.Fatal(err)
	}
	a := k.Account()
	n.SignInAgain(screentest.KeeperName)
	if err := k.Make(ctx, a); err != nil {
		t.Fatal(err)
	}
	n.SignInAgain(screentest.KeeperName)
	if err := k.Remove(ctx, a); err != nil || len(n.Viewers()) != 0 {
		t.Fatalf("%v, viewers %v", err, n.Viewers())
	}
}

// A viewer's new WebSocket ends the one before; closing the one before then leaves the new one open.
func TestAWebSocketInPlaceOfAnother(t *testing.T) {
	n := screentest.New(t)
	ctx := t.Context()
	k, err := Login(ctx, n.Dial, screentest.KeeperName, screentest.KeeperPassword)
	if err != nil {
		t.Fatal(err)
	}
	a := k.Account()
	if err := k.Make(ctx, a); err != nil {
		t.Fatal(err)
	}
	before, err := a.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// As a stream's WebSocket comes long after the one before. Otherwise Neko may take the first in after the second, and
	// end the second.
	until(t, "Neko has the first WebSocket", func() bool { return n.Connected(a.Name()) })
	if _, err := a.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	before()
	if err := k.Give(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := a.Input(ctx, key('a', true)); err != nil {
		t.Fatal(err)
	}
	until(t, "the input arrives", func() bool { return len(n.Typed()) == 1 })
}

// A WebSocket whose dial ends after its stream did, and after the next stream's WebSocket was opened, doesn't take that
// one's place: Neko already ended it for the newer one.
func TestALateWebSocketTakesNoPlace(t *testing.T) {
	n := screentest.New(t)
	ctx := t.Context()
	k, err := Login(ctx, n.Dial, screentest.KeeperName, screentest.KeeperPassword)
	if err != nil {
		t.Fatal(err)
	}
	a := k.Account()
	if err := k.Make(ctx, a); err != nil {
		t.Fatal(err)
	}
	old, cancel := context.WithCancel(ctx)
	late, err := a.connect(old)
	if err != nil {
		t.Fatal(err)
	}
	until(t, "Neko has the late WebSocket", func() bool { return n.Connected(a.Name()) }) // its dial was the first
	// The next stream's.
	if _, err := a.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := a.use(old, late); err == nil {
		t.Error("the late WebSocket is taken")
	}
	if err := k.Give(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := a.Input(ctx, key('a', true)); err != nil {
		t.Fatal(err)
	}
	until(t, "the input arrives", func() bool { return len(n.Typed()) == 1 })
}

// An account whose making had no answer may be there: it keeps its name, so that it can be removed. Removing one that
// isn't there succeeds, and one that Neko doesn't remove stays to be removed.
func TestAccountsOfUncertainMaking(t *testing.T) {
	n := screentest.New(t)
	ctx := t.Context()
	k, err := Login(ctx, n.Dial, screentest.KeeperName, screentest.KeeperPassword)
	if err != nil {
		t.Fatal(err)
	}
	n.Trouble(screentest.Create, screentest.Lose)
	a := k.Account()
	if err := k.Make(ctx, a); err == nil {
		t.Fatal("a making without an answer succeeds")
	}
	if got := n.Viewers(); !slices.Equal(got, []string{a.Name()}) {
		t.Fatalf("viewers %v, want the one that was made", got)
	}
	n.Trouble(screentest.Remove, screentest.Refuse)
	if err := k.Remove(ctx, a); !errors.Is(err, ErrNeko) {
		t.Fatalf("a refused removal: %v", err)
	}
	n.Trouble(screentest.Remove, screentest.Fine)
	if err := k.Remove(ctx, a); err != nil || len(n.Viewers()) != 0 {
		t.Fatalf("removal: %v, viewers %v", err, n.Viewers())
	}
	n.Trouble(screentest.Create, screentest.Refuse)
	b := k.Account()
	if err := k.Make(ctx, b); err == nil {
		t.Fatal("a refused making succeeds")
	}
	if err := k.Remove(ctx, b); err != nil {
		t.Fatalf("removing an account that isn't there: %v", err)
	}
}

// What a viewer may do becomes Neko's events, and what Neko would take for something else doesn't pass.
func TestEvents(t *testing.T) {
	pointer := func(x, y, button uint32, down bool) *v1.Input {
		return &v1.Input{Event: &v1.Input_Pointer_{Pointer: &v1.Input_Pointer{X: x, Y: y, Button: button, Down: down}}}
	}
	wheel := func(dx, dy int32) *v1.Input {
		return &v1.Input{Event: &v1.Input_Wheel_{Wheel: &v1.Input_Wheel{Dx: dx, Dy: dy}}}
	}
	for _, c := range []struct {
		in            *v1.Input
		event, fields string
	}{
		{key(65, true), "control/keydown", `{"keysym":65}`},
		{key(65, false), "control/keyup", `{"keysym":65}`},
		{pointer(10, 20, 0, false), "control/move", `{"x":10,"y":20}`},
		{pointer(10, 20, 1, true), "control/buttondown", `{"code":1,"x":10,"y":20}`},
		{pointer(10, 20, 3, false), "control/buttonup", `{"code":3,"x":10,"y":20}`},
		{pointer(10, 20, 4, true), "", ""}, // the wheel's button: steps without a bound
		{wheel(0, -3), "control/scroll", `{"delta_x":0,"delta_y":-3}`},
		{wheel(1<<30, -1<<30), "control/scroll", `{"delta_x":10,"delta_y":-10}`},
		{wheel(0, 0), "", ""}, // Neko would scroll by the pointer's place
		{&v1.Input{}, "", ""},
	} {
		event, payload := neko(c.in)
		fields := ""
		if payload != nil {
			b, _ := json.Marshal(payload)
			fields = string(b)
		}
		if event != c.event || fields != c.fields {
			t.Errorf("%v: %q %s, want %q %s", c.in, event, fields, c.event, c.fields)
		}
	}
}

// A picture is passed on only within the size of a screen, in each direction and in pixels.
func TestFits(t *testing.T) {
	for _, c := range []struct {
		w, h int
		ok   bool
	}{{1, 1, true}, {1920, 1080, true}, {MaxSide, MaxPixels / MaxSide, true}, {0, 10, false}, {10, -1, false},
		{MaxSide + 1, 1, false}, {1, MaxSide + 1, false}, {MaxSide, MaxSide, false}, {65535, 65535, false}} {
		if Fits(c.w, c.h) != c.ok {
			t.Errorf("%dx%d: %v", c.w, c.h, !c.ok)
		}
	}
}
