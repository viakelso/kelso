package screen

import (
	"bytes"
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
	a, err := k.Viewer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := k.Viewer(ctx)
	if err != nil {
		t.Fatal(err)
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
	if err := a.Input(ctx, key('c', true)); err == nil {
		t.Fatal("a removed viewer connects again")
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
