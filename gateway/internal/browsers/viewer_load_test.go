package browsers

import (
	"encoding/binary"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	browsertest "viakelso.com/kelso/browser/testkit"
)

// Pointer traffic cannot delay ordinary typing or the profile's durable end behind repeated admission checks.
func TestPersonViewerPointerLoadAndTyping(t *testing.T) {
	w, _, con := personWorld(t)
	beginPerson(w, con)
	url, client := w.serve()
	fake := browsertest.FakeBrowser(t, w.clock, url, client)
	eventuallyPerson(w, "the worker's human browser", func() bool { return w.row(deref(w.wanted(con).SessionID)).State == statePerson })
	grant, _ := viewerSecret(w, con)
	view := openPersonViewer(w, personWeb(w), grant)
	defer func() { _ = view.CloseNow() }()
	go func() {
		for {
			typ, picture, err := view.Read(w.ctx)
			if err != nil {
				return
			}
			if typ == websocket.MessageBinary && len(picture) >= 16 {
				if wsjson.Write(w.ctx, view, map[string]string{"ack": strconv.FormatUint(binary.BigEndian.Uint64(picture[8:16]), 10)}) != nil {
					return
				}
			}
		}
	}()
	stop, done := make(chan struct{}), make(chan struct{})
	defer close(stop)
	var offered atomic.Int64
	start := time.Now()
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second / 120)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				if wsjson.Write(w.ctx, view, map[string]any{"input": map[string]any{"pointer": map[string]any{"x": 10, "y": 20}}}) != nil {
					return
				}
				offered.Add(1)
			}
		}
	}()
	time.Sleep(time.Second)
	typed := time.Now()
	for range 200 {
		for _, down := range []bool{true, false} {
			if err := wsjson.Write(w.ctx, view, map[string]any{"input": map[string]any{"key": map[string]any{"keysym": 97, "down": down}}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	eventuallyPerson(w, "200 characters", func() bool { _, keys := fake.InputCounts(con); return keys == 200 })
	typing := time.Since(typed)
	moves, _ := fake.InputCounts(con)
	span := time.Since(start)
	ending := time.Now()
	if _, err := w.s().EndSignIn(w.ctx, w.owner, con); err != nil {
		t.Fatal(err)
	}
	eventuallyPerson(w, "the saved end under pointer traffic", func() bool {
		state, err := w.s().SignInSession(w.ctx, w.owner, con)
		return err == nil && state.State == stateEnded && state.Saved
	})
	t.Logf("offered %.1f moves/s; worker received %.1f moves/s; 200 characters %s; confirmed end %s", float64(offered.Load())/span.Seconds(), float64(moves)/span.Seconds(), typing, time.Since(ending))
	if float64(moves)/span.Seconds() > 25 {
		t.Error("pointer moves were not bounded")
	}
	if typing > 10*time.Second {
		t.Fatal("typing stalled behind pointer traffic")
	}
	_ = view.CloseNow()
	<-done
}
