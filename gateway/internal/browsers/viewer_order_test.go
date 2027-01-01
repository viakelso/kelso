package browsers

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

// Coalescing cannot move an earlier position behind a later key, wheel or button event.
func TestViewerInputKeepsMoveBeforeOtherInput(t *testing.T) {
	for _, kind := range []string{"key", "wheel", "button"} {
		t.Run(kind, func(t *testing.T) {
			w, con, _ := browsing(t)
			r := w.remote(con, nil)
			st, carried := r.stream()
			defer st.Close(v1.Closed_REASON_ENDED)
			server := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, req *http.Request) {
				socket, err := websocket.Accept(out, req, nil)
				if err != nil {
					return
				}
				defer func() { _ = socket.CloseNow() }()
				var awaiting atomic.Uint64
				fromViewer(socket, st, true, &awaiting)
			}))
			defer server.Close()
			socket, _, err := websocket.Dial(w.ctx, server.URL, nil) //nolint:bodyclose // websocket closes the response
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = socket.CloseNow() }()
			write := func(input map[string]any) {
				t.Helper()
				if err := wsjson.Write(w.ctx, socket, map[string]any{"input": input}); err != nil {
					t.Fatal(err)
				}
			}
			write(map[string]any{"pointer": map[string]any{"x": 1, "y": 1}})
			if _, err := carried.Receive(); err != nil {
				t.Fatal(err)
			}
			write(map[string]any{"pointer": map[string]any{"x": 2, "y": 2}})
			event := map[string]any{"key": map[string]any{"keysym": 97, "down": true}}
			switch kind {
			case "wheel":
				event = map[string]any{"wheel": map[string]any{"dy": 120}}
			case "button":
				event = map[string]any{"pointer": map[string]any{"x": 3, "y": 3, "button": 1, "down": true}}
			}
			write(event)
			frame, err := carried.Receive()
			if err != nil {
				t.Fatal(err)
			}
			if point := frame.GetInput().GetPointer(); point == nil || point.Button != 0 || point.X != 2 {
				t.Fatalf("%s overtook the held move: %v", kind, frame)
			}
			frame, err = carried.Receive()
			if err != nil {
				t.Fatal(err)
			}
			input := frame.GetInput()
			if kind == "key" && input.GetKey() == nil || kind == "wheel" && input.GetWheel() == nil || kind == "button" && input.GetPointer().GetButton() != 1 {
				t.Fatalf("lost %s after the move: %v", kind, frame)
			}
		})
	}
}
