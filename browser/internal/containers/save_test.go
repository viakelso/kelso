package containers

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"viakelso.com/kelso/browser/internal/backend"
)

// A close response without a clean process exit, or a process exit without the response, cannot confirm a profile write.
func TestProfileSaveRequiresCloseResponseAndCleanExit(t *testing.T) {
	for _, tc := range []struct {
		name           string
		answer, failed bool
	}{
		{name: "written", answer: true},
		{name: "failed exit", answer: true, failed: true},
		{name: "no close response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ln, err := net.Listen("unix", filepath.Join(dir, string(backend.CDP)))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			proc := &process{gone: make(chan struct{})}
			mux := http.NewServeMux()
			mux.HandleFunc("/json/version", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]string{"webSocketDebuggerUrl": "ws://127.0.0.1/browser"})
			})
			mux.HandleFunc("/browser", func(w http.ResponseWriter, r *http.Request) {
				c, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer func() { _ = c.CloseNow() }()
				var command struct {
					ID     int
					Method string
				}
				if wsjson.Read(r.Context(), c, &command) != nil {
					return
				}
				if command.ID != 1 || command.Method != "Browser.close" {
					t.Error("not a graceful close")
				}
				if tc.answer {
					_ = wsjson.Write(r.Context(), c, map[string]int{"id": 1})
				}
				if tc.failed {
					proc.exit = errors.New("browser failed")
				}
				close(proc.gone)
				if tc.answer {
					_, _, _ = c.Read(r.Context())
				}
			})
			server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
			defer func() { _ = server.Close() }()
			go func() { _ = server.Serve(ln) }()
			s := &session{b: &Backend{cfg: Config{WriteTime: time.Second}}, dir: dir, browser: proc, done: make(chan struct{})}
			saved := s.write()
			if saved != (tc.answer && !tc.failed) {
				t.Fatalf("saved = %v", saved)
			}
			s.saved.Store(saved)
			if s.Saved() {
				t.Fatal("save published before the session ended")
			}
			close(s.done)
			if s.Saved() != saved {
				t.Fatal("save confirmation lost")
			}
		})
	}
}

// An unavailable debugger cannot be treated as an already-written profile.
func TestProfileSaveWithoutDebuggerIsUnconfirmed(t *testing.T) {
	s := &session{b: &Backend{}, dir: t.TempDir(), browser: &process{gone: make(chan struct{})}}
	if s.write() {
		t.Fatal("saved without a browser")
	}
}
