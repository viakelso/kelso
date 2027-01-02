//go:build kelso_container && kelso_viewer_text

package containers

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/backend/backendtest"
	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/browser/internal/screen"
)

// Runs the shipped viewer script against Neko and a visible local echo field, not a keysym mock.
func TestViewerPrintableTextWithChromiumAndNeko(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	trial := NewSignInTrial(t, root, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><button onclick="document.querySelector('textarea').focus()">Focus</button><textarea autofocus style="position:fixed;left:0;top:80px;width:95%;height:220px;font:24px monospace" oninput="document.querySelector('pre').textContent=this.value"></textarea><input type="password" style="position:fixed;top:400px"><pre style="position:fixed;top:330px"></pre>`)
	}))
	b, err := trial.Start(t.Context(), backend.Spec{Profile: "text", Hosts: []string{"site.test:8000"}, Until: deadline.Now() + 10*time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Stop(t.Context()) })
	page := backendtest.Open(t, func(ctx context.Context) (net.Conn, error) { return b.Dial(ctx, backend.CDP) })
	if !page.Go("http://site.test:8000/") {
		t.Fatal("echo page unavailable")
	}
	name, password := b.Keeper()
	keeper, err := screen.Login(t.Context(), func(ctx context.Context) (net.Conn, error) { return b.Dial(ctx, backend.View) }, name, password)
	if err != nil {
		t.Fatal(err)
	}
	viewer := keeper.Account()
	if err = keeper.Make(t.Context(), viewer); err != nil {
		t.Fatal(err)
	}
	closeView, err := viewer.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer closeView()
	if err = keeper.Give(t.Context(), viewer); err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(filepath.Join(root, "gateway/internal/browsers/viewer.html"))
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(root, "gateway/internal/browsers/viewer.js"))
	if err != nil {
		t.Fatal(err)
	}
	var resets atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/resets", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(resets.Load()) })
	mux.HandleFunc("/viewer", func(w http.ResponseWriter, r *http.Request) {
		s := strings.ReplaceAll(string(html), "{{SCRIPT}}", string(script))
		s = strings.ReplaceAll(s, "{{STYLE}}", "")
		s = strings.ReplaceAll(s, "{{.Socket}}", "ws://"+r.Host+"/socket")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, s) //nolint:gosec // the loopback test server serves the checked-in viewer and its own socket address
	})
	mux.HandleFunc("/socket", func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		if keeper.Give(r.Context(), viewer) != nil {
			return
		}
		defer func() { _ = keeper.Reset(t.Context()); resets.Add(1) }()
		var first json.RawMessage
		if wsjson.Read(r.Context(), c, &first) != nil {
			return
		}
		if wsjson.Write(r.Context(), c, map[string]any{"control": true, "any_character": trial.AnyCharacter(), "ends_at": time.Now().Add(time.Minute).Format(time.RFC3339)}) != nil {
			return
		}
		go func() {
			for {
				pic, e := viewer.Picture(r.Context())
				if e != nil {
					return
				}
				cfg, e := jpeg.DecodeConfig(bytes.NewReader(pic))
				if e != nil {
					return
				}
				frame := make([]byte, 16+len(pic))
				binary.BigEndian.PutUint32(frame, uint32(cfg.Width))
				binary.BigEndian.PutUint32(frame[4:], uint32(cfg.Height))
				binary.BigEndian.PutUint64(frame[8:], 1)
				copy(frame[16:], pic)
				if c.Write(r.Context(), websocket.MessageBinary, frame) != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
		for {
			var m struct{ Input json.RawMessage }
			if wsjson.Read(r.Context(), c, &m) != nil {
				return
			}
			if m.Input != nil {
				var in v1.Input
				if protojson.Unmarshal(m.Input, &in) != nil {
					return
				}
				if viewer.Input(r.Context(), &in) != nil {
					return
				}
			}
		}
	})
	mux.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		field := "textarea"
		if r.URL.Query().Get("field") == "password" {
			field = "input"
		}
		page.JS(nil, `for(const f of document.querySelectorAll('textarea,input'))f.value='';document.querySelector('pre').textContent='';document.querySelector(%q).focus()`, field)
		w.WriteHeader(204)
	})
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		var exact bool
		// Compare inside the browser; neither test errors nor output contain the typed text.
		mode := r.URL.Query().Get("mode")
		if mode == "keys" {
			want, _ := json.Marshal(r.URL.Query().Get("want"))
			page.JS(&exact, `document.activeElement.value===%s`, want)
			_ = json.NewEncoder(w).Encode(exact)
			return
		}
		page.JS(&exact, `(()=>{const mode=%q;const want=mode==='single'?'a':Array.from({length:95},(_,i)=>String.fromCharCode(i+32)).join('')+(mode==='suffix'?'a':'');return document.querySelector('textarea').value===want && document.querySelector('pre').textContent===want})()`, mode)
		_ = json.NewEncoder(w).Encode(exact)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	cmd := exec.CommandContext(t.Context(), "node", filepath.Join(root, "browser/internal/containers/testdata/viewer-text.cjs"), root, server.URL) //nolint:gosec // fixed checked-in test driver and loopback server, without a shell
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("rendered text regression: %v; %s", e, out)
	}
}
