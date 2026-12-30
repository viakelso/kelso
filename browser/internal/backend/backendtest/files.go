package backendtest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/transfer"
)

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// An agent's file reaches the page, and what the page saves reaches the agent. The folder has a fixed size, and the
// profile's next session has none of it.
func (s *suite) files(t *testing.T) {
	folder := func(b backend.Browser) *transfer.Folder {
		return &transfer.Folder{Max: 4 << 30, Start: func(bool) (func(transfer.Moved) error, error) { return func(transfer.Moved) error { return nil }, nil },
			Dial: func(ctx context.Context) (net.Conn, error) { return b.Dial(ctx, backend.Files) }}
	}
	b := s.start(t, "p2", s.Site)
	f, p := folder(b), open(t, b)
	if !p.Go("http://" + s.Site + "/") {
		t.Fatal("the browser doesn't reach the allowed host")
	}
	if err := f.Upload(t.Context(), "in.txt", strings.NewReader("from the agent")); err != nil {
		t.Fatal(err)
	}
	p.JS(nil, "document.body.innerHTML = '<input type=file>'; 0")
	node := func(method string, params map[string]any) int {
		var out struct {
			Root   struct{ NodeID int }
			NodeID int
		}
		if err := json.Unmarshal(p.Call(method, params), &out); err != nil {
			t.Fatal(err)
		}
		return max(out.Root.NodeID, out.NodeID)
	}
	field := node("DOM.querySelector", map[string]any{"nodeId": node("DOM.getDocument", nil), "selector": "input"})
	p.Call("DOM.setFileInputFiles", map[string]any{"files": []string{transfer.Dir + "/in.txt"}, "nodeId": field})
	var got string
	if p.JS(&got, "document.querySelector('input').files[0].text()"); got != "from the agent" {
		t.Errorf("the page has %q", got)
	}

	p.Call("Browser.setDownloadBehavior", map[string]any{"behavior": "allow", "downloadPath": transfer.Dir})
	p.JS(nil, "{ const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob(['from the page'])); a.download = 'out.txt'; a.click(); 0 }")
	var saved bytes.Buffer
	err := transfer.ErrNotFound
	for end := time.Now().Add(20 * time.Second); errors.Is(err, transfer.ErrNotFound) && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		err = f.Download(t.Context(), "out.txt", &saved)
	}
	if err != nil || saved.String() != "from the page" {
		t.Errorf("the agent has %q, %v", saved.String(), err)
	}

	if err := f.Upload(t.Context(), "big", io.LimitReader(zeros{}, 3<<30)); !errors.Is(err, transfer.ErrFull) {
		t.Errorf("a file larger than the folder: %v", err)
	}
	if err := f.Upload(t.Context(), "after", strings.NewReader("fits")); err != nil {
		t.Errorf("what didn't fit still takes the room: %v", err)
	}

	stop(t, b)
	b = s.start(t, "p2")
	for _, name := range []string{"in.txt", "out.txt", "after"} {
		if err := folder(b).Download(t.Context(), name, io.Discard); !errors.Is(err, transfer.ErrNotFound) {
			t.Errorf("%s in the next session: %v", name, err)
		}
	}
}
