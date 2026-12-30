package files_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
)

// noScreen is the screener of fetches that carry only binary content.
type noScreen struct{}

func (noScreen) ScreenItems(_ context.Context, _ core.Principal, _ core.SessionRef, _ core.OpDef, items json.RawMessage,
	_ pipeline.ScreenOpts) (pipeline.Screened, error) {
	var doc struct {
		Content struct{ Text string } `json:"content"`
	}
	if json.Unmarshal(items, &doc) != nil || doc.Content.Text != "" {
		return pipeline.Screened{}, errors.New("screened binary content")
	}
	return pipeline.Screened{Output: items}, nil // the file name alone (Content-Disposition)
}

// real rebuilds the env's Fetcher with the real sniffer, content gate and deliverer under a files section.
func (e *fetchEnv) real(t *testing.T, filesSection string) {
	t.Helper()
	d, err := policy.ParseDocument([]byte("version: 1\n" + filesSection))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Compile(d)
	if err != nil {
		t.Fatal(err)
	}
	dl, err := files.NewDeliverer(files.DelivererConfig{Screen: noScreen{}, Taints: e.taints, Budget: files.NewBudget(0),
		Tx: func(_ context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) }})
	if err != nil {
		t.Fatal(err)
	}
	e.f, err = files.NewFetcher(files.FetchConfig{Handles: e.h, Catalog: e.cat, Runtime: e.rt, Policy: e.policy,
		Approvals: e.appr, Holds: e.holds, Taints: e.taints, Deliverer: dl, Sniffer: files.Sniffer{},
		Audit: e.audit(t, func(_ context.Context, en core.AuditEntry) error {
			e.mu.Lock()
			e.entries = append(e.entries, en)
			e.mu.Unlock()
			return nil
		}),
		Clock: e.clock,
		Content: &files.Content{Rules: rulesFunc(func(con core.ConnectionRef) policy.FileRules {
			return pol.FileRulesFor(con.Label, con.ID)
		})}})
	if err != nil {
		t.Fatal(err)
	}
}

// dropWriter is a client that goes away after n bytes.
type dropWriter struct {
	*httptest.ResponseRecorder
	n int
}

func (w *dropWriter) Write(b []byte) (int, error) {
	if w.Body.Len()+len(b) > w.n {
		return 0, errors.New("client gone")
	}
	return w.ResponseRecorder.Write(b)
}

var pngHead = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR")

// A client that disconnects halfway through a binary file from an untrusted author leaves its session high: the
// taint was committed before the headers.
func TestFetchHalfReadKeepsTaint(t *testing.T) {
	e := newFetchEnv(t)
	e.real(t, "")
	body := append(bytes.Clone(pngHead), make([]byte, 3<<20)...)
	e.info.Type, e.info.Size, e.body = "image/png", int64(len(body)), body
	id := e.handle(t, "")
	w := &dropWriter{ResponseRecorder: httptest.NewRecorder(), n: 1 << 20}
	err := e.f.Fetch(context.Background(), w, e.p, id)
	if !errors.Is(err, files.ErrCut) || w.Body.Len() == 0 {
		t.Fatalf("%v after %d bytes", err, w.Body.Len())
	}
	if e.taints.cur != core.TaintHigh {
		t.Fatalf("session %s", e.taints.cur)
	}
	if en := e.lastEvent(); en.Fields["outcome"] != string(core.FileFailed) {
		t.Fatalf("entry %+v", en)
	}
}

// A resources/read whose transfer fails after the taint commit leaves the session tainted; one whose metadata
// declares more than the blob limit is refused before the file step.
func TestFetchBlob(t *testing.T) {
	e := newFetchEnv(t)
	e.real(t, "")
	body := append(bytes.Clone(pngHead), make([]byte, 4096)...)
	e.info.Type, e.info.Size, e.body = "image/png", int64(len(body)), body
	id := e.handle(t, "")
	b, err := e.f.Blob(context.Background(), e.p, id, 8<<20)
	if err != nil || !bytes.Equal(b.Data, body) || b.Type != "image/png" || e.taints.cur != core.TaintHigh {
		t.Fatalf("blob %v %q %s", err, b.Type, e.taints.cur)
	}

	e = newFetchEnv(t)
	e.real(t, "")
	e.info.Type, e.info.Size, e.body = "image/png", int64(len(body)), body
	id = e.handle(t, "")
	e.body = body[:len(body)-10] // the broker ends early: the trailer won't match
	if _, err := e.f.Blob(context.Background(), e.p, id, 8<<20); err == nil {
		t.Fatal("a cut transfer answered")
	}
	if e.taints.cur != core.TaintHigh {
		t.Fatalf("after a failed read: session %s", e.taints.cur)
	}

	// 6 MiB through the real deliverer: binary over the scan limit, streamed into the blob whole.
	e = newFetchEnv(t)
	e.real(t, "")
	six := append(bytes.Clone(pngHead), bytes.Repeat([]byte{0xA5, 0x00, 0x5A, 0xFF}, 6<<20/4)...)
	e.info.Type, e.info.Size, e.body = "image/png", int64(len(six)), six
	id = e.handle(t, "")
	b, err = e.f.Blob(context.Background(), e.p, id, 8<<20)
	if err != nil || len(b.Data) != len(six) || sha256.Sum256(b.Data) != sha256.Sum256(six) || b.Sent.Withheld ||
		e.taints.cur != core.TaintHigh {
		t.Fatalf("6 MiB blob: %v, %d bytes, withheld %v, session %s", err, len(b.Data), b.Sent.Withheld, e.taints.cur)
	}

	e = newFetchEnv(t)
	e.real(t, "")
	big := int64(9 << 20)
	e.info.Type, e.info.Size = "application/pdf", big
	id = e.handle(t, "")
	_, err = e.f.Blob(context.Background(), e.p, id, 8<<20)
	if kelso.CodeOf(err) != problem.FileTooLargeForMCP || e.taints.cur != core.TaintNone {
		t.Fatalf("9 MiB: %v, session %s", err, e.taints.cur)
	}
	if en := e.lastEvent(); en.Event != audit.EventFileRefused || en.Fields["grant"] != nil {
		t.Fatalf("entry %+v", en)
	}
}

// The allowlist after the sniff: an archive declared as text is refused (not failed) and nothing is written; a
// declared text file that sniffs binary is cut under files.binary: ask.
func TestFetchTypeAfterSniff(t *testing.T) {
	cases := []struct {
		name, section string
		body          []byte
	}{
		{"zip as text", "", []byte("PK\x03\x04\x14\x00\x00\x00\x08\x00" + string(make([]byte, 64)))},
		{"png as text under binary ask", "files:\n  binary: ask\n", append(bytes.Clone(pngHead), make([]byte, 64)...)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newFetchEnv(t)
			e.real(t, tc.section)
			e.info.Type, e.info.Size, e.body = "text/plain", int64(len(tc.body)), tc.body
			id := e.handle(t, "")
			w := httptest.NewRecorder()
			err := e.f.Fetch(context.Background(), w, e.p, id)
			if kelso.CodeOf(err) != problem.FileTypeRefused || w.Body.Len() != 0 || w.Code != http.StatusOK && w.Code != 0 ||
				len(w.Header()) != 0 {
				t.Fatalf("%v, %d bytes, %v", err, w.Body.Len(), w.Header())
			}
			// The file step was sent: file.fetched with outcome refused, never naming the file.
			en := e.lastEvent()
			f, _ := en.Fields["file"].(audit.File)
			if en.Event != audit.EventFileFetched || en.Fields["outcome"] != string(core.FileRefused) || f.Name != nil {
				t.Fatalf("entry %+v", en)
			}
			if e.taints.cur != core.TaintNone {
				t.Fatalf("session %s", e.taints.cur)
			}
		})
	}
}
