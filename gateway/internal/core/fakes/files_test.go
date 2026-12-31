package fakes

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

func TestFileHandles(t *testing.T) {
	ctx := context.Background()
	clk := &fixedClock{t: time.Unix(1_760_000_000, 0)}
	f := &FileHandles{Clock: clk}
	chain := core.Chain{IDs: []core.PrincipalID{"usr_1", "agt_1"}, Hash: [32]byte{1}}
	spec := core.FileHandleSpec{Call: "call_1", Chain: chain, DPoPJKT: "jkt", InputSealed: []byte("sealed"),
		Fingerprint: core.FileFingerprint{Size: 3}, ExpiresAt: clk.t.Add(core.FileHandleTTL)}
	if _, err := f.Create(ctx, nil, "wsp_a", core.FileHandleSpec{Chain: chain, ExpiresAt: clk.t.Add(time.Hour)}); err == nil {
		t.Fatal("a handle past the TTL was created")
	}
	h, err := f.Create(ctx, nil, "wsp_a", spec)
	if err != nil || !strings.HasPrefix(string(h.ID), "fh_") || h.URL() != "/v1/files/"+string(h.ID) {
		t.Fatalf("Create = %+v, %v", h, err)
	}
	other := core.Chain{IDs: []core.PrincipalID{"usr_1", "agt_2"}, Hash: [32]byte{2}}
	for name, call := range map[string]func() error{
		"other chain": func() error {
			_, err := f.Claim(ctx, core.Principal{Workspace: "wsp_a", Chain: other}, h.ID, "jkt")
			return err
		},
		"other key": func() error {
			_, err := f.Claim(ctx, core.Principal{Workspace: "wsp_a", Chain: chain}, h.ID, "jkt2")
			return err
		},
		"other workspace": func() error {
			_, err := f.Claim(ctx, core.Principal{Workspace: "wsp_b", Chain: chain}, h.ID, "jkt")
			return err
		},
		"unknown": func() error {
			_, err := f.Claim(ctx, core.Principal{Workspace: "wsp_a", Chain: chain}, "fh_x", "jkt")
			return err
		},
	} {
		if kelso.CodeOf(call()) != problem.NotFound {
			t.Errorf("%s: not not_found", name)
		}
	}
	for i := 1; i <= core.FileHandleMaxAttempts; i++ {
		c, err := f.Claim(ctx, core.Principal{Workspace: "wsp_a", Chain: chain}, h.ID, "jkt")
		if err != nil || c.Attempt != i || string(c.InputSealed) != "sealed" {
			t.Fatalf("attempt %d: %+v %v", i, c, err)
		}
		want := problem.Conflict // an attempt is open
		if i == core.FileHandleMaxAttempts {
			want = problem.FileHandleGone // and none is left
		}
		if _, err := f.Claim(ctx, core.Principal{Workspace: "wsp_a", Chain: chain}, h.ID, "jkt"); kelso.CodeOf(err) != want {
			t.Fatalf("a concurrent claim of attempt %d: %v", i, err)
		}
		if err := f.Finish(ctx, "wsp_a", h.ID, i+1, core.FileDelivered); kelso.CodeOf(err) != problem.Conflict {
			t.Fatalf("finishing an attempt that isn't open: %v", err)
		}
		if err := f.Finish(ctx, "wsp_a", h.ID, i, core.FileFailed); err != nil {
			t.Fatal(err)
		}
		if err := f.Finish(ctx, "wsp_a", h.ID, i, core.FileFailed); kelso.CodeOf(err) != problem.Conflict {
			t.Fatalf("finishing an attempt twice: %v", err)
		}
	}
	if _, err := f.Claim(ctx, core.Principal{Workspace: "wsp_a", Chain: chain}, h.ID, "jkt"); kelso.CodeOf(err) != problem.FileHandleGone {
		t.Fatalf("a fourth attempt: %v", err)
	}

	h2, _ := f.Create(ctx, nil, "wsp_a", spec)
	c2, err := f.Claim(ctx, core.Principal{Workspace: "wsp_a", Chain: chain}, h2.ID, "jkt")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Finish(ctx, "wsp_a", h2.ID, c2.Attempt, core.FileDelivered); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Claim(ctx, core.Principal{Workspace: "wsp_a", Chain: chain}, h2.ID, "jkt"); kelso.CodeOf(err) != problem.FileHandleGone {
		t.Fatalf("a used handle: %v", err)
	}
	if got := f.Outcomes(h2.ID); !slices.Equal(got, []core.FileOutcome{core.FileDelivered}) {
		t.Fatalf("outcomes %v", got)
	}

	h3, _ := f.Create(ctx, nil, "wsp_a", spec)
	clk.t = clk.t.Add(core.FileHandleTTL)
	if _, err := f.Claim(ctx, core.Principal{Workspace: "wsp_a", Chain: chain}, h3.ID, "jkt"); kelso.CodeOf(err) != problem.FileHandleGone {
		t.Fatalf("an expired handle: %v", err)
	}
}

// TestFileHandlesOneSuccessUnderConcurrency: of many concurrent fetches of one handle, exactly one claims it at a time,
// and only one transfer is ever delivered.
func TestFileHandlesOneSuccessUnderConcurrency(t *testing.T) {
	ctx := context.Background()
	clk := &fixedClock{t: time.Unix(1_760_000_000, 0)}
	f := &FileHandles{Clock: clk}
	chain := core.Chain{IDs: []core.PrincipalID{"usr_1"}, Hash: [32]byte{1}}
	h, err := f.Create(ctx, nil, "wsp_a", core.FileHandleSpec{Chain: chain, ExpiresAt: clk.t.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var delivered, conflicts atomic.Int32
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := f.Claim(ctx, core.Principal{Workspace: "wsp_a", Chain: chain}, h.ID, "")
			if err != nil {
				if kelso.CodeOf(err) == problem.Conflict {
					conflicts.Add(1)
				}
				return
			}
			if f.Finish(ctx, "wsp_a", h.ID, c.Attempt, core.FileDelivered) == nil {
				delivered.Add(1)
			}
		}()
	}
	wg.Wait()
	if delivered.Load() != 1 {
		t.Fatalf("%d deliveries", delivered.Load())
	}
	if got := f.Outcomes(h.ID); len(got) != 1 {
		t.Fatalf("outcomes %v", got)
	}
}

func TestFileSniffer(t *testing.T) {
	var s FileSniffer
	tests := []struct {
		declared string
		head     []byte
		typ      string
		class    core.FileClass
		text     bool
	}{
		{"text/plain", []byte("hello"), "text/plain", core.FileClassText, true},
		{"application/pdf", []byte("%PDF-1.7"), "application/pdf", core.FileClassBinary, false},
		{"text/plain", []byte("<html><body>x"), "application/octet-stream", core.FileClassBinary, false},
		{"image/png", []byte("<svg xmlns='http://www.w3.org/2000/svg'>"), "application/octet-stream", core.FileClassBinary, false},
		{"text/plain", []byte{0, 1, 2, 3, 0xff}, "application/octet-stream", core.FileClassBinary, false},
		{"application/json", []byte(`{"a":1}`), "application/json", core.FileClassText, true},
		{"", nil, "application/octet-stream", core.FileClassBinary, false},
		{"bogus;;", []byte("\x89PNG\r\n\x1a\n"), "image/png", core.FileClassBinary, false},
	}
	for _, tt := range tests {
		typ, class, text := s.Class(tt.declared, tt.head)
		if typ != tt.typ || class != tt.class || text != tt.text {
			t.Errorf("Class(%q, %q) = %s %s %v", tt.declared, tt.head, typ, class, text)
		}
	}
}

func TestFileBudget(t *testing.T) {
	b := &FileBudget{Limit: 10}
	r1, err := b.Reserve("wsp_1", 6)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Reserve("wsp_1", 5); kelso.CodeOf(err) != problem.FileTooLarge {
		t.Fatalf("over budget: %v", err)
	}
	r1()
	r1()
	if b.Used() != 0 {
		t.Fatalf("used %d after release", b.Used())
	}
}

func delivery(data []byte) core.FileDelivery {
	return core.FileDelivery{Workspace: "wsp_a", Session: "ses_1", Taint: core.TaintHigh, Name: "a b.pdf",
		Type: "application/pdf", Class: core.FileClassBinary, Size: int64(len(data)), Source: NewFileSource(data)}
}

func TestFileDelivererCommitsBeforeTheFirstByte(t *testing.T) {
	data := bytes.Repeat([]byte("x"), core.FileChunk+10)
	f := &FileDeliverer{Commit: func(context.Context, core.WorkspaceID, core.SessionID, core.Taint) error { return nil }}
	w := httptest.NewRecorder()
	out, err := f.HTTP(context.Background(), w, delivery(data))
	if err != nil || out.Size != int64(len(data)) || !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatalf("HTTP = %+v, %v", out, err)
	}
	steps := f.Steps()
	if len(steps) < 3 || steps[0] != "commit ses_1 high" || !strings.HasPrefix(steps[1], "write ") || steps[len(steps)-1] != "trailer" {
		t.Fatalf("steps %v", steps)
	}
	h := w.Result().Header
	for k, want := range map[string]string{"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
		"Content-Security-Policy": "sandbox; default-src 'none'", "Content-Disposition": "attachment; filename*=UTF-8''a%20b.pdf"} {
		if h.Get(k) != want {
			t.Errorf("%s = %q", k, h.Get(k))
		}
	}
	if !strings.HasPrefix(w.Header().Get("Repr-Digest"), "sha-256=:") {
		t.Fatalf("no digest trailer: %v", w.Header())
	}
}

func TestFileDelivererCommitFailureWritesNothing(t *testing.T) {
	boom := errors.New("raise failed")
	f := &FileDeliverer{Commit: func(context.Context, core.WorkspaceID, core.SessionID, core.Taint) error { return boom }}
	w := httptest.NewRecorder()
	if _, err := f.HTTP(context.Background(), w, delivery([]byte("data"))); !errors.Is(err, boom) {
		t.Fatalf("HTTP = %v", err)
	}
	if w.Body.Len() != 0 || w.Code != 200 || len(w.Header()) != 0 {
		t.Fatalf("wrote %d bytes, headers %v", w.Body.Len(), w.Header())
	}
	if _, _, err := f.Blob(context.Background(), delivery([]byte("data")), 100); !errors.Is(err, boom) {
		t.Fatalf("Blob = %v", err)
	}
	if got := f.Steps(); !slices.Equal(got, []string{"commit-failed", "commit-failed"}) {
		t.Fatalf("steps %v", got)
	}
}

func TestFileDelivererRefusesWritesBeforeCommit(t *testing.T) {
	f := &FileDeliverer{}
	g := &guard{f: f, w: &bytes.Buffer{}}
	if _, err := g.Write([]byte("x")); !errors.Is(err, ErrWriteBeforeCommit) {
		t.Fatalf("Write before commit = %v", err)
	}
	if got := f.Steps(); !slices.Equal(got, []string{"write-refused"}) {
		t.Fatalf("steps %v", got)
	}
}

func TestFileDelivererWithTaintTracker(t *testing.T) {
	taints := &Taints{}
	f := &FileDeliverer{Taints: taints}
	if _, _, err := f.Blob(context.Background(), delivery([]byte("abc")), 10); err != nil {
		t.Fatal(err)
	}
	if got, _ := taints.Current(context.Background(), "wsp_a", "ses_1"); got != core.TaintHigh {
		t.Fatalf("session taint %q", got)
	}
}

func TestFileDelivererCutAndMismatch(t *testing.T) {
	commit := func(context.Context, core.WorkspaceID, core.SessionID, core.Taint) error { return nil }
	cut := delivery([]byte("abcdef"))
	cut.Source.(*FileSource).Cut = 3
	if _, err := (&FileDeliverer{Commit: commit}).HTTP(context.Background(), httptest.NewRecorder(), cut); !errors.Is(err, ErrBrokerCut) {
		t.Fatalf("cut: %v", err)
	}
	bad := delivery([]byte("abcdef"))
	bad.Source.(*FileSource).Trail = &core.FileTrailer{Size: 6}
	w := httptest.NewRecorder()
	if _, err := (&FileDeliverer{Commit: commit}).HTTP(context.Background(), w, bad); !errors.Is(err, ErrFileCut) {
		t.Fatalf("digest mismatch: %v", err)
	}
	if w.Header().Get("Repr-Digest") != "" {
		t.Fatal("a digest trailer after a mismatch")
	}
	short := delivery([]byte("abc"))
	short.Size = 4
	if _, err := (&FileDeliverer{Commit: commit}).HTTP(context.Background(), httptest.NewRecorder(), short); !errors.Is(err, ErrFileCut) {
		t.Fatalf("size mismatch: %v", err)
	}
	big := delivery(bytes.Repeat([]byte("x"), 20))
	big.Size = -1
	if _, _, err := (&FileDeliverer{Commit: commit}).Blob(context.Background(), big, 10); kelso.CodeOf(err) != problem.FileTooLargeForMCP {
		t.Fatalf("over the blob cap: %v", err)
	}
}

// TestFileDelivererTrailerOverHTTP1: over a real HTTP/1.1 connection a known-size file arrives chunked, without
// Content-Length, with Kelso-File-Size, and its Repr-Digest trailer is received.
func TestFileDelivererTrailerOverHTTP1(t *testing.T) {
	data := []byte("hello, file")
	f := &FileDeliverer{Commit: func(context.Context, core.WorkspaceID, core.SessionID, core.Taint) error { return nil }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := f.HTTP(r.Context(), w, delivery(data)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || !bytes.Equal(body, data) {
		t.Fatalf("body %q %v", body, err)
	}
	if resp.ProtoMajor != 1 || resp.ContentLength != -1 || resp.Header.Get("Content-Length") != "" {
		t.Fatalf("HTTP/%d with length %d", resp.ProtoMajor, resp.ContentLength)
	}
	if resp.Header.Get("Kelso-File-Size") != strconv.Itoa(len(data)) {
		t.Fatalf("Kelso-File-Size %q", resp.Header.Get("Kelso-File-Size"))
	}
	if !strings.HasPrefix(resp.Trailer.Get("Repr-Digest"), "sha-256=:") {
		t.Fatalf("no Repr-Digest trailer over HTTP/1.1: %v", resp.Trailer)
	}
}
