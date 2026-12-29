package mcpserver_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/mcpserver"
)

// fileReader serves handles from memory, as the Fetcher would after its re-decision.
type fileReader struct {
	mu    sync.Mutex
	files map[core.FileHandleID][]byte
	maxes []int64
	who   []core.PrincipalID
}

func (f *fileReader) Blob(_ context.Context, p core.Principal, id core.FileHandleID, max int64) (files.Blob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.maxes, f.who = append(f.maxes, max), append(f.who, p.ID)
	b, ok := f.files[id]
	switch {
	case !ok:
		return files.Blob{}, kelso.New(problem.NotFound, "")
	case int64(len(b)) > max:
		return files.Blob{}, kelso.New(problem.FileTooLargeForMCP, "")
	}
	return files.Blob{Data: b, Type: "application/pdf", Name: "report.pdf", Sent: core.FileSent{Size: int64(len(b)),
		SHA256: sha256.Sum256(b)}}, nil
}

const (
	fh6 = "fh_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	fh9 = "fh_bbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestFileResources(t *testing.T) {
	six := append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte{0xA5}, 6<<20)...)
	fr := &fileReader{files: map[core.FileHandleID][]byte{fh6: six, fh9: make([]byte, 9<<20)}}
	w := newWorld(t, func(c *mcpserver.Config) { c.Files = fr })
	for _, version := range []string{mcpserver.Revision, "2025-11-25"} {
		t.Run(version, func(t *testing.T) {
			cs := w.client(w.principal(), version, nil)
			ctx := t.Context()
			caps := cs.InitializeResult().Capabilities
			if caps.Resources == nil || caps.Resources.Subscribe || caps.Resources.ListChanged {
				t.Fatalf("resources capability %+v", caps.Resources)
			}
			// Never listed.
			lr, err := cs.ListResources(ctx, nil)
			if err != nil || len(lr.Resources) != 0 {
				t.Fatalf("resources/list %v %v", lr, err)
			}
			lt, err := cs.ListResourceTemplates(ctx, nil)
			if err != nil || len(lt.ResourceTemplates) != 0 {
				t.Fatalf("resources/templates/list %v %v", lt, err)
			}
			// resources/subscribe is the legacy revision's method (the pinned one listens instead, and its listen
			// stream carries tool changes only).
			if version != mcpserver.Revision {
				if err := cs.Subscribe(ctx, &mcp.SubscribeParams{URI: mcpserver.FileScheme + fh6}); err == nil {
					t.Fatal("resources/subscribe answered")
				}
			}
			// 6 MiB: the blob, with the same digest.
			rr, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: mcpserver.FileScheme + fh6})
			if err != nil || len(rr.Contents) != 1 {
				t.Fatalf("resources/read %v", err)
			}
			if got := rr.Contents[0]; sha256.Sum256(got.Blob) != sha256.Sum256(six) || got.MIMEType != "application/pdf" ||
				got.URI != mcpserver.FileScheme+fh6 {
				t.Fatalf("blob %d bytes, %q %q", len(got.Blob), got.MIMEType, got.URI)
			}
			// 9 MiB: file_too_large_for_mcp, and no URL anywhere.
			_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: mcpserver.FileScheme + fh9})
			var je *jsonrpc.Error
			switch {
			case err == nil || !strings.Contains(err.Error(), "File too large for MCP") || strings.Contains(err.Error(), "/v1/files"):
				t.Fatalf("9 MiB: %v", err)
			case errors.As(err, &je) && (!strings.Contains(string(je.Data), "file_too_large_for_mcp") ||
				strings.Contains(string(je.Data), "/v1/files")):
				t.Fatalf("9 MiB problem: %s", je.Data)
			}
			// Not a handle, an unknown handle.
			for _, uri := range []string{"file:///etc/passwd", "kelso-file:../x", mcpserver.FileScheme + "fh_cccccccccccccccccccccccccc"} {
				if _, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri}); err == nil {
					t.Fatalf("%s read", uri)
				}
			}
		})
	}
	for _, m := range fr.maxes {
		if m != mcpserver.MaxFileBlob {
			t.Fatalf("max %d", m)
		}
	}
}

// Without ops:read a resources/read is refused before any fetch.
func TestFileResourcesScope(t *testing.T) {
	fr := &fileReader{files: map[core.FileHandleID][]byte{fh6: []byte("x")}}
	w := newWorld(t, func(c *mcpserver.Config) { c.Files = fr })
	cs := w.client(w.principal(core.ScopeCatalogRead), mcpserver.Revision, nil)
	if _, err := cs.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: mcpserver.FileScheme + fh6}); err == nil ||
		!strings.Contains(err.Error(), "scope") {
		t.Fatalf("read without ops:read: %v", err)
	}
	if len(fr.maxes) != 0 {
		t.Fatal("fetched")
	}
}

// Without Files the server declares no resources.
func TestNoFileResources(t *testing.T) {
	w := newWorld(t)
	cs := w.client(w.principal(), mcpserver.Revision, nil)
	if cs.InitializeResult().Capabilities.Resources != nil {
		t.Fatal("resources declared")
	}
}
