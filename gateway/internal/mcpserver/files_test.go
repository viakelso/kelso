package mcpserver_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/pipeline"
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

// An image of an approved download is fetched with the access the wait ended with, not with the one it began with.
func TestWaitedImageIsFetchedWithTheAccessByThen(t *testing.T) {
	for name, narrow := range map[string]func(*core.Principal){
		"ops:read lost": func(p *core.Principal) { p.Scopes = []string{core.ScopeApprovalsWait} },
		"narrower":      func(p *core.Principal) { p.Constraints.Ops = []string{"slack.*"} },
	} {
		t.Run(name, func(t *testing.T) {
			var fetched, asked []core.Principal
			w := newWorld(t, func(c *mcpserver.Config) {
				c.Approvals = waitedDownload{ApprovalService: c.Approvals, narrow: narrow}
				c.Results = imageResult(func(p core.Principal) { asked = append(asked, p) })
				c.Files = fetchSpy(func(p core.Principal) { fetched = append(fetched, p) })
			})
			p := w.principal()
			after := p
			narrow(&after)
			res, err := w.client(p, mcpserver.Revision, nil).CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
				Arguments: map[string]any{"approval_id": "apr_x", "timeout_s": 1}})
			if err != nil || res.IsError {
				t.Fatalf("%v %+v", err, res)
			}
			for what, by := range map[string][]core.Principal{"the result": asked, "the image": fetched} {
				if len(by) != 1 || !slices.Equal(by[0].Scopes, after.Scopes) || !slices.Equal(by[0].Constraints.Ops, after.Constraints.Ops) {
					t.Fatalf("%s: asked as %+v", what, by)
				}
			}
			for _, c := range res.Content {
				if _, ok := c.(*mcp.ImageContent); ok {
					t.Fatal("the image, though its fetch was refused")
				}
			}
		})
	}
}

// An access that ends while the image of a waited download is fetched gets the refusal, and neither result nor image.
func TestWaitedImageNeedsTheAccessToTheEnd(t *testing.T) {
	access := &endingAccess{}
	w := newWorld(t, func(c *mcpserver.Config) {
		access.ApprovalService = waitedDownload{ApprovalService: c.Approvals, narrow: func(*core.Principal) {}}
		c.Approvals, c.Results = access, imageResult(func(core.Principal) {})
		c.Files = fetchSpy(func(core.Principal) { access.endsAt = access.waits + 1 })
	})
	res, err := w.client(w.principal(), mcpserver.Revision, nil).CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
		Arguments: map[string]any{"approval_id": "apr_x", "timeout_s": 1}})
	if err != nil || !res.IsError || access.endsAt == 0 || strings.Contains(strings.Join(texts(res), " "), "a.png") {
		t.Fatalf("%v %+v", err, res)
	}
}

// Rights that are lost while the answer to a wait is prepared count for all of it: the result, its account and its image
// come from a second preparation with what is left.
func TestWaitedAnswerFollowsTheAccessItLeavesWith(t *testing.T) {
	for name, narrow := range map[string]func(*core.Principal){
		"ops:read lost": func(p *core.Principal) { p.Scopes = []string{core.ScopeApprovalsWait} },
		"narrower":      func(p *core.Principal) { p.Constraints.Ops = []string{"slack.*"} },
		"a role lost":   func(p *core.Principal) { p.Roles = nil },
	} {
		t.Run(name, func(t *testing.T) {
			var w *world
			seen := map[string][]core.Principal{}
			see := func(what string) func(core.Principal) {
				return func(p core.Principal) { seen[what] = append(seen[what], p) }
			}
			waits := 0
			w = newWorld(t, func(c *mcpserver.Config) {
				c.Approvals = waitedDownload{ApprovalService: c.Approvals, narrow: func(p *core.Principal) {
					if waits++; waits > 1 {
						narrow(p)
					}
				}}
				c.Results, c.Files = imageResult(see("the result")), imageSpy(see("the image"))
				c.Catalog = connectionSpy{c.Catalog, see("the account")}
			})
			p := w.principal()
			p.Roles = []string{"owner"}
			after := p
			narrow(&after)
			cs := w.client(p, mcpserver.Revision, nil)
			clear(seen)
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
				Arguments: map[string]any{"approval_id": "apr_x", "timeout_s": 5}})
			if err != nil || res.IsError {
				t.Fatalf("%v %+v", err, res)
			}
			for _, what := range []string{"the result", "the account", "the image"} {
				if by := seen[what]; len(by) < 2 || !core.SameAccess(by[len(by)-1], after) {
					t.Errorf("%s: asked as %+v", what, by)
				}
			}
			for _, c := range res.Content {
				if _, ok := c.(*mcp.ImageContent); ok {
					t.Error("the image that was fetched with the access from before")
				}
			}
		})
	}
}

// Who loses sight of the connection while the answer is prepared, with nothing else changed, isn't told its account. The image
// that the first preparation used up isn't offered again.
func TestWaitedAccountNeedsItsConnectionToTheEnd(t *testing.T) {
	for name, lost := range map[string]bool{"seen throughout": false, "lost": true} {
		t.Run(name, func(t *testing.T) {
			waits, fetches := 0, 0
			w := newWorld(t, func(c *mcpserver.Config) {
				c.Approvals = waitedDownload{ApprovalService: c.Approvals, narrow: func(*core.Principal) { waits++ },
					unshared: func() bool { return lost && waits > 1 }}
				c.Results = imageResult(func(core.Principal) {})
				c.Files = onceFetched{&fetches}
			})
			p := w.principal()
			p.Roles = []string{"owner"}
			res, err := w.client(p, mcpserver.Revision, nil).CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
				Arguments: map[string]any{"approval_id": "apr_x", "timeout_s": 5}})
			if err != nil || res.IsError {
				t.Fatalf("%v %+v", err, res)
			}
			if _, told := res.StructuredContent.(map[string]any)["account"]; told == lost {
				t.Errorf("the account is told: %v", told)
			}
			var image, link bool
			for _, c := range res.Content {
				switch c.(type) {
				case *mcp.ImageContent:
					image = true
				case *mcp.ResourceLink:
					link = true
				}
			}
			if said := strings.Contains(strings.Join(texts(res), " "), "could not be delivered"); image == lost || link || said != lost {
				t.Errorf("image %v, link %v, said that it is gone: %v", image, link, said)
			}
		})
	}
}

// onceFetched serves an image once, as a handle does.
type onceFetched struct{ n *int }

func (f onceFetched) Blob(context.Context, core.Principal, core.FileHandleID, int64) (files.Blob, error) {
	if *f.n++; *f.n > 1 {
		return files.Blob{}, kelso.New(problem.FileHandleGone, "")
	}
	return files.Blob{Data: []byte("\x89PNG"), Type: "image/png", Name: "a.png"}, nil
}

// connectionSpy says who asks for a connection.
type connectionSpy struct {
	core.Catalog
	see func(core.Principal)
}

func (c connectionSpy) Connection(ctx context.Context, p core.Principal, x string) (core.ConnectionRef, error) {
	c.see(p)
	return c.Catalog.Connection(ctx, p, x)
}

// imageSpy says who fetches an image, and serves it once.
type imageSpy func(core.Principal)

func (f imageSpy) Blob(_ context.Context, p core.Principal, _ core.FileHandleID, _ int64) (files.Blob, error) {
	f(p)
	if !p.HasScope(core.ScopeOpsRead) || len(p.Constraints.Ops) > 0 || len(p.Roles) == 0 {
		return files.Blob{}, kelso.New(problem.PolicyDenied, "")
	}
	return files.Blob{Data: []byte("\x89PNG"), Type: "image/png", Name: "a.png"}, nil
}

// waitedDownload is an approval service whose wait ends with an executed download and a caller with less access.
type waitedDownload struct {
	core.ApprovalService
	narrow   func(*core.Principal)
	unshared func() bool // the connection is
}

func (a waitedDownload) Wait(_ context.Context, p core.Principal, id core.ApprovalID, _ time.Duration) (core.Approval, core.ApprovalAccess, error) {
	a.narrow(&p)
	return core.Approval{ID: id, Connection: "work-github", Status: core.ApprovalExecuted, File: &core.ApprovalFile{Deliver: "inline"}},
		core.ApprovalAccess{Principal: p, Connection: a.unshared == nil || !a.unshared()}, nil
}

// imageResult keeps the result of a download of an image, and says who asked for it.
type imageResult func(core.Principal)

func (f imageResult) Use(core.WorkspaceID, core.ApprovalID) bool { return true }

func (f imageResult) Look(_ context.Context, _ core.WorkspaceID, p core.Principal, _ core.Approval) (pipeline.Result, bool) {
	f(p)
	size := int64(4)
	out, _ := json.Marshal(kit.FileResult{File: kit.FileInfo{Name: "a.png", Type: "image/png", Size: &size},
		Content: kit.FileContent{Deliver: kit.DeliverHandle, Fallback: kit.FallbackBinary, Handle: ids.New(ids.PrefixFileHandle)}})
	return pipeline.Result{Response: pipeline.CallResponse{Status: pipeline.StatusOK, Call: "call_x", Output: out}}, true
}

// fetchSpy refuses every fetch and says who asked.
type fetchSpy func(core.Principal)

func (f fetchSpy) Blob(_ context.Context, p core.Principal, _ core.FileHandleID, _ int64) (files.Blob, error) {
	f(p)
	return files.Blob{}, kelso.New(problem.PolicyDenied, "")
}
