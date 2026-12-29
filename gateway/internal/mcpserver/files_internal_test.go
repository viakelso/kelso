package mcpserver

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
)

type blobs struct {
	typ      string
	n        int
	fails    bool
	withheld bool
}

func (b *blobs) Blob(_ context.Context, _ core.Principal, _ core.FileHandleID, max int64) (files.Blob, error) {
	b.n++
	if b.fails {
		return files.Blob{}, kelso.New(problem.FilePolicyChanged, "ask")
	}
	if b.withheld {
		return files.Blob{Data: []byte("[kelso:withheld file-filtered w_1]"), Type: "text/plain; charset=utf-8",
			Sent: core.FileSent{Withheld: true}}, nil
	}
	return files.Blob{Data: []byte("\x89PNG\r\n\x1a\n"), Type: b.typ}, nil
}

func TestFileContent(t *testing.T) {
	size := func(n int64) *int64 { return &n }
	res := func(name, typ string, sz int64, fallback string) json.RawMessage {
		b, _ := json.Marshal(kit.FileResult{File: kit.FileInfo{Name: name, Type: typ, Size: size(sz)},
			Content: kit.FileContent{Deliver: kit.DeliverHandle, Handle: "fh_aaaaaaaaaaaaaaaaaaaaaaaaaa",
				URL: "/v1/files/fh_aaaaaaaaaaaaaaaaaaaaaaaaaa", Fallback: fallback}})
		return b
	}
	cases := []struct {
		name   string
		out    json.RawMessage
		reader *blobs
		want   string // "link", "image", "embedded" or ""
		notDL  bool   // the op is not a download
	}{
		{"handle", res("../../etc/report.pdf", "application/pdf", 6<<20, ""), &blobs{}, "link", false},
		{"inline image", res("cat.png", "image/png", 1000, kit.FallbackBinary), &blobs{typ: "image/png"}, "image", false},
		{"image too large", res("cat.png", "image/png", 2<<20, kit.FallbackBinary), &blobs{typ: "image/png"}, "link", false},
		{"image refused on fetch", res("cat.png", "image/png", 1000, kit.FallbackBinary), &blobs{fails: true}, "link", false},
		// A fetch that spent the handle's success answers with what it delivered, never a dead link.
		{"sniffed not an image", res("cat.png", "image/png", 1000, kit.FallbackBinary), &blobs{typ: "application/octet-stream"}, "embedded", false},
		{"image withheld", res("cat.png", "image/png", 1000, kit.FallbackBinary), &blobs{typ: "image/png", withheld: true}, "embedded", false},
		{"handle-shaped output of another op", res("r.pdf", "application/pdf", 10, ""), &blobs{}, "", true},
		{"not a download", json.RawMessage(`{"number":1}`), &blobs{}, "", false},
		{"bad handle", json.RawMessage(`{"file":{"name":"x"},"content":{"deliver":"handle","handle":"../x"}}`), &blobs{}, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sess := &session{s: &Server{cfg: Config{Files: tc.reader, Log: slog.New(slog.DiscardHandler)}}}
			got := sess.fileContent(context.Background(), tc.out, !tc.notDL)
			switch tc.want {
			case "":
				if len(got) != 0 {
					t.Fatalf("%v", got)
				}
			case "link":
				l, ok := got[0].(*mcp.ResourceLink)
				if len(got) != 1 || !ok || l.URI != FileScheme+"fh_aaaaaaaaaaaaaaaaaaaaaaaaaa" || l.Name == "" ||
					l.Size == nil {
					t.Fatalf("%#v", got)
				}
				if l.Name != files.SanitizeName(l.Name, "") || l.Name == "../../etc/report.pdf" {
					t.Fatalf("name %q", l.Name)
				}
				if l.MIMEType != "" {
					t.Fatalf("the link advertises the declared type %q", l.MIMEType)
				}
			case "embedded":
				er, ok := got[0].(*mcp.EmbeddedResource)
				if len(got) != 1 || !ok || er.Resource == nil || er.Resource.URI != FileScheme+"fh_aaaaaaaaaaaaaaaaaaaaaaaaaa" ||
					len(er.Resource.Blob) == 0 || tc.reader.n != 1 {
					t.Fatalf("%#v", got)
				}
			case "image":
				im, ok := got[0].(*mcp.ImageContent)
				if len(got) != 1 || !ok || im.MIMEType != "image/png" || tc.reader.n != 1 {
					t.Fatalf("%#v", got)
				}
			}
		})
	}
}
