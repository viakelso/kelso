package conformance

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

var fileTemplates = []string{
	"/files-pri/{file_ref}/download/{name+}",
	"/{org}/{file}/{name+}",
	"/file/{path+}",
	"/a/{x}",
}

var filePaths = []string{
	"/files-pri/F1/download/a.pdf", "/files-pri/F1/download/a/b.pdf", "/files-pri/F1/download/", "/files-pri/F1/download",
	"/files-pri/F1/download/a//b", "/files-pri/F1/download/../x", "/files-pri/F1/download/a/./b",
	"/files-pri/F1/download/a%2Fb", "/files-pri/F1/download/a%2fb", "/files-pri/F1/download/%2e%2e",
	"/files-pri/F1/download/a%5Cb", "/files-pri/F1/download/a\\b", "/files-pri/F1/download/a%20b.pdf",
	"/files-pri/F1/download/%61", "/files-pri/F1/download/%C3%BC.txt", "/files-pri/F1/download/a;b",
	"/Files-pri/F1/download/a", "/files-pri//download/a", "/o/f/n", "/o/f/n/m/k", "/o/f", "/o//n",
	"/file/a", "/file/bot123/sendMessage", "/file/a/b/c", "/file/", "/file", "/a/x", "/a/x/y", "/a/", "",
	"/file/a/", "/file/%2E%2E/x", "/file/a%00", "/file/~a", "/file/a!b",
}

func TestMatchFileTemplateDifferential(t *testing.T) {
	yes := 0
	for _, tpl := range fileTemplates {
		for _, p := range filePaths {
			got, want := MatchFileTemplate(tpl, p), manifest.MatchTemplate(tpl, p)
			if got {
				yes++
			}
			if got != want {
				t.Errorf("MatchFileTemplate(%q, %q) = %v, broker %v", tpl, p, got, want)
			}
			if MatchTemplate(tpl, p) != got {
				t.Errorf("MatchTemplate does not delegate for %q", tpl)
			}
		}
	}
	if yes < 8 {
		t.Fatalf("only %d seeds accepted: the table no longer tests acceptance", yes)
	}
}

func FuzzMatchFileTemplateDifferential(f *testing.F) {
	for i, p := range filePaths {
		f.Add(uint8(i), p)
	}
	f.Fuzz(func(t *testing.T, which uint8, path string) {
		tpl := fileTemplates[int(which)%len(fileTemplates)]
		if got, want := MatchFileTemplate(tpl, path), manifest.MatchTemplate(tpl, path); got != want {
			t.Fatalf("MatchFileTemplate(%q, %q) = %v, broker %v", tpl, path, got, want)
		}
	})
}

func TestMatchFileTemplateMultiNotLast(t *testing.T) {
	if MatchFileTemplate("/{a+}/x/{b+}", "/p/x/q") {
		t.Fatal("{name+} before the last segment matched")
	}
}

func fileManifest() manifest.Manifest {
	one := 1
	return manifest.Manifest{
		ID: "demo", Version: "1.0.0", Contract: manifest.ContractVersion,
		Fence: map[string][]string{"default": {"https://api.demo.example/"}},
		Files: &manifest.Files{MaxHops: &one, Hosts: []manifest.FileHost{
			{ID: "demo-files", Host: "files.demo.example", Cred: manifest.CredInject, Note: "the service's own file host"},
			{ID: "storage", Host: "storage.other.example", PathPrefix: "/bucket/", Cred: manifest.CredNone},
		}},
		Ops: []manifest.Op{
			{ID: "demo.file.info", Version: 1, Kind: manifest.KindRead, Risk: 1,
				Routes: []manifest.Route{{Method: "GET", Path: "/files/{id}"}}},
			{ID: "demo.file.download", Version: 1, Kind: manifest.KindRead, Risk: 1,
				Transfer: &manifest.Transfer{Download: manifest.TransferBody}, Reads: []string{"demo.file.info"},
				Bind: []string{"id", "name"}, File: &manifest.FileMap{Binding: manifest.BindingMetadata},
				Routes: []manifest.Route{{Method: "GET", Path: "/dl/{id}/{name+}", Host: "demo-files", File: true}}},
		},
	}
}

func TestLintFiles(t *testing.T) {
	if p := LintFiles(fileManifest()); len(p) != 0 {
		t.Fatalf("valid manifest: %s", strings.Join(p, "\n"))
	}
	if p := LintManifest(fileManifest()); len(p) != 0 {
		t.Fatalf("LintManifest on a valid files manifest: %s", strings.Join(p, "\n"))
	}
	dl := func(m *manifest.Manifest) *manifest.Op { return &m.Ops[1] }
	// A resolved path parameter (resolve) is not bound and not missing.
	rm := fileManifest()
	rm.Ops = append([]manifest.Op(nil), rm.Ops...)
	dl(&rm).Bind, dl(&rm).Resolve = []string{"id", "channel"}, []string{"name"}
	if p := LintFiles(rm); len(p) != 0 {
		t.Fatalf("resolved parameter: %s", strings.Join(p, "\n"))
	}
	tests := []struct {
		name string
		mut  func(*manifest.Manifest)
		want string
	}{
		{"second own route", func(m *manifest.Manifest) {
			dl(m).Routes = append(dl(m).Routes, manifest.Route{Method: "GET", Path: "/files/{id}"})
		}, "only route is one file: true route"},
		{"no declared read", func(m *manifest.Manifest) { dl(m).Reads = nil }, "declares a read"},
		{"bind misses a parameter", func(m *manifest.Manifest) { dl(m).Bind = []string{"id"} }, "path parameter name"},
		{"no binding", func(m *manifest.Manifest) { dl(m).File = nil }, "file.binding"},
		{"a write", func(m *manifest.Manifest) { dl(m).Kind = manifest.KindWrite }, "a download op is a read"},
		{"undeclared host", func(m *manifest.Manifest) { dl(m).Routes[0].Host = "nope" }, "undeclared files host"},
		{"host off a file route", func(m *manifest.Manifest) { m.Ops[0].Routes[0].Host = "storage" }, "file: true routes only"},
		{"multi off a file route", func(m *manifest.Manifest) { m.Ops[0].Routes[0].Path = "/files/{id+}" }, "file: true routes only"},
		{"file route off a download", func(m *manifest.Manifest) { m.Ops[0].Routes[0].File = true }, "not transfer: download"},
		{"multi not last", func(m *manifest.Manifest) { dl(m).Routes[0].Path = "/dl/{name+}/{id}" }, "last segment only"},
		{"bad query", func(m *manifest.Manifest) { dl(m).Routes[0].Query = "any" }, "query is signed"},
		{"inject without note", func(m *manifest.Manifest) { m.Files.Hosts[0].Note = "" }, "carries a note"},
		{"inject off domain", func(m *manifest.Manifest) { m.Files.Hosts[0].Host = "files.elsewhere.example" }, "registrable domain"},
		{"inject other slot", func(m *manifest.Manifest) { dl(m).Routes[0].Slot = "bot" }, "own slot"},
		{"oauth slot", func(m *manifest.Manifest) { m.Files.Hosts[1].Slot = "oauth" }, "oauth slot"},
		{"wildcard host", func(m *manifest.Manifest) { m.Files.Hosts[1].Host = "*.other.example" }, "not exact"},
		{"upper-case host", func(m *manifest.Manifest) { m.Files.Hosts[1].Host = "Storage.other.example" }, "not exact"},
		{"repeated id", func(m *manifest.Manifest) { m.Files.Hosts[1].ID = "demo-files" }, "repeated"},
		{"unknown cred", func(m *manifest.Manifest) { m.Files.Hosts[1].Cred = "maybe" }, "none or inject"},
		{"max_hops", func(m *manifest.Manifest) { six := 6; m.Files.MaxHops = &six }, "max_hops"},
		{"prefix without slash", func(m *manifest.Manifest) { m.Files.Hosts[1].PathPrefix = "/bucket" }, "not exact"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := fileManifest()
			m.Ops = append([]manifest.Op(nil), m.Ops...)
			m.Ops[1].Routes = append([]manifest.Route(nil), m.Ops[1].Routes...)
			m.Ops[0].Routes = append([]manifest.Route(nil), m.Ops[0].Routes...)
			f := *m.Files
			f.Hosts = append([]manifest.FileHost(nil), f.Hosts...)
			m.Files = &f
			tt.mut(&m)
			p := strings.Join(LintFiles(m), "\n")
			if !strings.Contains(p, tt.want) {
				t.Fatalf("problems %q do not mention %q", p, tt.want)
			}
		})
	}
}

func TestLintFilesNonInjectAnyDomain(t *testing.T) {
	m := fileManifest()
	m.Ops[1].Routes = []manifest.Route{{Method: "GET", Path: "/bucket/{id}/{name+}", Host: "storage", File: true}}
	if p := LintFiles(m); len(p) != 0 {
		t.Fatalf("a cred: none host on another domain: %v", p)
	}
	m.Ops[1].Routes[0].Path = "/%2e%2e/{id}/{name+}"
	if p := strings.Join(LintFiles(m), "\n"); !strings.Contains(p, "first hop outside") {
		t.Fatalf("a first hop outside the path prefix: %q", p)
	}
}

type dlIn struct {
	Project string `json:"project" doc:"Project." kelso:"target"`
	ID      string `json:"id" doc:"File id." kelso:"summary,summary_safe"`
	Name    string `json:"name" doc:"File name."`
	kit.DeliverField
}

func dlOp(owner string) kit.AnyOp {
	return &kit.Op[dlIn, kit.FileResult]{
		ID: "demo.file.download", Version: 1, Title: "Download a file", Summary: "Download {id}",
		Run: func(ctx kit.Ctx, in dlIn) (kit.FileResult, error) {
			// The metadata step's answer, fixed for the test: the file belongs to owner.
			if owner != in.Project {
				return kit.FileResult{}, &kit.ErrNotInTarget{Field: "project"}
			}
			d, err := kit.Download(ctx, ctx.Request("GET", "/dl/{id}/{name+}", kit.Path(in.ID, in.Name)), kit.FileMeta{Name: in.Name, Size: 3})
			if err != nil {
				return kit.FileResult{}, err
			}
			return d.Result, nil
		},
	}
}

func fileCtx() *FileCtx {
	m := fileManifest()
	return &FileCtx{Ctx: NewCtx(context.Background(), m, m.Ops[1], kit.Connection{ID: "con_1", Connector: "demo"}, nil, time.Unix(0, 0))}
}

func TestCheckBinding(t *testing.T) {
	in := []byte(`{"project":"p1","id":"f1","name":"dir/a.txt"}`)
	CheckBinding(t, dlOp("p2"), fileCtx(), in, "project")

	ok := fileCtx()
	if _, err := dlOp("p1").Invoke(ok, in); err != nil {
		t.Fatalf("in-target download: %v", err)
	}
	if len(ok.Steps) != 1 || ok.Steps[0].Meta.Name != "dir/a.txt" || len(ok.Violations) != 0 {
		t.Fatalf("steps %+v, violations %v", ok.Steps, ok.Violations)
	}
}

func TestFileCtxRefusesOtherRoutes(t *testing.T) {
	c := fileCtx()
	if _, err := c.Download(kit.NewRequest("GET", "/files/{id}", kit.Path("1")), kit.FileMeta{Name: "a", Size: 1}); err == nil {
		t.Fatal("a non-file route ran as a file step")
	}
	req := kit.NewRequest("GET", "/dl/{id}/{name+}")
	req.PathParams = map[string]string{"id": "1", "name": "../x"}
	if _, err := c.Download(req, kit.FileMeta{Name: "a", Size: 1}); err == nil {
		t.Fatal("a dot segment in {name+} ran")
	}
	if len(c.Steps) != 0 || len(c.Violations) != 2 {
		t.Fatalf("steps %v, violations %v", c.Steps, c.Violations)
	}
}

func TestSignedURLCanary(t *testing.T) {
	u := SignedURLCanary("storage.other.example", "/bucket/x")
	if !FindSignedURL([]byte("ok"), []byte(u)) {
		t.Fatal("plain URL not found")
	}
	j, _ := json.Marshal(map[string]string{"u": u})
	if !FindSignedURL(j) {
		t.Fatal("JSON-escaped URL not found")
	}
	if !FindSignedURL([]byte(strings.ReplaceAll(u, "-", "%2D"))) {
		t.Fatal("percent-encoded URL not found")
	}
	if FindSignedURL([]byte("https://storage.other.example/bucket/x"), nil) {
		t.Fatal("an unsigned URL matched")
	}
}
