package kit_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

type downloadIn struct {
	Key string `json:"key" doc:"Issue key." kelso:"target"`
	ID  string `json:"id" doc:"Attachment id."`
	kit.DeliverField
}

func TestDeliverFieldSchema(t *testing.T) {
	raw, err := kit.Schema(reflect.TypeOf(downloadIn{}))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Required   []string `json:"required"`
		Properties map[string]struct {
			Enum []string `json:"enum"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	d, ok := s.Properties["deliver"]
	if !ok {
		t.Fatalf("schema has no deliver: %s", raw)
	}
	if strings.Join(d.Enum, ",") != "metadata,inline,handle" {
		t.Fatalf("deliver enum = %v", d.Enum)
	}
	for _, r := range s.Required {
		if r == "deliver" {
			t.Fatal("deliver is required; it defaults to metadata")
		}
	}
}

func TestDeliverMode(t *testing.T) {
	if (kit.DeliverField{}).Mode() != kit.DeliverMetadata {
		t.Fatal("empty deliver is not metadata")
	}
	if (kit.DeliverField{Deliver: kit.DeliverHandle}).Mode() != kit.DeliverHandle {
		t.Fatal("handle lost")
	}
	for mode, want := range map[string]bool{"": true, "metadata": true, "inline": true, "handle": true, "path": false, "Handle": false} {
		if kit.ValidDeliver(mode) != want {
			t.Errorf("ValidDeliver(%q) = %v", mode, !want)
		}
	}
}

func TestNormalizeMediaType(t *testing.T) {
	for in, want := range map[string]string{
		"":                              "",
		"text/plain":                    "text/plain",
		"Text/Plain; charset=utf-8":     "text/plain",
		" application/pdf ":             "application/pdf",
		"application/vnd.ms-excel":      "application/vnd.ms-excel",
		"image/svg+xml":                 "image/svg+xml",
		"text":                          "",
		"text/":                         "",
		"/plain":                        "",
		"text/pl ain":                   "",
		"text/plain/x":                  "",
		"tëxt/plain":                    "",
		strings.Repeat("a", 200) + "/b": "",
	} {
		if got := kit.NormalizeMediaType(in); got != want {
			t.Errorf("NormalizeMediaType(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFileMetaValidate(t *testing.T) {
	ok := kit.FileMeta{Name: "report.pdf", Size: 10, Type: "application/pdf", Version: "abc"}
	tests := []struct {
		name string
		mut  func(*kit.FileMeta)
		ok   bool
	}{
		{"ok", func(*kit.FileMeta) {}, true},
		{"unknown size", func(m *kit.FileMeta) { m.Size = -1 }, true},
		{"no type", func(m *kit.FileMeta) { m.Type = "" }, true},
		{"type with params", func(m *kit.FileMeta) { m.Type = "text/plain; charset=utf-8" }, true},
		{"item", func(m *kit.FileMeta) { m.Item = &kit.FileItem{Type: "atlassian.jira.issue", ID: "1", Key: "P-1"} }, true},
		{"empty name", func(m *kit.FileMeta) { m.Name = "" }, false},
		{"long name", func(m *kit.FileMeta) { m.Name = strings.Repeat("a", kit.MaxFileNameBytes+1) }, false},
		{"NUL in name", func(m *kit.FileMeta) { m.Name = "a\x00b" }, false},
		{"bad UTF-8", func(m *kit.FileMeta) { m.Name = "a\xffb" }, false},
		{"size below -1", func(m *kit.FileMeta) { m.Size = -2 }, false},
		{"long version", func(m *kit.FileMeta) { m.Version = strings.Repeat("v", kit.MaxFingerprintVersionBytes+1) }, false},
		{"item without id", func(m *kit.FileMeta) { m.Item = &kit.FileItem{Type: "x"} }, false},
		{"author", func(m *kit.FileMeta) { m.Author = "Ana Müller" }, true},
		{"long author", func(m *kit.FileMeta) { m.Author = strings.Repeat("a", kit.MaxFileFieldBytes+1) }, false},
		{"NUL in author", func(m *kit.FileMeta) { m.Author = "a\x00b" }, false},
		{"newline in author", func(m *kit.FileMeta) { m.Author = "a\nb" }, false},
		{"bad UTF-8 author", func(m *kit.FileMeta) { m.Author = "a\xffb" }, false},
		{"long item id", func(m *kit.FileMeta) {
			m.Item = &kit.FileItem{Type: "x", ID: strings.Repeat("1", kit.MaxFileFieldBytes+1)}
		}, false},
		{"NUL in item type", func(m *kit.FileMeta) { m.Item = &kit.FileItem{Type: "x\x00", ID: "1"} }, false},
		{"bad UTF-8 item key", func(m *kit.FileMeta) { m.Item = &kit.FileItem{Type: "x", ID: "1", Key: "\xff"} }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := ok
			tt.mut(&m)
			err := m.Validate()
			if (err == nil) != tt.ok {
				t.Fatalf("Validate = %v, want ok %v", err, tt.ok)
			}
			if err != nil && !errors.Is(err, kit.ErrFileMeta) {
				t.Fatalf("error %v is not ErrFileMeta", err)
			}
		})
	}
}

func TestFingerprint(t *testing.T) {
	m := kit.FileMeta{Name: "a", Size: 5, Type: "Text/Plain;charset=x", Version: "sha1"}
	f := m.Fingerprint()
	if f != (kit.Fingerprint{Size: 5, Type: "text/plain", Version: "sha1"}) {
		t.Fatalf("Fingerprint = %+v", f)
	}
	for _, o := range []kit.Fingerprint{
		{Size: 6, Type: "text/plain", Version: "sha1"},
		{Size: 5, Type: "text/html", Version: "sha1"},
		{Size: 5, Type: "text/plain", Version: "sha2"},
		{Size: 5, Type: "text/plain"},
		{Size: -1, Type: "text/plain", Version: "sha1"},
	} {
		if f.Equal(o) {
			t.Errorf("%+v equals %+v", f, o)
		}
	}
	if !f.Equal(f) {
		t.Fatal("not equal to itself")
	}
}

func TestFileMetaInfo(t *testing.T) {
	info := kit.FileMeta{Name: "a.txt", Size: -1, Type: "TEXT/plain"}.Info()
	if info.Size != nil || info.Type != "text/plain" || info.Name != "a.txt" {
		t.Fatalf("Info = %+v", info)
	}
	info = kit.FileMeta{Name: "a", Size: 0}.Info()
	if info.Size == nil || *info.Size != 0 {
		t.Fatal("a known size of 0 is lost")
	}
}

type downloadCtx struct {
	*testCtx
	got  *kit.Request
	meta kit.FileMeta
}

func (c *downloadCtx) Download(req *kit.Request, meta kit.FileMeta) (*kit.Delivery, error) {
	c.got, c.meta = req, meta
	return &kit.Delivery{Result: kit.FileResult{File: meta.Info(), Content: kit.FileContent{Deliver: kit.DeliverMetadata}}}, nil
}

func TestDownload(t *testing.T) {
	meta := kit.FileMeta{Name: "a.bin", Size: 3}
	req := kit.NewRequest("GET", "/files/{id}", kit.Path("1"))

	plain := newCtx(manifest.Op{}, nil)
	if _, err := kit.Download(plain, req, meta); !errors.Is(err, kit.ErrNoDownloader) {
		t.Fatalf("plain Ctx: %v", err)
	}

	dc := &downloadCtx{testCtx: newCtx(manifest.Op{}, nil)}
	d, err := kit.Download(dc, req, meta)
	if err != nil || dc.got != req || dc.meta != meta || d.Result.File.Name != "a.bin" {
		t.Fatalf("Download = %+v, %v", d, err)
	}

	dc.got = nil
	if _, err := kit.Download(dc, req, kit.FileMeta{}); !errors.Is(err, kit.ErrFileMeta) || dc.got != nil {
		t.Fatalf("bad meta reached the runtime: %v", err)
	}
}

func TestErrNotInTarget(t *testing.T) {
	var err error = &kit.ErrNotInTarget{Field: "key"}
	wantCode(t, err, string(problem.FileNotInTarget))
	if f, ok := kit.IsNotInTarget(errors.Join(errors.New("ctx"), err)); !ok || f != "key" {
		t.Fatalf("IsNotInTarget = %q, %v", f, ok)
	}
	if _, ok := kit.IsNotInTarget(kit.ErrFileMeta); ok {
		t.Fatal("ErrFileMeta is a binding refusal")
	}
	if !strings.Contains(err.Error(), "file_not_in_target") || !strings.Contains(err.Error(), "key") {
		t.Fatalf("Error = %q", err)
	}
}

func FuzzFileMeta(f *testing.F) {
	f.Add("report.pdf", int64(1), "application/pdf; q=1", "sha")
	f.Add("", int64(-3), "x/", "\xff")
	f.Fuzz(func(t *testing.T, name string, size int64, typ, version string) {
		m := kit.FileMeta{Name: name, Size: size, Type: typ, Version: version}
		if m.Validate() == nil {
			if !m.Fingerprint().Valid() || m.Size < -1 {
				t.Fatal("valid meta with an invalid fingerprint")
			}
			_ = m.Info()
		}
		n := kit.NormalizeMediaType(typ)
		if kit.NormalizeMediaType(n) != n {
			t.Fatalf("NormalizeMediaType not idempotent on %q", typ)
		}
	})
}

func TestPrepareMultiSegment(t *testing.T) {
	op := manifest.Op{ID: "demo.file.download", Kind: manifest.KindRead,
		Routes: []manifest.Route{{Method: "GET", Path: "/dl/{id}/{name+}", Host: "files", File: true}}}
	tests := []struct {
		name, value, want string
		code              string
	}{
		{"one segment", "a.txt", "/dl/7/a.txt", ""},
		{"several", "dir/sub/a b.txt", "/dl/7/dir/sub/a%20b.txt", ""},
		{"dot dot", "dir/../x", "", "invalid_input"},
		{"dot", "./x", "", "invalid_input"},
		{"empty part", "a//b", "", "invalid_input"},
		{"trailing slash", "a/", "", "invalid_input"},
		{"empty", "", "", "invalid_input"},
		{"backslash", `a\b`, "", "invalid_input"},
		{"escape refused", "a%2Fb", "", "invalid_input"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := kit.Prepare(op, nil, nil, kit.NewRequest("GET", "/dl/{id}/{name+}", kit.Path("7", tt.value)))
			if tt.code != "" {
				wantCode(t, err, tt.code)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if p.Path != tt.want {
				t.Fatalf("path = %q, want %q", p.Path, tt.want)
			}
			if !manifest.MatchTemplate("/dl/{id}/{name+}", p.Path) {
				t.Fatalf("the broker's matcher refuses %q", p.Path)
			}
		})
	}
}
