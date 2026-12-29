package manifest

import (
	"slices"
	"testing"
)

func uploadManifest() Manifest {
	m := filesManifest()
	m.Files.Hosts = append(m.Files.Hosts, FileHost{ID: "chat-upload", Host: "files.chat.example", PathPrefix: "/upload/", Cred: CredNone})
	m.Files.MaxUploadBytes = 50 << 20
	m.Ops = append(m.Ops,
		Op{ID: "chat.file.upload", Version: 1, Kind: KindWrite, Risk: 2, Effects: []string{"outward"},
			Transfer: &Transfer{Upload: TransferBody}, Idempotency: IdempotencyAtMostOnce,
			Routes: []Route{
				{Method: "POST", Path: "/files.getUploadURL"},
				{Method: "POST", Path: "/v1/{ticket}", Host: "chat-upload", Upload: true},
				{Method: "POST", Path: "/files.complete"},
			}},
		Op{ID: "chat.attachment.upload", Version: 1, Kind: KindWrite, Risk: 2, Effects: []string{"outward"},
			Transfer: &Transfer{Upload: TransferBody}, Idempotency: IdempotencyAtMostOnce,
			Routes: []Route{{Method: "POST", Path: "/issues/{key}/attachments", Upload: true}}},
	)
	return m
}

func TestUploadManifestLintsClean(t *testing.T) {
	if fs := Lint(uploadManifest()); len(fs) != 0 {
		t.Fatalf("lint: %v", fs)
	}
	m := uploadManifest()
	if _, err := NewRouter(m); err != nil {
		t.Fatalf("router: %v", err)
	}
	op := opByID(t, &m, "chat.file.upload")
	if !IsUpload(*op) || IsDownload(*op) {
		t.Fatal("chat.file.upload is an upload op")
	}
	if rt, ok := UploadRoute(*op); !ok || rt.Host != "chat-upload" {
		t.Fatalf("upload route: %+v", rt)
	}
	if m.FileMaxUploadBytes() != 50<<20 {
		t.Fatal("max_upload_bytes")
	}
}

func TestLintUploads(t *testing.T) {
	up := func(m *Manifest) *Op { return opByID(t, m, "chat.file.upload") }
	cases := []struct {
		name, code string
		mut        func(m *Manifest)
	}{
		{"upload on a read", LintUploadKind, func(m *Manifest) { up(m).Kind = KindRead }},
		{"not outward", LintUploadKind, func(m *Manifest) { up(m).Effects = nil }},
		{"upload and download", LintUploadKind, func(m *Manifest) { up(m).Transfer.Download = TransferBody }},
		{"no upload route", LintUploadRoute, func(m *Manifest) { up(m).Routes[1].Upload = false }},
		{"two upload routes", LintUploadRoute, func(m *Manifest) { up(m).Routes[0].Upload = true }},
		{"upload route GET", LintUploadRoute, func(m *Manifest) { up(m).Routes[1].Method = "GET" }},
		{"upload route outside an upload op", LintUploadRoute, func(m *Manifest) {
			up(m).Transfer = nil
		}},
		{"host on another route", LintFilesRoute, func(m *Manifest) { up(m).Routes[0].Host = "chat-upload" }},
		{"unknown host", LintFilesHostUnknown, func(m *Manifest) { up(m).Routes[1].Host = "nowhere" }},
		{"signed query on the API", LintFilesRoute, func(m *Manifest) {
			op := opByID(t, m, "chat.attachment.upload")
			op.Routes[0].Query = QuerySigned
		}},
		{"wire single", LintUploadRoute, func(m *Manifest) { up(m).Wire = WireSingle }},
		{"max_upload_bytes", LintUploadMaxBytes, func(m *Manifest) { m.Files.MaxUploadBytes = MaxBytesLimit + 1 }},
	}
	for _, c := range cases {
		m := uploadManifest()
		c.mut(&m)
		fs := Lint(m)
		if !slices.ContainsFunc(fs, func(f Finding) bool { return f.Code == c.code }) {
			t.Errorf("%s: want %s, got %v", c.name, c.code, fs)
		}
	}
}

// A router refuses an upload route outside an upload op even when lint was skipped.
func TestRouterRefusesStrayUploadRoute(t *testing.T) {
	m := uploadManifest()
	opByID(t, &m, "chat.attachment.upload").Transfer = nil
	if _, err := NewRouter(m); err == nil {
		t.Fatal("router accepted an upload route on a plain write")
	}
	m = uploadManifest()
	opByID(t, &m, "chat.file.upload").Routes[1].Method = "GET"
	if _, err := NewRouter(m); err == nil {
		t.Fatal("router accepted a GET upload route")
	}
}

// An upload route may end in {name+} on the fence after two segments (a repository file's path) or signed on a file
// host, never unsigned on a file host or right below the root of the API, where a value could reach any of its paths.
func TestUploadRouteMultiSegment(t *testing.T) {
	att := func(m *Manifest) *Op { return opByID(t, m, "chat.attachment.upload") }
	m := uploadManifest()
	att(&m).Routes[0].Path = "/repos/{repo}/contents/{path+}"
	if fs := Lint(m); len(fs) != 0 {
		t.Fatalf("lint: %v", fs)
	}
	signed := uploadManifest()
	opByID(t, &signed, "chat.file.upload").Routes[1].Path, opByID(t, &signed, "chat.file.upload").Routes[1].Query = "/{object+}", QuerySigned
	if fs := Lint(signed); len(fs) != 0 {
		t.Fatalf("lint of a signed multi-segment upload route: %v", fs)
	}
	r, err := NewRouter(m)
	if err != nil {
		t.Fatalf("router: %v", err)
	}
	if c, err := r.Classify("POST", "/repos/x/contents/a/b"); err == nil && slices.Contains(c.Ops, "chat.attachment.upload@1") {
		t.Fatal("a raw request matched the upload route")
	}
	for name, mut := range map[string]func(m *Manifest){
		"below the root":             func(m *Manifest) { att(m).Routes[0].Path = "/{path+}" },
		"one segment":                func(m *Manifest) { att(m).Routes[0].Path = "/files/{path+}" },
		"on a file host, not signed": func(m *Manifest) { opByID(t, m, "chat.file.upload").Routes[1].Path = "/v1/x/{ticket+}" },
	} {
		m := uploadManifest()
		mut(&m)
		if fs := Lint(m); !slices.ContainsFunc(fs, func(f Finding) bool { return f.Code == LintFilesRoute }) {
			t.Errorf("%s: lint %v", name, fs)
		}
		if _, err := NewRouter(m); err == nil {
			t.Errorf("%s: router accepted it", name)
		}
	}
}
