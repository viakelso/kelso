package manifest

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/netguard"
)

// filesManifest is a Slack-shaped manifest with downloads: an inject host for the first hop, a cred: none
// storage host, a metadata read op and a download op whose file route is on the inject host.
func filesManifest() Manifest {
	m := baseManifest()
	m.Fence["default"] = []string{"https://chat.example/api/"}
	m.Files = &Files{
		Hosts: []FileHost{
			{ID: "chat-files", Host: "files.chat.example", Cred: CredInject, Note: "the service's own file host"},
			{ID: "storage", Host: "objects.storage.example", PathPrefix: "/bucket/", Cred: CredNone},
		},
		MaxHops: intp(1),
	}
	m.Ops = append(m.Ops,
		Op{ID: "chat.file.info", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{{Method: "GET", Path: "/files.info"}}},
		Op{ID: "chat.file.download", Version: 1, Kind: KindRead, Risk: 1, Flow: []string{FlowUntrustedContent},
			Transfer: &Transfer{Download: TransferBody}, Reads: []string{"chat.file.info"},
			Routes: []Route{{Method: "GET", Path: "/files-pri/{file_ref}/download/{name+}", Host: "chat-files", File: true}},
			Bind:   []string{"file_ref", "name"},
			File:   &FileMap{Binding: BindingMetadata, Name: "/file/name", Size: "/file/size", Type: "/file/mimetype", Author: "/file/user", Version: "/file/updated"}},
		Op{ID: "chat.export.download", Version: 1, Kind: KindRead, Risk: 1,
			Transfer: &Transfer{Download: TransferJSONBase64, Pointer: "/data"}, Reads: []string{"chat.file.info"},
			Routes: []Route{{Method: "GET", Path: "/exports/{id}", File: true}}, Bind: []string{"id"},
			File: &FileMap{Binding: BindingRoute}},
	)
	return m
}

func intp(v int) *int { return &v }

func fileOp(t *testing.T, m *Manifest, id string) *Op { return opByID(t, m, id) }

func TestFilesManifestLintsClean(t *testing.T) {
	if fs := Lint(filesManifest()); len(fs) != 0 {
		t.Fatalf("lint: %v", fs)
	}
}

// One mutation per file lint rule; each must produce its code (and the clean manifest none).
func TestLintFiles(t *testing.T) {
	dl := func(m *Manifest) *Op { return fileOp(t, m, "chat.file.download") }
	cases := []struct {
		name, code string
		mut        func(m *Manifest)
	}{
		{"host id", LintFilesHostInvalid, func(m *Manifest) { m.Files.Hosts[1].ID = "Storage" }},
		{"duplicate host id", LintFilesHostInvalid, func(m *Manifest) { m.Files.Hosts[1].ID = "chat-files" }},
		{"cred", LintFilesHostInvalid, func(m *Manifest) { m.Files.Hosts[1].Cred = "maybe" }},
		{"wildcard host", LintFilesHostInvalid, func(m *Manifest) { m.Files.Hosts[1].Host = "*.storage.example" }},
		{"upper case host", LintFilesHostInvalid, func(m *Manifest) { m.Files.Hosts[1].Host = "Objects.storage.example" }},
		{"host with path", LintFilesHostInvalid, func(m *Manifest) { m.Files.Hosts[1].Host = "objects.storage.example/x" }},
		{"port 443", LintFilesHostInvalid, func(m *Manifest) { m.Files.Hosts[1].Port = 443 }},
		{"prefix not a dir", LintFilesHostInvalid, func(m *Manifest) { m.Files.Hosts[1].PathPrefix = "/bucket" }},
		{"oauth slot", LintFilesHostInvalid, func(m *Manifest) { m.Files.Hosts[1].Slot = "oauth" }},
		{"unknown slot", LintFilesHostInvalid, func(m *Manifest) { m.Files.Hosts[1].Slot = "upload" }},
		{"undeclared placeholder", LintFilesHostInvalid, func(m *Manifest) { m.Files.Hosts[1].Host = "{config.store}" }},
		{"unknown route host", LintFilesHostUnknown, func(m *Manifest) { dl(m).Routes[0].Host = "nowhere" }},
		{"inject host, other slot", LintFilesHostSlot, func(m *Manifest) {
			m.Fence["upload"] = []string{"https://chat.example/upload/"}
			m.Files.Hosts[0].Slot = "upload"
		}},
		{"inject foreign domain", LintFilesInjectDomain, func(m *Manifest) { m.Files.Hosts[0].Host = "files.elsewhere.example" }},
		{"inject without note", LintFilesInjectDomain, func(m *Manifest) { m.Files.Hosts[0].Note = "" }},
		{"max_hops", LintFilesMaxHops, func(m *Manifest) { m.Files.MaxHops = intp(6) }},
		{"negative max_hops", LintFilesMaxHops, func(m *Manifest) { m.Files.MaxHops = intp(-1) }},
		{"max_bytes", LintFilesMaxBytes, func(m *Manifest) { m.Files.MaxBytes = MaxBytesLimit + 1 }},
		{"files.path without a path variant", LintFilesPath, func(m *Manifest) { m.Files.Path = &PathAuth{Prefix: "file/bot"} }},
		{"path credential with max_hops", LintFilesPath, func(m *Manifest) { pathify(m); m.Files.MaxHops = intp(1) }},
		{"files.path prefix equal to the API's", LintFilesPath, func(m *Manifest) {
			pathify(m)
			m.Files.Path.Prefix = "bot"
		}},
		{"path credential with file hosts", LintFilesPath, func(m *Manifest) {
			pathify(m)
			m.Files.Hosts = filesManifest().Files.Hosts
		}},
		{"path credential with a host route", LintFilesPath, func(m *Manifest) {
			pathify(m)
			m.Files.Hosts = filesManifest().Files.Hosts
			dl(m).Routes[0].Host = "chat-files"
		}},
		{"file route on a path API without files.path", LintFilesPath, func(m *Manifest) {
			pathify(m)
			m.Files.Path = nil
		}},
		{"second own route", LintFilesRoute, func(m *Manifest) {
			dl(m).Routes = append(dl(m).Routes, Route{Method: "GET", Path: "/files.info"})
		}},
		{"two file routes", LintFilesRoute, func(m *Manifest) {
			dl(m).Routes = append(dl(m).Routes, Route{Method: "GET", Path: "/files/{file_ref}", File: true})
		}},
		{"no file route", LintFilesRoute, func(m *Manifest) { dl(m).Routes = []Route{{Method: "GET", Path: "/files.info"}} }},
		{"no declared read", LintFilesRoute, func(m *Manifest) { dl(m).Reads = nil }},
		{"wire single", LintFilesRoute, func(m *Manifest) { dl(m).Wire = WireSingle }},
		{"no files section", LintFilesRoute, func(m *Manifest) {
			m.Files = nil
			dl(m).Routes[0].Host = ""
		}},
		{"query other than signed", LintFilesRoute, func(m *Manifest) { dl(m).Routes[0].Query = "any" }},
		{"host on a plain route", LintFilesRoute, func(m *Manifest) { fileOp(t, m, "chat.file.info").Routes[0].Host = "storage" }},
		{"query on a plain route", LintFilesRoute, func(m *Manifest) { fileOp(t, m, "chat.file.info").Routes[0].Query = QuerySigned }},
		{"{name+} on a plain route", LintFilesRoute, func(m *Manifest) {
			fileOp(t, m, "chat.file.info").Routes[0].Path = "/files.info/{rest+}"
		}},
		{"file route on a plain op", LintFilesRoute, func(m *Manifest) { fileOp(t, m, "chat.file.info").Routes[0].File = true }},
		{"bind misses a path parameter", LintFilesBind, func(m *Manifest) { dl(m).Bind = []string{"file_ref"} }},
		{"bind empty", LintFilesBind, func(m *Manifest) { dl(m).Bind = nil }},
		{"resolve on a plain op", LintFilesResolve, func(m *Manifest) { fileOp(t, m, "chat.file.info").Resolve = []string{"x"} }},
		{"resolve not a path parameter", LintFilesResolve, func(m *Manifest) {
			dl(m).Bind, dl(m).Resolve = []string{"file_ref", "name", "channel"}, []string{"other"}
		}},
		{"resolve also bound", LintFilesResolve, func(m *Manifest) {
			dl(m).Bind, dl(m).Resolve = []string{"file_ref", "name", "channel"}, []string{"name"}
		}},
		{"resolve duplicate", LintFilesResolve, func(m *Manifest) {
			dl(m).Bind, dl(m).Resolve = []string{"file_ref", "channel"}, []string{"name", "name"}
		}},
		{"resolve from nothing bound", LintFilesResolve, func(m *Manifest) {
			dl(m).Bind, dl(m).Resolve = []string{"file_ref"}, []string{"name"}
		}},
		{"resolve with binding connection", LintFilesResolve, func(m *Manifest) {
			dl(m).Bind, dl(m).Resolve, dl(m).File.Binding = []string{"file_ref", "channel"}, []string{"name"}, BindingConnection
		}},
		{"transfer on a write", LintFilesTransferKind, func(m *Manifest) {
			fileOp(t, m, "chat.message.post").Transfer = &Transfer{Download: TransferBody}
		}},
		{"unknown transfer", LintFilesTransferKind, func(m *Manifest) { dl(m).Transfer.Download = "zip" }},
		{"json_base64 without pointer", LintFilesTransferKind, func(m *Manifest) {
			fileOp(t, m, "chat.export.download").Transfer.Pointer = ""
		}},
		{"body with pointer", LintFilesTransferKind, func(m *Manifest) { dl(m).Transfer.Pointer = "/data" }},
		{"no binding", LintFilesBinding, func(m *Manifest) { dl(m).File = nil }},
		{"empty binding", LintFilesBinding, func(m *Manifest) { dl(m).File.Binding = "" }},
		{"unknown binding", LintFilesBinding, func(m *Manifest) { dl(m).File.Binding = "trust" }},
		{"bad pointer", LintFilesBinding, func(m *Manifest) { dl(m).File.Size = "file/size" }},
		{"file map on a plain op", LintFilesBinding, func(m *Manifest) {
			fileOp(t, m, "chat.file.info").File = &FileMap{Binding: BindingRoute}
		}},
		{"plain read op declaring reads", "op_reads_on_read", func(m *Manifest) {
			fileOp(t, m, "chat.channel.list").Reads = []string{"chat.file.info"}
		}},
		{"download op reading a write", "op_reads_not_read", func(m *Manifest) { dl(m).Reads = []string{"chat.message.post"} }},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		m := filesManifest()
		c.mut(&m)
		got := codes(Lint(m))
		if !slices.Contains(got, c.code) {
			t.Errorf("%s: want %s, got %v", c.name, c.code, got)
		}
		seen[c.code] = true
	}
	for _, code := range []string{LintFilesHostInvalid, LintFilesHostUnknown, LintFilesHostSlot, LintFilesInjectDomain,
		LintFilesMaxHops, LintFilesMaxBytes, LintFilesPath, LintFilesRoute, LintFilesBind, LintFilesResolve,
		LintFilesTransferKind, LintFilesBinding} {
		if !seen[code] {
			t.Errorf("no vector for %s", code)
		}
	}
	// A resolved parameter with a stable bound value to resolve it from lints clean.
	ok := filesManifest()
	dl(&ok).Bind, dl(&ok).Resolve = []string{"file_ref", "channel"}, []string{"name"}
	if fs := Lint(ok); slices.ContainsFunc(codes(fs), func(c string) bool { return c == LintFilesBind || c == LintFilesResolve }) {
		t.Fatalf("resolve refused: %v", fs)
	}
	// A download op's reads are exempt from op_reads_on_read, and only a download op's.
	if fs := Lint(filesManifest()); slices.Contains(codes(fs), "op_reads_on_read") {
		t.Fatal("a download op's reads were refused")
	}
}

// pathify turns filesManifest into a path-credential connector (Telegram's shape): a path auth variant,
// files.path, no file hosts, and the download op's file route on the API.
func pathify(m *Manifest) {
	m.Auth.Variants = append(m.Auth.Variants, AuthVariant{ID: "bot", Kind: AuthPath, Path: &PathAuth{Prefix: "bot"}})
	m.Files.Path = &PathAuth{Prefix: "file/bot"}
	m.Files.Hosts = nil
	m.Files.MaxHops = intp(0)
	for i := range m.Ops {
		for j := range m.Ops[i].Routes {
			m.Ops[i].Routes[j].Host = ""
		}
	}
}

func TestLintPathCredentialFiles(t *testing.T) {
	m := filesManifest()
	pathify(&m)
	if got := codes(Lint(m)); slices.Contains(got, LintFilesPath) {
		t.Fatalf("a valid path-credential files section: %v", got)
	}
	m.Files.MaxHops = nil // absent counts as 0 with a path credential (FileMaxHops)
	if got := codes(Lint(m)); slices.Contains(got, LintFilesPath) {
		t.Fatalf("absent max_hops with a path credential: %v", got)
	}
}

func TestIsDownload(t *testing.T) {
	for _, c := range []struct {
		op   Op
		want bool
	}{
		{Op{Kind: KindRead, Transfer: &Transfer{Download: TransferBody}}, true},
		{Op{Kind: KindRead, Transfer: &Transfer{Download: TransferJSONBase64, Pointer: "/data"}}, true},
		{Op{Kind: KindRead, Transfer: &Transfer{Download: "zip"}}, false},
		{Op{Kind: KindWrite, Transfer: &Transfer{Download: TransferBody}}, false},
		{Op{Kind: KindRead}, false},
	} {
		if IsDownload(c.op) != c.want {
			t.Errorf("IsDownload(%+v) = %v", c.op, !c.want)
		}
	}
}

func TestDeclaredReadDownload(t *testing.T) {
	m := filesManifest()
	dl := *fileOp(t, &m, "chat.file.download")
	if op, err := m.DeclaredRead(dl, "chat.file.info"); err != nil || op.ID != "chat.file.info" {
		t.Fatalf("DeclaredRead = %v, %v", op.ID, err)
	}
	if _, err := m.DeclaredRead(dl, "chat.channel.list"); !errors.Is(err, ErrReadUndeclared) {
		t.Fatalf("undeclared read: %v", err)
	}
	plain := *fileOp(t, &m, "chat.channel.list")
	plain.Reads = []string{"chat.file.info"}
	if _, err := m.DeclaredRead(plain, "chat.file.info"); !errors.Is(err, ErrReadsOnRead) {
		t.Fatalf("a plain read op's reads: %v", err)
	}
	// A transfer on a write doesn't make it a download op, and a write's reads are as before.
	if IsDownload(Op{Kind: KindWrite}) || Xfer(plain) != "" || Xfer(dl) != TransferBody {
		t.Fatal("IsDownload / Xfer")
	}
}

func TestMultiSegmentTemplate(t *testing.T) {
	tpl, err := ParsePathTemplate("/files-pri/{file_ref}/download/{name+}")
	if err != nil || !tpl.Multi() || strings.Join(tpl.Params(), ",") != "file_ref,name" {
		t.Fatalf("parse: %v %v", tpl, err)
	}
	for _, c := range []struct {
		path string
		ok   bool
		name string
	}{
		{"/files-pri/T1-F1/download/report.pdf", true, "report.pdf"},
		{"/files-pri/T1-F1/download/a/b/c.txt", true, "a/b/c.txt"},
		{"/files-pri/T1-F1/download/", false, ""},
		{"/files-pri/T1-F1/download", false, ""},
		{"/files-pri/T1-F1/download/a//b", false, ""},
		{"/files-pri/T1-F1/download/../bot", false, ""},
		{"/files-pri/T1-F1/download/a/./b", false, ""},
		{"/files-pri/T1-F1/download/a%2Fb", false, ""},
		{"/files-pri/T1-F1/download/a%2fb", false, ""},
		{"/files-pri/T1-F1/download/%2E%2E", false, ""},
		{"/files-pri/T1-F1/download/a%5Cb", false, ""},
		{"/files-pri/T1-F1/download/a\\b", false, ""},
		{"/files-pri/T1-F1/download/%61", false, ""},
		{"/files-pri//download/x", false, ""},
		{"/other/T1-F1/download/x", false, ""},
	} {
		params, ok := tpl.Match(c.path, false)
		if ok != c.ok || (ok && params["name"] != c.name) {
			t.Errorf("Match(%q) = %v %v", c.path, params, ok)
		}
		if ok != MatchTemplate(tpl.String(), c.path) {
			t.Errorf("MatchTemplate(%q) differs", c.path)
		}
	}
	for _, bad := range []string{"/{a+}/x", "/{a+}/{b+}", "/{x}/{x+}", "/{A+}", "/{+}", "/a{b+}"} {
		if _, err := ParsePathTemplate(bad); err == nil {
			t.Errorf("ParsePathTemplate(%q) accepted", bad)
		}
	}
	// A telegram-shaped template: the whole path is the value.
	tg, err := ParsePathTemplate("/{file_path+}")
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := tg.Match("/documents/file_12.pdf", false); !ok || p["file_path"] != "documents/file_12.pdf" {
		t.Fatalf("telegram match: %v %v", p, ok)
	}
	if _, ok := tg.Match("/bot123:abc/getMe", false); !ok {
		t.Fatal("a path the route can reach did not match") // the prefix file/bot<token> keeps it off the API
	}
}

func FuzzCheckMultiSegment(f *testing.F) {
	for _, s := range []string{"a/b", "../x", "a%2Fb", "a%2e", "%5c", "a\\b", "a//b", "", ".", "a/./b", "ok.txt"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		if CheckMultiSegment(v) != nil {
			return
		}
		for seg := range strings.SplitSeq(v, "/") {
			u := strings.ToUpper(seg)
			if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, `\`) ||
				strings.Contains(u, "%2F") || strings.Contains(u, "%2E") || strings.Contains(u, "%5C") {
				t.Fatalf("accepted %q", v)
			}
		}
		tpl, _ := ParsePathTemplate("/f/{rest+}")
		if p, ok := tpl.Match("/f/"+v, false); !ok || p["rest"] != v {
			t.Fatalf("a checked value doesn't match: %q", v)
		}
	})
}

func TestRouterRefusesFileFieldsOffFileRoutes(t *testing.T) {
	for name, mut := range map[string]func(m *Manifest){
		"{name+} on a plain route": func(m *Manifest) { fileOp(t, m, "chat.file.info").Routes[0].Path = "/x/{rest+}" },
		"host on a plain route":    func(m *Manifest) { fileOp(t, m, "chat.file.info").Routes[0].Host = "storage" },
		"unknown query":            func(m *Manifest) { fileOp(t, m, "chat.file.download").Routes[0].Query = "raw" },
	} {
		m := filesManifest()
		mut(&m)
		if _, err := NewRouter(m); !errors.Is(err, ErrInvalidRoutes) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBoundFileRoutes(t *testing.T) {
	b := bind(t, filesManifest())
	u := mustURL(t, "https://files.chat.example/files-pri/T1-F1/download/a/report.pdf")
	m, h, err := b.MatchFileOp("chat.file.download@1", "GET", u)
	if err != nil || m.Params["name"] != "a/report.pdf" || !h.Inject() || m.Slot != "default" {
		t.Fatalf("MatchFileOp = %+v %+v %v", m, h, err)
	}
	// The same path under the API fence never matches the host route.
	api := mustURL(t, "https://chat.example/api/files-pri/T1-F1/download/report.pdf")
	if _, err := b.MatchOp("chat.file.download@1", "GET", api); err == nil {
		t.Fatal("a host route matched under the fence")
	}
	for name, raw := range map[string]string{
		"other host":     "https://objects.storage.example/bucket/files-pri/T1-F1/download/x",
		"other port":     "https://files.chat.example:8443/files-pri/T1-F1/download/x",
		"dot segment":    "https://files.chat.example/files-pri/T1-F1/download/%2E%2E/x",
		"encoded slash":  "https://files.chat.example/files-pri/T1-F1/download/a%2Fb",
		"other template": "https://files.chat.example/files/T1-F1",
	} {
		t2, err := parseLoose(raw)
		if err != nil {
			continue // the URL parser refused it already
		}
		if _, _, err := b.MatchFileOp("chat.file.download@1", "GET", t2); err == nil {
			t.Errorf("%s: matched", name)
		}
	}
	if _, _, err := b.MatchFileOp("chat.file.download@1", "POST", u); err == nil {
		t.Error("POST matched")
	}
	if _, _, err := b.MatchFileOp("chat.export.download@1", "GET", u); err == nil {
		t.Error("a file route without host matched a host")
	}
	// A file route without host matches under the fence as any route.
	if _, err := b.MatchOp("chat.export.download@1", "GET", mustURL(t, "https://chat.example/api/exports/x1")); err != nil {
		t.Fatal(err)
	}
	fu, err := b.FileURL("storage", "/obj/1", "X-Sig=abc")
	if err != nil || fu.String() != "https://objects.storage.example/bucket/obj/1?X-Sig=abc" {
		t.Fatalf("FileURL = %s %v", fu, err)
	}
	es, hs, err := b.FileHostEntries()
	if err != nil || len(es) != 2 || hs[1].Inject() {
		t.Fatalf("FileHostEntries = %v %v %v", es, hs, err)
	}
	mm := filesManifest()
	if mm.FileMaxHops() != 1 || mm.FileMaxBytes() != DefaultMaxBytes {
		t.Fatalf("limits %d %d", mm.FileMaxHops(), mm.FileMaxBytes())
	}
	mm.Files.Path = &PathAuth{Prefix: "file/bot"}
	if mm.FileMaxHops() != 0 {
		t.Fatal("a path credential allows redirects")
	}
}

func TestInjectDomainsWithConfig(t *testing.T) {
	m := filesManifest()
	m.Config = []ConfigField{{Name: "host"}, {Name: "files"}}
	m.Raw = nil
	m.Fence["default"] = []string{"https://{config.host}/api/"}
	m.Files.Hosts[0].Host = "{config.files}"
	m.Account.PerServer = new(bool)
	if fs := Lint(m); len(fs) != 0 {
		t.Fatalf("lint: %v", fs) // lint can't check a placeholder host's domain
	}
	if err := CheckInjectDomains(m, map[string]string{"host": "chat.corp.example", "files": "files.corp.example"}); err != nil {
		t.Fatal(err)
	}
	err := CheckInjectDomains(m, map[string]string{"host": "chat.corp.example", "files": "files.attacker.example"})
	if !errors.Is(err, ErrFileHost) || !strings.Contains(err.Error(), LintFilesInjectDomain) {
		t.Fatalf("foreign inject host: %v", err)
	}
}

func TestTransferJSON(t *testing.T) {
	var op Op
	if err := json.Unmarshal([]byte(`{"transfer":"download"}`), &op); err != nil || op.Transfer.Download != TransferBody {
		t.Fatalf("shorthand: %+v %v", op.Transfer, err)
	}
	if err := json.Unmarshal([]byte(`{"transfer":{"download":"json_base64","pointer":"/data"}}`), &op); err != nil ||
		op.Transfer.Download != TransferJSONBase64 || op.Transfer.Pointer != "/data" {
		t.Fatalf("object: %+v %v", op.Transfer, err)
	}
	// "upload" is the upload shorthand now.
	if err := json.Unmarshal([]byte(`{"transfer":"upload"}`), &op); err != nil || op.Transfer.Upload != TransferBody {
		t.Fatalf("upload shorthand: %+v %v", op.Transfer, err)
	}
	for _, bad := range []string{`{"transfer":"uploads"}`, `{"transfer":{"download":"body","extra":1}}`, `{"transfer":3}`} {
		if err := json.Unmarshal([]byte(bad), &op); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	// A whole manifest with downloads round-trips through Decode.
	b, err := json.Marshal(filesManifest())
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(b)
	if err != nil || len(Lint(m)) != 0 {
		t.Fatalf("Decode: %v %v", err, Lint(m))
	}
}

func TestCompatFiles(t *testing.T) {
	prev := filesManifest()
	bump := func(m *Manifest) { m.Version = "1.1.0" }
	ok := map[string]func(m *Manifest){
		"add a none host": func(m *Manifest) {
			m.Files.Hosts = append(m.Files.Hosts, FileHost{ID: "cdn", Host: "cdn.storage.example", Cred: CredNone})
		},
		"lower max_bytes": func(m *Manifest) { m.Files.MaxBytes = 1 << 20 },
		"lower max_hops":  func(m *Manifest) { m.Files.MaxHops = intp(0) },
	}
	for name, mut := range ok {
		next := filesManifest()
		mut(&next)
		bump(&next)
		if fs := CompatFindings(prev, next); len(fs) != 0 {
			t.Errorf("%s: %v", name, fs)
		}
	}
	bad := map[string]struct {
		code string
		mut  func(m *Manifest)
	}{
		"add an inject host": {"compat_files_inject", func(m *Manifest) {
			m.Files.Hosts = append(m.Files.Hosts, FileHost{ID: "more", Host: "more.chat.example", Cred: CredInject, Note: "n"})
		}},
		"none to inject":   {"compat_files_inject", func(m *Manifest) { m.Files.Hosts[1].Cred = CredInject }},
		"move a host":      {"compat_files_host", func(m *Manifest) { m.Files.Hosts[1].Host = "other.storage.example" }},
		"raise max_bytes":  {"compat_files_limit", func(m *Manifest) { m.Files.MaxBytes = 50 << 20 }},
		"raise max_hops":   {"compat_files_limit", func(m *Manifest) { m.Files.MaxHops = intp(3) }},
		"default max_hops": {"compat_files_limit", func(m *Manifest) { m.Files.MaxHops = nil }},
		"path credential":  {"compat_files_path", func(m *Manifest) { m.Files.Path = &PathAuth{Prefix: "f"} }},
		"host on a route":  {"compat_op_route", func(m *Manifest) { fileOp(t, m, "chat.export.download").Routes[0].Host = "storage" }},
		"binding changed":  {"compat_op_file", func(m *Manifest) { fileOp(t, m, "chat.file.download").File.Binding = BindingConnection }},
		"transfer changed": {"compat_op_file", func(m *Manifest) { fileOp(t, m, "chat.file.download").Transfer = nil }},
		"metadata step":    {"compat_op_file", func(m *Manifest) { fileOp(t, m, "chat.file.download").Reads = []string{"chat.channel.list"} }},
	}
	for name, c := range bad {
		next := filesManifest()
		c.mut(&next)
		bump(&next)
		if got := codes(CompatFindings(prev, next)); !slices.Contains(got, c.code) {
			t.Errorf("%s: want %s, got %v", name, c.code, got)
		}
	}
}

// parseLoose builds a Target without netguard's checks, so MatchFileOp's own checks are what refuses it.
func parseLoose(raw string) (netguard.Target, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return netguard.Target{}, err
	}
	t := netguard.Target{Host: u.Hostname(), Path: u.EscapedPath(), RawQuery: u.RawQuery}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return netguard.Target{}, err
		}
		t.Port = uint16(n)
	}
	return t, nil
}

// TestFilesSample: the contract fixture (testdata/files.json, also validated against the JSON Schema in
// api/manifests) decodes, lints clean and compiles.
func TestFilesSample(t *testing.T) {
	m := load(t, "files")
	if fs := Lint(m); len(fs) != 0 {
		t.Fatalf("lint: %v", fs)
	}
	if _, err := NewRouter(m); err != nil {
		t.Fatal(err)
	}
	dl := fileOp(t, &m, "chat.file.download")
	if Xfer(*dl) != TransferBody || m.FileMaxHops() != 1 || m.FileMaxBytes() != 25<<20 {
		t.Fatalf("sample: %q %d %d", Xfer(*dl), m.FileMaxHops(), m.FileMaxBytes())
	}
}

// TestClassifySkipsFileHostAndMultiRoutes: a typed_only download op whose file route is on a file host
// or "{name+}" doesn't make every raw GET of the connector refuse.
func TestClassifySkipsFileHostAndMultiRoutes(t *testing.T) {
	m := filesManifest()
	m.Raw = &Raw{Base: "https://chat.example/api", Prefixes: []string{"/"}}
	m.Ops = append(m.Ops, Op{ID: "chat.any.download", Version: 1, Kind: KindRead, Risk: 1, TypedOnly: true,
		Transfer: &Transfer{Download: TransferBody}, Reads: []string{"chat.file.info"}, Bind: []string{"path"},
		File: &FileMap{Binding: BindingConnection}, Routes: []Route{{Method: "GET", Path: "/{path+}", File: true}}})
	for i := range m.Ops {
		if m.Ops[i].ID == "chat.file.download" {
			m.Ops[i].TypedOnly = true
		}
	}
	r, err := NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/files-pri/F1/download/a.pdf", "/channels/list", "/x/y/z"} {
		c, err := r.Classify("GET", p)
		if err != nil {
			t.Fatalf("Classify(%s): %v", p, err)
		}
		for _, ref := range c.Ops {
			if ref == "chat.any.download@1" || ref == "chat.file.download@1" {
				t.Fatalf("Classify(%s) matched the file route %s", p, ref)
			}
		}
	}
}

// NewRouter refuses what lint refuses for file routes, for a manifest that skipped lint.
func TestNewRouterFileGuards(t *testing.T) {
	m := filesManifest()
	if _, err := NewRouter(m); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Manifest){
		"files.path prefix equal to the API's": func(m *Manifest) { pathify(m); m.Files.Path.Prefix = "bot" },
		"file route on a non-download read op": func(m *Manifest) {
			for i := range m.Ops {
				if IsDownload(m.Ops[i]) {
					m.Ops[i].Transfer = nil
				}
			}
		},
		"file route next to another route": func(m *Manifest) {
			for i := range m.Ops {
				if IsDownload(m.Ops[i]) {
					m.Ops[i].Routes = append(m.Ops[i].Routes, Route{Method: "GET", Path: "/other/{id}"})
				}
			}
		},
	} {
		c := filesManifest()
		c.Ops = slices.Clone(c.Ops)
		for i := range c.Ops {
			c.Ops[i].Routes = slices.Clone(c.Ops[i].Routes)
		}
		mut(&c)
		if _, err := NewRouter(c); !errors.Is(err, ErrInvalidRoutes) {
			t.Errorf("%s: NewRouter = %v", name, err)
		}
	}
	p := filesManifest()
	pathify(&p)
	if _, err := NewRouter(p); err != nil {
		t.Fatalf("a valid path-credential manifest: %v", err)
	}
}

// InjectHosts is what a person is told gets their credential besides the API: every file host with cred: inject, in its
// slot, and none that gets no credential.
func TestInjectHosts(t *testing.T) {
	m := Manifest{Config: []ConfigField{{Name: "files", Pattern: `^[a-z0-9.-]+$`}},
		Files: &Files{Hosts: []FileHost{
			{ID: "a", Host: "files.example.org", Cred: CredInject},
			{ID: "b", Host: "{config.files}", Port: 8443, PathPrefix: "/up/", Slot: "upload", Cred: CredInject},
			{ID: "c", Host: "storage.example.net", Cred: CredNone},
		}}}
	got := InjectHosts(m, map[string]string{"files": "media.example.org"})
	want := map[string]string{"default": "https://files.example.org/", "upload": "https://media.example.org:8443/up/"}
	if len(got) != len(want) {
		t.Errorf("got %+v", got)
	}
	for slot, url := range want {
		if e := got[slot]; len(e) != 1 || e[0].URL() != url {
			t.Errorf("%s: got %+v, want %s", slot, e, url)
		}
	}
	if got := InjectHosts(m, nil); len(got["upload"]) != 0 || len(got["default"]) != 1 {
		t.Errorf("without its config: %+v", got)
	}
}
