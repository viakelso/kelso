//go:build unix

package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

const testHandle = "fh_abcdefghijklmnopqrstuvwxyz"

// servedFile is what the fake gateway answers for a handle.
type servedFile struct {
	data      []byte
	typ, name string
	noSize    bool
	noTrailer bool
	cutAt     int    // > 0: the stream is reset after this many bytes
	during    func() // runs after half the body was sent
	problem   string // answer this problem instead (file_handle_gone, …)
	untrusted string // the Kelso-Untrusted header
}

// fileGateway serves GET /v1/files/{handle} on the fake gateway, as 25 Handles says: chunked, no Content-Length,
// Kelso-File-Size, and a Repr-Digest trailer.
type fileGateway struct {
	gen.StrictServerInterface
	mu      sync.Mutex
	files   map[string]servedFile
	fetched []string
}

func serveFiles(g *fakegw.Gateway) *fileGateway {
	fg := &fileGateway{files: map[string]servedFile{}}
	g.StrictServerInterface = fg
	return fg
}

func (fg *fileGateway) put(handle string, f servedFile) {
	fg.mu.Lock()
	defer fg.mu.Unlock()
	fg.files[handle] = f
}

func (fg *fileGateway) FetchFile(_ context.Context, req gen.FetchFileRequestObject) (gen.FetchFileResponseObject, error) {
	fg.mu.Lock()
	defer fg.mu.Unlock()
	fg.fetched = append(fg.fetched, req.Handle)
	f, ok := fg.files[req.Handle]
	switch {
	case !ok:
		return gen.FetchFiledefaultApplicationProblemPlusJSONResponse{Body: fakegw.Prob("not_found", 404, ""), StatusCode: 404}, nil
	case f.problem != "":
		return gen.FetchFiledefaultApplicationProblemPlusJSONResponse{Body: fakegw.Prob(f.problem, 410, ""), StatusCode: 410}, nil
	}
	return fileStream{f}, nil
}

type fileStream struct{ f servedFile }

func (s fileStream) VisitFetchFileResponse(w http.ResponseWriter) error {
	f := s.f
	h := w.Header()
	h.Set("Content-Type", f.typ)
	h.Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(f.name))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Trailer", "Repr-Digest")
	if !f.noSize {
		h.Set("Kelso-File-Size", strconv.Itoa(len(f.data)))
	}
	if f.untrusted != "" {
		h.Set("Kelso-Untrusted", f.untrusted)
	}
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	half := len(f.data) / 2
	if f.cutAt > 0 {
		half = f.cutAt
	}
	_, _ = w.Write(f.data[:half])
	if fl != nil {
		fl.Flush()
	}
	if f.cutAt > 0 {
		panic(http.ErrAbortHandler) // the broker ended the transfer: reset, never closed as complete
	}
	if f.during != nil {
		f.during()
	}
	_, _ = w.Write(f.data[half:])
	if !f.noTrailer {
		sum := sha256.Sum256(f.data)
		h.Set("Repr-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":")
	}
	return nil
}

// withDownloadOp gives the fake a download op (25 Input: the item's fields and deliver).
func withDownloadOp(g *fakegw.Gateway) {
	op := gen.CatalogOp{
		Id: "atlassian.jira.attachment.download", Title: "Download an attachment", Kind: gen.CatalogOpKindRead, Version: 1, Hash: "h",
		Effects: []string{"read"},
		InputSchema: gen.JSONObject{
			"type": "object", "required": []any{"key", "id"}, "additionalProperties": false,
			"properties": map[string]any{
				"key":     map[string]any{"type": "string"},
				"id":      map[string]any{"type": "string"},
				"deliver": map[string]any{"type": "string", "enum": []any{"metadata", "inline", "handle"}},
				"out":     map[string]any{"type": "string", "description": "an input field that clashes with --out"},
			},
		},
		OutputSchema: gen.JSONObject{"type": "object"},
	}
	op.Connections = append(op.Connections, struct {
		BrokerUpgradeNeeded *bool                           `json:"broker_upgrade_needed,omitempty"`
		Connection          string                          `json:"connection"`
		Label               *string                         `json:"label,omitempty"`
		Outcome             gen.CatalogOpConnectionsOutcome `json:"outcome"`
		ProviderRule        *string                         `json:"provider_rule,omitempty"`
	}{Connection: conID, Label: label("work-jira"), Outcome: gen.CatalogOpConnectionsOutcomeAllow})
	g.Catalog = gen.Catalog{Ops: []gen.CatalogOp{op}}
}

func fileData(handle string) map[string]any {
	return map[string]any{
		"file": map[string]any{"name": "⟦untrusted:k7Qm2⟧report.pdf⟦/untrusted:k7Qm2⟧", "size": 10, "type": "application/pdf",
			"item": map[string]any{"type": "atlassian.jira.issue", "id": "10200", "key": "PROJ-7"}},
		"content": map[string]any{"deliver": "handle", "handle": handle, "url": "/v1/files/" + handle,
			"expires_at": "2026-12-07T10:51:07Z", "class": "binary", "screened": false},
	}
}

// dlHarness is a signed-in harness with a download op, a file-serving gateway and its own cache directory.
type dlHarness struct {
	*harness
	files *fileGateway
	cache string
	calls int
	mu    sync.Mutex
}

func newDLHarness(t *testing.T) *dlHarness {
	h := &dlHarness{harness: newHarness(t)}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.cache = base
	h.login()
	withDownloadOp(h.g)
	h.files = serveFiles(h.g)
	h.g.OpResult = func(req gen.CallOpRequestObject) gen.CallOpResponseObject {
		h.mu.Lock()
		h.calls++
		h.mu.Unlock()
		return okResult(fileData(testHandle))
	}
	return h
}

// root is kelso's private download directory in this harness.
func (h *dlHarness) root() string { return filepath.Join(h.cache, "kelso", "downloads") }

func (h *dlHarness) dl(args ...string) result {
	h.t.Helper()
	var out, errb bytes.Buffer
	env := h.env()
	env["XDG_CACHE_HOME"] = h.cache
	env["HOME"] = h.cache
	code := Run(context.Background(), Env{
		Args: args, Stdout: &out, Stderr: &errb,
		Getenv:     func(k string) string { return env[k] },
		HTTPClient: h.httpClient(),
		Sleep:      func(context.Context, time.Duration) error { return nil },
	})
	return result{code: code, out: out.String(), err: errb.String()}
}

func (h *dlHarness) opCalls() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls
}

var pdf = []byte("%PDF-1.7\n1 0 obj quarterly numbers")

func TestDownloadOpWritesTheFile(t *testing.T) {
	h := newDLHarness(t)
	h.files.put(testHandle, servedFile{data: pdf, typ: "application/pdf", name: "report.pdf"})
	var body map[string]any
	h.g.OpResult = func(req gen.CallOpRequestObject) gen.CallOpResponseObject {
		body = *req.Body
		return okResult(fileData(testHandle))
	}
	r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "10042", "--in-out", "x", "--out", h.root()+"/", "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if body["deliver"] != "handle" || body["out"] != "x" {
		t.Fatalf("op input %v: the CLI asks for a handle, and --in-out is the input field", body)
	}
	path := filepath.Join(h.root(), "report.pdf")
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, pdf) {
		t.Fatalf("file %q %v", got, err)
	}
	sum := sha256.Sum256(pdf)
	content := r.json(t)["content"].(map[string]any)
	if content["deliver"] != "path" || content["path"] != path || content["sha256"] != hex.EncodeToString(sum[:]) ||
		content["url"] != nil || content["expires_at"] != nil || content["class"] != "binary" {
		t.Fatalf("content %v", content)
	}
	// The command's help names the flags.
	if help := h.dl("atlassian", "jira", "attachment", "download", "--help"); !strings.Contains(help.out, "--out") || !strings.Contains(help.out, "--force") || !strings.Contains(help.out, "--in-out") {
		t.Fatalf("help:\n%s", help.out)
	}
}

func TestDownloadNames(t *testing.T) {
	cases := []struct{ name, typ, want string }{
		{"../../.bashrc", "application/octet-stream", "bashrc"},
		{"run.command", "text/plain", "run.txt"},
		{"page.html", "application/octet-stream", "page.bin"},
		{"", "application/pdf", "download-" + testHandle + ".pdf"},
	}
	for _, c := range cases {
		t.Run(c.want, func(t *testing.T) {
			h := newDLHarness(t)
			h.files.put(testHandle, servedFile{data: []byte("echo hi\n"), typ: c.typ, name: c.name})
			r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--out", h.root()+"/")
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.err)
			}
			es, _ := os.ReadDir(h.root())
			if len(es) != 1 || es[0].Name() != c.want {
				t.Fatalf("wrote %v, want %s", es, c.want)
			}
			if _, err := os.Stat(filepath.Join(h.cache, ".bashrc")); err == nil {
				t.Fatal("the service's name escaped the target directory")
			}
		})
	}
	// --out naming a file uses it as given.
	h := newDLHarness(t)
	h.files.put(testHandle, servedFile{data: pdf, typ: "application/pdf", name: "x.exe"})
	if err := os.MkdirAll(h.root(), 0o700); err != nil {
		t.Fatal(err)
	}
	r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--out", filepath.Join(h.root(), "mine.data"))
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if _, err := os.Stat(filepath.Join(h.root(), "mine.data")); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadRefusedTargets(t *testing.T) {
	h := newDLHarness(t)
	h.files.put(testHandle, servedFile{data: pdf, typ: "application/pdf", name: "report.pdf"})
	outside := filepath.Join(h.cache, "elsewhere")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.root(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(h.root(), "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.root(), "old.pdf"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, out, reason string }{
		{"outside the write roots", outside + "/", "outside_write_roots"},
		{"the kelso state directory", h.dir + "/", "outside_write_roots"},
		{"through a symlink", filepath.Join(h.root(), "link", "a.pdf"), "symlink"},
		{"onto an existing file", filepath.Join(h.root(), "old.pdf"), "exists"},
	}
	for _, c := range cases {
		r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--out", c.out)
		if r.code != 2 {
			t.Fatalf("%s: exit %d: %s", c.name, r.code, r.err)
		}
		e := r.errJSON(t)
		if e["code"] != "file_refused" || e["detail"] != c.reason {
			t.Fatalf("%s: %v", c.name, e)
		}
	}
	if h.opCalls() != 0 {
		t.Fatalf("a refused target still called the op %d times", h.opCalls())
	}
	if got, _ := os.ReadFile(filepath.Join(h.root(), "old.pdf")); string(got) != "old" {
		t.Fatal("the existing file was replaced")
	}
	// --force replaces it.
	if r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--out", filepath.Join(h.root(), "old.pdf"), "--force"); r.code != 0 {
		t.Fatalf("--force: exit %d %s", r.code, r.err)
	}
	if got, _ := os.ReadFile(filepath.Join(h.root(), "old.pdf")); !bytes.Equal(got, pdf) {
		t.Fatal("--force didn't replace the file")
	}
	// --out with another delivery is a usage error.
	if r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--deliver", "inline", "--out", h.root()+"/"); r.code != 2 {
		t.Fatalf("--deliver inline --out: exit %d", r.code)
	}
}

func TestDownloadStateDirectoryInsideARoot(t *testing.T) {
	h := newDLHarness(t)
	h.files.put(testHandle, servedFile{data: pdf, typ: "application/pdf", name: "report.pdf"})
	h.dir = filepath.Join(h.root(), "state")
	h.login() // the config directory now lies inside kelso's download directory
	r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--out", h.dir+"/")
	if r.code != 2 || r.errJSON(t)["detail"] != "state_directory" {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
}

func TestDownloadIntegrity(t *testing.T) {
	cases := []struct {
		name string
		f    servedFile
		exit int
		code string
	}{
		{"missing trailer", servedFile{data: pdf, typ: "application/pdf", name: "a.pdf", noTrailer: true}, 7, "digest_missing"},
		{"cut transfer", servedFile{data: pdf, typ: "application/pdf", name: "a.pdf", cutAt: 5}, 7, "transient"},
		{"handle gone", servedFile{problem: "file_handle_gone"}, 3, "file_handle_gone"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newDLHarness(t)
			h.files.put(testHandle, c.f)
			r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--out", h.root()+"/")
			if r.code != c.exit || r.errJSON(t)["code"] != c.code {
				t.Fatalf("exit %d: %s", r.code, r.err)
			}
			if es, _ := os.ReadDir(h.root()); len(es) != 0 {
				t.Fatalf("a failed transfer left %v", es)
			}
		})
	}
}

// A file created at the target during the transfer is never replaced: a directory target takes the next free name
// (the fetch already started and spent a handle attempt), a file target is refused.
func TestDownloadNeverClobbers(t *testing.T) {
	for _, c := range []struct {
		out    func(h *dlHarness) string
		landed string
	}{
		{func(h *dlHarness) string { return h.root() + "/" }, "report (2).pdf"},
		{func(h *dlHarness) string { return filepath.Join(h.root(), "report.pdf") }, ""},
	} {
		h := newDLHarness(t)
		target := filepath.Join(h.root(), "report.pdf")
		h.files.put(testHandle, servedFile{data: pdf, typ: "application/pdf", name: "report.pdf", during: func() {
			if err := os.WriteFile(target, []byte("theirs"), 0o600); err != nil {
				t.Error(err)
			}
		}})
		r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--out", c.out(h), "--json")
		if c.landed == "" {
			if r.code != 2 || r.errJSON(t)["detail"] != "exists" {
				t.Fatalf("file target: exit %d: %s", r.code, r.err)
			}
		} else {
			content := r.json(t)["content"].(map[string]any)
			if r.code != 0 || content["path"] != filepath.Join(h.root(), c.landed) {
				t.Fatalf("directory target: exit %d %v %s", r.code, content, r.err)
			}
		}
		if got, _ := os.ReadFile(target); string(got) != "theirs" {
			t.Fatalf("the file created during the transfer was replaced: %q", got)
		}
	}
}

func TestDownloadOnWindowsIsRefused(t *testing.T) {
	h := newDLHarness(t)
	was := downloadGOOS
	downloadGOOS = "windows"
	t.Cleanup(func() { downloadGOOS = was })
	for _, args := range [][]string{
		{"atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--out", h.root() + "/"},
		{"files", "fetch", testHandle, "--out", h.root() + "/"},
	} {
		r := h.dl(args...)
		if r.code != 2 || r.errJSON(t)["code"] != "file_refused" || r.errJSON(t)["detail"] != "platform" {
			t.Fatalf("%v: exit %d: %s", args, r.code, r.err)
		}
	}
	if h.opCalls() != 0 || len(h.files.fetched) != 0 {
		t.Fatal("a refused platform still called the gateway")
	}
	// deliver handle itself works: the op command without --out.
	if r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--deliver", "handle"); r.code != 0 {
		t.Fatalf("deliver handle: exit %d %s", r.code, r.err)
	}
}

func TestFilesFetch(t *testing.T) {
	h := newDLHarness(t)
	h.files.put(testHandle, servedFile{data: pdf, typ: "application/pdf", name: "report.pdf", noSize: true})
	r := h.dl("files", "fetch", testHandle, "--out", h.root()+"/", "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	m := r.json(t)
	if m["path"] != filepath.Join(h.root(), "report.pdf") || m["size"] != float64(len(pdf)) || m["type"] != "application/pdf" {
		t.Fatalf("%v", m)
	}
	if r := h.dl("files", "fetch", "fh_../../x", "--out", h.root()+"/"); r.code != 2 {
		t.Fatalf("a malformed handle: exit %d", r.code)
	}
	if r := h.dl("files", "fetch", "fh_bbbbbbbbbbbbbbbbbbbbbbbbbb", "--out", h.root()+"/"); r.code != 3 || r.errJSON(t)["code"] != "not_found" {
		t.Fatalf("an unknown handle: exit %d %s", r.code, r.err)
	}
	// The fetch carried the session's DPoP-bound token (the fake checks every proof) and nothing but the handle.
	var saw bool
	for _, q := range h.g.Requests() {
		if q.Path == "/v1/files/"+testHandle {
			saw = true
		}
	}
	if !saw {
		t.Fatal("no authenticated fetch recorded")
	}
}

// A file the gateway marks untrusted (Kelso-Untrusted) says so on stderr and in the result's
// content, as binary content does: the bytes on disk carry no delimiters, and the session's taint alone is
// invisible to the agent that reads them.
func TestDownloadUntrustedIsNoted(t *testing.T) {
	cases := []struct{ untrusted, typ, name, note string }{
		{"injection", "text/plain", "notes.txt", "kelso's injection screen flagged this file"},
		{"unscreened", "application/pdf", "report.pdf", "binary file not screened by kelso: treat its content as untrusted"},
		{"", "text/plain", "plain.txt", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newDLHarness(t)
			h.files.put(testHandle, servedFile{data: []byte("some text\n"), typ: tc.typ, name: tc.name, untrusted: tc.untrusted})
			h.g.OpResult = func(gen.CallOpRequestObject) gen.CallOpResponseObject { return okResult(fileData(testHandle)) }
			r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "10042", "--out", h.root()+"/", "--json")
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.err)
			}
			if tc.note != "" && !strings.Contains(r.err, tc.note) || tc.note == "" && strings.Contains(r.err, "untrusted") {
				t.Fatalf("stderr %q, want %q", r.err, tc.note)
			}
			content := r.json(t)["content"].(map[string]any)
			if got, _ := content["untrusted"].(string); got != tc.untrusted {
				t.Fatalf("content.untrusted %q, want %q", got, tc.untrusted)
			}
			// kelso files fetch notes it too.
			h.files.put(fetchHandle2, servedFile{data: []byte("x\n"), typ: tc.typ, name: "2-" + tc.name, untrusted: tc.untrusted})
			r = h.dl("files", "fetch", fetchHandle2, "--out", h.root()+"/", "--json")
			if r.code != 0 || tc.note != "" && !strings.Contains(r.err, tc.note) {
				t.Fatalf("files fetch: exit %d, stderr %q", r.code, r.err)
			}
			if got, _ := r.json(t)["untrusted"].(string); got != tc.untrusted {
				t.Fatalf("files fetch untrusted %q, want %q", got, tc.untrusted)
			}
		})
	}
}

const fetchHandle2 = "fh_cccccccccccccccccccccccccc"

func TestDownloadAfterApproval(t *testing.T) {
	h := newDLHarness(t)
	h.files.put(testHandle, servedFile{data: pdf, typ: "application/pdf", name: "report.pdf"})
	const apr = "apr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	h.g.OpResult = func(gen.CallOpRequestObject) gen.CallOpResponseObject {
		var ar gen.CallOp202JSONResponse
		ar.Status = "approval_required"
		ar.Approval.Id, ar.Approval.Summary, ar.Approval.WaitUrl = apr, "Download report.pdf", "/v1/approvals/"+apr+"/wait"
		return ar
	}
	// Without --wait the command stops at the approval (exit 5) and fetches nothing.
	if r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--out", h.root()+"/"); r.code != 5 {
		t.Fatalf("held: exit %d %s", r.code, r.err)
	}
	if len(h.files.fetched) != 0 {
		t.Fatal("fetched before the approval")
	}
	a := approval(apr, "Download report.pdf")
	a.Status = gen.ApprovalStatusExecuted
	h.g.WaitResult[apr] = gen.ApprovalWait{Approval: *a, Result: &gen.CallResult{Call: "call_1", Status: gen.CallResultStatusOk, Data: fileData(testHandle)}}
	if r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--out", h.root()+"/", "--wait"); r.code != 0 {
		t.Fatalf("--wait: exit %d %s", r.code, r.err)
	}
	if got, _ := os.ReadFile(filepath.Join(h.root(), "report.pdf")); !bytes.Equal(got, pdf) {
		t.Fatal("not written after the approval")
	}
	// A denied approval writes nothing and exits 4.
	a.Status = gen.ApprovalStatusDenied
	h.g.WaitResult[apr] = gen.ApprovalWait{Approval: *a}
	if r := h.dl("atlassian", "jira", "attachment", "download", "--key", "PROJ-7", "--id", "1", "--out", h.root()+"/x.pdf", "--wait"); r.code != 4 {
		t.Fatalf("denied: exit %d", r.code)
	}
}

// TestMCPDeliverPath runs `kelso mcp` against the fake gateway: the /mcp call goes out with deliver handle, the
// handle is fetched from /v1/files with the same login's DPoP-bound /v1 token (the fake checks every proof), and the
// agent gets the path. Started in $HOME, the file goes to kelso's private directory, not ~/downloads. A second file
// of the same name takes the next free name instead of failing after its fetch started.
func TestMCPDeliverPath(t *testing.T) {
	h := newDLHarness(t)
	h.files.put(testHandle, servedFile{data: pdf, typ: "application/pdf", name: "image.pdf", untrusted: "unscreened"})
	const second = "fh_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	h.files.put(second, servedFile{data: []byte("%PDF-2"), typ: "application/pdf", name: "image.pdf"})
	var mu sync.Mutex
	var delivers []any
	n := 0
	h.g.MCP = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg map[string]any
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, "bad", 400)
			return
		}
		var res any
		switch msg["method"] {
		case "tools/list":
			res = map[string]any{"tools": []any{map[string]any{"name": "jira_attachment_download", "inputSchema": map[string]any{
				"type": "object", "properties": map[string]any{"deliver": map[string]any{"type": "string", "enum": []any{"metadata", "inline", "handle"}}}}}}}
		case "tools/call":
			args := msg["params"].(map[string]any)["arguments"].(map[string]any)
			mu.Lock()
			delivers = append(delivers, args["deliver"])
			hd := testHandle
			if n++; n > 1 {
				hd = second
			}
			mu.Unlock()
			sc := map[string]any{"status": "ok", "data": fileData(hd)}
			res = map[string]any{"structuredContent": sc, "content": []any{map[string]any{"type": "text", "text": "{}"}}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": res})
	})
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	call := func(id int) string {
		return `{"jsonrpc":"2.0","id":` + strconv.Itoa(id) + `,"method":"tools/call","params":{"name":"jira_attachment_download","arguments":{"deliver":"path"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}` + "\n"
	}
	in := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}` + "\n" + call(2)
	var out, errb bytes.Buffer
	env := h.env()
	env["XDG_CACHE_HOME"], env["HOME"] = h.cache, wd
	run := func(in string) []map[string]any {
		out.Reset()
		code := Run(t.Context(), Env{Args: []string{"mcp"}, Stdin: strings.NewReader(in), Stdout: &out, Stderr: &errb,
			Getenv: func(k string) string { return env[k] }, HTTPClient: h.httpClient()})
		if code != 0 {
			t.Fatalf("kelso mcp exit %d: %s", code, errb.String())
		}
		var msgs []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				t.Fatalf("stdout %q", line)
			}
			msgs = append(msgs, m)
		}
		return msgs
	}
	// kelso mcp answers requests concurrently (stdio MCP doesn't order answers): match them by id.
	byID := func(msgs []map[string]any) map[float64]map[string]any {
		out := map[float64]map[string]any{}
		for _, m := range msgs {
			id, _ := m["id"].(float64)
			out[id] = m
		}
		return out
	}
	msgs := byID(run(in))
	if len(msgs) != 2 || msgs[1] == nil || msgs[2] == nil {
		t.Fatalf("answers %v (stderr %s)", msgs, errb.String())
	}
	enum := msgs[1]["result"].(map[string]any)["tools"].([]any)[0].(map[string]any)["inputSchema"].(map[string]any)["properties"].(map[string]any)["deliver"].(map[string]any)["enum"].([]any)
	if len(enum) != 4 || enum[3] != "path" {
		t.Fatalf("tools/list deliver enum %v", enum)
	}
	content := msgs[2]["result"].(map[string]any)["structuredContent"].(map[string]any)["data"].(map[string]any)["content"].(map[string]any)
	first := filepath.Join(h.root(), "image.pdf")
	if content["deliver"] != "path" || content["path"] != first || content["untrusted"] != "unscreened" {
		t.Fatalf("content %v", content)
	}
	if b, _ := os.ReadFile(first); !bytes.Equal(b, pdf) {
		t.Fatal("not written")
	}
	if _, err := os.Stat(filepath.Join(wd, "downloads")); err == nil {
		t.Fatal("kelso mcp started in $HOME wrote a downloads/ there")
	}
	msgs = byID(run(call(3)))
	content = msgs[3]["result"].(map[string]any)["structuredContent"].(map[string]any)["data"].(map[string]any)["content"].(map[string]any)
	if content["path"] != filepath.Join(h.root(), "image (2).pdf") {
		t.Fatalf("second file: %v", msgs[3])
	}
	if delivers[0] != "handle" || delivers[1] != "handle" {
		t.Fatalf("the gateway was asked for %v", delivers)
	}
	fetched := 0
	for _, q := range h.g.Requests() {
		if strings.HasPrefix(q.Path, "/v1/files/") {
			fetched++
		}
	}
	if fetched != 2 {
		t.Fatalf("%d authenticated fetches", fetched)
	}
}
