package notion_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/pkg/manifest"
)

var fileConn = kit.Connection{ID: "con_conformance", Label: "work", Connector: notion.ID}

// fileCtx returns a FileCtx for a manifest op against env: it sends the metadata step's declared reads to the fake
// and records the file step instead of sending it.
func fileCtx(t *testing.T, env *fakes.Env, opID string) (*conformance.FileCtx, kit.AnyOp) {
	t.Helper()
	m := loadManifest(t)
	var mo manifest.Op
	for _, o := range m.Ops {
		if o.ID == opID {
			mo = o
		}
	}
	var op kit.AnyOp
	for _, o := range notion.Ops() {
		if o.Definition().ID == opID {
			op = o
		}
	}
	if op == nil || mo.ID == "" {
		t.Fatalf("no op %s", opID)
	}
	b := &conformance.Backend{Client: env.Client(), Credential: fakes.NotionToken}
	c := conformance.NewCtx(t.Context(), m, mo, fileConn, b, env.Clock.Now())
	c.Ops = notion.Ops()
	return &conformance.FileCtx{Ctx: c}, op
}

func jsonInput(t *testing.T, in map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func codeOf(err error) problem.Code {
	var ce *kit.CallError
	if errors.As(err, &ce) {
		return ce.Code
	}
	var se *kit.Error
	if errors.As(err, &se) {
		return problem.Code(se.Class)
	}
	return ""
}

// stepURL is the URL a file step's request names on the storage host, built as the runtime builds it (kit.Prepare:
// the path re-escaped with Go's rules, the query encoded with sorted keys).
func stepURL(t *testing.T, st conformance.FileStep) string {
	t.Helper()
	m := loadManifest(t)
	var mo manifest.Op
	for _, o := range m.Ops {
		if o.ID == "notion.file.download" {
			mo = o
		}
	}
	p, err := kit.Prepare(mo, m.Headers, m.Limits, st.Request)
	if err != nil {
		t.Fatal(err)
	}
	return p.URL("https://" + fakes.HostNotionFiles)
}

// TestFileDownloadBlock: a file block of the page. The metadata step reads the block as notion.block.get (one
// declared read, decided on the block); the file step goes to the storage host with the signed URL's path as the
// route's parameters (space, file, name: the approval's bind) and its query carried as given.
func TestFileDownloadBlock(t *testing.T) {
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "notion.file.download")
	out, err := op.Invoke(ctx, jsonInput(t, map[string]any{"page": fakes.NotionFilesPage, "block": fakes.NotionFileBlockPDF, "deliver": "handle"}))
	if err != nil {
		t.Fatal(err)
	}
	// The block as notion.block.get with the page (kit.ReadOp: the block, its parent is the page, and the page for
	// its database), then the bound read of the block for its signed URL.
	if !slices.Equal(ctx.Reads, []string{"notion.block.get GET /blocks/{block}", "notion.block.get GET /pages/{page}",
		"notion.block.get GET /blocks/{block}"}) || len(ctx.Steps) != 1 {
		t.Fatalf("reads %v steps %d", ctx.Reads, len(ctx.Steps))
	}
	st := ctx.Steps[0]
	p := st.Request.PathParams
	if st.Request.PathTemplate != "/{space}/{file}/{name}" || p["space"] != fakes.NotionSpace ||
		p["file"] != "f11e0000-0000-4000-8000-000000000001" || p["name"] != "handbook scan.pdf" ||
		st.Request.Query.Get("X-Amz-Signature") == "" {
		t.Errorf("file step %+v", st.Request)
	}
	if st.Meta.Name != "handbook scan.pdf" || st.Meta.Size != -1 || st.Meta.Type != "" || st.Meta.Author != fakes.NotionBob ||
		st.Meta.Version != fakes.NotionSpace+"/f11e0000-0000-4000-8000-000000000001" ||
		st.Meta.Item == nil || *st.Meta.Item != (kit.FileItem{Type: "notion.block", ID: fakes.NotionFileBlockPDF}) {
		t.Errorf("meta %+v", st.Meta)
	}
	// The op's output never carries the signed URL; the step's request is what only the file step may send.
	b, _ := json.Marshal(out)
	if conformance.FindSignedURL(b) || !conformance.FindSignedURL([]byte(stepURL(t, st))) {
		t.Error("the signed URL is in the output, or the file step has none")
	}
	// The file step's URL is what the storage host serves, without a credential.
	resp, err := env.Client().Get(stepURL(t, st))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != fakes.NotionFilePDFData {
		t.Errorf("storage host: %d %q", resp.StatusCode, body)
	}
}

// TestFileDownloadNestedAndProperty: a file block nested in a toggle reads the block and its parent (the chain
// reaches the page); a files property reads the page, which also proves the database.
func TestFileDownloadNestedAndProperty(t *testing.T) {
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "notion.file.download")
	if _, err := op.Invoke(ctx, jsonInput(t, map[string]any{"page": fakes.NotionFilesPage, "block": fakes.NotionFileImage})); err != nil {
		t.Fatal(err)
	}
	if len(ctx.Reads) != 4 || len(ctx.Steps) != 1 || ctx.Steps[0].Meta.Name != "Untitled" {
		t.Errorf("nested: reads %v steps %+v", ctx.Reads, ctx.Steps)
	}
	ctx, op = fileCtx(t, env, "notion.file.download")
	if _, err := op.Invoke(ctx, jsonInput(t, map[string]any{"page": fakes.NotionOther1, "database": fakes.NotionDBOther,
		"property": fakes.NotionFilesPropID, "index": 0, "deliver": "inline"})); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ctx.Reads, []string{"notion.page.get GET /pages/{page}", "notion.page.get GET /pages/{page}"}) || len(ctx.Steps) != 1 {
		t.Fatalf("property: reads %v steps %d", ctx.Reads, len(ctx.Steps))
	}
	if m := ctx.Steps[0].Meta; m.Name != "estimate.csv" || m.Item == nil || m.Item.Type != "notion.page" || m.Author != "" {
		t.Errorf("property meta %+v", m)
	}
	// A block download that names the database reads the page too: at most one page read after the blocks.
	ctx, op = fileCtx(t, env, "notion.file.download")
	_, err := op.Invoke(ctx, jsonInput(t, map[string]any{"page": fakes.NotionFilesPage, "database": fakes.NotionDBTasks, "block": fakes.NotionFileBlockPDF}))
	if field, ok := kit.IsNotInTarget(err); !ok || field != "database" || len(ctx.Steps) != 0 {
		t.Errorf("a page outside the named database: %v", err)
	}
}

// TestFileDownloadBinding: a block outside the page (on a subpage), a page outside the named database, and a chain
// longer than the metadata step's budget are refused with file_not_in_target naming the target field, before any
// file step.
func TestFileDownloadBinding(t *testing.T) {
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "notion.file.download")
	conformance.CheckBinding(t, op, ctx, jsonInput(t, map[string]any{"page": fakes.NotionFilesPage, "block": fakes.NotionFileSubBlock}), "page")
	ctx, op = fileCtx(t, env, "notion.file.download")
	conformance.CheckBinding(t, op, ctx, jsonInput(t, map[string]any{"page": fakes.NotionHandbook, "block": fakes.NotionFileImage}), "page")
	ctx, op = fileCtx(t, env, "notion.file.download")
	conformance.CheckBinding(t, op, ctx, jsonInput(t, map[string]any{"page": fakes.NotionOther1, "database": fakes.NotionDBTasks,
		"property": fakes.NotionFilesPropID}), "database")

	// A chain of toggles: five parents fit 09's eight declared reads (the block, five parents, the page, the bound
	// read); six need nine, which the gateway refuses (limit_exceeded) before the bound read, so before any file step. The
	// suite's Ctx doesn't count, so the test counts.
	parent := fakes.NotionParent{Type: "page_id", ID: fakes.NotionFilesPage}
	ids := make([]string, 8)
	for i := range ids {
		ids[i] = fmt.Sprintf("b1000000-0000-4000-8000-0000000001%02x", i)
		env.Notion.PutBlock(fakes.NotionBlock{ID: ids[i], Type: "toggle", Parent: parent, EditedBy: fakes.NotionBob})
		parent = fakes.NotionParent{Type: "block_id", ID: ids[i]}
	}
	deep := func(depth int) string {
		id := "b1000000-0000-4000-8000-00000000020" + string(rune('0'+depth))
		env.Notion.PutBlock(fakes.NotionBlock{ID: id, Type: "file", Parent: fakes.NotionParent{Type: "block_id", ID: ids[depth-1]}, EditedBy: fakes.NotionBob})
		env.Notion.PutBlockFile(id, fakes.NotionFile{FileID: "f11e0000-0000-4000-8000-00000000010" + string(rune('0'+depth)), Name: "deep.txt", Data: []byte("deep")})
		return id
	}
	ctx, op = fileCtx(t, env, "notion.file.download")
	if _, err := op.Invoke(ctx, jsonInput(t, map[string]any{"page": fakes.NotionFilesPage, "block": deep(5)})); err != nil || len(ctx.Reads) != 8 {
		t.Errorf("five parents: %v, %d reads", err, len(ctx.Reads))
	}
	ctx, op = fileCtx(t, env, "notion.file.download")
	if _, err := op.Invoke(ctx, jsonInput(t, map[string]any{"page": fakes.NotionFilesPage, "block": deep(6)})); err != nil || len(ctx.Reads) != 9 {
		t.Errorf("six parents: %v, %d reads, want 9 (over the limit)", err, len(ctx.Reads))
	}
}

// TestFileDownloadRefreshesSignedURL: the metadata step answers a fresh signed URL each time, so an expired URL is
// never used: a URL read an hour ago is refused by the storage host, and the next run's URL is served.
func TestFileDownloadRefreshesSignedURL(t *testing.T) {
	env := fakes.Start(t)
	in := jsonInput(t, map[string]any{"page": fakes.NotionFilesPage, "block": fakes.NotionFileBlockPDF, "deliver": "handle"})
	ctx, op := fileCtx(t, env, "notion.file.download")
	if _, err := op.Invoke(ctx, in); err != nil {
		t.Fatal(err)
	}
	old := ctx.Steps[0]
	env.Clock.Advance(61 * time.Minute)
	ctx, op = fileCtx(t, env, "notion.file.download")
	if _, err := op.Invoke(ctx, in); err != nil {
		t.Fatal(err)
	}
	fresh := ctx.Steps[0]
	if stepURL(t, old) == stepURL(t, fresh) {
		t.Fatal("the metadata step answered the same signed URL")
	}
	// Same file: the route's parameters (the approval's bind) and the fingerprint are unchanged.
	if !maps.Equal(old.Request.PathParams, fresh.Request.PathParams) || !old.Meta.Fingerprint().Equal(fresh.Meta.Fingerprint()) {
		t.Errorf("bind or fingerprint changed: %v %v", old.Request.PathParams, fresh.Request.PathParams)
	}
	for u, want := range map[string]int{stepURL(t, old): 403, stepURL(t, fresh): 200} {
		resp, err := env.Client().Get(u)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("storage host answered %d, want %d", resp.StatusCode, want)
		}
	}
}

// TestFileDownloadExternal: a file Notion doesn't host (type external) is file_external; so is a hosted URL on any
// host but the declared storage host.
func TestFileDownloadExternal(t *testing.T) {
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "notion.file.download")
	_, err := op.Invoke(ctx, jsonInput(t, map[string]any{"page": fakes.NotionFilesPage, "block": fakes.NotionFileExternal}))
	if codeOf(err) != problem.FileExternal || len(ctx.Steps) != 0 {
		t.Errorf("external: %v", err)
	}
	for _, u := range []string{
		"https://s3.us-west-2.amazonaws.com/secure.notion-static.com/a/b.pdf?X-Amz-Signature=x",
		"http://" + fakes.HostNotionFiles + "/a/b/c?x=1",
		"https://user@" + fakes.HostNotionFiles + "/a/b/c?x=1",
		"https://" + fakes.HostNotionFiles + ":8443/a/b/c?x=1",
		"https://" + strings.ToUpper(fakes.HostNotionFiles) + "/a/b/c?x=1",
	} {
		if _, _, _, _, err := notion.SignedFile("file", u); codeOf(err) != problem.FileExternal {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{
		"https://" + fakes.HostNotionFiles + "/a/b/c",          // no signed query
		"https://" + fakes.HostNotionFiles + "/a/b?x=1",        // two segments
		"https://" + fakes.HostNotionFiles + "/a/b/c/d?x=1",    // four
		"https://" + fakes.HostNotionFiles + "/a/%2E%2E/c?x=1", // a dot segment, encoded
		"https://" + fakes.HostNotionFiles + "/a/b%2Fc/d?x=1",  // an encoded slash
		"https://" + fakes.HostNotionFiles + "/a/b/c?x=1#frag", // a fragment
		"https://" + fakes.HostNotionFiles + "/a/b/c?x=%zz",    // a broken query
		"https://" + fakes.HostNotionFiles + "/a//c?x=1",       // an empty segment
		"https://" + fakes.HostNotionFiles + "/a/b/c%5Cd?x=1",  // a backslash, encoded
	} {
		if _, _, _, _, err := notion.SignedFile("file", u); codeOf(err) != problem.UpstreamError {
			t.Errorf("%s: %v", u, err)
		}
	}
}

// TestNoSignedURLInReads: the fake hands out signed URLs in every read of a file block or a files property, and no
// read op's output carries one: the projections replace them with file references (25 "Projections drop file
// URLs").
func TestNoSignedURLInReads(t *testing.T) {
	env := fakes.Start(t)
	ctx, _ := fileCtx(t, env, "notion.block.get")
	resp, err := ctx.DoRaw(ctx.Request("GET", "/blocks/{block}", kit.Path(fakes.NotionFileBlockPDF)))
	if err != nil || !conformance.FindSignedURL(resp.Body) {
		t.Fatalf("the fake's block answer has no signed URL: %v", err)
	}
	calls := []struct {
		op string
		in map[string]any
	}{
		{"notion.block.get", map[string]any{"block": fakes.NotionFileBlockPDF}},
		{"notion.block.get", map[string]any{"block": fakes.NotionFileImage, "page": fakes.NotionFilesPage, "fields": "full"}},
		{"notion.block.list", map[string]any{"page": fakes.NotionFilesPage, "fields": "full"}},
		{"notion.block.list", map[string]any{"page": fakes.NotionFilesPage, "block": fakes.NotionFileToggle}},
		{"notion.page.get", map[string]any{"page": fakes.NotionOther1, "fields": "full"}},
		{"notion.page.search", map[string]any{"fields": "full"}},
		{"notion.database.query", map[string]any{"database": fakes.NotionDBOther, "fields": "full"}},
	}
	refs := 0
	for _, c := range calls {
		ctx, op := fileCtx(t, env, c.op)
		out, err := op.Invoke(ctx, jsonInput(t, c.in))
		if err != nil {
			t.Fatalf("%s: %v", c.op, err)
		}
		b, _ := json.Marshal(out)
		if conformance.FindSignedURL(b) {
			t.Errorf("%s: a signed URL in the output", c.op)
		}
		refs += strings.Count(string(b), `"op":"notion.file.download"`)
	}
	if refs < 5 {
		t.Errorf("%d file references, want the files' references in the outputs", refs)
	}
}

// TestFileRefsCallTheDownload: every file reference a read hands out is an input notion.file.download accepts and
// that reaches the file step.
func TestFileRefsCallTheDownload(t *testing.T) {
	env := fakes.Start(t)
	var refs []kit.FileRef
	collect := func(op string, in map[string]any) {
		ctx, o := fileCtx(t, env, op)
		out, err := o.Invoke(ctx, jsonInput(t, in))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(out)
		var walk func(any)
		walk = func(v any) {
			switch x := v.(type) {
			case map[string]any:
				if x["op"] == "notion.file.download" {
					var r kit.FileRef
					rb, _ := json.Marshal(x)
					_ = json.Unmarshal(rb, &r)
					refs = append(refs, r)
				}
				for _, y := range x {
					walk(y)
				}
			case []any:
				for _, y := range x {
					walk(y)
				}
			}
		}
		var v any
		_ = json.Unmarshal(b, &v)
		walk(v)
	}
	collect("notion.block.list", map[string]any{"page": fakes.NotionFilesPage})
	collect("notion.block.list", map[string]any{"page": fakes.NotionFilesPage, "block": fakes.NotionFileToggle})
	collect("notion.page.get", map[string]any{"page": fakes.NotionOther1})
	if len(refs) != 3 {
		t.Fatalf("refs %+v", refs)
	}
	for _, r := range refs {
		ctx, op := fileCtx(t, env, r.Op)
		if _, err := op.Invoke(ctx, jsonInput(t, r.Args)); err != nil || len(ctx.Steps) != 1 {
			t.Errorf("%v: %v", r.Args, err)
		}
	}
}

// FuzzSignedFile: whatever URL a block answers, the download refuses it or builds a file step that kit.Prepare
// accepts, on the storage host, matching the route: the signed URL can't move the first hop anywhere else.
func FuzzSignedFile(f *testing.F) {
	f.Add("https://" + fakes.HostNotionFiles + "/" + fakes.NotionSpace + "/f11e0000/a%20b.pdf?X-Amz-Signature=x&b=1")
	f.Add("https://" + fakes.HostNotionFiles + "/a/b/c?x=1")
	f.Add("https://" + fakes.HostNotionFiles + "/a/%2e%2e/c?x=1")
	f.Add("https://evil.example/a/b/c?x=1")
	f.Add("https://" + fakes.HostNotionFiles + "/a/b/c;x?x=1")
	m := loadManifest(f)
	var mo manifest.Op
	for _, o := range m.Ops {
		if o.ID == "notion.file.download" {
			mo = o
		}
	}
	f.Fuzz(func(t *testing.T, raw string) {
		space, file, name, q, err := notion.SignedFile("file", raw)
		if err != nil {
			return
		}
		opts := []kit.RequestOption{kit.Path(space, file, name)}
		for k, vs := range q {
			for _, v := range vs {
				opts = append(opts, kit.Query(k, v))
			}
		}
		p, err := kit.Prepare(mo, m.Headers, m.Limits, kit.NewRequest("GET", "/{space}/{file}/{name}", opts...))
		if err != nil {
			t.Fatalf("%q accepted, Prepare refused it: %v", raw, err)
		}
		if p.Route.Host != "notion-files" || !manifest.MatchTemplate("/{space}/{file}/{name}", p.Path) {
			t.Fatalf("%q: route %+v path %q", raw, p.Route, p.Path)
		}
	})
}

// refusingCtx answers every op read with err, as the gateway does for a read policy or a data rule refuses.
type refusingCtx struct {
	*conformance.FileCtx
	err error
}

func (c *refusingCtx) ReadOp(string, json.RawMessage) (json.RawMessage, error) { return nil, c.err }

// TestFileDownloadReadOpErrorUnchanged: the metadata step's op read comes first, and its error (withheld_by_filter
// from a data rule, here) stops the download unchanged: no bound read, no file step.
func TestFileDownloadReadOpErrorUnchanged(t *testing.T) {
	env := fakes.Start(t)
	withheld := &kit.CallError{Code: problem.WithheldByFilter, Reason: "withheld"}
	for _, in := range []map[string]any{
		{"page": fakes.NotionFilesPage, "block": fakes.NotionFileBlockPDF},
		{"page": fakes.NotionOther1, "property": fakes.NotionFilesPropID},
	} {
		fc, op := fileCtx(t, env, "notion.file.download")
		ctx := &refusingCtx{FileCtx: fc, err: withheld}
		_, err := op.Invoke(ctx, jsonInput(t, in))
		if err != withheld || //nolint:errorlint // unchanged means the very value, not a wrap
			len(fc.Reads) != 0 || len(fc.Steps) != 0 {
			t.Errorf("%v: %v, reads %v, steps %d", in, err, fc.Reads, len(fc.Steps))
		}
	}
}

// TestFileDownloadNameEscaping: Notion's URLs encode a file name as JavaScript's encodeURIComponent does, the
// connector unescapes it into the route's name parameter and the runtime re-escapes it with Go's rules. The fake
// storage host checks the signature against the decoded object key, as S3 does for a presigned URL, so the
// re-escaped URL is served whenever it decodes to the same key. Names with ";" or a literal "%XX" are
// refused before any file step (kit.PlainSegment): upstream_error, a residual the manifest notes.
func TestFileDownloadNameEscaping(t *testing.T) {
	env := fakes.Start(t)
	names := []string{"q+a (draft)'s.pdf", "résumé & cv.pdf", "a=b,c$d@e:f!g~h*i.txt", "東京 報告.pdf", "50% off.txt"}
	for i, name := range names {
		block := fmt.Sprintf("b1000000-0000-4000-8000-0000000003%02x", i)
		env.Notion.PutBlock(fakes.NotionBlock{ID: block, Type: "file",
			Parent: fakes.NotionParent{Type: "page_id", ID: fakes.NotionFilesPage}, EditedBy: fakes.NotionBob})
		env.Notion.PutBlockFile(block, fakes.NotionFile{FileID: fmt.Sprintf("f11e0000-0000-4000-8000-0000000003%02x", i),
			Name: name, Data: []byte(name)})
		ctx, op := fileCtx(t, env, "notion.file.download")
		if _, err := op.Invoke(ctx, jsonInput(t, map[string]any{"page": fakes.NotionFilesPage, "block": block})); err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		st := ctx.Steps[0]
		if st.Request.PathParams["name"] != name || st.Meta.Name != name {
			t.Errorf("%q: name param %q, meta %q", name, st.Request.PathParams["name"], st.Meta.Name)
		}
		resp, err := env.Client().Get(stepURL(t, st))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != name {
			t.Errorf("%q: storage host answered %d %q", name, resp.StatusCode, body)
		}
	}
	// The key is what's signed: a URL whose name decodes to another name is refused.
	ctx, op := fileCtx(t, env, "notion.file.download")
	if _, err := op.Invoke(ctx, jsonInput(t, map[string]any{"page": fakes.NotionFilesPage, "block": fakes.NotionFileBlockPDF})); err != nil {
		t.Fatal(err)
	}
	u := strings.Replace(stepURL(t, ctx.Steps[0]), "handbook%20scan.pdf", "handbook%20scan2.pdf", 1)
	resp, err := env.Client().Get(u)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Errorf("another name: %d, want 403", resp.StatusCode)
	}
	// ";" and a literal "%XX" can't fill a path segment: refused before any file step.
	for i, name := range []string{"a;b.pdf", "100%25.pdf"} {
		block := fmt.Sprintf("b1000000-0000-4000-8000-0000000004%02x", i)
		env.Notion.PutBlock(fakes.NotionBlock{ID: block, Type: "file",
			Parent: fakes.NotionParent{Type: "page_id", ID: fakes.NotionFilesPage}, EditedBy: fakes.NotionBob})
		env.Notion.PutBlockFile(block, fakes.NotionFile{FileID: fmt.Sprintf("f11e0000-0000-4000-8000-0000000004%02x", i), Name: name, Data: []byte("x")})
		ctx, op := fileCtx(t, env, "notion.file.download")
		if _, err := op.Invoke(ctx, jsonInput(t, map[string]any{"page": fakes.NotionFilesPage, "block": block})); codeOf(err) != problem.UpstreamError || len(ctx.Steps) != 0 {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// TestFileDownloadRowBlock: a file block of a database row; the download names the row's database, so a
// database-scoped policy decides it (and its metadata read) on that database, and another database is refused as
// file_not_in_target.
func TestFileDownloadRowBlock(t *testing.T) {
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "notion.file.download")
	if _, err := op.Invoke(ctx, jsonInput(t, map[string]any{"page": fakes.NotionOther1, "database": fakes.NotionDBOther,
		"block": fakes.NotionFileRowBlock})); err != nil || len(ctx.Steps) != 1 {
		t.Fatalf("row block: %v", err)
	}
	ctx, op = fileCtx(t, env, "notion.file.download")
	conformance.CheckBinding(t, op, ctx, jsonInput(t, map[string]any{"page": fakes.NotionOther1, "database": fakes.NotionDBTasks,
		"block": fakes.NotionFileRowBlock}), "database")
	// notion.block.get names the row's database whatever its input names.
	for _, in := range []map[string]any{{"block": fakes.NotionFileRowBlock}, {"block": fakes.NotionFileRowBlock, "page": fakes.NotionOther1}} {
		ctx, op := fileCtx(t, env, "notion.block.get")
		out, err := op.Invoke(ctx, jsonInput(t, in))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(out)
		var d struct {
			Database string `json:"database"`
			PageID   string `json:"page_id"`
		}
		_ = json.Unmarshal(b, &d)
		if d.Database != fakes.NotionDBOther || d.PageID != fakes.NotionOther1 {
			t.Errorf("%v: database %q page %q", in, d.Database, d.PageID)
		}
	}
}

// TestListedFileRef: a listed child gets a file reference only when its own parent is what was listed; the children
// a synced copy lists belong to the original block on another page and get none.
func TestListedFileRef(t *testing.T) {
	const page, toggle, original = fakes.NotionFilesPage, fakes.NotionFileToggle, "b1000000-0000-4000-8000-0000000000ee"
	cases := []struct {
		name                      string
		parentType, parentID, lst string
		want                      bool
	}{
		{"child of the page", "page_id", page, page, true},
		{"child of the listed block", "block_id", toggle, toggle, true},
		{"synced copy: the original's child", "block_id", original, toggle, false},
		{"another page", "page_id", fakes.NotionHandbook, page, false},
		{"nothing listed", "page_id", "", "", false},
	}
	for _, c := range cases {
		if got := notion.ListedFileRef(c.parentType, c.parentID, c.lst, page) != nil; got != c.want {
			t.Errorf("%s: ref %v, want %v", c.name, got, c.want)
		}
	}
}
