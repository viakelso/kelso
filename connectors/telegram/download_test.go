package telegram_test

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/pkg/manifest"
)

// fileCtx returns a FileCtx for a manifest op: it sends the metadata step's declared reads to the fake and records
// the file step instead of sending it.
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
	for _, o := range telegram.Ops() {
		if o.Definition().ID == opID {
			op = o
		}
	}
	if op == nil || mo.ID == "" {
		t.Fatalf("no op %s", opID)
	}
	b := &conformance.Backend{Client: env.Client(), Credential: fakes.TelegramBotToken}
	c := conformance.NewCtx(t.Context(), m, mo, connection, b, time.Unix(1767225600, 0))
	c.Ops = telegram.Ops()
	return &conformance.FileCtx{Ctx: c}, op
}

func fileInput(id, deliver string) []byte {
	in := map[string]string{"file_id": id}
	if deliver != "" {
		in["deliver"] = deliver
	}
	b, _ := json.Marshal(in)
	return b
}

func code(err error) problem.Code {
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

// TestFileDownload: the metadata step is getFile (a declared op read of telegram.file.get), and the file step is the
// download route with getFile's file_path as its {file_path+}; the token is never in either (the broker inserts
// "/file/bot<token>").
func TestFileDownload(t *testing.T) {
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "telegram.file.download")
	out, err := op.Invoke(ctx, fileInput(fakes.TelegramFileDoc, kit.DeliverInline))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ctx.Reads, []string{"telegram.file.get GET /getFile"}) || len(ctx.Steps) != 1 {
		t.Fatalf("reads %v steps %+v", ctx.Reads, ctx.Steps)
	}
	st := ctx.Steps[0]
	if st.Request.PathTemplate != "/{file_path+}" || st.Request.PathParams["file_path"] != "documents/file_7.txt" || len(st.Request.Query) != 0 {
		t.Errorf("file step %+v", st.Request)
	}
	if st.Meta.Name != "file_7.txt" || st.Meta.Size != int64(len(fakes.TelegramFileDocData)) || st.Meta.Type != "" ||
		st.Meta.Version != "AgADfakeDoc01" || st.Meta.Item != nil || st.Meta.Author != "" {
		t.Errorf("meta %+v", st.Meta)
	}
	b, _ := json.Marshal(out)
	for _, s := range []string{fakes.TelegramBotToken, strings.SplitN(fakes.TelegramBotToken, ":", 2)[1]} {
		if strings.Contains(string(b), s) || strings.Contains(st.Request.PathParams["file_path"], s) {
			t.Error("the token reached the output or the file step's path")
		}
	}
	for _, ex := range ctx.Sent {
		if strings.Contains(ex.URL, "/bot") {
			t.Errorf("a recorded request names the token's path: %s", ex.URL)
		}
	}
}

// TestFileDownloadConnectionWide: the Bot API can't tell which chat a file came from, so the download names no
// target: by the policy's rule a missing target counts as every value, so a rule scoped to chats denies it and only
// a rule for the whole connection allows it. The manifest says binding connection and declares no target fields. The
// policy behaviour itself is tested against the engine in gateway/internal/policy (TestTelegramDownloadConnectionWide).
func TestFileDownloadConnectionWide(t *testing.T) {
	env := fakes.Start(t)
	for _, id := range []string{"telegram.file.download", "telegram.file.get"} {
		ctx, op := fileCtx(t, env, id)
		d, err := op.Describe(ctx, fileInput(fakes.TelegramFileDoc, ""))
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Targets) != 0 || len(kit.Canonicalizers(op)) != 0 {
			t.Errorf("%s: targets %v", id, d.Targets)
		}
	}
	ctx, _ := fileCtx(t, env, "telegram.file.download")
	if mo := ctx.Op; mo.File == nil || mo.File.Binding != manifest.BindingConnection || !slices.Equal(mo.Bind, []string{"file_path"}) {
		t.Errorf("manifest op %+v", mo)
	}
	m := loadManifest(t)
	if m.Files == nil || m.Files.Path == nil || m.Files.Path.Prefix != "file/bot" || m.FileMaxHops() != 0 ||
		m.FileMaxBytes() != telegram.MaxFileBytes || len(m.Files.Hosts) != 0 {
		t.Errorf("files %+v", m.Files)
	}
}

// TestFileDownloadPaths: a file_path that could leave the file space ("..", an encoded slash, dot or backslash, a
// backslash, an absolute path, an empty segment) is refused before any file step, as a broken answer; so is a
// getFile answer without a path. A file over 20 MB is file_too_large.
func TestFileDownloadPaths(t *testing.T) {
	for _, p := range []string{"", "documents/../getMe", "..", "documents/%2Fx", "documents/%2E%2E", "documents/%5Cx",
		`documents\..\getMe`, "/documents/file_7.txt", "documents//file_7.txt", "documents/", "./file", "bot1:a/getMe/%2e"} {
		env := fakes.Start(t)
		env.Telegram.PutFile(fakes.TGFile{FileID: fakes.TelegramFileDoc, UniqueID: "AgADfakeDoc01", Path: p, Data: []byte("x")})
		ctx, op := fileCtx(t, env, "telegram.file.download")
		_, err := op.Invoke(ctx, fileInput(fakes.TelegramFileDoc, kit.DeliverHandle))
		if code(err) != problem.UpstreamError || len(ctx.Steps) != 0 {
			t.Errorf("file_path %q: %v, %d steps", p, err, len(ctx.Steps))
		}
	}
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "telegram.file.download")
	if _, err := op.Invoke(ctx, fileInput(fakes.TelegramFileBig, kit.DeliverHandle)); code(err) != problem.FileTooLarge || len(ctx.Steps) != 0 {
		t.Errorf("a file over 20 MB: %v", err)
	}
	// getFile answers a size over the limit without an error (a self-hosted Bot API server has no 20 MB limit): the
	// download refuses it before the file step too.
	env.Telegram.PutFile(fakes.TGFile{FileID: fakes.TelegramFileDoc, UniqueID: "AgADfakeDoc01", Path: "documents/big.bin",
		Size: 21 << 20, NoLimit: true, Data: []byte("x")})
	ctx, op = fileCtx(t, env, "telegram.file.download")
	if _, err := op.Invoke(ctx, fileInput(fakes.TelegramFileDoc, "")); code(err) != problem.FileTooLarge || len(ctx.Steps) != 0 {
		t.Errorf("getFile answering 21 MiB: %v, %d steps", err, len(ctx.Steps))
	}
	// getFile answers no size: the download goes ahead with the size unknown (-1); the broker's cap bounds it.
	env.Telegram.PutFile(fakes.TGFile{FileID: fakes.TelegramFileDoc, UniqueID: "AgADfakeDoc01", Path: "documents/a.bin", Size: -1, Data: []byte("x")})
	ctx, op = fileCtx(t, env, "telegram.file.download")
	if _, err := op.Invoke(ctx, fileInput(fakes.TelegramFileDoc, "")); err != nil || len(ctx.Steps) != 1 || ctx.Steps[0].Meta.Size != -1 {
		t.Errorf("a file without a size: %v, %+v", err, ctx.Steps)
	}
	// Another bot's file id is the service's refusal.
	ctx, op = fileCtx(t, env, "telegram.file.download")
	if _, err := op.Invoke(ctx, fileInput(fakes.TelegramFileOther, "")); code(err) != problem.InvalidInput || len(ctx.Steps) != 0 {
		t.Errorf("another bot's file: %v", err)
	}
}

// TestFileStepOnFake: the fake serves the file step at /file/bot<token>/<file_path>, only for the file's bot.
func TestFileStepOnFake(t *testing.T) {
	env := fakes.Start(t)
	get := func(tok, p string) int {
		resp, err := env.Client().Get("https://" + fakes.HostTelegram + "/file/bot" + url.PathEscape(tok) + "/" + p)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := get(fakes.TelegramBotToken, "documents/file_7.txt"); got != 200 {
		t.Errorf("the bot's file: %d", got)
	}
	if got := get(fakes.TelegramOtherToken, "documents/file_7.txt"); got != 404 {
		t.Errorf("another bot's token: %d", got)
	}
}

// FuzzFilePath: whatever getFile answers as file_path, the download either refuses it before any file step or
// builds a file step whose path kit.Prepare accepts and the broker's {name+} matcher (restated by the conformance
// kit) matches: the token's prefix can never be followed by anything but a plain file path.
func FuzzFilePath(f *testing.F) {
	for _, s := range []string{"documents/file_7.txt", "photos/file_0.jpg", "..", "a/../b", "a/%2F", `a\b`, "a//b", "é/ü.txt", "a/b/c/d"} {
		f.Add(s)
	}
	m := loadManifest(f)
	var mo manifest.Op
	for _, o := range m.Ops {
		if o.ID == "telegram.file.download" {
			mo = o
		}
	}
	f.Fuzz(func(t *testing.T, p string) {
		st, ok := telegram.FileStep(p)
		if !ok {
			return
		}
		prep, err := kit.Prepare(mo, m.Headers, m.Limits, kit.NewRequest("GET", "/{file_path+}", kit.PathParam("file_path", st)))
		if err != nil {
			t.Fatalf("file_path %q accepted, Prepare refused it: %v", p, err)
		}
		if !conformance.MatchFileTemplate("/{file_path+}", prep.Path) || !manifest.MatchTemplate("/{file_path+}", prep.Path) {
			t.Fatalf("file_path %q: path %q doesn't match the route", p, prep.Path)
		}
	})
}

// TestMessageFileRef: a message's media projects as a reference to telegram.file.download with the media's file_id
// (a photo's largest size); media without a file, a malformed media field and a file id the download would refuse
// project none.
func TestMessageFileRef(t *testing.T) {
	cases := []struct {
		name, media string
		want        string // the referenced file_id, "" for none
		fileName    string // the file_name argument, "" for none
	}{
		{"document", `"document": {"file_id": "BQADdoc", "file_unique_id": "u1", "file_name": "Q3 report.pdf"}`, "BQADdoc", "Q3 report.pdf"},
		{"audio", `"audio": {"file_id": "aud", "file_name": "song.mp3"}`, "aud", "song.mp3"},
		{"video named", `"video": {"file_id": "vid_2", "file_name": "clip.mp4"}`, "vid_2", "clip.mp4"},
		{"animation", `"animation": {"file_id": "gif_1", "file_name": "fun.gif.mp4"}`, "gif_1", "fun.gif.mp4"},
		{"name with a slash", `"document": {"file_id": "BQADdoc", "file_name": "a/b.pdf"}`, "BQADdoc", ""},
		{"name with a line break", `"document": {"file_id": "BQADdoc", "file_name": "a\nb.pdf"}`, "BQADdoc", ""},
		{"name dot dot", `"document": {"file_id": "BQADdoc", "file_name": ".."}`, "BQADdoc", ""},
		{"name of 63 runes", `"document": {"file_id": "BQADdoc", "file_name": "` + strings.Repeat("é", 59) + `.pdf"}`, "BQADdoc", strings.Repeat("é", 59) + ".pdf"},
		{"name of 64 runes, free text by its length", `"document": {"file_id": "BQADdoc", "file_name": "` + strings.Repeat("a", 60) + `.pdf"}`, "BQADdoc", ""},
		{"name too long", `"document": {"file_id": "BQADdoc", "file_name": "` + strings.Repeat("a", 256) + `"}`, "BQADdoc", ""},
		{"photo largest last", `"photo": [{"file_id": "small", "width": 90}, {"file_id": "large", "width": 1280}]`, "large", ""},
		{"video", `"video": {"file_id": "vid_1"}`, "vid_1", ""},
		{"voice", `"voice": {"file_id": "voice-1"}`, "voice-1", ""},
		{"sticker", `"sticker": {"file_id": "stk"}`, "stk", ""},
		{"video_note", `"video_note": {"file_id": "vn"}`, "vn", ""},
		{"empty photo", `"photo": []`, "", ""},
		{"malformed document", `"document": "BQADdoc"`, "", ""},
		{"location", `"location": {"latitude": 1, "longitude": 2}`, "", ""},
		{"paid media", `"paid_media": {"star_count": 1}`, "", ""},
		{"bad file id", `"document": {"file_id": "../../etc"}`, "", ""},
		{"empty file id", `"document": {"file_id": ""}`, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := `{"update_id": 1, "message": {"message_id": 7, "date": 1767225600, "chat": {"id": 501, "type": "private"}, ` + c.media + `}}`
			u, ok := telegram.ParseUpdate(json.RawMessage(raw))
			if !ok || u.Message == nil {
				t.Fatal("not parsed")
			}
			f := u.Message.File
			switch {
			case c.want == "" && f != nil:
				t.Errorf("ref %+v, want none", f)
			case c.want != "" && (f == nil || f.Op != "telegram.file.download" || f.Args["file_id"] != c.want):
				t.Errorf("ref %+v, want file_id %s", f, c.want)
			case c.want != "" && c.fileName == "" && len(f.Args) != 1:
				t.Errorf("ref %+v, want no file_name", f)
			case c.fileName != "" && (len(f.Args) != 2 || f.Args["file_name"] != c.fileName):
				t.Errorf("ref %+v, want file_name %q", f, c.fileName)
			}
		})
	}
}

// TestMessageFileRefDownloads: the reference a message carries is an input telegram.file.download accepts, and it
// reaches the file step. The document's own name (file_name) names the download, not Telegram's storage name
// (documents/file_7.txt); without one the storage name stays.
func TestMessageFileRefDownloads(t *testing.T) {
	env := fakes.Start(t)
	for _, c := range []struct{ field, want string }{
		{`, "file_name": "Q3 report.txt"`, "Q3 report.txt"},
		{``, "file_7.txt"},
	} {
		raw := `{"update_id": 1, "message": {"message_id": 7, "date": 1767225600, "chat": {"id": 501, "type": "private"}, ` +
			`"document": {"file_id": "` + fakes.TelegramFileDoc + `", "file_unique_id": "u"` + c.field + `}}}`
		u, ok := telegram.ParseUpdate(json.RawMessage(raw))
		if !ok || u.Message.File == nil {
			t.Fatal("no file ref")
		}
		in, _ := json.Marshal(u.Message.File.Args)
		ctx, op := fileCtx(t, env, u.Message.File.Op)
		if _, err := op.Invoke(ctx, in); err != nil || len(ctx.Steps) != 1 {
			t.Fatalf("download from the ref: %v, %d steps", err, len(ctx.Steps))
		}
		if got := ctx.Steps[0].Meta.Name; got != c.want {
			t.Errorf("name %q, want %q", got, c.want)
		}
	}
}

// TestFileDownloadName: a file_name the download can't use as a name (a path, a line break, "." or "..", over 255
// bytes) is invalid_input, before any read.
func TestFileDownloadName(t *testing.T) {
	env := fakes.Start(t)
	for _, name := range []string{"a/b.txt", `a\b.txt`, "a\nb.txt", "..", ".", strings.Repeat("a", 256)} {
		ctx, op := fileCtx(t, env, "telegram.file.download")
		in, _ := json.Marshal(map[string]string{"file_id": fakes.TelegramFileDoc, "file_name": name})
		if _, err := op.Invoke(ctx, in); code(err) != problem.InvalidInput || len(ctx.Reads) != 0 {
			t.Errorf("%q: %v, reads %v", name, err, ctx.Reads)
		}
	}
}

// Regression: getFile has no name, so telegram.file.get named a document after its storage path
// (file_30.txt) when the caller passed only file_id. It takes the file reference's file_name as the download does
// and answers it back; a name the download can't take is invalid_input.
func TestFileGetEchoesTheReferenceName(t *testing.T) {
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "telegram.file.get")
	in, _ := json.Marshal(map[string]string{"file_id": fakes.TelegramFileDoc, "file_name": "tg-rerun.txt"})
	out, err := op.Invoke(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	var f telegram.File
	if err := json.Unmarshal(b, &f); err != nil || f.FileName != "tg-rerun.txt" || f.FilePath == "" {
		t.Fatalf("%s %v", b, err)
	}
	ctx, op = fileCtx(t, env, "telegram.file.get")
	in, _ = json.Marshal(map[string]string{"file_id": fakes.TelegramFileDoc, "file_name": "a/b.txt"})
	if _, err := op.Invoke(ctx, in); code(err) != problem.InvalidInput {
		t.Fatalf("a path as file_name: %v", err)
	}
}
