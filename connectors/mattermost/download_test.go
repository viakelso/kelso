package mattermost_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/pkg/manifest"
)

// fileCtx returns a FileCtx for a manifest op against a fresh fake: it runs the metadata step's declared reads
// against the fake and records the file step instead of sending it.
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
	for _, o := range mattermost.Ops() {
		if o.Definition().ID == opID {
			op = o
		}
	}
	if op == nil || mo.ID == "" {
		t.Fatalf("no op %s", opID)
	}
	b := &conformance.Backend{Client: env.Client(), Credential: fakes.MattermostToken}
	c := conformance.NewCtx(t.Context(), m, mo, connection, b, time.Unix(1767225600, 0))
	c.Ops = mattermost.Ops()
	return &conformance.FileCtx{Ctx: c}, op
}

func fileInput(channel, file, deliver string) []byte {
	in := map[string]string{"channel_id": channel, "file_id": file}
	if deliver != "" {
		in["deliver"] = deliver
	}
	b, _ := json.Marshal(in)
	return b
}

// TestFileDownload: the metadata step reads the file's info through mattermost.file.info with the channel (a
// declared op read), then the file step is GET /files/{file_id} on the server, with the exact size, the declared
// type, the uploader, the post and update_at as the version.
func TestFileDownload(t *testing.T) {
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "mattermost.file.download")
	out, err := op.Invoke(ctx, fileInput(fakes.MattermostTownSquare, fakes.MattermostFileNotes, kit.DeliverHandle))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ctx.Reads, []string{"mattermost.file.info GET /files/{file_id}/info"}) {
		t.Errorf("reads %v", ctx.Reads)
	}
	if len(ctx.Steps) != 1 {
		t.Fatalf("steps %+v", ctx.Steps)
	}
	st := ctx.Steps[0]
	if st.Request.Method != "GET" || st.Request.PathTemplate != "/files/{file_id}" || st.Request.PathParams["file_id"] != fakes.MattermostFileNotes {
		t.Errorf("file step %+v", st.Request)
	}
	want := kit.FileMeta{Name: "notes.txt", Size: int64(len(fakes.MattermostFileNotesData)), Type: "text/plain",
		Author: fakes.MattermostUserID, Item: &kit.FileItem{Type: "mattermost.post", ID: fakes.MattermostPostOwn},
		Version: strconv.FormatInt(1767225600000, 10)}
	if st.Meta.Name != want.Name || st.Meta.Size != want.Size || st.Meta.Type != want.Type || st.Meta.Author != want.Author ||
		*st.Meta.Item != *want.Item || st.Meta.Version != want.Version {
		t.Errorf("meta %+v, want %+v", st.Meta, want)
	}
	if !st.Meta.Fingerprint().Equal(kit.Fingerprint{Size: want.Size, Type: "text/plain", Version: want.Version}) {
		t.Errorf("fingerprint %+v", st.Meta.Fingerprint())
	}
	if r, ok := out.(kit.FileResult); !ok || r.File.Name != "notes.txt" || r.File.Size == nil || *r.File.Size != want.Size {
		t.Errorf("result %+v", out)
	}
	// The fake serves the file step the way Mattermost does: the bytes from the server, with the token.
	resp, err := env.Client().Do(mustRequest(t, "https://"+fakes.HostMattermost+"/api/v4/files/"+fakes.MattermostFileNotes))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != fakes.MattermostFileNotesData || resp.Header.Get("Content-Type") != "text/plain" {
		t.Errorf("file step on the fake: %d %q", resp.StatusCode, body)
	}
}

// TestFileDownloadBinding: a file of another channel is refused with file_not_in_target naming channel_id, before
// any file step; so is a file id that the info answers about another file. A private channel the account can't
// read is the service's refusal.
func TestFileDownloadBinding(t *testing.T) {
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "mattermost.file.download")
	conformance.CheckBinding(t, op, ctx, fileInput(fakes.MattermostTownSquare, fakes.MattermostFileOther, kit.DeliverHandle), "channel_id")

	ctx, op = fileCtx(t, env, "mattermost.file.download")
	_, err := op.Invoke(ctx, fileInput(fakes.MattermostSecret, fakes.MattermostFileSecret, kit.DeliverInline))
	if errClass(err) != string(kit.ErrSourceForbidden) || len(ctx.Steps) != 0 {
		t.Errorf("a file of a channel the account can't read: %v, steps %d", err, len(ctx.Steps))
	}
	ctx, op = fileCtx(t, env, "mattermost.file.download")
	_, err = op.Invoke(ctx, fileInput(fakes.MattermostTownSquare, fakes.MattermostFileDeleted, kit.DeliverHandle))
	if errClass(err) != string(kit.ErrNotFound) || len(ctx.Steps) != 0 {
		t.Errorf("a deleted file: %v, steps %d", err, len(ctx.Steps))
	}
}

// TestFileDownloadTargets: the download's targets are the channel and the file; its bind is the file route's one
// parameter, the file id.
func TestFileDownloadTargets(t *testing.T) {
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "mattermost.file.download")
	d, err := op.Describe(ctx, fileInput(fakes.MattermostTownSquare, fakes.MattermostFileNotes, ""))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.Targets["channel_id"], []string{fakes.MattermostTownSquare}) || !slices.Equal(d.Targets["file_id"], []string{fakes.MattermostFileNotes}) {
		t.Errorf("targets %v", d.Targets)
	}
	mo := ctx.Op
	if !manifest.IsDownload(mo) || !slices.Equal(mo.Bind, []string{"file_id"}) || mo.File == nil || mo.File.Binding != manifest.BindingMetadata {
		t.Errorf("manifest op %+v", mo)
	}
}

// mustRequest builds a GET with the user's token, as the broker would send it.
func mustRequest(t *testing.T, u string) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+fakes.MattermostToken)
	return r
}

// errClass returns the class of a *kit.Error, or the code of a *kit.CallError.
func errClass(err error) string {
	var se *kit.Error
	if errors.As(err, &se) {
		return string(se.Class)
	}
	var ce *kit.CallError
	if errors.As(err, &ce) {
		return string(ce.Code)
	}
	return ""
}

// TestPostFiles: a post's file ids project as references to mattermost.file.download with the post's channel, in
// order, once each; an id that is not a Mattermost id, or a post without a valid channel, projects none.
func TestPostFiles(t *testing.T) {
	const ch, a, b = "kelsochan00000000000000001", "kelsofile00000000000000001", "kelsofile00000000000000002"
	cases := []struct {
		name, channel string
		ids, want     []string
	}{
		{"none", ch, nil, nil},
		{"two in order", ch, []string{b, a}, []string{b, a}},
		{"duplicate", ch, []string{a, a}, []string{a}},
		{"invalid ids dropped", ch, []string{"", "../x", "KELSOFILE00000000000000001", a + "0", a}, []string{a}},
		{"no channel", "", []string{a}, nil},
		{"bad channel", "town-square", []string{a}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			refs := mattermost.PostFiles(c.channel, c.ids)
			if len(refs) != len(c.want) {
				t.Fatalf("refs %+v, want %v", refs, c.want)
			}
			for i, r := range refs {
				if r.Op != "mattermost.file.download" || len(r.Args) != 2 || r.Args["channel_id"] != c.channel || r.Args["file_id"] != c.want[i] {
					t.Errorf("ref %d: %+v", i, r)
				}
			}
		})
	}
}

// TestPostFileRefDownloads: the references a read post carries are inputs mattermost.file.download accepts, and
// they reach the file step with the post's channel.
func TestPostFileRefDownloads(t *testing.T) {
	env := fakes.Start(t)
	ctx, op := fileCtx(t, env, "mattermost.post.get")
	out, err := op.Invoke(ctx, mustJSON(t, map[string]string{"channel_id": fakes.MattermostTownSquare, "post_id": fakes.MattermostPostOwn}))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	var p mattermost.Post
	if err := json.Unmarshal(b, &p); err != nil || len(p.Files) != 1 || p.Files[0].Args["file_id"] != fakes.MattermostFileNotes {
		t.Fatalf("post files %+v (%v)", p.Files, err)
	}
	ctx, op = fileCtx(t, env, p.Files[0].Op)
	if _, err := op.Invoke(ctx, mustJSON(t, p.Files[0].Args)); err != nil || len(ctx.Steps) != 1 {
		t.Fatalf("download from the ref: %v, %d steps", err, len(ctx.Steps))
	}
}

func mustJSON[T any](t *testing.T, v T) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
