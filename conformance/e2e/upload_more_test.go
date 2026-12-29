package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
)

// uploadWorld is a gateway and broker with an owner signed in.
type uploadWorld struct {
	w *world
	b *browser
	h *brokerHost
}

func newUploadWorld(t *testing.T) uploadWorld {
	w := newWorld(t)
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	return uploadWorld{w: w, b: b, h: w.joinBroker(b, "broker-a")}
}

// allowFiles applies a read_write ceiling with files allowed (25 Uploads) to a connection.
func (u uploadWorld) allowFiles(con string) {
	cj, _ := json.Marshal(struct {
		ceiling
		Files string `json:"files"`
	}{readWriteCeiling(), "allow"})
	u.h.cmd(string(cj), "ceiling", "apply", "--connection", con)
	u.w.waitConnection(u.b, con, "the read_write ceiling", func(c connection) bool {
		return c.StoredCeiling != nil && c.StoredCeiling.Access == "read_write"
	})
}

// stagedFile is a file an agent stages.
type stagedFile struct {
	name, typ string
	body      []byte
}

// stageAll stages files as the agent and returns their stage references.
func stageAll(t *testing.T, ag *agent, files []stagedFile) []map[string]any {
	t.Helper()
	refs := make([]map[string]any, len(files))
	for i, f := range files {
		st, err := ag.c.Stages().Create(context.Background(), f.name, f.typ, bytes.NewReader(f.body))
		if err != nil {
			t.Fatalf("stage %s: %v", f.name, err)
		}
		if st.Size != int64(len(f.body)) {
			t.Fatalf("stage %s: size %d, want %d", f.name, st.Size, len(f.body))
		}
		refs[i] = map[string]any{"stage": st.Stage}
	}
	return refs
}

// heldUpload calls an upload op, checks that it is held, that the approval card lists every file, and approves
// it; it returns the executed call's result data.
func (u uploadWorld) heldUpload(ag *agent, con, op string, input map[string]any, files []stagedFile) map[string]any {
	t := u.w.t
	t.Helper()
	held := u.hold(ag, con, op, input, files)
	u.b.approve(held, op)
	done := ag.wait(held)
	if st := status(done); st != "executed" {
		t.Fatalf("approved %s: %s %v", op, st, done["problem"])
	}
	res, _ := done["result"].(map[string]any)
	data, _ := res["data"].(map[string]any)
	return data
}

// hold calls an upload op, checks that it is held and that the approval card lists every file, and returns the
// approval's id.
func (u uploadWorld) hold(ag *agent, con, op string, input map[string]any, files []stagedFile) string {
	t := u.w.t
	t.Helper()
	r := ag.op(con, op, input)
	if r.status != http.StatusAccepted {
		t.Fatalf("%s: %d %s, want 202", op, r.status, r.body)
	}
	var held heldCall
	r.decode(t, &held)
	type cardFile struct {
		Direction string `json:"direction"`
		Name      string `json:"name"`
		Stage     string `json:"stage"`
		SHA256    string `json:"sha256"`
		Size      int64  `json:"size"`
	}
	var card struct {
		File struct {
			cardFile
			Files []cardFile `json:"files"`
		} `json:"file"`
	}
	u.b.must(http.StatusOK, request{method: "GET", route: "/v1/approvals/{approval}",
		params: map[string]string{"approval": held.Approval.ID}}).decode(t, &card)
	listed := []cardFile{card.File.cardFile}
	if len(files) > 1 {
		listed = card.File.Files
	}
	if card.File.Direction != "upload" || len(listed) != len(files) {
		t.Fatalf("%s: the approval card's file block %+v lists %d files, want %d", op, card.File, len(listed), len(files))
	}
	for i, f := range files {
		if l := listed[i]; !strings.Contains(l.Name, f.name) || l.Size != int64(len(f.body)) || len(l.SHA256) != 64 || l.Stage == "" {
			t.Fatalf("%s: the card's file %d is %+v, want %s of %d bytes", op, i, l, f.name, len(f.body))
		}
	}
	return held.Approval.ID
}

// pngFile is a small PNG-looking image of a given size.
func pngFile(name string, size int) stagedFile {
	b := make([]byte, size)
	copy(b, "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	for i := 16; i < size; i++ {
		b[i] = byte(i * 31)
	}
	return stagedFile{name: name, typ: "image/png", body: b}
}

// TestUploadMoreGmailAttachments sends mail with several staged attachments through the real gateway and broker:
// one held call, an approval card listing every file, and Gmail receiving each attachment byte for byte, base64
// encoded by the broker in MIME lines.
func TestUploadMoreGmailAttachments(t *testing.T) {
	t.Parallel()
	u := newUploadWorld(t)
	gmail := u.w.createAtGateway(u.b, "google", "gmail", "approve-writes")
	u.h.cmd(fakes.GoogleClient.Secret, "credential", "set", "--connection", gmail.ID, "--slot", "app", "--kind", "app",
		"--client-id", fakes.GoogleClient.ID)
	var begun struct {
		AuthorizeURL string `json:"authorize_url"`
	}
	u.b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/oauth",
		params: map[string]string{"connection": gmail.ID}, stepUp: true, body: map[string]any{}}).decode(t, &begun)
	u.w.followOAuth(u.b, begun.AuthorizeURL)
	u.allowFiles(gmail.ID)
	cli := u.w.newCLI("owner-cli")
	cli.login(u.b)
	ag, _ := cli.newAgent("mailer", "--connections", "gmail", "--ttl", "1h", "--resource", "api")

	files := []stagedFile{
		{name: "report.pdf", typ: "application/pdf", body: append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte("0123456789abcdef"), 40000)...)},
		pngFile("chart.png", 70000),
		{name: "notes.txt", typ: "text/plain", body: []byte("nightly notes\n")},
	}
	sent := len(u.w.fakes.Gmail.Sent())
	data := u.heldUpload(ag, "gmail", "google.message.attach.send", map[string]any{
		"to": []string{"ann@example.com"}, "subject": "Nightly report", "body": "Attached.",
		"files": stageAll(t, ag, files)}, files)
	if data["id"] == "" {
		t.Fatalf("no message id in %v", data)
	}
	all := u.w.fakes.Gmail.Sent()
	if len(all) != sent+1 {
		t.Fatalf("Gmail got %d messages, want one", len(all)-sent)
	}
	parts, err := fakes.GmailMailParts(all[len(all)-1])
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != len(files) {
		t.Fatalf("Gmail got %d attachments, want %d", len(parts), len(files))
	}
	for i, f := range files {
		if p := parts[i]; p.Name != f.name || p.Type != f.typ || !bytes.Equal(p.Content, f.body) {
			t.Fatalf("attachment %d: %s %s, %d bytes; want %s %s, %d bytes", i, p.Name, p.Type, len(p.Content), f.name, f.typ, len(f.body))
		}
	}
}

// TestUploadMoreTelegramAlbum sends a batch of images to a chat as one album through the real gateway and broker:
// Telegram stores every image as sent, in one media group.
func TestUploadMoreTelegramAlbum(t *testing.T) {
	t.Parallel()
	u := newUploadWorld(t)
	tg := u.w.createAtGateway(u.b, "telegram", "telegram", "approve-writes")
	u.w.sealCredential(u.b, tg.ID, u.h.sas, fakes.TelegramBotToken)
	u.allowFiles(tg.ID)
	cli := u.w.newCLI("owner-cli")
	cli.login(u.b)
	ag, _ := cli.newAgent("photographer", "--connections", "telegram", "--ttl", "1h", "--resource", "api")

	var files []stagedFile
	for i := range 5 {
		files = append(files, pngFile(fmt.Sprintf("photo-%d.png", i+1), 20000+i*7000))
	}
	data := u.heldUpload(ag, "telegram", "telegram.media.group.send", map[string]any{
		"chat_id": fakes.TelegramSupergroup, "caption": "Today's photos", "files": stageAll(t, ag, files)}, files)
	b, _ := json.Marshal(data)
	var album struct {
		Messages []struct {
			MessageID    int64  `json:"message_id"`
			MediaGroupID string `json:"media_group_id"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(b, &album); err != nil || len(album.Messages) != len(files) {
		t.Fatalf("the album: %v, %s", err, b)
	}
	for i, f := range files {
		m, ok := u.w.fakes.Telegram.Message(fakes.TelegramSupergroup, album.Messages[i].MessageID)
		if !ok || len(m.Photo) == 0 || m.MediaGroupID == "" || m.MediaGroupID != album.Messages[0].MediaGroupID {
			t.Fatalf("message %d of the album: %+v (found %v)", i, m, ok)
		}
		got, ok := u.w.fakes.Telegram.TelegramFileData(m.Photo[len(m.Photo)-1].FileID)
		if !ok || !bytes.Equal(got, f.body) {
			t.Fatalf("photo %d: %d bytes stored (found %v), want %d", i, len(got), ok, len(f.body))
		}
	}
}

// TestUploadMoreGitHubFile commits a staged file to a repository through the real gateway and broker: the broker
// encodes it as base64 inside the contents API's JSON body, and the repository holds exactly the staged bytes.
func TestUploadMoreGitHubFile(t *testing.T) {
	t.Parallel()
	u := newUploadWorld(t)
	gh := u.w.createAtGateway(u.b, "github", "github", "approve-writes")
	u.w.sealCredential(u.b, gh.ID, u.h.sas, fakes.GitHubToken)
	u.allowFiles(gh.ID)
	cli := u.w.newCLI("owner-cli")
	cli.login(u.b)
	ag, _ := cli.newAgent("committer", "--connections", "github", "--ttl", "1h", "--resource", "api")

	files := []stagedFile{pngFile("logo.png", 50000)}
	u.heldUpload(ag, "github", "github.file.put", map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo,
		"path": "docs/logo.png", "message": "Add the logo", "file": stageAll(t, ag, files)[0]}, files)
	got, ok := u.w.fakes.GitHub.GitHubRepoFile(fakes.GitHubOrg, fakes.GitHubRepo, "main", "docs/logo.png")
	if !ok || !bytes.Equal(got, files[0].body) {
		t.Fatalf("the repository holds %d bytes (found %v), want %d", len(got), ok, len(files[0].body))
	}
}

// TestUploadMoreLinearFile attaches a staged file to an issue through the real gateway and broker: the broker puts
// the bytes to the signed storage URL Linear answered, with its signed headers, and the issue gets the asset.
func TestUploadMoreLinearFile(t *testing.T) {
	t.Parallel()
	u := newUploadWorld(t)
	lin := u.w.createAtGateway(u.b, "linear", "linear", "approve-writes")
	u.w.sealCredential(u.b, lin.ID, u.h.sas, fakes.LinearAPIKey)
	u.allowFiles(lin.ID)
	cli := u.w.newCLI("owner-cli")
	cli.login(u.b)
	ag, _ := cli.newAgent("reporter", "--connections", "linear", "--ttl", "1h", "--resource", "api")

	files := []stagedFile{{name: "report.pdf", typ: "application/pdf", body: append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte("linear "), 30000)...)}}
	data := u.heldUpload(ag, "linear", "linear.file.upload", map[string]any{"issue": "ENG-1", "title": "Nightly report",
		"file": stageAll(t, ag, files)[0]}, files)
	up, ok := u.w.fakes.Linear.LinearUploaded("report.pdf")
	if !ok || !bytes.Equal(up.Data, files[0].body) {
		t.Fatalf("Linear's storage holds %d bytes (found %v), want %d", len(up.Data), ok, len(files[0].body))
	}
	asset, _ := data["asset_url"].(string)
	if atts := u.w.fakes.Linear.LinearAttachments("ENG-1"); len(atts) == 0 || !strings.Contains(asset, atts[len(atts)-1]) {
		t.Fatalf("ENG-1's attachments %v, want the asset %q", atts, asset)
	}
}
