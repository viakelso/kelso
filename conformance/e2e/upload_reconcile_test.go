package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
)

// connect adds a connection at the broker as its local operator does (the credential set there), applies a
// read_write ceiling with files allowed, and adopts it with approve-writes, so every upload asks.
func (u uploadWorld) connect(connector, label string, config map[string]string, secret string) string {
	t := u.w.t
	t.Helper()
	args := []string{"connection", "add", "--connector", connector, "--label", label, "--preset", "approve-writes"}
	for k, v := range config {
		args = append(args, "--config", k+"="+v)
	}
	var rec struct {
		ID string `json:"id"`
	}
	if out := u.h.cmd("", args...); json.Unmarshal([]byte(out), &rec) != nil || rec.ID == "" {
		t.Fatalf("connection add %s: %q", connector, out)
	}
	u.h.cmd(secret, "credential", "set", "--connection", rec.ID, "--slot", "default")
	u.allowFiles(rec.ID)
	u.w.waitConnection(u.b, rec.ID, "the account pin", func(c connection) bool { return c.AccountID != nil })
	u.w.adopt(u.b, rec.ID, label, "approve-writes")
	return rec.ID
}

// approveUpload calls an upload op, checks that it is held with every file on its card, approves it and returns
// what the requester's wait answers.
func (u uploadWorld) approveUpload(ag *agent, con, op string, input map[string]any, files []stagedFile) map[string]any {
	u.w.t.Helper()
	held := u.hold(ag, con, op, input, files)
	u.b.approve(held, op)
	return ag.wait(held)
}

// TestUploadReconcile: every upload op runs through the real gateway and broker, and reconciliation of
// the broker's receipts with the gateway's log agrees on all of them: the openings of the upload steps' receipts name the hosts
// the call entries' upload file objects list, whatever the body's encoding (multipart, base64 in JSON, MIME), in a
// call of one step or of several, and a call the service refused for the file's size (an executed request, as the
// broker's receipt says) is no finding either. The refusal reaches the caller as file_too_large with the sizes the
// service's message names, so its limit, never the message's free text.
func TestUploadReconcile(t *testing.T) {
	t.Parallel()
	u := newUploadWorld(t)
	b := u.b
	// The Mattermost token is a person's: shared with the agents as the dev stack shares it.
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/workspace-settings", stepUp: true,
		body: map[string]any{"shared_person_accounts": true}})
	u.connect("github", "github", nil, fakes.GitHubToken)
	u.connect("slack", "slack", nil, fakes.SlackBotToken)
	u.connect("google", "gmail", nil, fakes.GoogleToken)
	u.connect("atlassian", "jira", map[string]string{"host": fakes.HostAtlassianCloud}, fakes.JiraCloudCredential)
	u.connect("gitlab", "gitlab", map[string]string{"host": fakes.HostGitLab}, fakes.GitLabToken)
	u.connect("linear", "linear", nil, fakes.LinearAPIKey)
	u.connect("mattermost", "mattermost", map[string]string{"host": fakes.HostMattermost}, fakes.MattermostToken)
	u.connect("telegram", "telegram", nil, fakes.TelegramBotToken)
	u.connect("notion", "notion", nil, fakes.NotionToken)
	cli := u.w.newCLI("owner-cli")
	cli.login(b)
	ag, _ := cli.newAgent("uploader", "--connections", "github,slack,gmail,jira,gitlab,linear,mattermost,telegram,notion",
		"--ttl", "1h", "--resource", "api")

	pdf := func(name string, n int) stagedFile {
		return stagedFile{name: name, typ: "application/pdf", body: append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte("report "), n)...)}
	}
	text := stagedFile{name: "notes.txt", typ: "text/plain", body: []byte("nightly notes\n")}
	pngs := func(prefix string, n int) []stagedFile {
		var out []stagedFile
		for i := range n {
			out = append(out, pngFile(fmt.Sprintf("%s-%d.png", prefix, i+1), 9000+i*1000))
		}
		return out
	}
	one := func(f stagedFile) []stagedFile { return []stagedFile{f} }
	cases := []struct {
		con, op string
		input   map[string]any
		files   []stagedFile
		several bool // the op takes files, not file
	}{
		{"telegram", "telegram.document.send", map[string]any{"chat_id": fakes.TelegramSupergroup, "caption": "Nightly report"}, one(pdf("report.pdf", 4000)), false},
		{"telegram", "telegram.media.group.send", map[string]any{"chat_id": fakes.TelegramSupergroup, "caption": "Photos"}, pngs("photo", 3), true},
		{"slack", "slack.file.upload", map[string]any{"channel": fakes.SlackGeneral, "comment": "Nightly report"}, one(text), false},
		{"slack", "slack.files.upload", map[string]any{"channel": fakes.SlackGeneral, "comment": "Charts"}, pngs("chart", 2), true},
		{"mattermost", "mattermost.file.upload", map[string]any{"channel_id": fakes.MattermostTownSquare, "message": "Nightly report attached."}, one(pdf("report.pdf", 3000)), false},
		{"jira", "atlassian.jira.attachment.upload", map[string]any{"project": fakes.JiraProjectKel, "issue": fakes.JiraIssuePlain}, one(pdf("report.pdf", 5000)), false},
		{"notion", "notion.file.upload", map[string]any{"page": fakes.NotionHandbook, "caption": "Chart"}, one(pngFile("chart.png", 12000)), false},
		{"github", "github.release.asset.upload", map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo, "release": strconv.Itoa(fakes.GitHubRelease)}, one(pdf("release-notes.pdf", 2000)), false},
		{"github", "github.file.put", map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo, "path": "docs/reports/chart.png", "message": "Add the chart"}, one(pngFile("chart.png", 8000)), false},
		{"gitlab", "gitlab.upload.create", map[string]any{"project": fakes.GitLabProject, "on": "issue", "iid": fakes.GitLabIssuePlain, "comment": "The log from last night."}, one(text), false},
		{"gitlab", "gitlab.file.put", map[string]any{"project": fakes.GitLabProject, "path": "docs/reports/nightly.pdf", "branch": "main", "message": "Add the report"}, one(pdf("nightly.pdf", 3000)), false},
		{"linear", "linear.file.upload", map[string]any{"issue": "ENG-1", "title": "Nightly report"}, one(pdf("report.pdf", 3000)), false},
		{"gmail", "google.message.attach.send", map[string]any{"to": []string{"ann@example.com"}, "subject": "Nightly report", "body": "Attached."}, append(one(pdf("report.pdf", 3000)), pngs("chart", 2)...), true},
		{"gmail", "google.draft.attach.create", map[string]any{"to": []string{"ann@example.com"}, "subject": "Photos", "body": "Draft with photos."}, pngs("photo", 2), true},
	}
	for _, c := range cases {
		refs := stageAll(t, ag, c.files)
		if c.several {
			c.input["files"] = refs
		} else {
			c.input["file"] = refs[0]
		}
		if done := u.approveUpload(ag, c.con, c.op, c.input, c.files); status(done) != "executed" {
			t.Fatalf("approved %s: %s %v", c.op, status(done), done["problem"])
		}
	}

	// A workspace whose plan takes files up to 64 KiB (Notion's free plan takes 5 MiB): Notion refuses the send with
	// a 400 that names its limit. The call ran, and the caller learns why it failed.
	u.w.fakes.Notion.SetUploadLimit(64 << 10)
	big := pdf("big.pdf", 20000)
	done := u.approveUpload(ag, "notion", "notion.file.upload", map[string]any{"page": fakes.NotionHandbook,
		"file": stageAll(t, ag, one(big))[0]}, one(big))
	p, _ := done["problem"].(map[string]any)
	if detail, _ := p["detail"].(string); status(done) != "failed" || p["code"] != "file_too_large" || !strings.Contains(detail, "65536 bytes") {
		t.Fatalf("a file over the workspace's limit: %s %v, want failed with file_too_large naming the limit", status(done), p)
	}
	u.w.fakes.Notion.SetUploadLimit(0)

	// Reconcile once a checkpoint covers every call: a read after the grace makes the last upload due.
	time.Sleep(1100 * time.Millisecond)
	if r := ag.op("github", "github.issue.get", map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo, "number": 1}); r.status != http.StatusOK {
		t.Fatalf("read: %d %s", r.status, r.body)
	}
	n, last := 0, ""
	var rep reconcileReport
	var code int
	waitFor(t, "a checkpoint covering the uploads", 150*time.Second, func() bool {
		n++
		file := filepath.Join(u.w.dir, fmt.Sprintf("upload-receipts-%d.cbor", n))
		last = file
		u.h.cmd("", "receipts", "export", "--out", file)
		out, stderr, err := cli.run("", "audit", "reconcile", "--broker", u.h.id, "--receipts", file, "--grace", "1s", "--json")
		rep = reconcileReport{}
		if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil {
			t.Fatalf("kelso audit reconcile: %v (exit %d)\n%s\n%s", jerr, exitCode(err), tail(out, 2000), tail(stderr, 2000))
		}
		if !rep.Audit.OK {
			t.Fatalf("the audit log does not verify: %+v", rep)
		}
		code = exitCode(err)
		if rep.Pending == 0 {
			return true
		}
		time.Sleep(3 * time.Second)
		return false
	})
	if rep.Status != "ok" || code != 0 || len(rep.Findings) != 0 || rep.Receipts < len(cases)+1 {
		for _, f := range rep.Findings {
			t.Logf("finding %s: %s", f.Kind, u.w.entriesOf(f.Grant))
		}
		t.Fatalf("kelso audit reconcile after every upload op exited %d: %+v", code, rep)
	}
	// The broker and the gateway agreed on receipts without open hashes. Older ones would reconcile just as well.
	raw, err := os.ReadFile(last)
	if err != nil {
		t.Fatal(err)
	}
	ex, key, err := brokerlog.DecodeExport(raw, u.h.id)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := brokerlog.VerifyReceipts(ex, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs.Receipts {
		if r.V != grant.ReceiptV4 {
			t.Errorf("the receipt of %s %s is of version %d", r.Call, r.Op, r.V)
		}
	}
}
