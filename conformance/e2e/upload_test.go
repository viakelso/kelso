package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/stagetamper"
)

// TestUploadFlow runs an upload end to end on the real gateway and broker: an agent stages a file, the upload op is
// held, the owner approves it, and the broker sends exactly the staged bytes to Slack's upload URL; and a stage whose
// bytes change after the hold is refused when the approval executes, with nothing shared.
func TestUploadFlow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	step := func(s string) { t.Logf("=== %s", s) }

	step("install, enrol, a broker, Slack with writes on approval")
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	slack := w.createAtGateway(b, "slack", "slack", "approve-writes")
	w.sealCredential(b, slack.ID, h.sas, fakes.SlackBotToken)
	// Uploads need files: allow in the broker's ceiling (25 Uploads).
	cj, _ := json.Marshal(struct {
		ceiling
		Files string `json:"files"`
	}{readWriteCeiling(), "allow"})
	h.cmd(string(cj), "ceiling", "apply", "--connection", slack.ID)
	w.waitConnection(b, slack.ID, "the read_write ceiling", func(c connection) bool {
		return c.StoredCeiling != nil && c.StoredCeiling.Access == "read_write"
	})
	cli := w.newCLI("owner-cli")
	cli.login(b)
	ag, _ := cli.newAgent("uploader", "--connections", "slack", "--ttl", "1h", "--resource", "api")

	upload := func(body []byte) (heldCall, string) {
		t.Helper()
		st, err := ag.c.Stages().Create(context.Background(), "report.txt", "text/plain", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("stage: %v", err)
		}
		if st.Size != int64(len(body)) || len(st.Sha256) != 64 {
			t.Fatalf("stage facts %+v", st)
		}
		r := ag.op("slack", "slack.file.upload", map[string]any{"channel": fakes.SlackGeneral,
			"comment": "Nightly report", "file": map[string]any{"stage": st.Stage}})
		if r.status != http.StatusAccepted {
			t.Fatalf("upload: %d %s, want 202", r.status, r.body)
		}
		var held heldCall
		r.decode(t, &held)
		return held, st.Stage
	}
	completes := func() int { return w.countRequests(fakes.HostSlack, "POST", "/api/files.completeUploadExternal") }

	step("an approved upload sends exactly the staged bytes")
	body := []byte("nightly report: all green\n")
	held, stage := upload(body)
	if n := len(w.fakes.Requests(fakes.HostSlackFiles)); n != 0 {
		t.Fatalf("the held upload reached Slack's file host %d times before the approval", n)
	}
	var card struct {
		File struct {
			Direction string `json:"direction"`
			Name      string `json:"name"`
			Stage     string `json:"stage"`
			SHA256    string `json:"sha256"`
			Size      int64  `json:"size"`
		} `json:"file"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/approvals/{approval}",
		params: map[string]string{"approval": held.Approval.ID}}).decode(t, &card)
	if card.File.Direction != "upload" || card.File.Stage != stage || card.File.Size != int64(len(body)) ||
		!strings.Contains(card.File.Name, "report.txt") || len(card.File.SHA256) != 64 {
		t.Fatalf("the approval card's file %+v", card.File)
	}
	b.approve(held.Approval.ID, "slack.file.upload")
	done := ag.wait(held.Approval.ID)
	if st := status(done); st != "executed" {
		for _, host := range []string{fakes.HostSlack, fakes.HostSlackFiles} {
			for _, r := range w.fakes.Requests(host) {
				t.Logf("%s %s %s", host, r.Method, r.Path)
			}
		}
		t.Fatalf("approved upload: %v", done["problem"])
	}
	res, _ := done["result"].(map[string]any)
	data, _ := res["data"].(map[string]any)
	id, _ := data["file_id"].(string)
	got, shared, ok := w.fakes.Slack.SlackUploadData(id)
	if !ok || !shared || !bytes.Equal(got, body) {
		t.Fatalf("Slack got %q (shared %v, found %v) for %q; result %v", got, shared, ok, id, res)
	}
	for _, r := range w.fakes.Requests(fakes.HostSlackFiles) {
		if r.Header.Get("Authorization") != "" {
			a := r.Header.Get("Authorization")
			t.Fatalf("the upload URL got an Authorization header (%d bytes, bot token %v, path %s)", len(a),
				strings.Contains(a, fakes.SlackBotToken), r.Path)
		}
	}

	step("bytes changed after the hold: the approval executes, the upload is refused, nothing is shared")
	before := completes()
	held, stage = upload([]byte("second report: all green\n"))
	if err := stagetamper.FlipByte(context.Background(), w.db, stage); err != nil {
		t.Fatal(err)
	}
	b.approve(held.Approval.ID, "slack.file.upload")
	done = ag.wait(held.Approval.ID)
	if p, _ := done["problem"].(map[string]any); status(done) != "failed" || p["code"] != "file_changed" {
		t.Fatalf("a changed stage: %v, want failed with file_changed", done["problem"])
	}
	if n := completes(); n != before {
		t.Fatalf("a changed stage was shared in Slack (%d completes)", n-before)
	}
}
