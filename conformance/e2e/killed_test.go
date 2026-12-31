package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/audittamper"
)

// TestKilledGatewayLeavesNoGap kills the gateway while a service has two writes of it, a message and a file. The next
// gateway process on the database gives each its one entry, with outcome unknown, ends their approvals, and sends neither
// again, also not for a client that repeats its request. The broker's receipts and the log then agree: the outcomes are
// learned from the receipts, and the file, of which the gateway knows nothing, is listed as not compared.
func TestKilledGatewayLeavesNoGap(t *testing.T) {
	t.Parallel()
	u := newUploadWorld(t)
	u.connect("telegram", "telegram", nil, fakes.TelegramBotToken)
	cli := u.w.newCLI("owner-cli")
	cli.login(u.b)
	ag, _ := cli.newAgent("sender", "--connections", "telegram", "--ttl", "1h", "--resource", "api")

	file := pngFile("chart.png", 9000)
	calls := []struct {
		op, method string
		input      map[string]any
		approval   string
	}{
		{op: "telegram.message.send", method: "/sendMessage", input: map[string]any{"chat_id": fakes.TelegramSupergroup, "text": "Nightly report"}},
		{op: "telegram.document.send", method: "/sendDocument", input: map[string]any{"chat_id": fakes.TelegramSupergroup, "caption": "Chart",
			"file": stageAll(t, ag, []stagedFile{file})[0]}},
	}
	sent := func(method string) (n int) {
		for _, r := range u.w.fakes.Requests(fakes.HostTelegram) {
			if strings.HasSuffix(r.Path, method) {
				n++
			}
		}
		return n
	}
	for i, c := range calls {
		u.w.fakes.Inject(fakes.HostTelegram, fakes.Fault{Path: c.method, Delay: 10 * time.Second, Status: http.StatusBadGateway})
		r := ag.op("telegram", c.op, c.input, "Idempotency-Key", "key-"+c.op)
		if r.status != http.StatusAccepted {
			t.Fatalf("%s: %d %s, want 202", c.op, r.status, r.body)
		}
		var held heldCall
		r.decode(t, &held)
		calls[i].approval = held.Approval.ID
		u.b.approve(held.Approval.ID, c.op)
	}
	waitFor(t, "both writes at the service", 8*time.Second, func() bool { return sent("/sendMessage") == 1 && sent("/sendDocument") == 1 })
	if err := u.w.gateway.Cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-u.w.gateway.Done
	u.w.startGateway()

	ends := func(approval string) string {
		return audittamper.EntriesContaining(context.Background(), u.w.db, approval)
	}
	for _, c := range calls {
		waitFor(t, "the entry of "+c.op, 90*time.Second, func() bool { return strings.Contains(ends(c.approval), "call.failed") })
		if e := ends(c.approval); strings.Count(e, "call.failed") != 1 || strings.Contains(e, "call.completed") || !strings.Contains(e, "gateway_restart") {
			t.Errorf("%s ended as %s", c.op, e)
		}
		if a := ag.wait(c.approval); status(a) != "unknown" {
			t.Errorf("the approval of %s is %s", c.op, status(a))
		}
		if r := ag.op("telegram", c.op, c.input, "Idempotency-Key", "key-"+c.op); !strings.Contains(string(r.body), "unknown_outcome") {
			t.Errorf("%s again with its key: %d %s", c.op, r.status, r.body)
		}
		if n := sent(c.method); n != 1 {
			t.Errorf("%s was sent %d times", c.op, n)
		}
	}

	// A call after the grace makes the two due once a checkpoint covers it.
	u.w.waitConnection(u.b, "telegram", "the broker's return", func(connection) bool {
		return ag.op("telegram", "telegram.chat.get", map[string]any{"chat_id": fakes.TelegramSupergroup}).status == http.StatusOK
	})
	var rep struct {
		reconcileReport
		FilesUnfinished []json.RawMessage `json:"files_unfinished"`
		Learned         []json.RawMessage `json:"learned"`
	}
	var out string
	n := 0
	waitFor(t, "a checkpoint covering the calls", 150*time.Second, func() bool {
		n++
		receipts := filepath.Join(u.w.dir, fmt.Sprintf("killed-receipts-%d.cbor", n))
		u.h.cmd("", "receipts", "export", "--out", receipts)
		var stderr string
		var err error
		out, stderr, err = cli.run("", "audit", "reconcile", "--broker", u.h.id, "--receipts", receipts, "--grace", "1s", "--json")
		rep.Pending, rep.Findings, rep.FilesUnfinished, rep.Learned = 0, nil, nil, nil
		if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil {
			t.Fatalf("kelso audit reconcile: %v (exit %d)\n%s\n%s", jerr, exitCode(err), tail(out, 2000), tail(stderr, 2000))
		}
		if rep.Pending == 0 {
			return true
		}
		time.Sleep(3 * time.Second)
		return false
	})
	if rep.Status != "ok" || !rep.Audit.OK || len(rep.Findings) != 0 || len(rep.FilesUnfinished) != 1 || len(rep.Learned) != 2 {
		t.Errorf("kelso audit reconcile: %s", tail(out, 4000))
	}
}
