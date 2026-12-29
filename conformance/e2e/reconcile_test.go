package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"viakelso.com/kelso/conformance/testkit/audittamper"
)

// hideNextCall plays a compromised gateway that runs a call through the broker and never logs it: a trigger drops
// the next call entry for op on the broker from the audit log before it is sequenced, so the log stays a valid,
// verifiable log without it. Only the broker's receipt log still shows the call.
func (w *world) hideNextCall(brk, op string) {
	w.t.Helper()
	if err := audittamper.HideNextCall(context.Background(), w.db, brk, op); err != nil {
		w.t.Fatal(err)
	}
}

// hidden reports whether the trigger has dropped its entry.
func (w *world) hidden() bool {
	h, err := audittamper.Hidden(context.Background(), w.db)
	if err != nil {
		w.t.Fatal(err)
	}
	return h
}

func (w *world) unhideCalls() {
	w.t.Helper()
	if err := audittamper.Unhide(context.Background(), w.db); err != nil {
		w.t.Fatal(err)
	}
}

type reconcileReport struct {
	Status string `json:"status"`
	Audit  struct {
		OK bool `json:"ok"`
	} `json:"audit"`
	Receipts        int `json:"receipts"`
	Entries         int `json:"entries"`
	Pending         int `json:"pending"`
	RefusedUnlogged int `json:"refused_unlogged"`
	Findings        []struct {
		Kind  string `json:"kind"`
		Grant string `json:"grant"`
	} `json:"findings"`
}

// checkReconcile runs the response to a compromised gateway (04 Response, 12 Reconciliation): the broker's receipt
// export against the gateway's audit log. Before the gateway hides anything the two agree, over every call and
// credential action of the run; a call the gateway then runs and doesn't log is the one finding, while the log
// itself still verifies.
func (w *world) checkReconcile(b *browser, ag *agent, cli *cliUser, h *brokerHost) {
	w.t.Helper()
	n := 0
	reconcile := func() (reconcileReport, int) {
		n++
		file := filepath.Join(w.dir, fmt.Sprintf("receipts-%d.cbor", n))
		h.cmd("", "receipts", "export", "--out", file)
		out, stderr, err := cli.run("", "audit", "reconcile", "--broker", h.id, "--receipts", file, "--grace", "1s", "--json")
		var rep reconcileReport
		if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil {
			w.t.Fatalf("kelso audit reconcile: %v (exit %d)\n%s\n%s", jerr, exitCode(err), tail(out, 2000), tail(stderr, 2000))
		}
		return rep, exitCode(err)
	}
	read := func() {
		if r := ag.op("github", "github.issue.get", map[string]any{"owner": "kelso-test", "name": "widgets", "number": 1}); r.status != http.StatusOK {
			w.t.Fatalf("read: %d %s", r.status, r.body)
		}
	}
	settled := func(want int) reconcileReport {
		var rep reconcileReport
		var code int
		waitFor(w.t, "a checkpoint covering the calls", 150*time.Second, func() bool {
			rep, code = reconcile()
			if !rep.Audit.OK {
				w.t.Fatalf("the audit log does not verify: %+v", rep)
			}
			if rep.Pending == 0 && len(rep.Findings) >= want {
				return true
			}
			time.Sleep(3 * time.Second)
			return false
		})
		if (code == 0) != (want == 0) {
			for _, f := range rep.Findings {
				w.t.Logf("finding %s: %s", f.Kind, w.entriesOf(f.Grant))
			}
			w.t.Fatalf("kelso audit reconcile exited %d with %d finding(s): %+v", code, len(rep.Findings), rep)
		}
		return rep
	}

	read()
	time.Sleep(1100 * time.Millisecond)
	read() // a call after the grace, so the first one is due once a checkpoint covers this one
	rep := settled(0)
	if rep.Status != "ok" || len(rep.Findings) != 0 || rep.Receipts == 0 || rep.Receipts != rep.Entries {
		w.t.Fatalf("before anything was hidden, the receipts and the log disagree: %+v", rep)
	}

	w.hideNextCall(h.id, "github.issue.get")
	read()
	if !w.hidden() {
		w.t.Fatal("the call's audit entry was not dropped")
	}
	w.unhideCalls()
	time.Sleep(1100 * time.Millisecond)
	read()
	rep = settled(1)
	if rep.Status != "mismatch" || len(rep.Findings) != 1 || rep.Findings[0].Kind != "receipt_without_entry" {
		w.t.Fatalf("the hidden call: %+v", rep)
	}
}

// entriesOf returns the audit entries that name a grant id, for a failure message.
func (w *world) entriesOf(grant string) string {
	return audittamper.EntriesContaining(context.Background(), w.db, grant)
}
