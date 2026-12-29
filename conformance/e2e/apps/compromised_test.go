package apps

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/e2e/exampleapp"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/audittamper"
	"viakelso.com/kelso/conformance/testkit/stack"
	"viakelso.com/kelso/pkg/tlog"
)

// The compromised-gateway test with sources present (04 Threat model, 12
// Reconciliation, 23 Source records). The broker is the one that decides what is polled, and its receipts account
// for every poll:
//
//   - a source outside the connection's ceiling is refused by the broker, whatever the gateway proposes: the broker's
//     local operator narrows the github ceiling to one read op, the gateway still proposes the app's issue source
//     (it doesn't screen sources by ceiling; the broker is the check), the broker refuses it (ceiling_denied), the
//     source fails and nothing reaches the service;
//   - a compromise is found: a gateway that commits a batch and drops its watch.batch entry leaves the log valid,
//     and reconcile (the broker's receipt export against the gateway's audit log, kelso audit reconcile) names
//     exactly that poll (poll_unlogged), as it names a hidden call, where it agreed before;
//   - every poll is reconciled: reconcile finds every other poll receipt in a watch.batch entry or, once the fake
//     clock passes the 15-minute summary interval and the sources are removed, in a watch.polls summary, none left
//     open, while the log verifies.
//
// The ceiling refusal is the one out-of-ceiling shape tested end to end; forged arguments, routes and exp on a
// source proposal rest on the unit tests of broker/internal/watch.

// nextCheckpoint returns the size of the gateway's latest audit checkpoint, read through the owner's session, once
// it is above after (at once for a negative after). A log that doesn't grow gets no new checkpoint: after two
// intervals it returns the size as it is, and the caller's answer is then the one it had. A failed read fails t.
func (e *Env) nextCheckpoint(t *testing.T, after int) int {
	t.Helper()
	size := -1
	var readErr error // a failed read, as opposed to the wait running out
	read := func() (bool, error) {
		r, err := e.S.Owner.Call(stack.Request{Method: "GET", Route: "/v1/audit/checkpoints/latest"})
		if err != nil {
			readErr = err
			return false, err
		}
		var cp struct {
			TreeSize int `json:"tree_size"`
		}
		switch {
		case r.Status == http.StatusNotFound: // no checkpoint yet
			size = 0
		case r.Status != http.StatusOK:
			readErr = fmt.Errorf("GET /v1/audit/checkpoints/latest: %d %s", r.Status, stack.Tail(string(r.Body), 500))
			return false, readErr
		default:
			if err := r.Decode(&cp); err != nil {
				readErr = err
				return false, err
			}
			size = cp.TreeSize
		}
		return size > after, nil
	}
	err := stack.WaitFor("a new audit checkpoint", 2*stack.CheckpointInterval+time.Second, read)
	if readErr != nil || (err != nil && size < 0) {
		t.Fatal(err)
	}
	return size
}

// reconcileReport is what kelso audit reconcile --json prints that the test reads.
type reconcileReport struct {
	Status string `json:"status"`
	Audit  struct {
		OK bool `json:"ok"`
	} `json:"audit"`
	Receipts  int `json:"receipts"`
	Entries   int `json:"entries"`
	Polls     int `json:"polls"`
	Batches   int `json:"batches"`
	Summaries int `json:"summaries"`
	OpenPolls int `json:"open_polls"`
	Pending   int `json:"pending"`
	Findings  []struct {
		Kind string `json:"kind"`
	} `json:"findings"`
}

func TestCompromisedGatewayWithSources(t *testing.T) {
	t.Parallel()
	env := New(t, Options{WatchClock: true})
	ctx := context.Background()
	app := env.App(t, "Audited app", AppOptions{})
	sub, err := app.CreateSubscription(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	stop := app.Start(sub.Id, exampleapp.LongPoll)
	t.Cleanup(func() { _ = stop() })

	t.Run("a source outside the ceiling is refused", func(t *testing.T) {
		gh := ServiceNamed(t, "github")
		con := env.Conn(gh)
		narrow := stack.ReadWriteCeiling()
		narrow.Ops = []string{"github.issue.get"} // not github.issue.list, the issue kind's poll
		cj, _ := json.Marshal(narrow)
		if _, err := env.S.Broker.Cmd(ctx, string(cj), "ceiling", "apply", "--connection", con); err != nil {
			t.Fatal(err)
		}
		if _, err := env.S.Admin.WaitConnection(con, "the narrowed ceiling", func(c stack.Connection) bool {
			return c.StoredCeiling != nil && slices.Equal(c.StoredCeiling.Ops, narrow.Ops)
		}); err != nil {
			t.Fatal(err)
		}
		polls := env.watchRequests(fakes.HostGitHubAPI, func(fakes.Recorded) bool { return true }) // any request at all
		t.Cleanup(polls.stop)
		w, err := app.Watch(ctx, sub.Id, con, gh.Kind, gh.Args, gh.Events)
		if err != nil {
			t.Fatalf("the watch (the gateway proposes its source; the broker is the check): %v", err)
		}
		var status string
		if err := stack.WaitFor("the source refused", time.Minute, func() (bool, error) {
			var raw map[string]any
			if err := app.Do(ctx, "GET", "/v1/watches/"+w.Id, nil, &raw); err != nil {
				return false, err
			}
			status, _ = raw["source_status"].(string)
			return status == "failing", nil
		}); err != nil {
			t.Fatalf("the watch's source is %q, want failing: %v", status, err)
		}
		// The refusal's audit entry, once the gateway's sequencer has sequenced it.
		var refusal string
		err = stack.WaitFor("the refusal's audit entry", time.Minute, func() (bool, error) {
			for _, a := range env.AuditTail(200) {
				if strings.Contains(a, `"source.failing"`) && strings.Contains(a, con) {
					refusal = a
				}
			}
			return refusal != "", nil
		})
		if err != nil || !strings.Contains(refusal, `"reason":"ceiling_denied"`) {
			t.Errorf("no source.failing with the broker's ceiling_denied for %s: %v %s", con, err, refusal)
		}
		time.Sleep(5 * time.Second) // a source the broker had taken would have polled at once
		if n := len(polls.since(time.Time{})); n != 0 {
			t.Errorf("a source outside the ceiling reached github %d times", n)
		}
	})

	// The reconciliation as the response to a compromised gateway runs it: the broker's receipt export against the
	// gateway's audit log, retried until no receipt is too new for the log's last entry. Reconcile compares only
	// what a checkpoint covers, so a reconciliation after the first waits for a checkpoint newer than its last one's
	// (stack.CheckpointInterval apart while the log grows): before it, the answer can't have changed.
	cli := env.CLI(t)
	dir := t.TempDir()
	exports, covered := 0, -1
	reconcile := func(t *testing.T) reconcileReport {
		t.Helper()
		var rep reconcileReport
		for range 40 {
			covered = env.nextCheckpoint(t, covered)
			exports++
			file := filepath.Join(dir, fmt.Sprintf("receipts-%d.cbor", exports))
			if _, err := env.S.Broker.Cmd(ctx, "", "receipts", "export", "--out", file); err != nil {
				t.Fatal(err)
			}
			r := cli.Run(ctx, "audit", "reconcile", "--broker", env.S.Broker.ID, "--receipts", file, "--grace", "1s", "--json")
			rep = reconcileReport{}
			if err := json.Unmarshal([]byte(r.Stdout), &rep); err != nil {
				t.Fatalf("kelso audit reconcile: %v (%v)\n%s\n%s", err, r.Err, stack.Tail(r.Stdout, 2000), stack.Tail(r.Stderr, 2000))
			}
			if !rep.Audit.OK {
				t.Fatalf("the audit log does not verify: %+v", rep)
			}
			if rep.Pending > 0 {
				// Incomplete (a non-zero exit with no finding): a receipt is newer than the log's last entry. A quiet
				// log's head doesn't move, so the app makes an audited change (a subscription made and removed),
				// which gives the log a later entry once the gateway has logged what it holds.
				nudge, err := app.CreateSubscription(ctx, "nudge")
				if err != nil {
					t.Fatal(err)
				}
				if err := app.Do(ctx, "DELETE", "/v1/subscriptions/"+nudge.Id, nil, nil); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if (r.Err == nil) != (len(rep.Findings) == 0) {
				t.Fatalf("kelso audit reconcile exited %v with %d finding(s): %+v\n%s", r.Err, len(rep.Findings), rep,
					stack.Tail(r.Stderr, 2000))
			}
			return rep
		}
		t.Fatalf("receipts still pending after 40 exports: %+v", rep)
		return rep
	}
	// hidden counts the polls the tampering below hid: each stays a poll_unlogged finding from then on.
	hidden := 0
	honest := func(t *testing.T, rep reconcileReport) {
		t.Helper()
		unlogged := 0
		for _, f := range rep.Findings {
			if f.Kind == tlog.FindingPollUnlogged {
				unlogged++
			}
		}
		if unlogged != hidden || len(rep.Findings) != hidden || (hidden == 0) != (rep.Status == "ok") {
			t.Fatalf("the receipts and the log disagree beyond the %d hidden poll(s): %+v", hidden, rep)
		}
	}

	t.Run("a poll the gateway hides is found", func(t *testing.T) {
		jr := ServiceNamed(t, "jira")
		con := env.Conn(jr)
		w, err := app.Watch(ctx, sub.Id, con, jr.Kind, jr.Args, jr.Events)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = app.Do(ctx, "DELETE", "/v1/watches/"+w.Id, nil, nil) })
		time.Sleep(5 * time.Second)
		honest(t, reconcile(t))

		// The gateway commits the next batch of the jira source and drops its watch.batch entry before it is
		// sequenced: the log stays valid, and only the broker's poll receipt shows the poll.
		if err := audittamper.HideNextWatchBatch(ctx, env.S.DB, env.S.Broker.ID, con); err != nil {
			t.Fatal(err)
		}
		tag := fmt.Sprintf("app-hidden-%d", time.Now().UnixNano())
		c := env.Change(jr, 80, tag)
		wctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		_, err = app.Wait(wctx, jr.Matches(c, tag))
		cancel()
		if err != nil {
			t.Fatalf("the hidden batch's event: %v", err)
		}
		dropped, err := audittamper.HiddenWatchBatch(ctx, env.S.DB)
		if err != nil {
			t.Fatal(err)
		}
		if err := audittamper.UnhideWatchBatch(ctx, env.S.DB); err != nil {
			t.Fatal(err)
		}
		if !dropped {
			t.Fatal("the batch's watch.batch entry was not dropped")
		}
		rep := reconcile(t)
		t.Logf("with a hidden batch: %+v", rep)
		if rep.Status != "mismatch" || len(rep.Findings) != 1 || rep.Findings[0].Kind != tlog.FindingPollUnlogged {
			t.Fatalf("the hidden poll: want exactly one %s finding: %+v", tlog.FindingPollUnlogged, rep)
		}
		hidden = 1
	})
	t.Run("every poll is reconciled", func(t *testing.T) {
		// Polled and pushed sources, each with a change, so polls send batches and empty polls go into summaries.
		// It runs last: the fake clock it moves past the summary interval stays ahead of the gateway's (real) time,
		// so a batch polled after it would stay newer than the log. The poll hidden above stays found throughout.
		// Changes on one polled source (jira) and two pushed ones, scripted together once each source has read
		// its start (a token or offset source reads only what comes after its first poll).
		var watches []string
		services := []Service{ServiceNamed(t, "jira"), ServiceNamed(t, "mattermost"), ServiceNamed(t, "telegram")}
		for _, s := range services {
			w, err := app.Watch(ctx, sub.Id, env.Conn(s), s.Kind, s.Args, s.Events)
			if err != nil {
				t.Fatalf("%s: %v", s.Name, err)
			}
			watches = append(watches, w.Id)
		}
		time.Sleep(5 * time.Second)
		wctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		var wg sync.WaitGroup
		for i, s := range services {
			tag := fmt.Sprintf("app-reconcile-%s-%d", s.Name, time.Now().UnixNano())
			c := env.Change(s, 60+i, tag)
			wg.Go(func() {
				if _, err := app.Wait(wctx, s.Matches(c, tag)); err != nil {
					t.Errorf("%s: the change's event: %v", s.Name, err)
				}
			})
		}
		wg.Wait()
		if t.Failed() {
			t.FailNow()
		}
		rep := reconcile(t)
		t.Logf("with sources polling: %+v", rep)
		honest(t, rep)
		if rep.Polls == 0 || rep.Batches == 0 || rep.OpenPolls == 0 {
			t.Fatalf("want polls with batches and recent empty polls not yet summarised: %+v", rep)
		}
		before := rep.Summaries // the hidden-poll source's, flushed when its watch was removed

		// A source's empty polls are summarised SummaryEvery (15 min) after the first, on the broker's watch clock.
		env.Advance(tlog.PollSummaryEvery + time.Minute)
		if err := stack.WaitFor("the broker's poll summaries", 2*time.Minute, func() (bool, error) {
			rep = reconcile(t)
			return rep.Summaries > before, nil
		}); err != nil {
			t.Fatalf("%v: %+v", err, rep)
		}
		t.Logf("after %v: %+v", tlog.PollSummaryEvery+time.Minute, rep)
		honest(t, rep)

		// Removing the watches removes their sources; the broker flushes their open summaries, so every poll is
		// compared: in a batch entry or in a summary, none left open.
		for _, w := range watches {
			if err := app.Do(ctx, "DELETE", "/v1/watches/"+w, nil, nil); err != nil {
				t.Fatalf("delete watch %s: %v", w, err)
			}
		}
		if err := stack.WaitFor("every poll compared", 2*time.Minute, func() (bool, error) {
			rep = reconcile(t)
			return rep.OpenPolls == 0, nil
		}); err != nil {
			t.Fatalf("%v: %+v", err, rep)
		}
		t.Logf("with the sources removed: %+v", rep)
		honest(t, rep)
		if rep.Summaries <= before || rep.Polls == 0 {
			t.Fatalf("no new summaries or no polls compared: %+v", rep)
		}
	})

}
