package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
	kevents "viakelso.com/kelso/sdk/go/events"
	"viakelso.com/kelso/sdk/go/events/eventstest"
)

// The commands for watches, subscriptions, events and apps against the fake gateway,
// whose events routes are sdk/go/events/eventstest behind its DPoP check.

func eventsHarness(t *testing.T, admin bool) (*harness, *eventstest.Fake) {
	t.Helper()
	h := newHarness(t)
	ev := eventstest.New()
	ev.Heartbeat = 50 * time.Millisecond
	h.g.Events = ev
	if admin {
		h.loginAdmin()
	} else {
		h.login()
	}
	return h, ev
}

func (r result) jsonList(t *testing.T) []map[string]any {
	t.Helper()
	var l []map[string]any
	if err := json.Unmarshal([]byte(r.out), &l); err != nil {
		t.Fatalf("stdout is not a JSON list: %v\n%s", err, r.out)
	}
	return l
}

func TestWatchCommands(t *testing.T) {
	h, ev := eventsHarness(t, false)
	sub := ev.AddSubscription("board")
	var kinds api.WatchKindList
	if err := json.Unmarshal([]byte(`{"items":[{"kind":"gitlab.issue.changed","op":"gitlab.issue.list@1",
		"cadence":{"min_s":30,"max_s":300},"events":{"issue.created":{"class":"activity","cap_s":300},
		"issue.commented":{"class":"comment","cap_s":60}}}]}`), &kinds); err != nil {
		t.Fatal(err)
	}
	ev.SetWatchKinds("gitlab-main", kinds.Items)

	r := h.run("watches", "kinds", "gitlab-main", "--json")
	if l := r.jsonList(t); r.code != 0 || len(l) != 1 || l[0]["kind"] != "gitlab.issue.changed" {
		t.Fatalf("kinds: %d %s %s", r.code, r.out, r.err)
	}
	h.tty = true
	if r := h.run("watches", "kinds", "gitlab-main"); r.code != 0 || !strings.Contains(r.out, "issue.commented (60s)") ||
		!strings.Contains(r.out, "30–300s") {
		t.Fatalf("kinds table: %d %s %s", r.code, r.out, r.err)
	}
	h.tty = false

	// Without --events the watch asks for every event type of the kind.
	r = h.run("watches", "create", "gitlab-main", "gitlab.issue.changed", "--subscription", sub, "--args", `{"project":42}`)
	m := r.json(t)
	if r.code != 0 || fmt.Sprint(m["events"]) != "[issue.commented issue.created]" || fmt.Sprint(m["args"]) != "map[project:42]" {
		t.Fatalf("create: %d %s %s", r.code, r.out, r.err)
	}
	id, _ := m["id"].(string)
	var create *eventstest.Request
	for _, rq := range ev.Requests() {
		if rq.Method == http.MethodPost && rq.Path == "/v1/watches" {
			create = &rq
		}
	}
	if create == nil || len(create.Header.Get("Idempotency-Key")) != 32 {
		t.Fatalf("no idempotency key on create: %+v", create)
	}
	if r := h.run("watches", "create", "gitlab-main", "gitlab.nope", "--subscription", sub); r.code != 3 {
		t.Fatalf("unknown kind: exit %d %s", r.code, r.err)
	}
	if r := h.run("watches", "create", "gitlab-main", "gitlab.nope", "--subscription", sub, "--events", "issue.created"); r.code != 3 ||
		r.errJSON(t)["code"] != "watch_kind_unknown" {
		t.Fatalf("unknown kind from the gateway: exit %d %s", r.code, r.err)
	}
	if r := h.run("watches", "create", "gitlab-main", "gitlab.issue.changed", "--subscription", sub, "--args", "[1]"); r.code != 2 {
		t.Fatalf("args not an object: exit %d", r.code)
	}

	if l := h.run("watches", "list", "--subscription", sub).jsonList(t); len(l) != 1 || l[0]["id"] != id {
		t.Fatalf("list: %v", l)
	}
	if m := h.run("watches", "show", id).json(t); m["kind"] != "gitlab.issue.changed" {
		t.Fatalf("show: %v", m)
	}
	if m := h.run("watches", "update", id, "--events", "issue.commented").json(t); fmt.Sprint(m["events"]) != "[issue.commented]" {
		t.Fatalf("update: %v", m)
	}
	if r := h.run("watches", "update", id); r.code != 2 {
		t.Fatalf("update without a change: exit %d", r.code)
	}
	if m := h.run("watches", "pause", id).json(t); m["status"] != "paused" {
		t.Fatalf("pause: %v", m)
	}
	if m := h.run("watches", "resume", id).json(t); m["status"] != "active" {
		t.Fatalf("resume: %v", m)
	}
	if r := h.run("watches", "delete", id); r.code != 0 {
		t.Fatalf("delete: %d %s", r.code, r.err)
	}
	if r := h.run("watches", "show", id); r.code != 3 {
		t.Fatalf("show after delete: exit %d", r.code)
	}
	// An id that can't be one is refused before any request.
	before := len(ev.Requests())
	for _, args := range [][]string{{"watches", "show", "wat_../../admin"}, {"watches", "pause", "x"},
		{"watches", "list", "--subscription", "sub_x"}, {"watches", "create", "c", "k", "--subscription", "nope"}} {
		if r := h.run(args...); r.code != 2 {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
	if len(ev.Requests()) != before {
		t.Fatal("a malformed id reached the gateway")
	}
}

func TestSubscriptionCommands(t *testing.T) {
	h, ev := eventsHarness(t, false)
	r := h.run("subscriptions", "create", "--name", "board", "--system-types", "approval.requested,approval.executed", "--ttl", "24h")
	m := r.json(t)
	if r.code != 0 || m["name"] != "board" || m["ttl_s"] != float64(86400) || fmt.Sprint(m["system_types"]) != "[approval.requested approval.executed]" {
		t.Fatalf("create: %d %s %s", r.code, r.out, r.err)
	}
	id, _ := m["id"].(string)
	if r := h.run("subscriptions", "create", "--ttl", "30d"); r.code != 2 {
		t.Fatalf("bad ttl: exit %d", r.code)
	}
	if r := h.run("subscriptions", "create", "--ttl", "200h"); r.code != 2 {
		t.Fatalf("ttl over 7 days: exit %d", r.code)
	}
	if r := h.run("subscriptions", "create", "--ttl", "1.5s"); r.code != 2 {
		t.Fatalf("fractional ttl: exit %d", r.code)
	}
	if l := h.run("subscriptions", "list").jsonList(t); len(l) != 1 || l[0]["id"] != id {
		t.Fatalf("list: %v", l)
	}
	if m := h.run("subscriptions", "show", id).json(t); m["unacked"] != float64(0) {
		t.Fatalf("show: %v", m)
	}
	if m := h.run("subscriptions", "update", id, "--clear-system-types", "--ttl", "1h").json(t); fmt.Sprint(m["system_types"]) != "[]" ||
		m["ttl_s"] != float64(3600) {
		t.Fatalf("update: %v", m)
	}
	if r := h.run("subscriptions", "update", id, "--clear-system-types", "--system-types", "a"); r.code != 2 {
		t.Fatalf("contradictory flags: exit %d", r.code)
	}
	if r := h.run("subscriptions", "delete", id); r.code != 0 {
		t.Fatalf("delete: %d %s", r.code, r.err)
	}
	if r := h.run("subscriptions", "show", id); r.code != 3 {
		t.Fatalf("show after delete: exit %d", r.code)
	}
	if _, ok := ev.Subscription(id); ok {
		t.Fatal("the subscription is still there")
	}
}

func TestEventsListAckAndDeadLetters(t *testing.T) {
	h, ev := eventsHarness(t, false)
	sub := ev.AddSubscription("board")
	// A number that a float would round stays exact.
	big := json.RawMessage(`{"id":"evt_aaaaaaaaaaaaaaaaaaaaaaaaaa","type":"issue.updated","time":"2026-12-06T09:12:03Z","item":{"n":12345678901234567890}}`)
	raw, _ := eventstest.NewEvent("issue.created")
	if err := ev.Enqueue(sub, big, raw); err != nil {
		t.Fatal(err)
	}
	r := h.run("events", "list", sub, "--limit", "10")
	if r.code != 0 || !strings.Contains(r.out, "12345678901234567890") {
		t.Fatalf("list: %d %s %s", r.code, r.out, r.err)
	}
	var page struct {
		Events []map[string]any `json:"events"`
		Cursor string           `json:"cursor"`
	}
	if err := json.Unmarshal([]byte(r.out), &page); err != nil || len(page.Events) != 2 || page.Cursor == "" {
		t.Fatalf("page: %v %s", err, r.out)
	}
	if len(ev.Unacked(sub)) != 2 {
		t.Fatal("listing acknowledged")
	}
	if r := h.run("events", "ack", sub, page.Cursor); r.code != 0 {
		t.Fatalf("ack: %d %s", r.code, r.err)
	}
	if n := len(ev.Unacked(sub)); n != 0 {
		t.Fatalf("%d left after ack", n)
	}
	// The table view on a terminal names the cursor on stderr.
	if err := ev.Enqueue(sub, raw); err != nil {
		t.Fatal(err)
	}
	h.tty = true
	if r := h.run("events", "list", sub); r.code != 0 || !strings.Contains(r.out, "issue.created") || !strings.Contains(r.err, "kelso events ack") {
		t.Fatalf("table: %d %s %s", r.code, r.out, r.err)
	}
	h.tty = false
	// A long-poll with nothing queued returns an empty page.
	if err := ev.Enqueue(sub); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"events", "list", sub, "--limit", "0"}, {"events", "list", sub, "--wait", "61"},
		{"events", "list", sub, "--after", "cur_\x1b[2J"}, {"events", "ack", sub, "nope"},
	} {
		if r := h.run(args...); r.code != 2 {
			t.Errorf("%q: exit %d", args, r.code)
		}
	}
	// A forged cursor is the gateway's cursor_invalid: exit 2 (13 Errors).
	if r := h.run("events", "ack", sub, "cur_AAAA"); r.code != 2 || r.errJSON(t)["code"] != "cursor_invalid" {
		t.Fatalf("forged cursor: exit %d %s", r.code, r.err)
	}
	if r := h.run("events", "dead-letters", sub); r.code != 0 || r.out != "[]\n" {
		t.Fatalf("dead letters: %d %q", r.code, r.out)
	}
}

func TestEventsTail(t *testing.T) {
	for _, mode := range []string{"stream", "pull"} {
		t.Run(mode, func(t *testing.T) {
			h, ev := eventsHarness(t, false)
			sub := ev.AddSubscription("board")
			var ids []string
			for range 3 {
				raw, id := eventstest.NewEvent("message.created")
				if err := ev.Enqueue(sub, raw); err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
			}
			args := []string{"events", "tail", sub, "--count", "3", "--for", "20s", "--json", "--" + mode}
			// Without --ack nothing is acknowledged: tailing doesn't take events from the real consumer.
			r := h.run(args...)
			lines := strings.Split(strings.TrimSpace(r.out), "\n")
			if r.code != 0 || len(lines) != 3 {
				t.Fatalf("tail: %d %q %s", r.code, r.out, r.err)
			}
			for i, l := range lines {
				var e map[string]any
				if err := json.Unmarshal([]byte(l), &e); err != nil || e["id"] != ids[i] {
					t.Fatalf("line %d: %v %s", i, err, l)
				}
			}
			if len(ev.Unacked(sub)) != 3 || len(ev.Acks()) != 0 {
				t.Fatalf("tail without --ack acknowledged: unacked %d", len(ev.Unacked(sub)))
			}
			// With --ack each printed event is acknowledged before the command ends.
			if r := h.run(append(args, "--ack")...); r.code != 0 {
				t.Fatalf("tail --ack: %d %s", r.code, r.err)
			}
			if n := len(ev.Unacked(sub)); n != 0 {
				t.Fatalf("%d left after tail --ack", n)
			}
			// --for ends a quiet tail with exit 0.
			if r := h.run("events", "tail", sub, "--for", "200ms"); r.code != 0 || r.out != "" {
				t.Fatalf("quiet tail: %d %q %s", r.code, r.out, r.err)
			}
		})
	}
}

// TestEventJSONControls: an event's characters that a terminal acts on are escaped in its JSON line, which still
// reads as the same event.
func TestEventJSONControls(t *testing.T) {
	const subject = "a\u009b31m\u202eb\x7f\u200bc"
	raw, err := json.Marshal(map[string]any{"subject": subject})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	inv := &invocation{env: Env{Stdout: &out}, mode: output.JSON}
	if err := inv.printEvent(kevents.Event{Raw: raw}); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(out.String(), "\u009b\u202e\x7f\u200b") {
		t.Errorf("raw control characters: %q", out.String())
	}
	var got map[string]string
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got["subject"] != subject {
		t.Errorf("read back: %v %q", err, got["subject"])
	}
}

// TestEventsTailCountEndsInsideAPage: --count ending inside what the gateway would send as one page prints and
// acknowledges exactly that many events, in both modes; the rest stay queued.
func TestEventsTailCountEndsInsideAPage(t *testing.T) {
	for _, mode := range []string{"stream", "pull"} {
		t.Run(mode, func(t *testing.T) {
			h, ev := eventsHarness(t, false)
			sub := ev.AddSubscription("board")
			var ids []string
			for range 5 {
				raw, id := eventstest.NewEvent("message.created")
				if err := ev.Enqueue(sub, raw); err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
			}
			r := h.run("events", "tail", sub, "--ack", "--"+mode, "--count", "2", "--for", "20s", "--json")
			lines := strings.Split(strings.TrimSpace(r.out), "\n")
			if r.code != 0 || len(lines) != 2 {
				t.Fatalf("tail: %d %q %s", r.code, r.out, r.err)
			}
			if left := ev.Unacked(sub); strings.Join(left, ",") != strings.Join(ids[2:], ",") {
				t.Fatalf("unacked %v, want the last 3", left)
			}
		})
	}
}

// TestEventsTailPeekLeavesTheConsumerAlone: a tail without --ack doesn't open the subscription's stream, so the
// consumer streaming it keeps its stream; it acknowledges nothing.
func TestEventsTailPeekLeavesTheConsumerAlone(t *testing.T) {
	h, ev := eventsHarness(t, false)
	sub := ev.AddSubscription("board")
	srv := httptest.NewServer(ev) // the consumer reads the same fake directly
	defer srv.Close()
	c, err := kevents.New(srv.Client(), srv.URL, sub, kevents.Options{Mode: kevents.Stream})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	streaming := make(chan struct{}, 1) // buffered: the event may come before the test waits for it
	hold := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- c.Run(ctx, func(ctx context.Context, _ kevents.Event) error {
			select {
			case streaming <- struct{}{}:
			default:
			}
			select { // keep the event unacknowledged while the tail peeks
			case <-hold:
			case <-ctx.Done():
			}
			return nil
		})
	}()
	raw, _ := eventstest.NewEvent("message.created")
	if err := ev.Enqueue(sub, raw); err != nil {
		t.Fatal(err)
	}
	select {
	case <-streaming:
	case <-time.After(20 * time.Second):
		t.Fatal("the consumer didn't get the event")
	}
	acks := len(ev.Acks())
	r := h.run("events", "tail", sub, "--count", "1", "--for", "20s", "--json")
	if r.code != 0 || strings.Count(r.out, "\n") != 1 {
		t.Fatalf("tail: %d %q %s", r.code, r.out, r.err)
	}
	streams := 0
	for _, q := range ev.Requests() {
		if strings.HasSuffix(q.Path, "/stream") {
			streams++
		}
	}
	if streams != 1 || len(ev.Acks()) != acks {
		t.Fatalf("the peek opened %d streams or acknowledged", streams-1)
	}
	close(hold)
	select {
	case err := <-done:
		t.Fatalf("the consumer's run ended: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) { // ctx's deadline bounds the wait
		t.Fatalf("consumer: %v", err)
	}
	if r := h.run("events", "tail", sub, "--pull", "--stream"); r.code != 2 {
		t.Fatalf("--pull --stream: %d", r.code)
	}
}

// TestEventsTailSurvivesADroppedStream: the connection is cut and the gateway restarts while tail runs; every
// event is printed, none twice (tail --ack resumes after what it printed).
func TestEventsTailSurvivesADroppedStream(t *testing.T) {
	h, ev := eventsHarness(t, false)
	sub := ev.AddSubscription("board")
	enqueue := func(n int) {
		for range n {
			raw, _ := eventstest.NewEvent("message.created")
			if err := ev.Enqueue(sub, raw); err != nil {
				t.Error(err)
			}
		}
	}
	enqueue(2)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for deadline := time.Now().Add(20 * time.Second); len(ev.Unacked(sub)) != 0; { // tail acknowledged the first two
			if time.Now().After(deadline) {
				t.Error("tail didn't acknowledge the first events")
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		ev.Kill()
		enqueue(2)
		time.Sleep(50 * time.Millisecond)
		ev.Restart(100 * time.Millisecond)
		enqueue(2)
	}()
	r := h.run("events", "tail", sub, "--ack", "--count", "6", "--for", "20s", "--json")
	wg.Wait()
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	seen := map[string]bool{}
	for _, l := range lines {
		var e map[string]any
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("%v: %s", err, l)
		}
		id, _ := e["id"].(string)
		if seen[id] {
			t.Fatalf("printed twice: %s", id)
		}
		seen[id] = true
	}
	if r.code != 0 || len(seen) != 6 || len(ev.Unacked(sub)) != 0 {
		t.Fatalf("tail: exit %d, %d events, unacked %d\n%s", r.code, len(seen), len(ev.Unacked(sub)), r.err)
	}
}

func TestEventsTailEnds(t *testing.T) {
	h, ev := eventsHarness(t, false)
	if r := h.run("events", "tail", eventstest.NewID("sub"), "--for", "5s"); r.code != 3 || r.errJSON(t)["code"] != "not_found" {
		t.Fatalf("unknown subscription: exit %d %s", r.code, r.err)
	}
	if r := h.run("events", "tail", "sub_x"); r.code != 2 {
		t.Fatalf("bad id: exit %d", r.code)
	}
	if r := h.run("events", "tail", ev.AddSubscription("x"), "--count", "0"); r.code != 2 {
		t.Fatalf("--count 0: exit %d", r.code)
	}
	if r := h.run("events", "tail", ev.AddSubscription("x"), "--for", "soon"); r.code != 2 {
		t.Fatalf("--for soon: exit %d", r.code)
	}
}

func TestAppCommands(t *testing.T) {
	h, ev := eventsHarness(t, true)
	h.g.StepUpAfter = 1
	app := eventstest.NewID("app")
	ev.AddConnectedApp(api.ConnectedApp{App: app, Name: "board", Scopes: []string{"events:read"},
		Connections: []string{conID}, ConsentedAt: time.Now()})
	sub := ev.AddSubscription("board")
	var w api.Watch
	r := h.run("watches", "create", "gitlab-main", "gitlab.issue.changed", "--subscription", sub, "--events", "issue.created")
	if err := json.Unmarshal([]byte(r.out), &w); err != nil {
		t.Fatal(err)
	}

	if l := h.run("apps", "list").jsonList(t); len(l) != 1 || l[0]["app"] != app {
		t.Fatalf("apps list: %v", l)
	}
	if r := h.run("apps", "revoke", app); r.code != 0 {
		t.Fatalf("revoke: %d %s", r.code, r.err)
	}
	if got, ok := ev.Watch(w.Id); ok { // it goes with the app's subscription
		t.Fatalf("the revoked app's watch is still there, %s", got.Status)
	}
	if r := h.run("watches", "show", w.Id); r.code != 3 || r.errJSON(t)["code"] != "not_found" {
		t.Fatalf("show the revoked app's watch: exit %d %s", r.code, r.err)
	}
	if r := h.run("apps", "revoke", app); r.code != 3 {
		t.Fatalf("revoke again: exit %d", r.code)
	}

	// Registering needs the automation attestation, a floor with agents:mint, keys, and a step-up for the request.
	base := []string{"admin", "apps", "add", "--name", "board", "--scopes", "events:read,agents:mint",
		"--redirect-uris", "https://board.example/cb", "--jwks-url", "https://board.example/jwks.json"}
	if r := h.run(base...); r.code != 2 || !strings.Contains(r.err, "automation") {
		t.Fatalf("no automation: exit %d %s", r.code, r.err)
	}
	if r := h.run(append(base, "--automation", "interactive")...); r.code != 2 || !strings.Contains(r.err, "mint-taint-floor") {
		t.Fatalf("no floor: exit %d %s", r.code, r.err)
	}
	if r := h.run(append(base, "--automation", "interactive", "--mint-taint-floor", "base", "--jwks", `{"keys":[]}`)...); r.code != 2 {
		t.Fatalf("two key sources: exit %d %s", r.code, r.err)
	}
	r = h.run(append(base, "--automation", "interactive", "--mint-taint-floor", "base")...)
	m := r.json(t)
	if r.code != 0 || m["automation"] != "interactive" || m["mint_taint_floor"] != "base" {
		t.Fatalf("add: %d %s %s", r.code, r.out, r.err)
	}
	id, _ := m["id"].(string)
	last := h.g.StepUpRequests[len(h.g.StepUpRequests)-1]
	if last.Method != "POST" || last.Route != "/v1/admin/apps" || last.Body == nil {
		t.Fatalf("step-up for %+v", last)
	}
	if !strings.Contains(r.err, "/step-up/") || !strings.Contains(r.err, "mint taint floor base") {
		t.Fatalf("no step-up hand-off:\n%s", r.err)
	}

	if l := h.run("admin", "apps", "list").jsonList(t); len(l) != 1 || l[0]["id"] != id {
		t.Fatalf("admin list: %v", l)
	}
	if m := h.run("admin", "apps", "show", id).json(t); m["name"] != "board" {
		t.Fatalf("show: %v", m)
	}
	// A change is bound to the version it read (If-Match). A narrowing (a higher floor; client approvals off with
	// their scope dropped) goes without a step-up; a widening is stepped up.
	steps := len(h.g.StepUpRequests)
	r = h.run("admin", "apps", "change", id, "--mint-taint-floor", "high")
	if m := r.json(t); r.code != 0 || m["mint_taint_floor"] != "high" || len(h.g.StepUpRequests) != steps ||
		strings.Contains(r.err, "/step-up/") {
		t.Fatalf("narrowing change: %d %s %s", r.code, r.out, r.err)
	}
	r = h.run("admin", "apps", "change", id, "--signed-approval-decisions", "on", "--scopes", "events:read,agents:mint,approvals:decide")
	if m := r.json(t); r.code != 0 || m["signed_approval_decisions"] != true || len(h.g.StepUpRequests) != steps+1 {
		t.Fatalf("widening change: %d %s %s", r.code, r.out, r.err)
	}
	last = h.g.StepUpRequests[len(h.g.StepUpRequests)-1]
	if last.Method != "PATCH" || last.Route != "/v1/admin/apps/{app}" || last.ExpectedVersion == nil || *last.ExpectedVersion == "" {
		t.Fatalf("step-up for %+v", last)
	}
	r = h.run("admin", "apps", "change", id, "--signed-approval-decisions", "off", "--scopes", "events:read,agents:mint")
	if m := r.json(t); r.code != 0 || m["signed_approval_decisions"] != false || len(h.g.StepUpRequests) != steps+1 {
		t.Fatalf("turning client approvals off: %d %s %s", r.code, r.out, r.err)
	}
	r = h.run("admin", "apps", "change", id, "--without-agent", "on")
	if m := r.json(t); r.code != 0 || m["without_agent"] != true || len(h.g.StepUpRequests) != steps+2 {
		t.Fatalf("stating that no agent is behind it: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("admin", "apps", "change", id, "--jwks-url", "https://board.example/k", "--jwks", `{"keys":[]}`); r.code != 2 {
		t.Fatalf("change with both key flags: exit %d", r.code)
	}
	if r := h.run("admin", "apps", "change", id, "--jwks-url", "http://board.example/k"); r.code != 2 {
		t.Fatalf("change with an http key URL: exit %d", r.code)
	}
	if r := h.run("admin", "apps", "change", id); r.code != 2 {
		t.Fatalf("change without flags: exit %d", r.code)
	}
	if r := h.run("admin", "apps", "disable", id); r.code != 0 {
		t.Fatalf("disable: %d %s", r.code, r.err)
	}
	if a, _ := ev.App(id); a.Status != "disabled" {
		t.Fatalf("status %s", a.Status)
	}
}

func TestAdminAppsNeedTheTopLevel(t *testing.T) {
	h, _ := eventsHarness(t, false)
	if r := h.run("admin", "apps", "list"); r.code != 4 || r.errJSON(t)["code"] != "insufficient_scope" {
		t.Fatalf("exit %d %s", r.code, r.err)
	}
}

// TestEventCommandExitCodes: the problems of the watch and event routes map to the exit codes of their registry entry
// (13 Errors).
func TestEventCommandExitCodes(t *testing.T) {
	h := newHarness(t)
	var code problem.Code
	var mu sync.Mutex
	h.g.Events = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		c := code
		mu.Unlock()
		info, _ := problem.Lookup(c)
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(info.Status)
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "https://viakelso.com/errors/" + string(c), "title": info.Title,
			"status": info.Status, "code": c, "detail": "watches"})
	})
	h.login()
	sub := eventstest.NewID("sub")
	for _, c := range []problem.Code{problem.WatchNotAllowed, problem.WatchKindUnknown, problem.LimitExceeded,
		problem.SubscriptionGone, problem.ConsentRequired, problem.CursorInvalid, problem.InsufficientScope, problem.NotFound} {
		mu.Lock()
		code = c
		mu.Unlock()
		info, _ := problem.Lookup(c)
		for _, args := range [][]string{
			{"watches", "create", "gitlab-main", "gitlab.issue.changed", "--subscription", sub, "--events", "issue.created"},
			{"subscriptions", "list"},
			{"events", "list", sub},
			{"apps", "list"},
		} {
			r := h.run(args...)
			if r.code != info.ExitCode || r.errJSON(t)["code"] != string(c) {
				t.Errorf("%s on %v: exit %d, want %d (%s)", c, args[:2], r.code, info.ExitCode, r.err)
			}
		}
	}
}

// Why events wait that this sign-in can't have is said in both forms of the answer, also when no event came with it.
func TestEventsListSaysWhatIsHeldBack(t *testing.T) {
	h, ev := eventsHarness(t, false)
	sub := ev.AddSubscription("board")
	h.g.Events = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"events":[],"more":false,"held_back":[{"source":"src_a","code":"provider_rule","detail":"Demo's rule"}]}`))
	})
	if r := h.run("events", "list", sub); r.code != 0 || !strings.Contains(r.out, `"held_back"`) || !strings.Contains(r.out, "Demo's rule") {
		t.Errorf("JSON: %d %s %s", r.code, r.out, r.err)
	}
	h.tty = true
	if r := h.run("events", "list", sub); r.code != 0 || !strings.Contains(r.err, "events of src_a are held back: Demo's rule") {
		t.Errorf("table: %d %s %s", r.code, r.out, r.err)
	}
}

// A tail that stays empty because events are held back says so, once and not with every poll.
func TestEventsTailSaysWhatIsHeldBack(t *testing.T) {
	h, ev := eventsHarness(t, false)
	sub := ev.AddSubscription("board")
	var polls atomic.Int32
	h.g.Events = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		const held = `,"held_back":[{"source":"src_a","code":"provider_rule","detail":"Demo's rule"}]`
		body := `{"events":[],"more":false` + held + `}`
		switch polls.Add(1) {
		case 2:
			body = `{"events":[],"more":true}` // a page before the end of the queue needn't name it
		case 4:
			body = `{"events":[{"id":"evt_` + strings.Repeat("a", 26) + `","type":"issue.updated","source":"src_b","subject":{"id":"1"}}],"cursor":"cur_a","more":false` + held + `}`
		}
		_, _ = w.Write([]byte(body))
	})
	r := h.run("events", "tail", sub, "--count", "1", "--for", "20s")
	if r.code != 0 || polls.Load() != 4 || strings.Count(r.err, "events of src_a are held back: Demo's rule") != 1 {
		t.Errorf("%d after %d polls: %s %s", r.code, polls.Load(), r.out, r.err)
	}
}
