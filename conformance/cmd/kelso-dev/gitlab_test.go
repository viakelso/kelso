//go:build kelso_e2e

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/appclient"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// TestDevStackGitLabOnTheDevClock: GitLab watches follow the dev clock (stack.Config.DevClock). A change scripted
// 30 s ahead arrives once the control moves the clock past it, with no read forced: before, the broker polled on
// wall time while the fakes stamped their items on the script clock (January 2026), so GitLab's updated_after
// never matched a scripted change. The to-do the change raised is reported by gitlab.todo.changed, and
// gitlab.todo.done on the event's subject marks it done in the fake's list; closing an issue marks the closer's
// to-do on it done, as GitLab does.
func TestDevStackGitLabOnTheDevClock(t *testing.T) {
	app, err := appclient.New("https://placeholder", redirectURI, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := startStack(t, []stack.AppSpec{{Name: "Example app (test)", RedirectURIs: []string{redirectURI}, JWKS: app.JWKS(),
		Scopes: []string{"ops:read", "ops:write", "events:read", "events:watch"}, Automation: "interactive"}})
	var info stack.Info
	if ctl(t, s, "GET", "/status", nil, &info) != http.StatusOK {
		t.Fatal("status")
	}
	app.Issuer, app.ClientID = s.Origin, info.Apps[0].ClientID
	app.HTTP = stack.NewHTTPClient(s.CA.Pool, nil, nil)
	f := app.Authorize("ops:read ops:write events:read events:watch")
	var consent struct {
		RedirectURI string `json:"redirect_uri"`
	}
	if ctl(t, s, "POST", "/consent", map[string]any{"authorize_url": f.URL}, &consent) != http.StatusOK {
		t.Fatal("consent")
	}
	cb, err := url.Parse(consent.RedirectURI)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := app.Exchange(ctx, f, cb.Query()); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	var sub struct {
		ID string `json:"id"`
	}
	if err := app.Do(ctx, "POST", "/v1/subscriptions", map[string]any{"name": "gitlab"}, &sub, nil); err != nil {
		t.Fatal(err)
	}
	for _, w := range []map[string]any{
		{"kind": "gitlab.issue.changed", "args": map[string]any{"project": 42}, "events": []string{"issue.created"}},
		{"kind": "gitlab.todo.changed", "args": map[string]any{}, "events": []string{"notification.updated"}},
	} {
		w["connection"], w["subscription"] = "gitlab", sub.ID
		if err := app.Do(ctx, "POST", "/v1/watches", w, nil, nil); err != nil {
			t.Fatalf("watch %v: %v", w["kind"], err)
		}
	}
	ctl(t, s, "POST", "/scripts/gitlab/changes", map[string]any{"changes": []map[string]any{{"kind": "create", "target": "42",
		"id": "77", "after_s": 30, "data": map[string]any{"title": "on the dev clock", "assignees": []string{"kelso-gl"}}}}}, nil)
	ctl(t, s, "POST", "/clock/advance", map[string]any{"seconds": 90}, nil)

	type event struct {
		Type    string `json:"type"`
		Subject struct {
			ID   string                 `json:"id"`
			Args map[string]json.Number `json:"args"`
		} `json:"subject"`
		Source struct {
			Kind string `json:"kind"`
		} `json:"source"`
	}
	var issue, todo *event
	// After an advance the clock stands still until wall time catches up with it (stack.Config.DevClock), so a poll
	// the broker holds back on the clock (one poll at a time per connection, the connection's poll budget) would
	// wait that long in wall time. Each round after the first moves the clock on 5 s, as time would pass, up to
	// 145 s past the advance (over twice the to-do kind's longest cadence, 60 s); no read is ever forced. Each round
	// reads after the last event it saw, so the long-poll waits for a new one, and lasts at least the poll's wait:
	// the rounds bound the clock by wall time, and the clock can't run past the broker's polls while events come in.
	const step, rounds, wait = 5, 30, 2 * time.Second
	deadline := time.Now().Add(3 * time.Minute) // a backstop: the rounds end the wait first
	var cursor string
	for round := 0; (issue == nil || todo == nil) && round < rounds && time.Now().Before(deadline); round++ {
		if round > 0 {
			ctl(t, s, "POST", "/clock/advance", map[string]any{"seconds": step}, nil)
		}
		start := time.Now()
		var page struct {
			Events []event `json:"events"`
			Cursor string  `json:"cursor"`
		}
		q := url.Values{"limit": {"50"}, "wait": {strconv.Itoa(int(wait / time.Second))}}
		if cursor != "" {
			q.Set("after", cursor)
		}
		if err := app.Do(ctx, "GET", "/v1/subscriptions/"+sub.ID+"/events?"+q.Encode(), nil, &page, nil); err != nil {
			t.Fatal(err)
		}
		if page.Cursor != "" {
			cursor = page.Cursor
		}
		time.Sleep(wait - time.Since(start)) // a page that came at once still takes a round's wall time
		for i, e := range page.Events {
			switch e.Source.Kind {
			case "gitlab.issue.changed":
				issue = &page.Events[i]
			case "gitlab.todo.changed":
				todo = &page.Events[i]
			}
		}
	}
	if issue == nil || todo == nil || issue.Type != "issue.created" {
		t.Fatalf("events after the advance: issue %+v, to-do %+v", issue, todo)
	}
	id := todo.Subject.Args["todo"].String()
	if id == "" || id != todo.Subject.ID {
		t.Fatalf("to-do event subject %+v", todo.Subject)
	}
	if err := app.Do(ctx, "POST", "/v1/connections/gitlab/ops/gitlab.todo.done", map[string]any{"todo": json.Number(id)}, nil, nil); err != nil {
		t.Fatalf("gitlab.todo.done: %v", err)
	}
	ids := func(state string) []string {
		var out struct {
			Data struct {
				Items []struct {
					ID json.Number `json:"id"`
				} `json:"items"`
			} `json:"data"`
		}
		if err := app.Do(ctx, "POST", "/v1/connections/gitlab/ops/gitlab.todo.list", map[string]any{"state": state}, &out, nil); err != nil {
			t.Fatalf("gitlab.todo.list %s: %v", state, err)
		}
		var got []string
		for _, it := range out.Data.Items {
			got = append(got, it.ID.String())
		}
		return got
	}
	if p, d := ids("pending"), ids("done"); slices.Contains(p, id) || !slices.Contains(d, id) {
		t.Fatalf("after gitlab.todo.done %s: pending %v, done %v", id, p, d)
	}

	// GitLab marks a to-do done itself when its user closes the issue (or a merge request is merged or closed):
	// the app closes an issue it was assigned and its to-do leaves the pending list with no gitlab.todo.done.
	before := ids("pending")
	ctl(t, s, "POST", "/scripts/gitlab/changes", map[string]any{"changes": []map[string]any{{"kind": "create", "target": "42",
		"id": "78", "after_s": 1, "data": map[string]any{"title": "closed by the app", "assignees": []string{"kelso-gl"}}}}}, nil)
	ctl(t, s, "POST", "/clock/advance", map[string]any{"seconds": 2}, nil)
	var raised string
	for _, p := range ids("pending") {
		if !slices.Contains(before, p) {
			raised = p
		}
	}
	if raised == "" {
		t.Fatalf("no to-do for the assignment: pending %v", ids("pending"))
	}
	if err := app.Do(ctx, "POST", "/v1/connections/gitlab/ops/gitlab.issue.close", map[string]any{"project": 42, "iid": 78}, nil, nil); err != nil {
		t.Fatalf("gitlab.issue.close: %v", err)
	}
	if p, d := ids("pending"), ids("done"); slices.Contains(p, raised) || !slices.Contains(d, raised) {
		t.Fatalf("after the app closed the issue, to-do %s: pending %v, done %v", raised, p, d)
	}

	// The CI and hierarchy reads through the broker: a merge request's pipelines and a pipeline's jobs over REST, and
	// the work item hierarchy over GraphQL, whose routes stand beside the fence's exact /api/graphql entry.
	read := func(op string, in map[string]any) map[string]any {
		var out struct {
			Data map[string]any `json:"data"`
		}
		if err := app.Do(ctx, "POST", "/v1/connections/gitlab/ops/"+op, in, &out, nil); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		return out.Data
	}
	count := func(d map[string]any) int { items, _ := d["items"].([]any); return len(items) }
	if d := read("gitlab.mr.pipeline.list", map[string]any{"project": 42, "iid": 1}); count(d) != 2 {
		t.Errorf("gitlab.mr.pipeline.list: %v", d)
	}
	if d := read("gitlab.pipeline.job.list", map[string]any{"project": 42, "pipeline": 9001}); count(d) != 3 {
		t.Errorf("gitlab.pipeline.job.list: %v", d)
	}
	if d := read("gitlab.issue.children.list", map[string]any{"project": 42, "iid": 1}); count(d) != 2 || d["omitted"] != json.Number("1") && d["omitted"] != float64(1) {
		t.Errorf("gitlab.issue.children.list: %v", d)
	}
	if d := read("gitlab.issue.parent.get", map[string]any{"project": 42, "iid": 1}); d["parent"] == nil {
		t.Errorf("gitlab.issue.parent.get: %v", d)
	}
}
