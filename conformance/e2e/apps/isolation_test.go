package apps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/e2e/exampleapp"
	"viakelso.com/kelso/conformance/testkit/appclient"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// Isolation: an app's subscription is its own (23 Who owns a subscription). Another app of
// the same user and an agent the app minted can't read, ack, stream, change, delete or attach a watch to it: each is
// not_found, as if it didn't exist; the user's own web session, an admin's, sees its metadata and may delete it, but
// can't read its events. None of them moves the app's cursor.
//
// No API issues a PAT (the pat_ prefix and token kind exist, nothing mints one), so there is no
// PAT probe here.

// prober sends one request as some client and returns the status and the problem code.
type prober func(ctx context.Context, method, path string, body any, accept string) (int, string, error)

// appProber probes as another app.
func appProber(b *exampleapp.App) prober {
	return func(ctx context.Context, method, path string, body any, accept string) (int, string, error) {
		var hdr http.Header
		if accept != "" {
			hdr = http.Header{"Accept": {accept}}
		}
		err := b.App.Do(ctx, method, path, body, nil, hdr)
		var pe *appclient.ProblemError
		switch {
		case err == nil:
			return http.StatusOK, "", nil
		case errors.As(err, &pe):
			return pe.Status, pe.Code, nil
		}
		return 0, "", err
	}
}

// agentProber probes as an agent.
func agentProber(a *exampleapp.Agent) prober {
	return func(ctx context.Context, method, path string, body any, _ string) (int, string, error) {
		var raw []byte
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				return 0, "", err
			}
			raw = b
		}
		status, rb, err := a.Do(ctx, method, path, raw)
		if err != nil {
			return 0, "", err
		}
		var p struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(rb, &p)
		return status, p.Code, nil
	}
}

// browserProber probes as the user's web session.
func browserProber(br *stack.Browser) prober {
	return func(_ context.Context, method, path string, body any, accept string) (int, string, error) {
		r := stack.Request{Method: method, Route: path, Body: body}
		if accept != "" {
			r.Header = map[string]string{"Accept": accept}
		}
		res, err := br.Call(r)
		if err != nil {
			return 0, "", err
		}
		var p struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(res.Body, &p)
		return res.Status, p.Code, nil
	}
}

func TestSubscriptionIsolation(t *testing.T) {
	t.Parallel()
	env := Shared(t)
	ctx := context.Background()
	app := env.App(t, "Isolated app", AppOptions{})
	sub, err := app.CreateSubscription(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	mm := ServiceNamed(t, "mattermost")
	con := env.Conn(mm)
	if _, err := app.Watch(ctx, sub.Id, con, mm.Kind, mm.Args, mm.Events); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	tag := fmt.Sprintf("app-isolation-%d", time.Now().UnixNano())
	env.Change(mm, 0, tag)

	// The app pulls the event without acking: its cursor is what the others try to ack.
	var page exampleapp.Page
	deadline := time.Now().Add(30 * time.Second)
	for len(page.Events) == 0 && time.Now().Before(deadline) {
		if page, err = app.Pull(ctx, sub.Id, 10, 5); err != nil {
			t.Fatal(err)
		}
	}
	if len(page.Events) == 0 || page.Cursor() == "" {
		t.Fatal("the app's subscription delivered nothing")
	}
	cursor := page.Cursor()

	other := env.App(t, "Other app", AppOptions{})
	agent, err := app.MintAgent(ctx, exampleapp.MintOptions{Name: "isolation"})
	if err != nil {
		t.Fatal(err)
	}
	// The user is the workspace's admin: an admin may read a subscription's metadata and delete it, never its events
	// (23 Who owns a subscription); a web session can't hold events:watch, so attaching a watch is refused by scope
	// first, which says nothing about the subscription.
	type want struct {
		status int
		code   string
	}
	admin := map[string]want{"read": {http.StatusOK, ""}, "attach a watch": {http.StatusForbidden, "insufficient_scope"}}
	probers := []struct {
		who    string
		p      prober
		except map[string]want
	}{
		{"another app of the user", appProber(other), nil},
		{"an agent the app minted", agentProber(agent), nil},
		{"the user's own web session (an admin)", browserProber(env.S.Owner), admin},
	}
	base := "/v1/subscriptions/" + sub.Id
	probes := []struct {
		name, method, path, accept string
		body                       any
	}{
		{"read", "GET", base, "", nil},
		{"read events", "GET", base + "/events?wait=0", "", nil},
		{"ack", "POST", base + "/ack", "", map[string]string{"cursor": cursor}},
		{"stream", "GET", base + "/stream", "text/event-stream", nil},
		{"dead letters", "GET", base + "/dead-letters", "", nil},
		{"rename", "PATCH", base, "", map[string]string{"name": "taken"}},
		{"attach a watch", "POST", "/v1/watches", "", map[string]any{"connection": con, "kind": mm.Kind,
			"args": mm.Args, "events": mm.Events, "subscription": sub.Id}},
		{"delete", "DELETE", base, "", nil},
	}
	for _, pb := range probers {
		t.Run(pb.who, func(t *testing.T) {
			for _, pr := range probes {
				w, ok := pb.except[pr.name]
				if !ok {
					w = want{http.StatusNotFound, "not_found"}
				}
				if pb.except != nil && pr.method == "DELETE" {
					continue // the admin's delete is checked last
				}
				pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
				status, code, err := pb.p(pctx, pr.method, pr.path, pr.body, pr.accept)
				cancel()
				if err != nil {
					t.Errorf("%s: %v", pr.name, err)
					continue
				}
				if status != w.status || code != w.code {
					t.Errorf("%s %s %s: %d %q, want %d %q", pr.name, pr.method, pr.path, status, code, w.status, w.code)
				}
			}
		})
	}

	// Nothing moved the app's cursor: its next pull starts at the same event, and the subscription is intact.
	again, err := app.Pull(ctx, sub.Id, 10, 0)
	if err != nil {
		t.Fatalf("the app's own read after the probes: %v", err)
	}
	if len(again.Events) == 0 || again.Events[0].ID != page.Events[0].ID {
		t.Fatalf("the app's cursor moved: first event %v, want %s", again.Events, page.Events[0].ID)
	}
	if err := app.App.Ack(ctx, sub.Id, cursor); err != nil {
		t.Fatalf("the app's own ack: %v", err)
	}

	// The admin deletes it: the app's subscription is gone for the app too.
	if _, err := env.S.Owner.Must(http.StatusNoContent, stack.Request{Method: "DELETE", Route: base}); err != nil {
		t.Fatalf("the admin's delete: %v", err)
	}
	var pe *appclient.ProblemError
	if _, err := app.Pull(ctx, sub.Id, 10, 0); !errors.As(err, &pe) || pe.Status != http.StatusNotFound {
		t.Fatalf("the app's read after the admin's delete: %v, want not_found", err)
	}
}
