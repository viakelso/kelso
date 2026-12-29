package apps

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/e2e/exampleapp"
	"viakelso.com/kelso/conformance/testkit/stack"
	"viakelso.com/kelso/sdk/go/api"
)

// Grant rules and one-connection changes (27 Connection grant rules for apps) over the whole path, with the token the
// app got at its one consent: a connection the owner adds to the app works at once, one it removes stops at once,
// and a connection the owner creates joins by a rule. The app hears of each with connection.granted.
func TestConnectionsAddedAfterConsent(t *testing.T) {
	t.Parallel()
	env := New(t, Options{})
	ctx := context.Background()
	app := env.App(t, "Accounts app", AppOptions{Untick: []string{"github"}})
	sub, err := app.CreateSubscription(ctx, "app", "connection.granted")
	if err != nil {
		t.Fatal(err)
	}
	github := env.Conns["github"].ID
	call := func(want int, r stack.Request) stack.Response {
		t.Helper()
		env.passkey.Lock()
		defer env.passkey.Unlock()
		if r.Params == nil {
			r.Params = map[string]string{}
		}
		r.Params["app"] = app.ClientID()
		res, err := env.S.Owner.Must(want, r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	sees := func() []string {
		t.Helper()
		var page api.ConnectionPage
		if err := app.Do(ctx, http.MethodGet, "/v1/connections", nil, &page); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, c := range page.Items {
			ids = append(ids, c.Id)
		}
		return ids
	}
	read := func() error {
		_, err := callOnce(ctx, app, github)
		return err
	}
	granted := func(id string) {
		t.Helper()
		page, err := app.Pull(ctx, sub.Id, 10, 10)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(page.Events, func(e exampleapp.Event) bool {
			return e.Type == "connection.granted" && strings.Contains(string(e.Data), id)
		}) {
			t.Fatalf("no connection.granted for %s: %+v", id, page.Events)
		}
	}
	const con, rule = "/v1/me/apps/{app}/connections/{connection}", "/v1/me/apps/{app}/rules/{connector}"

	if read() == nil || slices.Contains(sees(), github) {
		t.Fatal("the app uses a connection the owner unticked")
	}
	call(http.StatusUnauthorized, stack.Request{Method: http.MethodPut, Route: con, Params: map[string]string{"connection": github}})
	call(http.StatusOK, stack.Request{Method: http.MethodPut, Route: con, Params: map[string]string{"connection": github}, StepUp: true, Summary: "Let an app use a connection"})
	if err := read(); err != nil || !slices.Contains(sees(), github) {
		t.Fatalf("the added connection doesn't work with the app's token: %v", err)
	}
	granted(github)
	call(http.StatusOK, stack.Request{Method: http.MethodDelete, Route: con, Params: map[string]string{"connection": github}})
	if read() == nil || slices.Contains(sees(), github) {
		t.Fatal("the removed connection still works")
	}

	call(http.StatusOK, stack.Request{Method: http.MethodPut, Route: rule, Params: map[string]string{"connector": "github"}, StepUp: true, Summary: "Let an app use connections you add later"})
	if slices.Contains(sees(), github) {
		t.Fatal("a rule added a connection that existed before it")
	}
	env.passkey.Lock()
	made, err := env.S.Admin.CreateAtGateway("github", "second-github", "read-only")
	env.passkey.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(sees(), made.ID) {
		t.Fatal("a new connection didn't join by the rule")
	}
	granted(made.ID)

	// The app itself can't widen its grant, and the way back goes only to its registered origin.
	if err := app.Do(ctx, http.MethodPut, "/v1/me/apps/"+app.ClientID()+"/connections/"+github, nil, nil); err == nil {
		t.Fatal("the app added a connection to its own grant")
	}
	back := func(want int, to string) {
		call(want, stack.Request{Method: http.MethodGet, Route: "/v1/me/apps/{app}/return", Query: map[string][]string{"to": {to}}})
	}
	back(http.StatusOK, "https://app.invalid/accounts")
	back(http.StatusBadRequest, "https://evil.invalid/accounts")

	trail := strings.Join(env.AuditTail(60), "\n")
	for _, want := range []string{"connection_added", "connection_removed", "rule_added", `"by":"rule"`} {
		if !strings.Contains(strings.ReplaceAll(trail, `": "`, `":"`), want) {
			t.Errorf("the audit log lacks %s", want)
		}
	}
}
