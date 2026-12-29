package admin_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// appRules joins every connection of connector to one app and records what it was told.
type appRules struct {
	connector        string
	asked            []core.ConnectionRef
	added, announced []core.ConnectionRef
}

func (r *appRules) RuleApps(_ context.Context, _ *store.Queries, _ core.Principal, con core.ConnectionRef) ([]core.AppRef, error) {
	r.asked = append(r.asked, con)
	if con.Connector != r.connector {
		return nil, nil
	}
	return []core.AppRef{{App: "app_board", Name: "Board"}}, nil
}

func (r *appRules) ConnectionAdded(ctx context.Context, q *store.Queries, p core.Principal, con core.ConnectionRef) ([]core.AppRef, error) {
	r.added = append(r.added, con)
	return r.RuleApps(ctx, q, p, con)
}

func (r *appRules) Announce(_ context.Context, _ core.Principal, _ []core.AppRef, con core.ConnectionRef) {
	r.announced = append(r.announced, con)
}

// A created connection is offered to the grant rules with its connector and scope, and announced only when an app
// took it; the step-up that signs the creation names those apps first.
func TestCreateJoinsAppsByRule(t *testing.T) {
	rules := &appRules{connector: "github"}
	w := newWorldWith(t, func(c *admin.Config) { c.Apps = rules })
	c := w.create("work", gen.ShortcutReadOnly, nil)
	if len(rules.added) != 1 || string(rules.added[0].ID) != c.Id || rules.added[0].Connector != "github" ||
		rules.added[0].Label != "work" || rules.added[0].Scope != "shared" || len(rules.announced) != 1 {
		t.Fatalf("added %+v announced %+v", rules.added, rules.announced)
	}
	details := func(route string, params map[string]string, body any) []string {
		t.Helper()
		p, _ := core.PrincipalFrom(w.as())
		b, _ := json.Marshal(body)
		lines, err := w.admin.RuleStepUpDetails(w.as(), p, core.StepUpRequest{Workspace: string(w.wsp), Method: "POST",
			Route: route, Params: params, Body: b})
		if err != nil {
			t.Fatal(err)
		}
		return lines
	}
	const create = "/v1/admin/connections"
	want := []string{`App "Board" may use it too, by your rule for github.`}
	if got := details(create, nil, map[string]any{"connector": "github", "label": "b"}); !slices.Equal(got, want) {
		t.Fatalf("create: %q", got)
	}
	if got := details(create, nil, map[string]any{"connector": "slack", "label": "b"}); len(got) != 0 {
		t.Fatalf("another connector: %q", got)
	}
	// An adoption's connector is the record's, not one the body names.
	if got := details(create+"/{connection}/adopt", map[string]string{"connection": c.Id}, map[string]any{"scope": "shared"}); !slices.Equal(got, want) {
		t.Fatalf("adopt: %q", got)
	}
	details(create, nil, map[string]any{"connector": "github", "scope": "personal"})
	if last := rules.asked[len(rules.asked)-1]; last.Owner != core.UserID(w.owner) {
		t.Fatalf("a personal connection is its creator's: %+v", last)
	}

	rules.connector, rules.announced = "slack", nil
	w.create("other", gen.ShortcutReadOnly, nil)
	if len(rules.announced) != 0 {
		t.Fatal("announced to no app")
	}
}
