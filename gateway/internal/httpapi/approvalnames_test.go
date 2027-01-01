package httpapi_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// TestApprovalsNameWhoAsked: a person reads by name who asks, in the list and on the approval, with the ids kept and a
// name's hidden characters made visible. An agent that reads its own approval learns no names, and names that can't be
// read take no approval away.
func TestApprovalsNameWhoAsked(t *testing.T) {
	agent, app := core.PrincipalID(ids.New(ids.PrefixAgent)), ids.New(ids.PrefixApp)
	var scope core.WorkspaceID
	var asked []string
	var fail error
	names := map[string]string{string(agent): "deploy\u202ebot", app: "Board"}
	w := newWorld(t, func(c *httpapi.Config) {
		c.PrincipalNames = func(_ context.Context, wsp core.WorkspaceID, ids []string) (map[string]string, error) {
			if wsp != scope || !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != len(ids) {
				t.Fatalf("unscoped or duplicated lookup: %q %v", wsp, ids)
			}
			asked = ids
			return names, fail
		}
	})
	scope = w.wsp
	names[string(w.user)] = "Ann"
	chain := core.Chain{IDs: []core.PrincipalID{w.user, agent}}
	a, err := w.approvals.Hold(t.Context(), core.HoldRequest{Origin: core.OfNoService(), DH: sha256.Sum256([]byte("x")),
		Descriptor: core.Descriptor{Workspace: w.wsp, Op: &core.OpRef{ID: "github.issue.comment", Version: 1, Kind: "write"},
			Principal:  core.Principal{Workspace: w.wsp, ID: agent, Kind: ids.KindAgent, App: app, Chain: chain},
			Connection: core.ConnectionRef{ID: "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, Session: core.SessionRef{ID: "ses_one", Taint: core.TaintNone}},
		Decision: core.Decision{Outcome: core.OutcomeAsk, Categories: []string{"write"}, Rules: []string{"ask-first"}}})
	if err != nil {
		t.Fatal(err)
	}
	one := func(p core.Principal) gen.Approval {
		t.Helper()
		var got gen.Approval
		r := w.send(p, http.MethodGet, "/v1/approvals/"+string(a.ID), nil)
		if r.json(&got); r.code != http.StatusOK || got.Requester.Leaf != string(agent) || got.Requester.Root != string(w.user) {
			t.Fatalf("show: %d %s", r.code, r.body)
		}
		return got
	}
	check := func(where string, got gen.Approval) {
		t.Helper()
		r := got.Requester
		if r.LeafName == nil || r.RootName == nil || r.AppName == nil || *r.RootName != "Ann" || *r.AppName != "Board" {
			t.Fatalf("%s: %+v", where, r)
		}
		if *r.LeafName != `deploy\u{202E}bot` {
			t.Errorf("%s: the name isn't escaped: %q", where, *r.LeafName)
		}
	}
	check("show", one(w.principal()))
	var page gen.ApprovalPage
	w.send(w.principal(), http.MethodGet, "/v1/approvals", nil).json(&page)
	if len(page.Items) != 1 {
		t.Fatalf("list: %+v", page)
	}
	check("list", page.Items[0])

	asked = nil
	own := w.principal()
	own.ID, own.Kind, own.App, own.Chain = agent, ids.KindAgent, app, chain
	if r := one(own).Requester; r.LeafName != nil || r.RootName != nil || r.AppName != nil || asked != nil {
		t.Errorf("an agent learns the names: %+v (asked for %v)", r, asked)
	}
	appUser := w.principal()
	appUser.App = app
	asked = nil
	if r := one(appUser).Requester; r.LeafName != nil || r.RootName != nil || r.AppName != nil || asked != nil {
		t.Errorf("an app learns the names: %+v (asked for %v)", r, asked)
	}
	delete(names, string(agent))
	if r := one(w.principal()).Requester; r.LeafName != nil || r.Leaf != string(agent) || r.RootName == nil {
		t.Errorf("a missing name hid the id or another person's name: %+v", r)
	}
	other := w.principal()
	other.Workspace = core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	asked = nil
	if r := w.send(other, http.MethodGet, "/v1/approvals/"+string(a.ID), nil); r.code != http.StatusNotFound || asked != nil {
		t.Errorf("another workspace read the approval or its names: %d (asked for %v)", r.code, asked)
	}
	fail = errors.New("the database is away")
	if r := one(w.principal()).Requester; r.LeafName != nil || r.RootName != nil || r.AppName != nil || r.Leaf != string(agent) {
		t.Errorf("names that can't be read: %+v", r)
	}
}
