package admin_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// connDetails is what the step-up screen of a connection change shows beyond its summary.
func (w *world) connDetails(route string, params map[string]string, body any) ([]string, error) {
	ctx := w.as()
	p, _ := core.PrincipalFrom(ctx)
	b, _ := json.Marshal(body)
	return w.admin.ConnectionStepUpDetails(ctx, p, core.StepUpRequest{Workspace: string(w.wsp), Method: "POST",
		Route: route, Params: params, Body: b})
}

// The step-up of a new connection names where each of its credentials will be sent, every URL of the fence the
// connector's manifest derives from the config, slot by slot, and who may use it.
func TestCreateStepUpNamesTheFence(t *testing.T) {
	w := newConfirmWorld(t)
	body := map[string]any{"label": "jira", "connector": "atlassian", "broker_group": "default",
		"config": map[string]string{"host": cloudHost}, "credential": map[string]any{"sealed": "AAAA"}}
	lines, err := w.connDetails("/v1/admin/connections", nil, body)
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.createJira(jiraBody("jira", cloudHost))
	if err != nil {
		t.Fatal(err)
	}
	rec := w.broker.records[c.Id]
	for slot, es := range rec.Fence {
		for _, e := range es {
			if !mentions(lines, `"`+slot+`"`, "https://"+e.Host+e.PathPrefix) {
				t.Fatalf("slot %s's %s%s isn't shown: %q", slot, e.Host, e.PathPrefix, lines)
			}
		}
	}
	if !mentions(lines, "atlassian") || !mentions(lines, "Shared") {
		t.Fatalf("no connector or scope line: %q", lines)
	}
	for scope, want := range map[string]string{"personal": "Personal: only you", "shared": "Shared", "team": "Shared"} {
		body["scope"] = scope // create treats any scope but personal as shared, so its line says shared
		if lines, err := w.connDetails("/v1/admin/connections", nil, body); err != nil || !mentions(lines, want) {
			t.Fatalf("scope %s: %q %v", scope, lines, err)
		}
	}
	// A body the create refuses gets no screen.
	if _, err := w.connDetails("/v1/admin/connections", nil, map[string]any{"label": "Bad Label", "connector": "atlassian"}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("a bad body: %v", err)
	}
}

// An adoption says that the account's details are not known when the report that had them was lost: without them there is no
// warning about an administrator's token either.
func TestAdoptStepUpSaysTheAccountIsUnknown(t *testing.T) {
	for name, tc := range map[string]struct {
		account string
		outcome *brokerv1.ChangeOutcome
		want    bool
	}{
		"no account yet":      {"", &brokerv1.ChangeOutcome{}, false},
		"an account alone":    {"1234", &brokerv1.ChangeOutcome{}, true},
		"a described account": {"1234", &brokerv1.ChangeOutcome{AccountLabel: "octocat"}, false},
		"an administrator":    {"1234", &brokerv1.ChangeOutcome{AccountAdmin: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			con := ids.New(ids.PrefixConnection)
			obj, err := brokerlocal.Marshal(brokerlocal.ConnectionRecord{V: 1, ID: con, Connector: "github", Major: 1, Config: map[string]string{},
				Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"}}},
				Slots: []string{"default"}, Scope: "shared", Account: tc.account, Ceiling: brokerlocal.DefaultCreationCap(), Status: "active"})
			if err != nil {
				t.Fatal(err)
			}
			o := tc.outcome
			o.Status, o.Kind, o.Id, o.Object, o.Label = "applied_locally", brokerv1.ChangeProposal_CREATE, con, obj, "local-gh"
			if _, err := sendReport(routing.NewState(w.st.WithWorkspace, nil), w.ctx, w.wsp, w.broker.brk, 1,
				&brokerv1.StateReport{Changes: []*brokerv1.ChangeOutcome{o}}); err != nil {
				t.Fatal(err)
			}
			lines, err := w.connDetails("/v1/admin/connections/{connection}/adopt", map[string]string{"connection": "local-gh"},
				map[string]any{"label": "gh", "scope": "shared", "record": w.recordDigest("local-gh")})
			if err != nil {
				t.Fatal(err)
			}
			if got := mentions(lines, "administers the service") && mentions(lines, "only its owner can check"); got != tc.want {
				t.Errorf("said %v, want %v: %q", got, tc.want, lines)
			}
		})
	}
}

// Adopting a connection its broker host created names where its credentials go, from the record the broker reported.
func TestAdoptStepUpNamesTheFence(t *testing.T) {
	w := newWorld(t)
	con := ids.New(ids.PrefixConnection)
	rec := brokerlocal.ConnectionRecord{V: 1, ID: con, Connector: "github", Major: 1, Config: map[string]string{},
		Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"},
			{Scheme: "https", Host: "uploads.github.com", PathPrefix: "/"}}},
		Slots: []string{"default"}, Scope: "shared", Ceiling: brokerlocal.DefaultCreationCap(), Status: "active"}
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sendReport(routing.NewState(w.st.WithWorkspace, nil), w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
		Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Kind: brokerv1.ChangeProposal_CREATE, Id: con, Object: obj,
			Label: "local-gh"}}}); err != nil {
		t.Fatal(err)
	}
	// The details name the record the adoption names (its record_digest), or none.
	adopt := map[string]string{"connection": "local-gh"}
	for r, want := range map[string]problem.Code{"": problem.InvalidInput, strings.Repeat("0", 64): problem.Conflict} {
		if _, err := w.connDetails("/v1/admin/connections/{connection}/adopt", adopt,
			map[string]any{"label": "gh", "scope": "personal", "record": r}); kelso.CodeOf(err) != want {
			t.Fatalf("record %q: %v", r, err)
		}
	}
	lines, err := w.connDetails("/v1/admin/connections/{connection}/adopt", adopt,
		map[string]any{"label": "gh", "scope": "personal", "record": w.recordDigest("local-gh")})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"https://api.github.com/", "https://uploads.github.com/"} {
		if !mentions(lines, `"default"`, u) {
			t.Fatalf("%s isn't shown: %q", u, lines)
		}
	}
	if !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "Personal") }) {
		t.Fatalf("no scope line: %q", lines)
	}
	// Any other route gets none from here.
	if got, err := w.connDetails("/v1/admin/connections/{connection}/remove", map[string]string{"connection": "local-gh"}, nil); got != nil || err != nil {
		t.Fatalf("another route: %q, %v", got, err)
	}
}
