package events

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/atlassian/jira"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// The atlassian.jira.issue.changed watch through the gateway's own path, as Watches.plan and Watches.evaluate run it: the
// connection's account and config from the catalog (Lookup), the kind's canonicalisation on a Ctx that can't send
// (canonicalize), and the real op runtime describing atlassian.jira.issue.search with the canonical arguments for
// policy. Reading the project with a call is refused by this Ctx, so no project watch could be created that way; and
// without the config on the Ctx every Jira connection would look like Data Center.

type jiraConns []catalog.Connection

func (c jiraConns) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
	return c, nil
}
func (c jiraConns) Get(_ context.Context, _ core.WorkspaceID, x string) (catalog.Connection, error) {
	for _, k := range c {
		if string(k.Ref.ID) == x || k.Ref.Label == x {
			return k, nil
		}
	}
	return catalog.Connection{}, kelso.New(problem.NotFound, "")
}

type noSigner struct{}

func (noSigner) GrantSigner(context.Context, core.WorkspaceID, core.Principal) (grant.Signer, error) {
	return nil, nil
}

type zeroKey struct{}

func (zeroKey) CursorKey(context.Context, core.WorkspaceID) ([]byte, uint32, error) {
	return make([]byte, 32), 1, nil
}
func (zeroKey) CursorKeyVersion(_ context.Context, _ core.WorkspaceID, v uint32) ([]byte, error) {
	if v != 1 {
		return nil, errors.New("unknown cursor key version")
	}
	return make([]byte, 32), nil
}

// lastDescriptor is a policy that allows and keeps the descriptor it decided.
type lastDescriptor struct{ d core.Descriptor }

func (p *lastDescriptor) Decide(_ context.Context, d core.Descriptor, _ core.DecisionContext) core.Decision {
	p.d = d
	return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}}
}
func (p *lastDescriptor) Explain(context.Context, core.Descriptor, core.DecisionContext) (core.Explanation, error) {
	return core.Explanation{}, nil
}

func TestJiraWatchThroughDescribe(t *testing.T) {
	mf, err := manifests.Get("atlassian", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	src := catalog.Source{Connector: atlassian.Connector(), Manifest: m}
	kinds, err := NewWatchKinds(src)
	if err != nil {
		t.Fatal(err)
	}
	k, err := kinds.Kind("atlassian", 1, jira.KindIssueChanged)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(src)
	if err != nil {
		t.Fatal(err)
	}
	cs := jiraConns{
		{Ref: core.ConnectionRef{ID: "con_cloud", Label: "cloud", Connector: "atlassian", Scope: "shared"}, Major: 1,
			Status: catalog.StatusActive, Config: map[string]string{"host": "kelso-test.atlassian.net"},
			AccountID: "https://kelso-test.atlassian.net/rest/api/3/user?accountId=5b10ac8d82e05b22cc7d4ef5"},
		{Ref: core.ConnectionRef{ID: "con_dc", Label: "dc", Connector: "atlassian", Scope: "shared"}, Major: 1,
			Status: catalog.StatusActive, Config: map[string]string{"host": "jira.example.com"}},
	}
	rt, err := opruntime.New(opruntime.Config{Registry: reg, Connections: cs, Router: &fakes.BrokerRouter{Broker: "brk_x"},
		Signer: noSigner{}, Cursors: zeroKey{}, Issuer: "https://gw.test"})
	if err != nil {
		t.Fatal(err)
	}
	cat := catalog.New(reg, cs, nil)
	pol := &lastDescriptor{}
	w := &Watches{cfg: WatchConfig{Catalog: cat, Describer: rt, Policy: pol, Clock: core.SystemClock{}}}
	p := core.Principal{Workspace: "wsp_t", ID: "usr_a", Kind: "user", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	ctx := context.Background()

	create := func(conID string, args map[string]any) (json.RawMessage, core.Descriptor, error) {
		t.Helper()
		c, err := cat.Lookup(ctx, p, conID)
		if err != nil {
			t.Fatal(err)
		}
		js, _, err := canonicalize(ctx, k, c.Ref, c.AccountID, c.Config, args)
		if err != nil {
			return nil, core.Descriptor{}, err
		}
		pol.d = core.Descriptor{}
		d, err := w.evaluate(ctx, p, c.Ref, k, js, nil)
		if err == nil && d.Outcome != core.OutcomeAllow {
			t.Fatalf("decision %+v", d)
		}
		return js, pol.d, err
	}

	for _, tt := range []struct {
		name    string
		args    map[string]any
		want    string
		targets []string // the descriptor's project targets; nil: none
	}{
		{"project id", map[string]any{"project": "010000"}, `{"project":"10000"}`, []string{"10000"}},
		{"project number", map[string]any{"project": float64(10000)}, `{"project":"10000"}`, []string{"10000"}},
		{"involvement", map[string]any{"involvement": "assignee"}, `{"involvement":"assignee"}`, nil},
		{"both", map[string]any{"project": "10000", "involvement": "mentioned"}, `{"involvement":"mentioned","project":"10000"}`, []string{"10000"}},
	} {
		js, d, err := create("con_cloud", tt.args)
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if string(js) != tt.want {
			t.Errorf("%s: canonical args %s, want %s", tt.name, js, tt.want)
		}
		if d.Op == nil || d.Op.ID != "atlassian.jira.issue.search" || !slices.Equal(d.Targets["project"], tt.targets) ||
			d.Ctx == nil || !d.Ctx.Watch {
			t.Errorf("%s: descriptor op %v targets %v ctx %+v", tt.name, d.Op, d.Targets, d.Ctx)
		}
	}
	// A key can't be canonicalised without a call: refused, as the ops refuse it. A Data Center connection is
	// refused by its config, which the kind now sees.
	for _, tt := range []struct {
		con  string
		args map[string]any
	}{
		{"con_cloud", map[string]any{"project": "KEL"}},
		{"con_cloud", map[string]any{"project": "10000", "jql": "project = SEC"}},
		{"con_dc", map[string]any{"project": "10000"}},
	} {
		if _, _, err := create(tt.con, tt.args); kelso.CodeOf(err) != problem.InvalidInput {
			t.Errorf("%s %v: %v, want invalid_input", tt.con, tt.args, err)
		}
	}
}

// failingLookup is a catalog whose connection lookup fails (a store failure).
type failingLookup struct {
	*catalog.Catalog
	err error
}

func (f failingLookup) Lookup(context.Context, core.Principal, string) (catalog.Connection, error) {
	return catalog.Connection{}, f.err
}

// TestConnectionFactsLookupFails: a failed lookup refuses the watch with the lookup's own class (a store failure is
// transient), never canonicalises without the connection's config (which made jira refuse a Cloud site as Data Center).
func TestConnectionFactsLookupFails(t *testing.T) {
	p := core.Principal{Workspace: "wsp_t", ID: "usr_a", Kind: "user", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	con := core.ConnectionRef{ID: "con_cloud", Connector: "atlassian"}
	for _, tt := range []struct {
		err  error
		want problem.Code
	}{
		{errors.New("pq: connection reset"), problem.Transient},
		{kelso.New(problem.Transient, "store"), problem.Transient},
		{kelso.New(problem.NotFound, "connection"), problem.NotFound},
	} {
		w := &Watches{cfg: WatchConfig{Catalog: failingLookup{err: tt.err}, Log: slog.New(slog.DiscardHandler)}}
		acct, cfg, err := w.connectionFacts(context.Background(), p, con)
		if kelso.CodeOf(err) != tt.want || acct != "" || cfg != nil {
			t.Errorf("%v: %q %v %v, want %s", tt.err, acct, cfg, err, tt.want)
		}
	}
}
