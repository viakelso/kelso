package pipeline_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
	"viakelso.com/kelso/screen/markers"
)

// What an approved call answered keeps the way it came: once a provider's rule keeps agents off the API, an agent doesn't get
// what the API answered before that, and hears whose rule it is. What a tool answered it gets, and whoever is no agent gets both.
func TestAKeptResultFollowsAProvidersRule(t *testing.T) {
	for name, c := range map[string]struct {
		call func(*world) (pipeline.CallResponse, error)
		api  bool
		read bool
	}{
		"a read by the API":  {call: func(w *world) (pipeline.CallResponse, error) { return w.call("github.repo.get", repoIn) }, api: true, read: true},
		"a write by the API": {call: func(w *world) (pipeline.CallResponse, error) { return w.call("github.issue.comment.create", commentIn) }, api: true},
		"a tool":             {call: func(w *world) (pipeline.CallResponse, error) { return w.callTool("frobnicate", `{"x":1}`) }},
	} {
		t.Run(name, func(t *testing.T) {
			rules := []manifest.ProviderRule{{Use: grant.UseAgent, Way: manifest.WayTool, From: "2999-01-01T00:00:00Z",
				Provider: "GitHub", URL: "https://github.example/terms"}}
			w := newWorldWith(t, nil, func(m *manifest.Manifest) { m.ProviderRules = rules })
			w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
				if !dc.Approved && d.Op != nil && (c.read || d.Op.Kind != manifest.KindRead) {
					return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
				}
				return allowAll(d, dc)
			}
			switch {
			case !c.api:
				w.mcpServer(`{"result":{"content":[{"type":"text","text":"done"}]}}`)
			case c.read:
				w.router.Func = okRepo
			default:
				w.router.Func = okComment
			}
			held, err := c.call(w)
			if err != nil || held.Approval == nil {
				t.Fatalf("not held: %+v %v", held, err)
			}
			done, err := w.approveAndExecute(held.Approval.ID)
			if err != nil {
				t.Fatal(err)
			}
			a, err := w.approvals.Get(t.Context(), w.wsp, held.Approval.ID)
			if err != nil {
				t.Fatal(err)
			}
			look := func(p core.Principal) pipeline.Result {
				t.Helper()
				got, ok := w.results.Look(t.Context(), w.wsp, p, a)
				if !ok {
					t.Fatal("no result")
				}
				return got
			}
			whole := func(when string, got pipeline.Result) {
				t.Helper()
				if got.Err != nil || string(got.Response.Output) != string(done.Output) {
					t.Errorf("%s: %v, %s", when, got.Err, got.Response.Output)
				}
			}
			agent, stated := w.principal(), w.principal()
			stated.WithoutAgent = true
			whole("before the rule", look(agent))
			rules[0].From = "2020-01-01T00:00:00Z"
			whole("without an agent", look(stated))
			device := stated // of the same person: it goes by who reads, not by who called
			device.ID, device.Kind, device.Chain = "dev_b", ids.KindDevice, core.Chain{IDs: []core.PrincipalID{w.user, "dev_b"}}
			whole("their device without an agent", look(device))
			// With the consent withdrawn as well, that is the reason: what the rule asks for wouldn't help.
			w.agreed(appuse.SlotEntry{Workspace: true, Withdrawn: true})
			withdrawn := look(agent)
			w.consents = nil
			if c.read {
				if kelso.CodeOf(withdrawn.Err) != problem.UseNotPermitted || withdrawn.Response.Output != nil || strings.Contains(withdrawn.Err.Error(), "GitHub's rule") {
					t.Errorf("withdrawn under the rule: %v, %s", withdrawn.Err, withdrawn.Response.Output)
				}
			} else if sc := withdrawn.Response.Screening; withdrawn.Err != nil || withdrawn.Response.Status != pipeline.StatusOK || sc == nil ||
				string(withdrawn.Response.Output) == string(done.Output) || !strings.Contains(sc.Note, "withdrew") || strings.Contains(sc.Note, "GitHub's rule") {
				t.Errorf("withdrawn under the rule: %v, %+v, %+v", withdrawn.Err, withdrawn.Response, sc)
			}
			got := look(agent)
			if !c.api {
				whole("by the tool", got)
				return
			}
			says := ""
			if c.read {
				if kelso.CodeOf(got.Err) != problem.ProviderRule || got.Response.Output != nil {
					t.Fatalf("%v, %s", got.Err, got.Response.Output)
				}
				if says = got.Err.Error(); !strings.Contains(says, "the call ran") {
					t.Errorf("%q doesn't say that the call ran", says)
				}
			} else {
				if got.Err != nil || got.Response.Status != pipeline.StatusOK || string(got.Response.Output) != `"`+markers.ReadNotAllowed+`"` {
					t.Fatalf("%v, %+v", got.Err, got.Response)
				}
				says = got.Response.Screening.Note
			}
			for _, s := range []string{"GitHub's rule", "https://github.example/terms", "can state that in kelso"} {
				if !strings.Contains(says, s) {
					t.Errorf("%q doesn't say %q", says, s)
				}
			}
		})
	}
}

// wayKept is a withheld store that keeps only the way each value came.
type wayKept struct{ ways []string }

func (k *wayKept) Put(_ context.Context, _ *store.Queries, _ core.WorkspaceID, owner core.WithheldOwner, _ core.Origin, vs []screen.WithheldValue) error {
	for range vs {
		k.ways = append(k.ways, owner.Way)
	}
	return nil
}

// A value withheld from an answer is kept with the way the answer came. Without it a tool's would count as the API's, and an agent
// under a provider's rule could never have it released.
func TestAWithheldValueKeepsItsWay(t *testing.T) {
	w := newWorld(t)
	w.router.Func, w.policy.Func = okRepo, allowAll
	kept := &wayKept{}
	w.p = w.with(func(c *pipeline.Config) {
		c.RawConnections, c.RawClassifier, c.Patterns, c.MCPServers, c.Pins = w.cat, w.rt, w.patterns, w.rt, w.pins
		c.Withheld, c.Filter, c.FieldMaps = kept, filter.New(), w.cat
		c.FilterConfig = fakes.FilterConfig(func(_ core.WorkspaceID, con core.ConnectionRef) (screen.Connection, error) {
			return screen.Connection{ID: string(con.ID), Label: con.Label, Connector: con.Connector, Mode: "enforce", Rules: []screen.DataRule{
				{Name: "repo", Match: screen.Match{Path: "default_branch"}, Action: screen.ActionWithhold},
				{Name: "tool", Match: screen.Match{Path: "result.content[*].text"}, Action: screen.ActionWithhold}}}, nil
		})
	})
	p := w.principal()
	p.Session = "ws_x"
	if _, err := w.callAs(p, "github.repo.get", `{"owner":"acme","name":"api"}`); err != nil {
		t.Fatal(err)
	}
	w.mcpServer(`{"result":{"content":[{"type":"text","text":"the launch plans"}]}}`)
	if _, err := w.p.CallMCP(t.Context(), pipeline.MCPCallRequest{Principal: p, Connection: "work-github", Tool: "frobnicate",
		Arguments: json.RawMessage(`{"x":1}`)}); err != nil {
		t.Fatal(err)
	}
	if want := []string{manifest.WayAPI, manifest.WayTool}; !slices.Equal(kept.ways, want) {
		t.Errorf("kept as %q, want %q", kept.ways, want)
	}
}
