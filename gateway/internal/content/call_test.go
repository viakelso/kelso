package content_test

import (
	"encoding/json"
	"regexp"
	"testing"

	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/content"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// A call through the pipeline: a data rule withholds a field, the agent sees a [kelso:withheld … w_…] marker, the
// value is sealed for the call's session and connection, and the id in the marker is the one the agent releases.
func TestCallWithholdsAndReleases(t *testing.T) {
	w := newWorld(t)
	w.rules = []screen.DataRule{{Name: "bodies", Match: screen.Match{Path: "body"}, Action: screen.ActionWithhold}}
	def := core.OpDef{Connection: w.con.Ref, Op: core.OpRef{ID: "github.issue.get", Version: 1, Kind: "read", Risk: 1},
		Title: "Get an issue"}
	var op kit.AnyOp
	for _, o := range github.Ops() {
		if o.Definition().ID == def.Op.ID {
			op = o
		}
	}
	p, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: &fakes.Catalog{Defs: []core.OpDef{def}, Impl: map[string]kit.AnyOp{def.Op.ID: op}},
		Runtime: &fakes.OpRuntime{Output: json.RawMessage(`{"number":7,"title":"Report","body":"the original text"}`)},
		Policy:  w.cfg.Policy, Approvals: w.apr, Filter: filter.New(), Audit: w.audit, Tx: w.st.WithWorkspace,
		Clock: w.clock, Results: w.results, Withheld: w.svc, InternalOps: w.svc.Ops(), FilterConfig: w.cfg.Filters})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := p.Call(w.ctx, pipeline.CallRequest{Principal: w.agent, Connection: "github", Op: "github.issue.get",
		Input: json.RawMessage(`{"owner":"acme","repo":"api","number":7}`)})
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`\[kelso:withheld bodies (w_[a-z2-7]+)\]`).FindStringSubmatch(string(resp.Output))
	if m == nil {
		t.Fatalf("output %s", resp.Output)
	}
	id := core.WithheldID(m[1])
	if !w.stored(id) {
		t.Fatal("the withheld value wasn't stored")
	}
	if it, _ := w.item(id); it.ConnectionID != string(w.con.Ref.ID) {
		t.Fatalf("stored for connection %q", it.ConnectionID)
	}
	a, err := w.svc.Request(w.ctx, w.agent, id)
	if err != nil {
		t.Fatal(err)
	}
	w.approve(a.ID)
	out, err := p.ExecuteApproved(w.ctx, w.wsp, a.ID)
	if err != nil || out.Internal == nil {
		t.Fatalf("%v %+v", err, out)
	}
	var rel content.Released
	if json.Unmarshal(out.Internal.Result, &rel) != nil || plain(t, rel) != "the original text" {
		t.Fatalf("released %s", out.Internal.Result)
	}
}
