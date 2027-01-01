package pipeline_test

import (
	"context"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A call that a provider's rule leaves no way is refused before anyone is asked to approve it, on a dry run too. Nothing is
// sent, not even the read a write makes first, and the log says for what use it was. The same call without an agent runs.
func TestProviderRuleBeforeTheApproval(t *testing.T) {
	w := newWorldWith(t, nil, func(m *manifest.Manifest) {
		m.ProviderRules = []manifest.ProviderRule{{Use: grant.UseAgent, Way: manifest.WayTool, From: "2020-01-01T00:00:00Z",
			Provider: "GitHub", URL: "https://github.example/terms"}}
	})
	in, _ := json.Marshal(commentIn)
	call := func(p core.Principal, dry bool) error {
		_, err := w.p.Call(context.Background(), pipeline.CallRequest{Principal: p, Connection: "work-github",
			Op: "github.issue.comment.create", Input: in, DryRun: dry})
		return err
	}
	for name, err := range map[string]error{
		"call":    call(w.principal(), false),
		"dry run": call(w.principal(), true),
		"raw": func() error {
			_, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api/issues/1"})
			return err
		}(),
	} {
		if kelso.CodeOf(err) != problem.ProviderRule {
			t.Errorf("%s: %v", name, err)
		}
	}
	if list, _, _ := w.approvals.List(context.Background(), w.principal(), core.ApprovalFilter{}); len(list) != 0 {
		t.Errorf("%d approvals", len(list))
	}
	if n := len(w.router.Requests) + len(w.repos.lookups); n != 0 {
		t.Errorf("%d requests", n)
	}
	es := w.audit.Entries()
	if len(es) == 0 {
		t.Fatal("no entry")
	}
	for _, e := range es {
		if e.Fields["use"] != grant.UseAgent || e.Fields["way"] != nil {
			t.Errorf("entry %s %v", e.Event, e.Fields)
		}
	}

	w.policy.Func, w.router.Func = allowAll, okComment
	p := w.principal()
	p.WithoutAgent = true
	if err := call(p, false); err != nil {
		t.Fatal(err)
	}
	if f := lastCallEntry(t, w); f["use"] != grant.UseWithoutAgent || f["way"] != manifest.WayAPI {
		t.Errorf("entry %v", f)
	}
}
