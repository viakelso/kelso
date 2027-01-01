package policy

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// What a login may do on a connection holds for every category of the call and for what the call covers, whatever the policy
// allows and whoever approved it. Nothing in common with its parent is nothing, never no limit.
func TestTheLoginsRightsOnAConnection(t *testing.T) {
	covers := NewCoverIndex(&manifest.Manifest{Ops: []manifest.Op{
		{ID: "github.note.put", Version: 1, Kind: "write", Risk: 2, Covers: []string{"github.mail.send"}},
		{ID: "github.mail.send", Version: 1, Kind: "write", Risk: 3, Effects: []string{"outward"}},
	}})
	p := coversPolicy(t, covers, allOpen)
	const r, w, o, h = manifest.CategoryRead, manifest.CategoryWrite, manifest.CategoryOutward, manifest.CategoryHighRisk
	read := op("github.issue.get", "read", 1)
	action := func(a core.Action) func(*core.Descriptor) { return func(d *core.Descriptor) { read(d); d.Action = a } }
	browser := func(d *core.Descriptor) { b := core.OpBrowserOpen(); d.Op = &b }
	for name, c := range map[string]struct {
		call    func(*core.Descriptor)
		may     []string
		refused bool
	}{
		"a read":                              {read, []string{r}, false},
		"a write to a reader":                 {write, []string{r}, true},
		"a write to a writer":                 {write, []string{r, w}, false},
		"sending to a writer":                 {send, []string{r, w}, true},
		"sending":                             {send, []string{r, o}, false},
		"one of two categories":               {op("github.invite.revoke", "write", 4, "outward", "destructive"), []string{r, w, o}, true},
		"both of them":                        {op("github.invite.revoke", "write", 4, "outward", "destructive"), []string{r, o, h}, false},
		"what the operation covers":           {op("github.note.put", "write", 2), []string{r, w}, true},
		"with what it covers":                 {op("github.note.put", "write", 2), []string{r, w, o}, false},
		"a raw read":                          {raw("GET", "/repos/a/b"), []string{r}, false},
		"a raw write":                         {raw("POST", "/repos/a/b"), []string{r, w, o}, true},
		"withheld content of a read":          {action(core.ActionRelease), []string{r}, false},
		"what a pseudonym stands for":         {action(core.ActionDetokenize), []string{r}, false},
		"a browser":                           {browser, []string{r, w, h}, true},
		"a browser for whoever may do it all": {browser, []string{r, w, o, h}, false},
		"a read, with nothing left":           {read, []string{}, true},
		"a read, with nothing stored":         {read, nil, true},
	} {
		limit := func(d *core.Descriptor) {
			d.Principal.Constraints.Connections = []string{string(d.Connection.ID)}
			d.Principal.Constraints.May = map[string][]string{string(d.Connection.ID): c.may}
		}
		for _, approved := range []bool{false, true} {
			got := Evaluate(p, desc(c.call, limit), core.DecisionContext{Approved: approved}).Decision
			refused := got.Outcome == core.OutcomeDeny && len(got.Rules) == 1 && got.Rules[0] == core.RuleMay
			if refused != c.refused {
				t.Errorf("%s, approved %v: %+v", name, approved, got)
			}
			if e := core.Denial(got); refused && (e.Code != problem.PolicyDenied || e.DecidedBy() == nil || e.DecidedBy().Layer != kelso.LayerAuthorization) {
				t.Errorf("%s: %v, %+v", name, e, e.DecidedBy())
			}
		}
	}
	// A limit is about its own connection.
	elsewhere := func(d *core.Descriptor) { d.Principal.Constraints.May = map[string][]string{"con_other": {r}} }
	if got := decide(p, desc(write, elsewhere)); got.Outcome != core.OutcomeAllow {
		t.Errorf("a write on a connection without a limit: %+v", got)
	}
}
