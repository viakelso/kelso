package pipeline_test

import (
	"errors"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A raw request can count as several reads, because the service answers them on one path. Whoever may do only one of them is refused,
// and hears which operations these are, whether the policy refuses or the broker's ceiling. Any other refusal stays as it is.
func TestARefusedRawRequestNamesItsOperations(t *testing.T) {
	const says = "counts as github.issue.get and github.repo.get together; if you need only one of them, call that operation"
	deny := func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-content"}}
	}
	for name, c := range map[string]struct {
		path    string
		policy  func(core.Descriptor, core.DecisionContext) core.Decision
		refusal string
		keeps   string
		want    bool
	}{
		"the policy":              {path: "/repos/acme/api/issues/1", policy: deny, keeps: "no-content", want: true},
		"the ceiling":             {path: "/repos/acme/api/issues/1", policy: allowAll, refusal: grant.RefusalCeilingDenied, want: true},
		"another refusal":         {path: "/repos/acme/api/issues/1", policy: allowAll, refusal: grant.RefusalLocalOnly},
		"a path of one operation": {path: "/repos/acme/api", policy: deny, keeps: "no-content"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorldWith(t, nil, func(m *manifest.Manifest) {
				for i := range m.Ops {
					if m.Ops[i].ID == "github.issue.get" {
						m.Ops[i].Routes[0].RawReads = []string{"github.issue.get", "github.repo.get"}
					}
				}
			})
			w.policy.Func = c.policy
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED, Refusal: c.refusal}}, nil
			}
			_, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: c.path})
			var ke *kelso.Error
			if !errors.As(err, &ke) {
				t.Fatalf("not refused: %v", err)
			}
			if got := ke.Detail; strings.Contains(got, says) != c.want || !strings.Contains(got, c.keeps) {
				t.Errorf("%q; want the operations %v, and %q", got, c.want, c.keeps)
			}
		})
	}
}
