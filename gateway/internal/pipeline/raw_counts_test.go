package pipeline_test

import (
	"errors"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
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

// A raw read with a "/" at the end of its operation's path counts as the operation and as what the path itself is. A refusal says so
// and how to write it, and the log keeps both.
func TestARefusedRawReadWithASlashSaysHowToWriteIt(t *testing.T) {
	w := newWorld(t)
	w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
		if d.Op.Known() || d.Op.Near == nil || d.Op.Near.ID != "github.pull.list" {
			t.Errorf("decided as %+v", d.Op)
		}
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"r"}}
	}
	_, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api/pulls/"})
	var ke *kelso.Error
	if !errors.As(err, &ke) || !strings.Contains(ke.Detail, `with the "/" at its end this path counts as github.pull.list and as a request `+
		`kelso doesn't recognise together; write the path without that "/"`) {
		t.Fatalf("%v", err)
	}
	if n := len(w.router.Requests); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
	es := w.audit.Entries()
	cls, _ := es[len(es)-1].Fields["class"].(map[string]any)
	near, _ := cls["near"].(map[string]any)
	if cls["by"] != "default" || near["by"] != "op" || near["id"] != "github.pull.list@1" {
		t.Errorf("the log's class: %v", cls)
	}
}

// A held raw read runs only while it counts as the same operations.
func TestAHeldRawReadWithASlashIsClassifiedAgain(t *testing.T) {
	for _, same := range []bool{true, false} {
		w := newWorld(t)
		w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
			return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"r"}}
		}
		w.router.Func = okJSON(`{"id":1}`)
		resp, err := w.raw(core.TierHTTP, reach.Input{Method: "GET", Path: "/repos/acme/api/"})
		if err != nil || resp.Approval == nil {
			t.Fatalf("%+v %v", resp, err)
		}
		other := w.principal()
		other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
		if _, err := w.approvals.Decide(t.Context(), other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
			Verdict: "approve", Evidence: []byte{1}}); err != nil {
			t.Fatal(err)
		}
		if !same {
			editClaim = func(c *core.Claimed) { op := *c.Descriptor.Op; op.Near = nil; c.Descriptor.Op = &op }
		}
		_, err = w.p.ExecuteApproved(t.Context(), w.wsp, resp.Approval.ID)
		editClaim = nil
		if sent := len(w.router.Requests); same && (err != nil || sent != 1) || !same && (kelso.CodeOf(err) != problem.Conflict || sent != 0) {
			t.Errorf("same operations %v: %d requests, %v", same, sent, err)
		}
	}
}
