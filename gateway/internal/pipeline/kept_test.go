package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/screen/markers"
)

// What an approved call answered is kept for its requester for some minutes. Each time it is handed out only while they may
// have it: a read is then refused, a write still says that it was done. That a person would be asked again isn't a refusal,
// and neither is what the session has read since.
func TestAKeptResultFollowsTheRightsOfNow(t *testing.T) {
	const withheld = `"` + markers.ReadNotAllowed + `"`
	ask := core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
	busy := core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"policy-unavailable"}, DenyCode: string(problem.Transient)}
	for name, c := range map[string]struct {
		policy core.Decision // after the call
		access error
		seen   core.Membership // of the connection
		want   problem.Code
	}{
		"nothing changed":    {policy: ask},
		"denied":             {policy: core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"now-denied"}}, want: problem.PolicyDenied},
		"access narrowed":    {policy: ask, access: kelso.New(problem.InsufficientScope, core.ScopeOpsRead), want: problem.InsufficientScope},
		"connection removed": {policy: ask, seen: visibleTo{}, want: problem.NotFound},
		"members unreadable": {policy: ask, seen: visibleTo{err: errors.New("the database is away")}, want: problem.Internal},
		"policy unreadable":  {policy: busy, want: problem.Transient},
	} {
		for op, in := range map[string]map[string]any{"github.repo.get": repoIn, "github.issue.comment.create": commentIn} {
			t.Run(name+", "+op, func(t *testing.T) {
				w := newWorld(t)
				w.router.Func = okRepo
				if op != "github.repo.get" {
					w.router.Func = okComment
				}
				now, ran := ask, false
				taints := &fakes.Taints{}
				w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
					switch {
					case d.Op == nil || d.Op.ID != op:
						return allowAll(d, dc) // the write's own lookup
					case ran && !dc.Latest:
						t.Error("a kept result is judged by a policy that may be old")
					case now.Outcome == core.OutcomeAsk && dc.Approved:
						return core.Decision{Outcome: core.OutcomeAllow}
					}
					return now
				}
				var access error
				p := w.with(func(cfg *pipeline.Config) {
					cfg.Taints = taints
					cfg.Stands = func(_ context.Context, d core.Descriptor) (core.Principal, error) { return d.Principal, access }
				})
				resp, err := w.callOn(p, op, in)
				if err != nil || resp.Approval == nil {
					t.Fatalf("not held: %+v %v", resp, err)
				}
				w.p = p
				done, err := w.approveAndExecute(resp.Approval.ID)
				if err != nil {
					t.Fatal(err)
				}
				a, err := w.approvals.Get(t.Context(), w.wsp, resp.Approval.ID)
				if err != nil {
					t.Fatal(err)
				}
				now, access, ran = c.policy, c.access, true
				w.cat.UseMembership(c.seen)
				got, ok := w.results.Look(t.Context(), w.wsp, w.principal(), a)
				read := op == "github.repo.get"
				var ke *kelso.Error
				switch {
				case !ok:
					t.Fatal("no result")
				case c.want == "":
					if got.Err != nil || string(got.Response.Output) != string(done.Output) {
						t.Errorf("%v, %s", got.Err, got.Response.Output)
					}
				case read || c.want == problem.Transient || c.want == problem.Internal:
					// It ran: nothing in the answer may invite a second try of the call.
					if !errors.As(got.Err, &ke) || ke.Code != c.want || !ke.Sent || ke.ReachedService() == kelso.ReachedNo || got.Response.Output != nil {
						t.Errorf("%+v, %s; want %s", got.Err, got.Response.Output, c.want)
					}
				case got.Err != nil || got.Response.Status != pipeline.StatusOK || string(got.Response.Output) != withheld || got.Response.Screening == nil:
					t.Errorf("a write that was done: %v, %+v", got.Err, got.Response)
				}
				// It was held back from this reader now, not thrown away.
				now, access = ask, nil
				w.cat.UseMembership(nil)
				if got, _ := w.results.Look(t.Context(), w.wsp, w.principal(), a); got.Err != nil || string(got.Response.Output) != string(done.Output) || !json.Valid(done.Output) {
					t.Errorf("allowed again: %v, %s", got.Err, got.Response.Output)
				}
			})
		}
	}
}

// The answer of an approved write shows what separate reads would, and those are decided again as well: the write's approval
// isn't theirs. What is left says how the service answered.
func TestAKeptAnswerFollowsItsReads(t *testing.T) {
	const m = markers.ReadNotAllowed
	post := reach.Input{Method: "POST", Path: "/repos/acme/api/issues", Body: []byte(`{"title":"x"}`), ContentType: "application/json"}
	patch := reach.Input{Method: "PATCH", Path: "/repos/acme/api/issues/3", Body: []byte(`{"state":"closed"}`), ContentType: "application/json"}
	mutation := reach.Input{GraphQL: "mutation M { addStar(input: {}) { clientMutationId } }"}
	for name, c := range map[string]struct {
		tier   core.Tier
		in     reach.Input
		status uint32
		body   string
		read   string
		before core.Outcome // of the read, when the call ran
		want   string
		errors bool
	}{
		"an op's item": {status: 200, body: closedIssue, read: "github.issue.get", want: `"` + m + `"`},
		"raw, refused by the service": {tier: core.TierHTTP, in: post, status: 422, body: `{"message":"secret plan"}`, read: "kelso.answer.read",
			want: `{"body":"` + m + `","status":422}`},
		"raw, a declared read": {tier: core.TierHTTP, in: patch, status: 200, body: closedIssue, read: "github.issue.get",
			want: `{"body":"` + m + `","status":200}`},
		"GraphQL errors": {tier: core.TierGraphQL, in: mutation, status: 200, body: `{"data":null,"errors":[{"message":"secret plan"}]}`,
			read: "kelso.answer.read", want: `{"body":"` + m + `","status":200}`, errors: true},
		"GraphQL errors left out before": {tier: core.TierGraphQL, in: mutation, status: 200, body: `{"data":null,"errors":[{"message":"secret plan"}]}`,
			read: "kelso.answer.read", before: core.OutcomeDeny, want: `{"body":"` + m + `","status":200}`, errors: true},
	} {
		for _, now := range []core.Outcome{core.OutcomeAllow, core.OutcomeDeny, core.OutcomeAsk} {
			t.Run(name+", "+string(now), func(t *testing.T) {
				w := newWorld(t)
				w.router.Func = serviceSays(c.status, c.body)
				reads, writes := core.OutcomeAllow, false
				if c.before != "" {
					reads = c.before
				}
				w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
					dec := core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"rest"},
						Approvers: core.ApproverSpec{Users: []core.UserID{core.UserID(d.Principal.Root())}}, ExpiresIn: time.Hour}
					switch {
					case d.Op != nil && d.Op.ID == c.read:
						if dc.Approved {
							t.Error("the write's approval counts for a read")
						}
						dec.Outcome, dec.Rules = reads, []string{"the-read"}
					case writes: // denied after the call
						dec.Outcome, dec.Rules = core.OutcomeDeny, []string{"the-write"}
					case !dc.Approved && (d.Op == nil || d.Op.Kind != "read"):
						dec.Outcome = core.OutcomeAsk
					}
					return dec
				}
				var held pipeline.CallResponse
				var err error
				if c.tier == "" {
					held, err = w.callAs(w.principal(), "github.issue.close", `{"owner":"acme","name":"api","number":3,"reason":"completed"}`)
				} else {
					held, err = w.raw(c.tier, c.in)
				}
				if err != nil || held.Approval == nil {
					t.Fatalf("held: %v %+v", err, held)
				}
				done, err := w.approveAndExecute(held.Approval.ID)
				if err != nil || c.before == "" && strings.Contains(string(done.Output), m) {
					t.Fatalf("%v, %s", err, done.Output)
				}
				a, err := w.approvals.Get(t.Context(), w.wsp, held.Approval.ID)
				if err != nil {
					t.Fatal(err)
				}
				look := func() (string, string) {
					t.Helper()
					got, ok := w.results.Look(t.Context(), w.wsp, w.principal(), a)
					if !ok || got.Err != nil || got.Response.Status != pipeline.StatusOK || got.Response.Screening == nil {
						t.Fatalf("%v %+v", ok, got)
					}
					return string(got.Response.Output), got.Response.Screening.Note
				}
				if reads = now; now == core.OutcomeAllow {
					if out, _ := look(); out != string(done.Output) {
						t.Errorf("still allowed: %s", out)
					}
					reads, writes = core.OutcomeAllow, true // now the write itself isn't
				} else if c.before != "" {
					writes = true // the read filled nothing
				}
				rule := "the-read"
				if writes {
					rule = "the-write"
				}
				if out, note := look(); out != c.want || !strings.Contains(note, rule) || strings.Contains(note, "reported errors") != c.errors {
					t.Errorf("%s, %q; want %s", out, note, c.want)
				}
			})
		}
	}
}

// A rule on a connection counts for a kept result by what the connection is called now.
func TestAKeptResultFollowsItsConnectionOfNow(t *testing.T) {
	w := newWorld(t)
	w.router.Func = okRepo
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		switch {
		case d.Connection.Label == "private":
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"private"}}
		case !dc.Approved:
			return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
		}
		return allowAll(d, dc)
	}
	resp, err := w.call("github.repo.get", repoIn)
	if err != nil || resp.Approval == nil {
		t.Fatalf("not held: %+v %v", resp, err)
	}
	if _, err := w.approveAndExecute(resp.Approval.ID); err != nil {
		t.Fatal(err)
	}
	a, err := w.approvals.Get(t.Context(), w.wsp, resp.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := w.results.Look(t.Context(), w.wsp, w.principal(), a); got.Err != nil {
		t.Fatal(got.Err)
	}
	w.conns.list[0].Ref.Label = "private"
	if got, _ := w.results.Look(t.Context(), w.wsp, w.principal(), a); kelso.CodeOf(got.Err) != problem.PolicyDenied || got.Response.Output != nil {
		t.Errorf("%v, %s", got.Err, got.Response.Output)
	}
}

// A person reads what their agent's call brought by their own rights: the agent's access may be over, and what their own
// device may not do it doesn't get this way either.
func TestAPersonReadsWhatTheirAgentGot(t *testing.T) {
	const withheld = `"` + markers.ReadNotAllowed + `"`
	for name, c := range map[string]struct {
		ops   []string // the device's limits
		scope string   // one that the device lacks
		read  problem.Code
		write string // "": the whole answer
	}{
		"their own right":                       {},
		"the device has limits":                 {ops: []string{"github.issue.list"}, read: problem.PolicyDenied, write: withheld},
		"the device lacks a scope":              {scope: core.ScopeOpsRead, read: problem.InsufficientScope},
		"limits without the read in the answer": {ops: []string{"github.issue.close", "github.repo.get"}, write: withheld},
	} {
		for op, in := range map[string]string{"github.repo.get": `{"owner":"acme","name":"api"}`,
			"github.issue.close": `{"owner":"acme","name":"api","number":3,"reason":"completed"}`} {
			t.Run(name+", "+op, func(t *testing.T) {
				w := newWorld(t)
				w.router.Func = okRepo
				if op != "github.repo.get" {
					w.router.Func = serviceSays(200, closedIssue)
				}
				w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
					switch {
					case !tokens.OpAllowed(d.Principal.Constraints, d.Op.ID, d.Op.Version): // as the policy engine
						return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"hard.constraints_ops"}}
					case d.Principal.ID != "agt_a":
						t.Errorf("the rules are asked about %s", d.Principal.ID)
					case d.Op.ID == op && !dc.Approved:
						return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
					}
					return allowAll(d, dc)
				}
				over := false
				w.p = w.with(func(cfg *pipeline.Config) {
					cfg.Stands = func(_ context.Context, d core.Descriptor) (core.Principal, error) { // as the tokens service
						switch {
						case d.Principal.ID == "agt_a" && over:
							return core.Principal{}, kelso.New(problem.Unauthenticated, "revoked")
						case !tokens.OpAllowed(d.Principal.Constraints, d.Op.ID, d.Op.Version):
							return core.Principal{}, kelso.New(problem.PolicyDenied, "constraints: op")
						case d.Op.Kind == "read" && !d.Principal.HasScope(core.ScopeOpsRead):
							return core.Principal{}, kelso.New(problem.InsufficientScope, core.ScopeOpsRead)
						}
						return d.Principal, nil
					}
				})
				device := w.principal()
				device.ID, device.Kind = "dev_a", ids.KindDevice
				device.Chain.IDs = []core.PrincipalID{w.user, "dev_a"}
				agent := device
				agent.ID, agent.Kind = "agt_a", ids.KindAgent
				agent.Chain.IDs = []core.PrincipalID{w.user, "dev_a", "agt_a"}
				held, err := w.callAs(agent, op, in)
				if err != nil || held.Approval == nil {
					t.Fatalf("held: %v %+v", err, held)
				}
				done, err := w.approveAndExecute(held.Approval.ID)
				if err != nil {
					t.Fatal(err)
				}
				a, err := w.approvals.Get(t.Context(), w.wsp, held.Approval.ID)
				if err != nil {
					t.Fatal(err)
				}
				over = true
				if got, _ := w.results.Look(t.Context(), w.wsp, agent, a); got.Err == nil && string(got.Response.Output) == string(done.Output) {
					t.Error("the agent reads on after its access has ended")
				}
				device.Constraints.Ops = c.ops
				device.Scopes = slices.DeleteFunc(slices.Clone(device.Scopes), func(s string) bool { return s == c.scope })
				got, ok := w.results.Look(t.Context(), w.wsp, device, a)
				if op == "github.repo.get" && c.read != "" {
					if !ok || kelso.CodeOf(got.Err) != c.read || got.Response.Output != nil {
						t.Errorf("%v %+v; want %s", ok, got, c.read)
					}
					return
				}
				want := string(done.Output)
				if op != "github.repo.get" && c.write != "" {
					want = c.write
				}
				if !ok || got.Err != nil || string(got.Response.Output) != want {
					t.Errorf("%v %+v; want %s", ok, got, want)
				}
			})
		}
	}
}

// What the session has read since the call doesn't take the answer away, whether the policy looks at the call or at a read
// that filled its answer: the answer itself may be what tainted it.
func TestATaintedSessionKeepsItsResult(t *testing.T) {
	w := newWorld(t)
	w.router.Func = serviceSays(200, closedIssue)
	session := &sessionTaint{TaintTracker: &fakes.Taints{}, now: core.TaintNone}
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		switch {
		case d.Session.Taint == core.TaintHigh:
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"tainted-" + d.Op.Kind}}
		case d.Op.ID == "github.issue.close" && !dc.Approved:
			return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
		}
		return allowAll(d, dc)
	}
	w.p = w.with(func(cfg *pipeline.Config) {
		stands(cfg)
		cfg.Policy, cfg.Taints = policyTold{w.policy, session}, session
	})
	p := w.principal()
	p.Session = "ws_x"
	held, err := w.callAs(p, "github.issue.close", `{"owner":"acme","name":"api","number":3,"reason":"completed"}`)
	if err != nil || held.Approval == nil {
		t.Fatalf("held: %v %+v", err, held)
	}
	done, err := w.approveAndExecute(held.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	a, err := w.approvals.Get(t.Context(), w.wsp, held.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	session.now = core.TaintHigh
	if got, ok := w.results.Look(t.Context(), w.wsp, p, a); !ok || got.Err != nil || string(got.Response.Output) != string(done.Output) {
		t.Errorf("%v %+v; want %s", ok, got, done.Output)
	}
	if _, err := w.callAs(p, "github.issue.close", `{"owner":"acme","name":"api","number":4,"reason":"completed"}`); err == nil {
		t.Error("the session is not tainted")
	}
}

// visibleTo answers for every connection whether it is seen.
type visibleTo struct {
	core.Membership
	err error
}

func (v visibleTo) Visible(context.Context, core.Principal, core.ConnectionID) (bool, error) {
	return false, v.err
}
