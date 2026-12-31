package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/taint"
)

// What was taken away while a call runs holds for its next request: the call is judged again before each of them, by the
// policy in the database and by what the caller may do now. A write says that it broke off. A change that takes nothing from
// this call doesn't stop it half done.
func TestACallIsJudgedBeforeEachRequest(t *testing.T) {
	deny := core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"now-denied"}}
	for name, c := range map[string]struct {
		policy core.Decision // after the change
		access error
		cause  problem.Code // "": the call goes through
	}{
		"nothing that matters": {policy: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"another"}}},
		"denied":               {policy: deny, cause: problem.PolicyDenied},
		"asks now":             {policy: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"now-asks"}}, cause: problem.PolicyDenied},
		"access ended": {policy: core.Decision{Outcome: core.OutcomeAllow}, access: kelso.New(problem.Unauthenticated, "revoked"),
			cause: problem.Unauthenticated},
	} {
		for _, after := range []int{0, 1} { // requests sent before the change
			t.Run(name+map[int]string{0: ", before the first request", 1: ", between two"}[after], func(t *testing.T) {
				w := newWorldOps(t, nil, []kit.AnyOp{commentTwice(nil)})
				sent, judged := 0, 0
				w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) { sent++; return okComment(req) }
				w.p = w.with(func(cfg *pipeline.Config) {
					cfg.Stands = func(_ context.Context, d core.Descriptor) (core.Principal, error) {
						if judged++; sent >= after && c.access != nil {
							return core.Principal{}, c.access
						}
						p := d.Principal
						p.Roles = []string{"now"}
						return p, nil
					}
				})
				w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
					if judged == 0 || sent < after {
						return allowAll(d, dc)
					}
					if !dc.Latest || !slices.Equal(d.Principal.Roles, []string{"now"}) {
						t.Errorf("judged by a policy that may be old (%v), or for %v", !dc.Latest, d.Principal.Roles)
					}
					return c.policy
				}
				_, err := w.call("github.issue.comment.create", commentIn)
				if c.cause == "" {
					if err != nil || sent != 2 || judged != 2 {
						t.Fatalf("%v, %d sent, judged %d times", err, sent, judged)
					}
					return
				}
				want := c.cause
				if after > 0 {
					want = problem.UnknownOutcome // of the write: one of its requests was answered
				}
				var ke *kelso.Error
				if !errors.As(err, &ke) || ke.Code != want || ke.Sent != (after > 0) || sent != after {
					t.Fatalf("%+v with %d sent; want %s with %d", err, sent, want, after)
				}
				if after > 0 && !strings.Contains(ke.Detail, "the rest was not sent: the call was no longer allowed ("+string(c.cause)+")") {
					t.Errorf("the caller is told %q", ke.Detail)
				}
				entries := w.audit.Entries()
				b, _ := json.Marshal(entries[len(entries)-1].Fields["refusal"])
				var said struct{ Code, Cause problem.Code }
				if _ = json.Unmarshal(b, &said); said.Code != c.cause && said.Cause != c.cause {
					t.Errorf("the entry says %s, want %s", b, c.cause)
				}
			})
		}
	}
}

// An approved call is judged again with its approval, by who claimed it: the policy alone would ask for it once more.
func TestAnApprovedCallIsJudgedWithItsApproval(t *testing.T) {
	for name, refused := range map[string]error{"holds": nil, "no longer": kelso.New(problem.PolicyDenied, "")} {
		t.Run(name, func(t *testing.T) {
			w := newWorldOps(t, nil, []kit.AnyOp{commentTwice(nil)})
			w.p = w.with(func(cfg *pipeline.Config) {
				cfg.Stands = func(context.Context, core.Descriptor) (core.Principal, error) {
					t.Error("judged as a call without an approval")
					return core.Principal{}, nil
				}
			})
			sent := 0
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) { sent++; return okComment(req) }
			editClaim = func(c *core.Claimed) {
				c.Again = func(context.Context, core.ConnectionNow) (core.Principal, error) {
					if sent > 0 {
						return core.Principal{}, refused
					}
					return c.Descriptor.Principal, nil
				}
			}
			t.Cleanup(func() { editClaim = nil })
			resp, err := w.call("github.issue.comment.create", commentIn)
			if err != nil {
				t.Fatal(err)
			}
			_, err = w.approveAndExecute(resp.Approval.ID)
			if refused == nil && (err != nil || sent != 2) || refused != nil && (kelso.CodeOf(err) != problem.UnknownOutcome || sent != 1) {
				t.Errorf("%v, %d sent", err, sent)
			}
		})
	}
}

// stands lets every caller go on as they were.
func stands(cfg *pipeline.Config) {
	cfg.Stands = func(_ context.Context, d core.Descriptor) (core.Principal, error) { return d.Principal, nil }
}

// A caller who loses the connection while a call runs on it sends nothing more there, also with an approval: the rights of an
// access say nothing of whose the connection is, and the policy is judged on the connection as it is now.
func TestARunningCallNeedsItsConnection(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*catalog.Connection)
		cause  problem.Code // "": it goes on
	}{
		"personal, of somebody else": {func(c *catalog.Connection) { c.Ref.Scope, c.Ref.Owner = "personal", "usr_other" }, problem.NotFound},
		"disabled":                   {func(c *catalog.Connection) { c.Status = catalog.StatusDisabled }, problem.SourceForbidden},
		"renamed":                    {func(c *catalog.Connection) { c.Ref.Label = "renamed" }, ""},
	} {
		for _, approved := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", approved"}[approved], func(t *testing.T) {
				w := newWorldOps(t, nil, []kit.AnyOp{commentTwice(nil)})
				w.p = w.with(stands)
				sent, label := 0, ""
				w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
					sent++
					c.change(&w.conns.list[0])
					return okComment(req)
				}
				if !approved {
					w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
						label = d.Connection.Label
						return allowAll(d, dc)
					}
				}
				editClaim = func(cl *core.Claimed) {
					d := cl.Descriptor
					cl.Again = func(ctx context.Context, conn core.ConnectionNow) (core.Principal, error) {
						ref, err := conn(ctx, d)
						label = ref.Label
						return d.Principal, err
					}
				}
				t.Cleanup(func() { editClaim = nil })
				resp, err := w.call("github.issue.comment.create", commentIn)
				if approved && err == nil {
					_, err = w.approveAndExecute(resp.Approval.ID)
				}
				if c.cause == "" {
					if err != nil || sent != 2 || label != "renamed" {
						t.Fatalf("%v, %d sent, judged on %q", err, sent, label)
					}
					return
				}
				var ke *kelso.Error
				if !errors.As(err, &ke) || ke.Code != problem.UnknownOutcome || sent != 1 || !strings.Contains(ke.Detail, string(c.cause)) {
					t.Errorf("%+v, %d sent", err, sent)
				}
			})
		}
	}
}

// A read that a write declares is decided by the policy in the database: one that another gateway has just denied isn't sent on
// the word of this gateway's older copy, though the write itself is still allowed.
func TestADeclaredReadIsDecidedByTheLatestPolicy(t *testing.T) {
	w := newWorldOps(t, nil, []kit.AnyOp{mergeNoLookup(nil)})
	w.p = w.with(stands)
	answerPulls(w)
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if d.Op.ID == "github.pull.get" && dc.Latest {
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"pulls-denied"}}
		}
		return allowAll(d, dc)
	}
	if _, err := w.callAs(w.writeOnly(), "github.pull.merge", mergeInput); kelso.CodeOf(err) != problem.PolicyDenied || len(w.router.Requests) != 0 {
		t.Errorf("%v, %d sent", err, len(w.router.Requests))
	}
}

// A read that a call declares is decided for the caller of now, also in an approved call: what they lost since the call began
// counts for it, though the write itself stays allowed. A read bound to the write needs no right of its own to read.
func TestADeclaredReadIsDecidedForTheCallerOfNow(t *testing.T) {
	const role = "reads-pulls"
	other := mergeNoLookup(nil)
	run := other.Run
	other.Run = func(ctx kit.Ctx, in github.PullMergeIn) (github.Merged, error) {
		var p github.Pull
		ref := github.IssueRef{RepoRef: github.RepoRef{Owner: "acme", Name: "other"}, Number: 3}
		if err := kit.ReadOp(ctx, github.PullGet.ID, github.PullIn{IssueRef: ref, View: kit.View{Fields: kit.FieldsStandard}}, &p); err != nil {
			return github.Merged{}, err
		}
		return run(ctx, in)
	}
	narrow := []string{core.ScopeOpsWrite} // of a token refreshed for writing alone; its access can do more
	for _, c := range []struct {
		lost  string
		lose  func(*core.Principal)
		op    kit.AnyOp
		bound bool
		sent  bool
		token []string // its scopes; nil: all
	}{
		{"nothing", func(*core.Principal) {}, other, false, true, nil},
		{"nothing, a narrow token", func(p *core.Principal) { p.Scopes = append(p.Scopes, core.ScopeOpsRead) }, mergeNoLookup(nil), true, true, narrow},
		{"nothing, a narrow token", func(p *core.Principal) { p.Scopes = append(p.Scopes, core.ScopeOpsRead) }, other, false, false, narrow},
		{"a role", func(p *core.Principal) { p.Roles = nil }, mergeNoLookup(nil), true, false, nil},
		{"a role", func(p *core.Principal) { p.Roles = nil }, other, false, false, nil},
		{"a role, so the read asks", func(p *core.Principal) { p.Roles = []string{"asks"} }, mergeNoLookup(nil), true, true, nil},
		{"a role, so the read asks", func(p *core.Principal) { p.Roles = []string{"asks"} }, other, false, false, nil},
		{"ops:read", func(p *core.Principal) { p.Scopes = []string{core.ScopeOpsWrite} }, mergeNoLookup(nil), true, true, nil},
		{"ops:read", func(p *core.Principal) { p.Scopes = []string{core.ScopeOpsWrite} }, other, false, false, nil},
		{"the read op", func(p *core.Principal) { p.Constraints.Ops = []string{"github.pull.merge"} }, mergeNoLookup(nil), true, true, nil},
		{"the read op", func(p *core.Principal) { p.Constraints.Ops = []string{"github.pull.merge"} }, other, false, false, nil},
	} {
		for _, approved := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, bound %v, approved %v", c.lost, c.bound, approved), func(t *testing.T) {
				w := newWorldOps(t, nil, []kit.AnyOp{c.op})
				answerPulls(w)
				now := func(p core.Principal) core.Principal {
					p.Session = "ws_next" // renewed meanwhile
					c.lose(&p)
					return p
				}
				w.p = w.with(func(cfg *pipeline.Config) {
					cfg.Stands = func(_ context.Context, d core.Descriptor) (core.Principal, error) { return now(d.Principal), nil }
				})
				w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
					if d.Session.ID != "ws_x" {
						t.Errorf("%s is decided in the session %q", d.Op.ID, d.Session.ID)
					}
					switch {
					case d.Op.ID == "github.pull.get" && slices.Contains(d.Principal.Roles, "asks"):
						return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"pulls-ask"}}
					case d.Op.ID == "github.pull.get" && !slices.Contains(d.Principal.Roles, role):
						return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"pulls-by-role"}}
					case d.Op.Kind == "write" && approved:
						return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes-ask"}}
					}
					return allowAll(d, dc)
				}
				editClaim = func(cl *core.Claimed) {
					p := now(cl.Descriptor.Principal)
					cl.Again = func(context.Context, core.ConnectionNow) (core.Principal, error) { return p, nil }
				}
				t.Cleanup(func() { editClaim = nil })
				p := w.principal()
				p.Roles, p.Session = []string{role}, "ws_x"
				if c.token != nil {
					p.Scopes = slices.Clone(c.token)
				}
				resp, err := w.callAs(p, "github.pull.merge", mergeInput)
				if approved && c.token != nil && !c.sent {
					if err == nil {
						t.Error("held, though its plan needs a read that the token may not make")
					}
					return
				}
				if approved {
					if err != nil || resp.Approval == nil {
						t.Fatalf("held: %v", err)
					}
					w.router.Requests = nil // what its preview read
					_, err = w.approveAndExecute(resp.Approval.ID)
				}
				if c.sent && (err != nil || len(w.router.Requests) < 2) || !c.sent && (err == nil || len(w.router.Requests) != 0) {
					t.Errorf("%v, %d sent", err, len(w.router.Requests))
				}
			})
		}
	}
}

// A caller whose access is over while a call prepares itself makes no read any more, and is told so.
func TestADeclaredReadNeedsACaller(t *testing.T) {
	w := newWorldOps(t, nil, []kit.AnyOp{mergeNoLookup(nil)})
	answerPulls(w)
	w.policy.Func = allowAll
	w.p = w.with(func(cfg *pipeline.Config) {
		cfg.Stands = func(context.Context, core.Descriptor) (core.Principal, error) {
			return core.Principal{}, kelso.New(problem.Unauthenticated, "revoked")
		}
	})
	if _, err := w.callAs(w.principal(), "github.pull.merge", mergeInput); kelso.CodeOf(err) != problem.Unauthenticated || len(w.router.Requests) != 0 {
		t.Errorf("%v, %d sent", err, len(w.router.Requests))
	}
}

// Whichever check of the signer stops a write half done, its caller learns that the rest was not sent and why. A check without
// an answer took nothing away from them.
func TestAStoppedWriteSaysWhy(t *testing.T) {
	for code, why := range map[problem.Code]string{
		problem.WorkspaceSuspended: "the call was no longer allowed (workspace_suspended)",
		problem.Transient:          "kelso couldn't check whether the call was still allowed",
	} {
		t.Run(string(code), func(t *testing.T) {
			w := newWorldOps(t, nil, []kit.AnyOp{commentTwice(nil)})
			w.p = w.with(stands)
			w.policy.Func = allowAll
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				w.signer.stop.Store(kelso.New(code, ""))
				return okComment(req)
			}
			_, err := w.call("github.issue.comment.create", commentIn)
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != problem.UnknownOutcome || !strings.Contains(ke.Detail, "the rest was not sent: "+why) {
				t.Errorf("%+v", err)
			}
		})
	}
}

// A rule can ask for a session. A call that has one keeps it while it runs.
func TestARunningCallKeepsItsSession(t *testing.T) {
	w := newWorldOps(t, nil, []kit.AnyOp{commentTwice(nil)})
	w.p = w.with(stands)
	sent := 0
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) { sent++; return okComment(req) }
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if d.Session.ID == "" {
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"needs-session"}}
		}
		return allowAll(d, dc)
	}
	p := w.principal()
	p.Session = "ws_x"
	in, _ := json.Marshal(commentIn)
	if _, err := w.callAs(p, "github.issue.comment.create", string(in)); err != nil || sent != 2 {
		t.Errorf("%v, %d sent", err, sent)
	}
}

// sessionTaint is what every session has read so far.
type sessionTaint struct {
	core.TaintTracker
	now core.Taint
}

func (s *sessionTaint) Current(context.Context, core.WorkspaceID, core.SessionID) (core.Taint, error) {
	return s.now, nil
}

// policyTold decides as the inner policy, with the session's taint (taint.Engine).
type policyTold struct {
	*fakes.PolicyEngine
	taints core.TaintTracker
}

func (p policyTold) Decide(ctx context.Context, d core.Descriptor, dc core.DecisionContext) core.Decision {
	return taint.Engine{Inner: p.PolicyEngine, Taints: p.taints}.Decide(ctx, d, dc)
}

// What another call of the session reads meanwhile doesn't leave a write half done: its input was fixed before.
func TestAParallelReadDoesNotStopAWrite(t *testing.T) {
	w := newWorldOps(t, nil, []kit.AnyOp{commentTwice(nil)})
	sent := 0
	session := &sessionTaint{now: core.TaintNone}
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		sent++
		session.now = core.TaintHigh // another call read a stranger's text
		return okComment(req)
	}
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if d.Op.Kind == "write" && d.Session.Taint == core.TaintHigh {
			return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"tainted"}}
		}
		return allowAll(d, dc)
	}
	w.p = w.with(func(cfg *pipeline.Config) {
		stands(cfg)
		cfg.Policy = policyTold{w.policy, session}
	})
	p := w.principal()
	p.Session = "ws_x"
	in, _ := json.Marshal(commentIn)
	if _, err := w.callAs(p, "github.issue.comment.create", string(in)); err != nil || sent != 2 {
		t.Errorf("%v, %d sent", err, sent)
	}
	if _, err := w.callAs(p, "github.issue.comment.create", string(in)); err != nil || sent != 2 {
		t.Errorf("the next call isn't asked about: %v, %d sent", err, sent)
	}
}
