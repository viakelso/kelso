package pipeline_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/kit/longread"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/pkg/manifest"
)

type repoReadIn struct {
	Owner string `json:"owner" kelso:"summary,target" doc:"The owner"`
	Name  string `json:"name" kelso:"summary,target" doc:"The repository"`
	longread.Input
}

// repoRead stands in for github.issue.list: a long read that gives one issue a page, three in all, with two requests each.
func repoRead() kit.AnyOp {
	const id, path = "github.issue.list", "/repos/{owner}/{name}/issues"
	reader := func(in repoReadIn) longread.Reader[int] {
		return longread.Reader[int]{Op: id, Place: longread.Place{Type: "github.repo", ID: in.Owner + "/" + in.Name},
			Begin: func(longread.Window) (int, error) { return 1, nil },
			Step: func(t *longread.Turn[int]) error {
				n := t.State()
				for range 2 {
					if err := t.Do(t.Request("GET", path, kit.Path(in.Owner, in.Name), kit.Query("page", n)), nil); err != nil {
						return err
					}
				}
				err := t.Give(longread.Item{Type: "github.issue", ID: fmt.Sprint(n), Kind: "issue", At: t.Window().Since}, n+1, "")
				if err == nil && n == 3 {
					t.End(t.Window().Until)
				}
				return err
			}}
	}
	return kit.Op[repoReadIn, longread.Output]{ID: id, Version: 1, Title: "Read a repository",
		Summary: "Read {owner}/{name} since {since}",
		Run: func(ctx kit.Ctx, in repoReadIn) (longread.Output, error) {
			return longread.Read(ctx, in.Input, reader(in))
		},
		Preview: func(ctx kit.Ctx, in repoReadIn) (kit.Preview, error) {
			return longread.Preview(ctx, in.Input, reader(in))
		}}
}

// readWorld is a world with repoRead whose policy asks for every read, and the input of a read.
func readWorld(t *testing.T) (*world, map[string]any) {
	t.Helper()
	w := newWorldOps(t, func(c *catalog.Connection) { c.Ref.AccountKey = "ann" }, []kit.AnyOp{repoRead()}, func(m *manifest.Manifest) {
		for i := range m.Ops {
			if o := &m.Ops[i]; o.ID == "github.issue.list" {
				o.LongRead, o.Background, o.Identity = true, true, nil
				o.Content = &manifest.ContentMap{FreeText: []string{"items[*].text"}}
			}
		}
	})
	w.approvals.CountGrants = true
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"reads-ask"}}
	}
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200, BodySize: 2,
				Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "application/json"}}}}, Body: []byte("[]")}, nil
	}
	return w, map[string]any{"owner": "acme", "name": "api", "limit": 1,
		"since": time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)}
}

func pageOf(t *testing.T, r pipeline.CallResponse, err error) longread.Output {
	t.Helper()
	if err != nil || r.Status != pipeline.StatusOK {
		t.Fatalf("a page: %v, status %q", err, r.Status)
	}
	var out longread.Output
	if err := json.Unmarshal(r.Output, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func input(in map[string]any, kv ...any) map[string]any {
	out := map[string]any{}
	for k, v := range in {
		out[k] = v
	}
	for ; len(kv) > 1; kv = kv[2:] {
		out[kv[0].(string)] = kv[1]
	}
	return out
}

func (w *world) heldPage(in map[string]any) core.ApprovalID {
	w.t.Helper()
	n := len(w.router.Requests)
	r, err := w.call("github.issue.list", in)
	if err != nil || r.Status != pipeline.StatusApprovalRequired || len(r.Output) != 0 {
		w.t.Fatalf("not held: %v %+v", err, r)
	}
	if len(w.router.Requests) != n {
		w.t.Fatal("a request left without an approval")
	}
	return r.Approval.ID
}

// One approval holds for every page of its read. The approver sees and signs how far back it goes.
func TestOneApprovalForAWholeRead(t *testing.T) {
	w, in := readWorld(t)
	id := w.heldPage(in)
	a, err := w.approvals.Get(t.Context(), w.wsp, id)
	if err != nil || a.Bind["place"] != "github.repo acme/api" || a.Bind["since"] != in["since"] ||
		!strings.Contains(a.Preview.Text, in["since"].(string)) || !strings.Contains(strings.Join(a.Preview.RiskNotes, " "), "whole read") {
		t.Fatalf("the approval names %v: %+v (%v)", a.Bind, a.Preview, err)
	}
	r, err := w.approveAndExecute(id)
	first := pageOf(t, r, err)
	r, err = w.call("github.issue.list", input(in, "cursor", first.Next, "limit", 1))
	second := pageOf(t, r, err)
	r, err = w.call("github.issue.list", input(in, "cursor", second.Next))
	third := pageOf(t, r, err)
	if first.Next == "" || second.Next == "" || third.Next != "" || third.Items[0].ID != "3" {
		t.Fatalf("pages %+v %+v %+v", first, second, third)
	}
	covered := 0
	for _, e := range w.audit.Entries() {
		if e.Fields["read_approval"] == string(id) {
			covered++
		}
	}
	if covered != 2 {
		t.Fatalf("%d entries name the approval of the read, want 2", covered)
	}
	// The read is over: none of its cursors goes on without a person.
	w.heldPage(input(in, "cursor", second.Next))
}

// The approval covers nothing but the pages that follow from its first one: not the read begun anew, not another read or
// another place with its cursor, not a cursor from a read that needed no approval, and not somebody else.
func TestApprovalOfAReadCoversNoOther(t *testing.T) {
	w, in := readWorld(t)
	ask := w.policy.Func
	w.policy.Func = nil
	r, err := w.call("github.issue.list", in)
	free := pageOf(t, r, err)
	w.policy.Func = ask

	w.heldPage(input(in, "cursor", free.Next))
	r, err = w.approveAndExecute(w.heldPage(in))
	first := pageOf(t, r, err)
	w.heldPage(in)

	sent := len(w.router.Requests)
	refused := func(what string, in map[string]any) {
		t.Helper()
		if _, err := w.call("github.issue.list", in); kelso.CodeOf(err) != problem.CursorInvalid || len(w.router.Requests) != sent {
			t.Fatalf("%s: %v, %d requests", what, err, len(w.router.Requests)-sent)
		}
	}
	refused("another place", input(in, "cursor", first.Next, "name", "web"))
	refused("another time", input(in, "cursor", first.Next, "since", "2020-01-01T00:00:00Z"))
	raw := func(c string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(c, "kc1."))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	named, plain := raw(first.Next), raw(free.Next)
	moved := append(named[:5+int(named[4]):5+int(named[4])], plain...)
	refused("the approval's name on another cursor", input(in, "cursor", "kc1."+base64.RawURLEncoding.EncodeToString(moved)))

	other := w.principal()
	other.ID, other.Chain.IDs = "usr_other", []core.PrincipalID{"usr_other"}
	b, _ := json.Marshal(input(in, "cursor", first.Next))
	if r, err := w.p.Call(t.Context(), pipeline.CallRequest{Principal: other, Connection: "work-github", Op: "github.issue.list",
		Input: b}); err != nil || r.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("somebody else: %v %+v", err, r)
	}
}

// Every page has its own decision: a rule that forbids the read holds from the next page on, and after a page that needed
// no approval the read is still covered.
func TestRulesHoldForEachPageOfARead(t *testing.T) {
	w, in := readWorld(t)
	ask := w.policy.Func
	r, err := w.approveAndExecute(w.heldPage(in))
	first := pageOf(t, r, err)
	next := input(in, "cursor", first.Next)

	sent := len(w.router.Requests)
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-reads"}, DenyCode: "policy_denied"}
	}
	if _, err := w.call("github.issue.list", next); kelso.CodeOf(err) != problem.PolicyDenied || len(w.router.Requests) != sent {
		t.Fatalf("a forbidden page: %v", err)
	}
	w.policy.Func = nil
	r, err = w.call("github.issue.list", next)
	second := pageOf(t, r, err)
	w.policy.Func = ask
	r, err = w.call("github.issue.list", input(in, "cursor", second.Next))
	pageOf(t, r, err)
}

// The approval is for the account that the connection had when the person was asked. When another one is behind it, the next
// page asks, and a page under way sends nothing more.
func TestApprovalOfAReadIsForItsAccount(t *testing.T) {
	w, in := readWorld(t)
	w.p = w.with(stands)
	account := func(key string) { w.conns.list[0].Ref.AccountKey = key }
	r, err := w.approveAndExecute(w.heldPage(in))
	next := input(in, "cursor", pageOf(t, r, err).Next)

	account("bob")
	w.heldPage(next)
	account("ann")

	answer, sent := w.router.Func, len(w.router.Requests)
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		account("bob")
		return answer(req)
	}
	if _, err := w.call("github.issue.list", next); kelso.CodeOf(err) != problem.PolicyDenied || len(w.router.Requests) != sent+1 {
		t.Fatalf("another account during the page: %v, %d requests", err, len(w.router.Requests)-sent)
	}
	w.router.Func = answer
	account("ann")
	r, err = w.call("github.issue.list", next)
	pageOf(t, r, err)
}

// Two accounts that kelso doesn't know look the same, so then an approval is for one page, and says so.
func TestApprovalOfAnUnknownAccountIsForOnePage(t *testing.T) {
	w, in := readWorld(t)
	w.conns.list[0].Ref.AccountKey = ""
	id := w.heldPage(in)
	a, err := w.approvals.Get(t.Context(), w.wsp, id)
	if err != nil || a.Bind["since"] != in["since"] || strings.Contains(strings.Join(a.Preview.RiskNotes, " "), "whole read") {
		t.Fatalf("the approval names %v: %+v (%v)", a.Bind, a.Preview, err)
	}
	r, err := w.approveAndExecute(id)
	w.heldPage(input(in, "cursor", pageOf(t, r, err).Next))
}
