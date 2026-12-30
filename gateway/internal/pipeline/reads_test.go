package pipeline_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/screen"
)

// github.pull.merge through the real pipeline and op runtime: the merge is held with a preview of the pull request's
// current state and a binding of the merge request itself, approved, and executed once. The pull request is read only
// by declared reads of github.pull.get, each audited under the call; the call's own execution is the merge alone.
func TestPullMergeHeldApprovedExecuted(t *testing.T) {
	const head = "1111111111111111111111111111111111111111"
	w := newWorld(t)
	pull := `{"number":3,"title":"Add retry","state":"open","draft":false,"merged":false,"mergeable":true,` +
		`"head":{"ref":"retry","sha":"` + head + `"},"base":{"ref":"main"},"user":{"login":"octo"},"commits":2,"changed_files":1}`
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		h := req.Exec.GetHttp()
		status, body := 404, `{"message":"Not Found"}`
		switch {
		case h.GetMethod() == "GET" && h.GetUrl() == "https://api.github.com/repos/acme/api/pulls/3":
			status, body = 200, pull
		case h.GetMethod() == "PUT" && h.GetUrl() == "https://api.github.com/repos/acme/api/pulls/3/merge":
			status, body = 200, `{"sha":"f00dfeedf00dfeedf00dfeedf00dfeedf00dfeed","merged":true}`
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: uint32(status)}}, Body: []byte(body)}, nil
	}
	ks := grant.Keyset{V: 1, Wsp: string(w.wsp), Keys: []grant.KeysetKey{{Kid: w.signer.kid, Alg: grant.AlgEd25519, Pub: w.pub}}}
	grants := func() []grant.Grant {
		var out []grant.Grant
		for _, r := range w.router.Requests {
			g, err := grant.Verify(r.Exec.GetGrant(), ks)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, g)
		}
		return out
	}

	resp, err := w.call("github.pull.merge", map[string]any{"owner": "acme", "name": "api", "number": 3, "base": "main",
		"sha": head})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != pipeline.StatusApprovalRequired || resp.Approval == nil {
		t.Fatalf("status %s", resp.Status)
	}
	// Held: the plan's and the preview's reads, nothing else.
	gs := grants()
	if len(gs) != 2 {
		t.Fatalf("%d requests before the approval, want the plan's and the preview's reads", len(gs))
	}
	for _, g := range gs {
		if g.Act.Op != "github.pull.get@1" || g.Cls.Kind != "read" || g.Call != string(resp.Call) {
			t.Fatalf("held: sent %s (%s) for %s", g.Act.Op, g.Cls.Kind, g.Call)
		}
	}
	a, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.Preview.Text, `"Add retry"`) || !strings.Contains(a.Preview.Text, "2 commits") {
		t.Fatalf("preview %+v", a.Preview)
	}
	// The binding is the merge's: its route parameters (bh pins sha and merge_method in the body); only base, which
	// no request carries, is shown as unbound.
	if a.Bind["owner"] != "acme" || a.Bind["name"] != "api" || a.Bind["number"] != "3" {
		t.Fatalf("bind %v", a.Bind)
	}
	for _, n := range a.Preview.RiskNotes {
		if strings.HasPrefix(n, pipeline.UnboundNotePrefix) && n != pipeline.UnboundNotePrefix+pipeline.UnboundNote("base") {
			t.Fatalf("risk note %q", n)
		}
	}

	other := w.principal()
	other.ID = "usr_approver"
	other.Chain.IDs = []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(context.Background(), other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	done, err := w.p.ExecuteApproved(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != pipeline.StatusOK || !strings.Contains(string(done.Output), `"merged":true`) {
		t.Fatalf("executed: %s %s", done.Status, done.Output)
	}
	gs = grants()
	if len(gs) != 4 || gs[2].Act.Op != "github.pull.get@1" || gs[3].Act.Op != "github.pull.merge@1" ||
		gs[3].Cls.Kind != "write" || gs[3].Call != string(resp.Call) {
		t.Fatalf("executed: %d grants", len(gs))
	}

	// Audit: three declared reads (plan, preview, check) under the call, and the call's entry lists the merge only.
	var reads []string
	completed := 0
	for _, e := range w.audit.Entries() {
		switch e.Event {
		case opruntime.EventRead:
			if e.Fields["call"] != string(resp.Call) {
				t.Fatalf("read entry of call %v", e.Fields["call"])
			}
			reads = append(reads, e.Fields["read"].(map[string]any)["purpose"].(string))
		case "call.completed":
			completed++
			if e.Fields["grant"] != hex.EncodeToString(gs[3].Gid) || e.Fields["grants"] != nil {
				t.Fatalf("call entry grants %v %v", e.Fields["grant"], e.Fields["grants"])
			}
		}
	}
	// Plus the repo_id lookup (a declared read of github.repo.get) at each Describe: the call's and the one before the
	// approved call runs.
	if strings.Join(reads, ",") != "lookup,plan,preview,lookup,check" || completed != 1 {
		t.Fatalf("reads %v, completed %d", reads, completed)
	}
	if w.repos.lookupCount() != 2 {
		t.Fatalf("%d repo_id lookups", w.repos.lookupCount())
	}
	for _, r := range w.repos.lookups {
		g, err := grant.Verify(r.Exec.GetGrant(), ks)
		if err != nil || g.Act.Op != "github.repo.get@1" || g.Cls.Kind != "read" || g.Call != string(resp.Call) ||
			!slices.Equal(g.Dec.Rules, []string{"kelso.read.lookup"}) {
			t.Fatalf("lookup grant %+v %v", g, err)
		}
	}
}

// A declared read, a download's or a write's read, and a preview are screened under the settings of the caller's workspace,
// also when no caller is in the context.
func TestScreeningNamesTheCallersWorkspace(t *testing.T) {
	w := newWorld(t)
	var under []core.WorkspaceID
	w.filter.Under = func(wsp core.WorkspaceID) { under = append(under, wsp) }
	ctx, out := context.Background(), json.RawMessage(`{"title":"x"}`)
	for name, screened := range map[string]func() error{
		"declared read": func() error {
			_, err := w.p.ScreenRead(ctx, w.principal(), w.conn.Ref.ID, "github.pull.get", 1, out)
			return err
		},
		"read of a download or write": func() error {
			return w.p.RefuseFilteredItem(ctx, w.principal(), w.conn.Ref.ID, "github.pull.get", 1, out)
		},
		"preview": func() error {
			_, err := w.call("github.issue.comment.create", map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "x"})
			return err
		},
	} {
		under = nil
		if err := screened(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(under) == 0 || slices.ContainsFunc(under, func(wsp core.WorkspaceID) bool { return wsp != w.wsp }) {
			t.Errorf("%s: screened under %q, want %s", name, under, w.wsp)
		}
	}
}

// ScreenRead screens a declared op read for a preview as a call of the read op would be: through the op's field map
// and the connection's rules in the content filter, only for an op the principal can resolve on the connection.
func TestScreenRead(t *testing.T) {
	w := newWorld(t)
	var seen []string
	w.filter.Func = func(c screen.Connection, op screen.Op, _ screen.FieldMap, out []byte) (screen.FilteredOutput, screen.Screening) {
		seen = append(seen, op.ID)
		return screen.FilteredOutput{JSON: []byte(strings.ReplaceAll(string(out), "Add retry", "[withheld]"))},
			screen.Screening{Pipeline: "test"}
	}
	out, err := w.p.ScreenRead(context.Background(), w.principal(), w.conn.Ref.ID, "github.pull.get", 1,
		json.RawMessage(`{"title":"Add retry"}`))
	if err != nil || string(out) != `{"title":"[withheld]"}` || len(seen) != 1 || seen[0] != "github.pull.get" {
		t.Fatalf("screened %s %v %v", out, err, seen)
	}
	// An op the principal can't resolve on the connection: an error (the preview fails closed), nothing screened.
	for _, c := range []struct {
		con core.ConnectionID
		op  string
	}{{w.conn.Ref.ID, "github.nothing.get"}, {"con_other", "github.pull.get"}} {
		if _, err := w.p.ScreenRead(context.Background(), w.principal(), c.con, c.op, 1, json.RawMessage(`{}`)); err == nil {
			t.Fatalf("%s on %s: screened", c.op, c.con)
		}
	}
	if len(seen) != 1 {
		t.Fatalf("screened %v", seen)
	}
}

// A write's declared read is decided by policy on the read op (as a pre-decision, write_reads_test.go): policy that
// denies github.pull.get or denies it by the masking guard or the taint gate refuses the merge's reads, so the merge is
// never held on content or state the requester couldn't read, and each refusal is audited with the policy's code. Ask
// permits the read bound to the merge's repository. Policy sees the read op's own descriptor: its op, the requester and
// its canonical targets.
func TestDeclaredReadsFollowPolicy(t *testing.T) {
	const head = "1111111111111111111111111111111111111111"
	pull := `{"number":3,"title":"Add retry","state":"open","draft":false,"merged":false,"mergeable":true,` +
		`"head":{"ref":"retry","sha":"` + head + `"},"base":{"ref":"main"},"user":{"login":"octo"}}`
	in := map[string]any{"owner": "acme", "name": "api", "number": 3, "base": "main", "sha": head}
	cases := []struct {
		name string
		read core.Decision // the decision on github.pull.get
		code string        // the audited refusal code; "" when the read is allowed
	}{
		{"allow", core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"reads"}}, ""},
		{"deny", core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-pulls"}}, "policy_denied"},
		{"ask", core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask-pulls"}}, ""},
		{"masking guard", core.Decision{Outcome: core.OutcomeDeny, DenyCode: "masking_required"}, "masking_required"},
		{"taint gate", core.Decision{Outcome: core.OutcomeDeny, DenyCode: "taint_denied"}, "taint_denied"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
					Http: &brokerv1.HttpResponse{Status: 200}}, Body: []byte(pull)}, nil
			}
			var seen []core.Descriptor
			w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
				if d.Op != nil && d.Op.ID == "github.pull.get" {
					seen = append(seen, d)
					return c.read
				}
				if d.Op != nil && d.Op.ID == "github.repo.get" { // the merge's repo_id lookup
					return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"repo-reads"}}
				}
				return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes-ask"},
					Approvers: core.ApproverSpec{Users: []core.UserID{core.UserID(d.Principal.Root())}}, ExpiresIn: time.Hour}
			}
			resp, err := w.call("github.pull.merge", in)
			if len(seen) == 0 || seen[0].Principal.ID != w.user || strings.Join(seen[0].Targets["repo"], ",") != "acme/api" {
				t.Fatalf("policy saw %+v", seen)
			}
			var refusals []string
			for _, e := range w.audit.Entries() {
				if e.Event == opruntime.EventReadRefused {
					refusals = append(refusals, e.Fields["refusal"].(map[string]any)["code"].(string))
				}
			}
			if c.code == "" {
				if err != nil || resp.Status != pipeline.StatusApprovalRequired || len(refusals) != 0 {
					t.Fatalf("allowed read: %v %s, refusals %v", err, resp.Status, refusals)
				}
				return
			}
			if kelso.CodeOf(err) != problem.PolicyDenied || len(w.router.Requests) != 0 || len(refusals) == 0 ||
				refusals[0] != c.code {
				t.Fatalf("refused read: %v, %d sent, refusals %v", err, len(w.router.Requests), refusals)
			}
		})
	}
}

// The merge preview's content is read as github.pull.get (kit.ReadOp) and screened as that op's output: a data rule
// scoped to github.pull.get that withholds the title withholds it from the approver too.
func TestMergePreviewScreenedAsPullGet(t *testing.T) {
	const head = "1111111111111111111111111111111111111111"
	w := newWorld(t)
	pull := `{"number":3,"title":"Add retry","state":"open","draft":false,"merged":false,"mergeable":true,` +
		`"head":{"ref":"retry","sha":"` + head + `"},"base":{"ref":"main"},"user":{"login":"octo"},"commits":2}`
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200}}, Body: []byte(pull)}, nil
	}
	var screened []string
	w.filter.Func = func(_ screen.Connection, op screen.Op, _ screen.FieldMap, out []byte) (screen.FilteredOutput, screen.Screening) {
		screened = append(screened, op.ID)
		if op.ID == "github.pull.get" { // the rule is the read op's, not the merge's
			out = []byte(strings.ReplaceAll(string(out), "Add retry", "[withheld by rule]"))
		}
		return screen.FilteredOutput{JSON: out}, screen.Screening{Pipeline: "test"}
	}
	resp, err := w.call("github.pull.merge", map[string]any{"owner": "acme", "name": "api", "number": 3, "base": "main",
		"sha": head})
	if err != nil || resp.Approval == nil {
		t.Fatalf("%v %+v", err, resp)
	}
	a, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(a.Preview.Text, "Add retry") || !strings.Contains(a.Preview.Text, "[withheld by rule]") ||
		!strings.Contains(a.Preview.Text, "2 commits") {
		t.Fatalf("preview %q", a.Preview.Text)
	}
	if !slices.Contains(screened, "github.pull.get") {
		t.Fatalf("screened as %v", screened)
	}
}

// A target a canonicaliser resolved with a lookup is bound to the execution: the approved call is described again
// before it runs, and if a target now resolves to something else (an alias re-pointed between the approval and the
// execution) the approved call fails with conflict and the write is never sent.
func TestApprovedCallRefusedWhenALookupResolvesElsewhere(t *testing.T) {
	const head = "1111111111111111111111111111111111111111"
	// A stand-in github.pull.merge whose repo target is resolved by a lookup: the repository the pull request's
	// head branch names (as a canonicaliser resolving an alias to a stable id would).
	merge := github.PullMerge
	merge.Targets = kit.Targets{"repo": func(ctx kit.Ctx, v string) (string, error) {
		var p struct {
			Head struct {
				Ref string `json:"ref"`
			} `json:"head"`
		}
		err := kit.Read(ctx, "github.pull.get", ctx.Request("GET", "/repos/{owner}/{name}/pulls/{number}",
			kit.Path("acme", "api", 3), kit.Header("Accept", "application/vnd.github+json"),
			kit.Header("X-GitHub-Api-Version", github.APIVersion)), &p)
		return "acme/" + p.Head.Ref, err
	}}
	w := newWorldOps(t, nil, []kit.AnyOp{merge})
	ref := "retry"
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		h := req.Exec.GetHttp()
		body := `{"number":3,"title":"Add retry","state":"open","mergeable":true,"head":{"ref":"` + ref + `","sha":"` + head +
			`"},"base":{"ref":"main"},"user":{"login":"octo"}}`
		if h.GetMethod() == "PUT" {
			body = `{"sha":"f00d","merged":true}`
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200}}, Body: []byte(body)}, nil
	}
	approveAndRun := func() (pipeline.CallResponse, error) {
		resp, err := w.call("github.pull.merge", map[string]any{"owner": "acme", "name": "api", "number": 3, "base": "main",
			"sha": head})
		if err != nil || resp.Approval == nil {
			t.Fatalf("%v %+v", err, resp)
		}
		other := w.principal()
		other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
		if _, err := w.approvals.Decide(context.Background(), other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
			Verdict: "approve", Evidence: []byte{1}}); err != nil {
			t.Fatal(err)
		}
		ref = "renamed" // re-pointed after the approval
		return w.p.ExecuteApproved(context.Background(), w.wsp, resp.Approval.ID)
	}
	puts := func() int {
		n := 0
		for _, r := range w.router.Requests {
			if r.Exec.GetHttp().GetMethod() == "PUT" {
				n++
			}
		}
		return n
	}
	if _, err := approveAndRun(); kelso.CodeOf(err) != problem.Conflict || puts() != 0 {
		t.Fatalf("re-pointed target: %v, %d merges sent", err, puts())
	}
	// Unchanged, the same call runs.
	ref = "retry"
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		h := req.Exec.GetHttp()
		body := `{"number":3,"title":"Add retry","state":"open","mergeable":true,"head":{"ref":"retry","sha":"` + head +
			`"},"base":{"ref":"main"},"user":{"login":"octo"}}`
		if h.GetMethod() == "PUT" {
			body = `{"sha":"f00d","merged":true}`
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200}}, Body: []byte(body)}, nil
	}
	if done, err := approveAndRun(); err != nil || done.Status != pipeline.StatusOK || puts() != 1 {
		t.Fatalf("unchanged target: %v %s, %d merges", err, done.Status, puts())
	}
}

// A held write whose plan finds nothing to send (a field update whose fields already have their values) runs at
// once without an approval: no approval is asked for, only reads are sent, and its log says no_write. One whose fields
// differ is held.
func TestNothingToSendNeedsNoApproval(t *testing.T) {
	const name = "api"
	for _, c := range []struct {
		title string
		held  bool
	}{{"Add retry", false}, {"Retry on 503", true}} {
		w := newWorld(t)
		issue := `{"id":42,"number":7,"title":"Add retry","state":"open","body":"","labels":[],"assignees":[],` +
			`"user":{"login":"octo"},"updated_at":"2026-01-15T09:30:00Z"}`
		w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			h := req.Exec.GetHttp()
			status, body := 404, `{"message":"Not Found"}`
			switch {
			case h.GetMethod() == "GET" && h.GetUrl() == "https://api.github.com/repos/acme/"+name+"/issues/7":
				status, body = 200, issue
			case h.GetMethod() == "GET" && h.GetUrl() == "https://api.github.com/repos/acme/"+name:
				status, body = 200, `{"id":1296269,"full_name":"acme/`+name+`","permissions":{"push":true}}`
			}
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
				Http: &brokerv1.HttpResponse{Status: uint32(status)}}, Body: []byte(body)}, nil
		}
		resp, err := w.call("github.issue.update", map[string]any{"owner": "acme", "name": name, "number": 7,
			"fields": map[string]any{"title": c.title}, "if_updated_at": "2026-01-15T09:30:00Z"})
		if err != nil {
			t.Fatalf("%s: %v", c.title, err)
		}
		if c.held {
			if resp.Status != pipeline.StatusApprovalRequired {
				t.Fatalf("%s: status %s", c.title, resp.Status)
			}
			continue
		}
		if resp.Status != pipeline.StatusOK || resp.Approval != nil {
			t.Fatalf("%s: status %s, approval %v", c.title, resp.Status, resp.Approval)
		}
		for _, r := range w.router.Requests {
			if m := r.Exec.GetHttp().GetMethod(); m != "GET" {
				t.Fatalf("%s: sent %s %s", c.title, m, r.Exec.GetHttp().GetUrl())
			}
		}
		var logged bool
		for _, e := range w.audit.Entries() {
			if e.Event == "call.completed" && e.Fields["no_write"] == true {
				logged = true
			}
		}
		if !logged {
			t.Fatalf("%s: no call.completed with no_write: %+v", c.title, w.audit.Entries())
		}
	}
}

// A write whose plan sends nothing runs without an approval only when each of its declared reads is the caller's
// own outright allow (ops:read, the token's op constraints, an allow of the read op): with the read asked for, or
// left out of the token's ops, the no-op is held like any write and its answer carries none of what the reads saw;
// with the read denied, it is refused.
func TestNothingToSendReadsAreTheCallersOwn(t *testing.T) {
	const body = "secret plans for the release"
	issue := `{"id":42,"number":7,"title":"Add retry","state":"open","body":"` + body + `","labels":[],"assignees":[],` +
		`"user":{"login":"octo"},"updated_at":"2026-01-15T09:30:00Z"}`
	for _, c := range []struct {
		name   string
		read   core.Outcome // the decision on github.issue.get
		ops    []string     // the token's op constraints; nil for none
		status string       // the call's status; "" for policy_denied
	}{
		{"allow", core.OutcomeAllow, nil, pipeline.StatusOK},
		{"ask", core.OutcomeAsk, nil, pipeline.StatusApprovalRequired},
		{"deny", core.OutcomeDeny, nil, ""},
		{"not in the token's ops", core.OutcomeAllow, []string{"github.issue.update", "github.repo.get"}, pipeline.StatusApprovalRequired},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				h := req.Exec.GetHttp()
				status, b := 404, `{"message":"Not Found"}`
				switch {
				case h.GetMethod() == "GET" && h.GetUrl() == "https://api.github.com/repos/acme/api/issues/7":
					status, b = 200, issue
				case h.GetMethod() == "GET" && h.GetUrl() == "https://api.github.com/repos/acme/api":
					status, b = 200, `{"id":1296269,"full_name":"acme/api","permissions":{"push":true}}`
				}
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
					Http: &brokerv1.HttpResponse{Status: uint32(status)}}, Body: []byte(b)}, nil
			}
			w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
				switch {
				case d.Op != nil && d.Op.ID == "github.issue.get":
					return core.Decision{Outcome: c.read, Rules: []string{"issue-reads"},
						Approvers: core.ApproverSpec{Users: []core.UserID{core.UserID(d.Principal.Root())}}, ExpiresIn: time.Hour}
				case d.Op != nil && d.Op.ID == "github.repo.get":
					return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"repo-reads"}}
				}
				return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes-ask"},
					Approvers: core.ApproverSpec{Users: []core.UserID{core.UserID(d.Principal.Root())}}, ExpiresIn: time.Hour}
			}
			p := w.principal()
			p.Constraints.Ops = c.ops
			in, _ := json.Marshal(map[string]any{"owner": "acme", "name": "api", "number": 7,
				"fields": map[string]any{"title": "Add retry"}, "if_updated_at": "2026-01-01T00:00:00Z"})
			resp, err := w.p.Call(context.Background(), pipeline.CallRequest{Principal: p, Connection: "work-github",
				Op: "github.issue.update", Input: in})
			if c.status == "" {
				if kelso.CodeOf(err) != problem.PolicyDenied {
					t.Fatalf("%v %+v", err, resp)
				}
				return
			}
			if err != nil || resp.Status != c.status {
				t.Fatalf("%v %s", err, resp.Status)
			}
			if c.status == pipeline.StatusApprovalRequired && (resp.Approval == nil || len(resp.Output) != 0 ||
				strings.Contains(string(resp.Output), body)) {
				t.Fatalf("held: approval %v, output %s", resp.Approval, resp.Output)
			}
			for _, r := range w.router.Requests {
				if m := r.Exec.GetHttp().GetMethod(); m != "GET" {
					t.Fatalf("sent %s %s", m, r.Exec.GetHttp().GetUrl())
				}
			}
			if c.status != pipeline.StatusApprovalRequired {
				return
			}
			// A NoWrite run decides its reads as the caller's own too: no write's decision covers them.
			def, op, err := w.cat.Resolve(context.Background(), p, "work-github", "github.issue.update", 0)
			if err != nil {
				t.Fatal(err)
			}
			d := core.Descriptor{Workspace: p.Workspace, Connection: def.Connection, Principal: p, Op: &def.Op,
				Targets: map[string][]string{"owner": {"acme"}, "name": {"api"}, "repo": {"acme/api"}}}
			_, err = w.rt.Run(context.Background(), core.RunRequest{Call: "call_nw", Descriptor: d, Def: def, Op: op,
				Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes-ask"}}, NoWrite: true,
				Input: in, DH: [32]byte{1}})
			if code := kelso.CodeOf(err); code != problem.PolicyDenied && code != problem.NotFound {
				t.Fatalf("a NoWrite run read what the caller may not read: %v", err)
			}
		})
	}
}

// A write whose plan or preview fails after a declared read the caller can't make as its own (its read op asks) is
// held like any write: the caller doesn't learn from the error what the read saw (that a field differs and the
// item's update time, or that an id doesn't exist). With the read allowed outright, the error is returned at once.
func TestUnplannedWriteIsHeld(t *testing.T) {
	issue := `{"id":42,"number":7,"title":"Add retry","state":"open","body":"","labels":[],"assignees":[],` +
		`"user":{"login":"octo"},"updated_at":"2026-01-15T09:30:00Z"}`
	for _, c := range []struct {
		name   string
		fields map[string]any
		at     string       // if_updated_at
		want   problem.Code // the error with the reads allowed
		detail string       // and what its detail says
	}{
		{"conflict", map[string]any{"title": "Retry on 503"}, "2026-01-01T00:00:00Z", problem.Conflict, "last updated at"},
		{"unknown milestone", map[string]any{"milestone": 999}, "2026-01-15T09:30:00Z", problem.InvalidInput, "no milestone 999"},
	} {
		for _, read := range []core.Outcome{core.OutcomeAllow, core.OutcomeAsk} {
			t.Run(c.name+"/"+string(read), func(t *testing.T) {
				w := newWorld(t)
				w.repos.push = true
				w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
					h := req.Exec.GetHttp()
					status, b := 404, `{"message":"Not Found"}`
					if h.GetMethod() == "GET" && h.GetUrl() == "https://api.github.com/repos/acme/api/issues/7" {
						status, b = 200, issue
					}
					return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
						Http: &brokerv1.HttpResponse{Status: uint32(status)}}, Body: []byte(b)}, nil
				}
				w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
					switch {
					case d.Op != nil && (d.Op.ID == "github.issue.get" || d.Op.ID == "github.milestone.get"):
						return core.Decision{Outcome: read, Rules: []string{"item-reads"},
							Approvers: core.ApproverSpec{Users: []core.UserID{core.UserID(d.Principal.Root())}}, ExpiresIn: time.Hour}
					case d.Op != nil && d.Op.Kind == "read":
						return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"reads"}}
					}
					return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes-ask"},
						Approvers: core.ApproverSpec{Users: []core.UserID{core.UserID(d.Principal.Root())}}, ExpiresIn: time.Hour}
				}
				resp, err := w.call("github.issue.update", map[string]any{"owner": "acme", "name": "api", "number": 7,
					"fields": c.fields, "if_updated_at": c.at})
				if read == core.OutcomeAllow {
					if kelso.CodeOf(err) != c.want || !strings.Contains(err.Error(), c.detail) {
						t.Fatalf("%v %+v", err, resp)
					}
					return
				}
				if err != nil || resp.Status != pipeline.StatusApprovalRequired || len(resp.Output) != 0 {
					t.Fatalf("%v %s %s", err, resp.Status, resp.Output)
				}
				a, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(a.Preview.Text, "could not prepare this write: "+string(c.want)) {
					t.Fatalf("preview %q", a.Preview.Text)
				}
			})
		}
	}
}

// A held field update binds its target the same way whether its plan sends something, finds nothing to send or
// fails after its reads: the statement's bind, which the requester sees, doesn't tell which (and an approved run
// that finds the item changed still sends only to the bound target).
func TestHeldBindAlikeWithoutPlannedRequests(t *testing.T) {
	issue := `{"id":42,"number":7,"title":"Add retry","state":"open","body":"","labels":[],"assignees":[],` +
		`"user":{"login":"octo"},"updated_at":"2026-01-15T09:30:00Z"}`
	want := map[string]string{"owner": "acme", "name": "api", "number": "7"}
	for _, c := range []struct {
		name, title, at string
	}{
		{"change", "Retry on 503", "2026-01-15T09:30:00Z"},
		{"nothing to send", "Add retry", "2026-01-15T09:30:00Z"},
		{"unplanned", "Retry on 503", "2026-01-01T00:00:00Z"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.repos.push = true
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				h := req.Exec.GetHttp()
				status, b := 404, `{"message":"Not Found"}`
				if h.GetMethod() == "GET" && h.GetUrl() == "https://api.github.com/repos/acme/api/issues/7" {
					status, b = 200, issue
				}
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
					Http: &brokerv1.HttpResponse{Status: uint32(status)}}, Body: []byte(b)}, nil
			}
			w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
				if d.Op != nil && d.Op.Kind == "read" && d.Op.ID != "github.issue.get" {
					return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"reads"}}
				}
				return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"},
					Approvers: core.ApproverSpec{Users: []core.UserID{core.UserID(d.Principal.Root())}}, ExpiresIn: time.Hour}
			}
			resp, err := w.call("github.issue.update", map[string]any{"owner": "acme", "name": "api", "number": 7,
				"fields": map[string]any{"title": c.title}, "if_updated_at": c.at})
			if err != nil || resp.Status != pipeline.StatusApprovalRequired {
				t.Fatalf("%v %+v", err, resp)
			}
			a, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(a.Bind, want) {
				t.Fatalf("bind %v, want %v", a.Bind, want)
			}
		})
	}
}
