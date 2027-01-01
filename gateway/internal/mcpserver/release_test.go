package mcpserver_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// Over MCP the agent asks with kelso_content_release and gets approval_required; once a person approved and the
// gateway ran kelso.content.release@1, kelso_approval_wait returns the value once, under data, with a text saying
// what it is; a second wait sees the status only.
func TestContentReleaseOverMCP(t *testing.T) {
	secret := canary.New("mcp-release")
	var w *world
	var pipe *pipeline.Pipeline
	results := pipeline.NewResults(nil, 0, 0)
	access := &endingAccess{}
	w = newWorld(t, func(c *mcpserver.Config) {
		access.ApprovalService, c.Approvals = c.Approvals, access
		c.Results = results
		c.ContentRelease = func(ctx context.Context, p core.Principal, id core.WithheldID) (core.Approval, error) {
			input, _ := json.Marshal(map[string]string{"withheld_id": string(id)})
			con := w.conns.list[0].Ref
			dh, _ := grant.DescriptorHash(string(p.Workspace), string(con.ID), "kelso.content.release@1", input)
			return w.approvals.Hold(ctx, core.HoldRequest{Origin: core.OfNoService(), Call: core.CallID(ids.New(ids.PrefixCall)), DH: [32]byte(dh),
				Descriptor: core.Descriptor{Workspace: p.Workspace, Tier: core.TierOp, Action: core.ActionRelease, Principal: p,
					Connection: con, Op: &core.OpRef{ID: "kelso.content.release", Version: 1, Kind: "read"}},
				Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"floor.release"}}, Input: input,
				Summary: "Release a value withheld (bodies) from work-github to the agent that asked"})
		}
	})
	var err error
	pipe, err = pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: &fakes.Catalog{}, Runtime: &fakes.OpRuntime{}, Policy: w.policy,
		Approvals: w.approvals, Filter: w.filter, Audit: w.audit, Results: results,
		Tx: func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) },
		InternalOps: core.InternalOps{"kelso.content.release@1": fakes.InternalOp(func(a core.Approval) ([]byte, error) {
			return json.Marshal(map[string]any{"withheld_id": "w_abcdefghijklmnop", "reason": "bodies", "value": secret})
		})}})
	if err != nil {
		t.Fatal(err)
	}
	p := w.principal(core.ScopeContentRelease, core.ScopeApprovalsWait)
	cs := w.client(p, mcpserver.Revision, nil)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolContentRelease,
		Arguments: map[string]any{"withheld_id": "w_abcdefghijklmnop"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	sc := structured(t, res)
	if sc["status"] != "approval_required" {
		t.Fatalf("result %v", sc)
	}
	if strings.Contains(strings.Join(texts(res), " "), secret) {
		t.Fatal("the value before the approval")
	}
	id := core.ApprovalID(sc["approval_id"].(string))
	approver := w.principal()
	approver.ID, approver.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(t.Context(), approver, core.DecisionInput{IDs: []core.ApprovalID{id}, Verdict: "approve",
		Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pipe.ExecuteApproved(t.Context(), w.wsp, id); err != nil {
		t.Fatal(err)
	}
	wait := func() *mcp.CallToolResult {
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
			Arguments: map[string]any{"approval_id": string(id), "timeout_s": 0}})
		if err != nil || res.IsError {
			t.Fatalf("%v %+v", err, res)
		}
		return res
	}
	// An access that ends while the value is made ready gets the refusal, and the value isn't used up by it.
	access.endsAt = access.waits + 2 // the second look: the first is the wait's own
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
		Arguments: map[string]any{"approval_id": string(id), "timeout_s": 0}})
	if err != nil || !res.IsError || structured(t, res)["problem"].(map[string]any)["code"] != "unauthenticated" ||
		strings.Contains(strings.Join(texts(res), " "), secret) {
		t.Fatalf("after the access ended: %v %+v", err, res)
	}
	first := wait()
	sc = structured(t, first)
	data, _ := sc["data"].(map[string]any)
	if sc["op"] != "kelso.content.release@1" || data["value"] != secret || !strings.Contains(texts(first)[0], "Released by approval") {
		t.Fatalf("first wait %v %q", sc, texts(first))
	}
	if second := wait(); strings.Contains(strings.Join(texts(second), " "), secret) {
		t.Fatalf("the value twice: %q", texts(second))
	}
}

// A released value goes only to the session the release raised: another work session of the same agent principal
// (outside the requesting session's lineage) waiting on the approval sees its status, never the value; the requesting
// session then takes it once.
func TestContentReleaseOnlyToTheRequestingSession(t *testing.T) {
	secret := canary.New("mcp-sibling")
	var w *world
	results := pipeline.NewResults(nil, 0, 0)
	w = newWorld(t, func(c *mcpserver.Config) {
		c.Results = results
		c.ContentRelease = func(ctx context.Context, p core.Principal, id core.WithheldID) (core.Approval, error) {
			input, _ := json.Marshal(map[string]string{"withheld_id": string(id)})
			con := w.conns.list[0].Ref
			dh, _ := grant.DescriptorHash(string(p.Workspace), string(con.ID), "kelso.content.release@1", input)
			return w.approvals.Hold(ctx, core.HoldRequest{Origin: core.OfNoService(), Call: core.CallID(ids.New(ids.PrefixCall)), DH: [32]byte(dh),
				Descriptor: core.Descriptor{Workspace: p.Workspace, Tier: core.TierOp, Action: core.ActionRelease, Principal: p,
					Connection: con, Op: &core.OpRef{ID: "kelso.content.release", Version: 1, Kind: "read"},
					Session: core.SessionRef{ID: p.Session}},
				Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"floor.release"}}, Input: input,
				Summary: "Release a value withheld (bodies) from work-github to the agent that asked"})
		}
	})
	pipe, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: &fakes.Catalog{}, Runtime: &fakes.OpRuntime{}, Policy: w.policy,
		Approvals: w.approvals, Filter: w.filter, Audit: w.audit, Results: results,
		Tx: func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) },
		InternalOps: core.InternalOps{"kelso.content.release@1": fakes.InternalOp(func(a core.Approval) ([]byte, error) {
			return json.Marshal(map[string]any{"withheld_id": "w_abcdefghijklmnop", "reason": "bodies", "value": secret})
		})}})
	if err != nil {
		t.Fatal(err)
	}
	p := w.principal(core.ScopeContentRelease, core.ScopeApprovalsWait)
	p.Session = core.SessionID(ids.New(ids.PrefixSession))
	sibling := p
	sibling.Session = core.SessionID(ids.New(ids.PrefixSession))
	cs, other := w.client(p, mcpserver.Revision, nil), w.client(sibling, mcpserver.Revision, nil)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolContentRelease,
		Arguments: map[string]any{"withheld_id": "w_abcdefghijklmnop"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	id := core.ApprovalID(structured(t, res)["approval_id"].(string))
	approver := w.principal()
	approver.ID, approver.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(t.Context(), approver, core.DecisionInput{IDs: []core.ApprovalID{id}, Verdict: "approve",
		Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pipe.ExecuteApproved(t.Context(), w.wsp, id); err != nil {
		t.Fatal(err)
	}
	wait := func(c *mcp.ClientSession) string {
		res, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
			Arguments: map[string]any{"approval_id": string(id), "timeout_s": 0}})
		if err != nil || res.IsError {
			t.Fatalf("%v %+v", err, res)
		}
		b, _ := json.Marshal(res.StructuredContent)
		return string(b) + strings.Join(texts(res), " ")
	}
	if got := wait(other); strings.Contains(got, secret) {
		t.Fatalf("a sibling session took the value: %s", got)
	}
	if got := wait(cs); !strings.Contains(got, secret) {
		t.Fatalf("the requesting session didn't get the value: %s", got)
	}
}

// endingAccess is an approval service whose Wait number endsAt finds that the caller's access has ended.
type endingAccess struct {
	core.ApprovalService
	waits, endsAt int
}

func (a *endingAccess) Wait(ctx context.Context, p core.Principal, id core.ApprovalID, d time.Duration) (core.Approval, core.ApprovalAccess, error) {
	if a.waits++; a.waits == a.endsAt {
		return core.Approval{}, core.ApprovalAccess{}, kelso.New(problem.Unauthenticated, "")
	}
	return a.ApprovalService.Wait(ctx, p, id, d)
}
