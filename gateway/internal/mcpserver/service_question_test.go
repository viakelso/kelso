package mcpserver_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/pipeline"
)

// A service's question ends before its call does. The agent reads what became of the call, not of the question, and when nothing was
// answered that no answer was sent, not that the service may have got one.
func TestTheAgentReadsWhatBecameOfAQuestionedCall(t *testing.T) {
	unanswered := core.Unanswered(kelso.New(problem.InsufficientScope, "the person who answered is no longer active"), false)
	for _, tc := range []struct {
		name, service string
		status        core.ApprovalStatus
		result        *pipeline.Result
		isError       bool
		says, not     string
	}{
		{"declined, and the service finished", "completed", core.ApprovalDenied,
			&pipeline.Result{Response: pipeline.CallResponse{Status: pipeline.StatusOK, Call: "call_x", Output: json.RawMessage(`{"declined":"by the service"}`)}},
			false, "by the service", "closed"},
		{"declined, and the service works on it", "executing", core.ApprovalDenied, nil, false, "Still waiting", "closed"},
		{"stopped before an answer", "refused", core.ApprovalFailed, &pipeline.Result{Err: unanswered}, true,
			"The person who answered is no longer active. No response to the service's question was sent, so the call stopped there.", "may have received"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, func(c *mcpserver.Config) {
				c.Approvals = questioned{c.Approvals, core.Approval{ID: "apr_x", Connection: "work-github", Kind: "service", ServiceCall: true, Status: tc.status, ServiceStatus: tc.service}}
				c.Results = keptResult{tc.result}
			})
			res, err := w.client(w.principal(), mcpserver.Revision, nil).CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolApprovalWait,
				Arguments: map[string]any{"approval_id": "apr_x", "timeout_s": 1}})
			if err != nil || res.IsError != tc.isError {
				t.Fatalf("%v %+v", err, res)
			}
			text := strings.Join(texts(res), " ")
			if !strings.Contains(text, tc.says) || strings.Contains(text, tc.not) {
				t.Fatal(text)
			}
			if tc.isError && structured(t, res)["problem"].(map[string]any)["unanswered"] != true {
				t.Fatal("the problem doesn't say that no answer was sent", structured(t, res))
			}
		})
	}
}

type questioned struct {
	core.ApprovalService
	a core.Approval
}

func (q questioned) Wait(_ context.Context, p core.Principal, _ core.ApprovalID, _ time.Duration) (core.Approval, core.ApprovalAccess, error) {
	return q.a, core.ApprovalAccess{Principal: p, Connection: true}, nil
}

type keptResult struct{ r *pipeline.Result }

func (k keptResult) Use(core.WorkspaceID, core.ApprovalID) bool { return true }
func (k keptResult) Look(context.Context, core.WorkspaceID, core.Principal, core.Approval) (pipeline.Result, bool) {
	if k.r == nil {
		return pipeline.Result{}, false
	}
	return *k.r, true
}
