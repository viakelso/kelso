package approvals_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/callstart"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/mcpwire"
)

type servicePipelineSigner struct{ private ed25519.PrivateKey }

func (s servicePipelineSigner) KeyID() string { return "key_test" }
func (s servicePipelineSigner) Sign(_ context.Context, data []byte) ([]byte, error) {
	return ed25519.Sign(s.private, data), nil
}
func (s servicePipelineSigner) GrantSigner(context.Context, core.WorkspaceID, core.Principal) (grant.Signer, error) {
	return s, nil
}

type servicePipelineCursors struct{}

func (servicePipelineCursors) CursorKey(context.Context, core.WorkspaceID) ([]byte, uint32, error) {
	return make([]byte, 32), 1, nil
}
func (servicePipelineCursors) CursorKeyVersion(context.Context, core.WorkspaceID, uint32) ([]byte, error) {
	return make([]byte, 32), nil
}

type servicePipelineConnection struct{ connection catalog.Connection }

func (c servicePipelineConnection) Get(context.Context, core.WorkspaceID, string) (catalog.Connection, error) {
	return c.connection, nil
}
func (c servicePipelineConnection) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
	return []catalog.Connection{c.connection}, nil
}

type servicePipelineInput struct {
	Body string `json:"body" doc:"The content." kelso:"summary"`
}
type servicePipelineOutput struct {
	ID string `json:"id"`
}

func TestTheWholeServiceQuestionUsesOneOrTwoHumanApprovalsAndKeepsItsResult(t *testing.T) {
	for _, tc := range []struct {
		own    bool
		rounds int
		refuse bool
	}{{false, 1, false}, {true, 1, false}, {false, 2, false}, {true, 2, false}, {false, 1, true}, {true, 1, true}} {
		ownApproval := tc.own
		name := "allowed by kelso"
		if ownApproval {
			name = "kelso also asks"
		}
		if tc.rounds == 2 {
			name += " with another service question"
		}
		if tc.refuse {
			name += " with permission withdrawn after the answer"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.policy.Func = func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
				if ownApproval && !dc.Approved {
					return core.Decision{Outcome: core.OutcomeAsk}
				}
				return core.Decision{Outcome: core.OutcomeAllow}
			}
			c := kit.Connector{ID: "github", Major: 1, Ops: []kit.AnyOp{kit.Op[servicePipelineInput, servicePipelineOutput]{ID: "github.issue.comment.create", Version: 1, Title: "Create", Summary: "Create {body}", Run: func(ctx kit.Ctx, in servicePipelineInput) (out servicePipelineOutput, err error) {
				return out, kit.CallTool(ctx, "docs/create", map[string]any{"body": in.Body}, &out)
			}, Preview: func(_ kit.Ctx, in servicePipelineInput) (kit.Preview, error) { return kit.Preview{Text: in.Body}, nil }}}}
			m := manifest.Manifest{ID: "github", Version: "1.0.0", Contract: manifest.ContractVersion, Auth: manifest.Auth{Variants: []manifest.AuthVariant{{ID: "token", Kind: "bearer"}}}, Fence: map[string][]string{"default": {"https://mcp.demo.example/docs"}}, MCP: manifest.MCPServers{{ID: "docs", URL: "https://mcp.demo.example/docs"}}, Ops: []manifest.Op{{ID: "github.issue.comment.create", Version: 1, Kind: manifest.KindWrite, Risk: 2, Effects: []string{}, Wire: manifest.WireSingle, Idempotency: manifest.IdempotencyAtMostOnce, Routes: []manifest.Route{{Tool: &manifest.ToolRoute{Name: "docs/create", Returns: map[string]string{"id": "string"}}}}}}}
			reg, err := catalog.NewRegistry(catalog.Source{Connector: c, Manifest: m})
			if err != nil {
				t.Fatal(err)
			}
			connections := servicePipelineConnection{catalog.Connection{Ref: core.ConnectionRef{ID: w.con, Label: "github", Connector: "github", Scope: "shared"}, Major: 1, Status: catalog.StatusActive}}
			cat := catalog.New(reg, connections, nil)
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pending := mcpwire.Pending{V: 1, Continuation: strings.Repeat("12", 16), QuestionDigest: strings.Repeat("34", 32), Deadline: w.clock.Now().Add(time.Hour).UnixMilli(), Questions: []mcpwire.Question{{Message: "Allow this exact request?", Choices: []mcpwire.Choice{{Label: "Once", Lifetime: "once"}}}}}
			question, err := pending.Encode()
			if err != nil {
				t.Fatal(err)
			}
			pending2 := pending
			pending2.Continuation, pending2.QuestionDigest = strings.Repeat("56", 16), strings.Repeat("78", 32)
			question2, err := pending2.Encode()
			if err != nil {
				t.Fatal(err)
			}
			responses := 0
			w.broker.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				body := question
				if raw := req.Exec.GetMcp().GetReply(); len(raw) != 0 {
					reply, err := mcpwire.ReadReply(raw)
					expected := pending
					if responses > 0 {
						expected = pending2
					}
					if err != nil || expected.CheckAnswer(reply) != nil {
						t.Fatal("invalid human response", err)
					}
					responses++
					body = []byte(`{"result":{"structuredContent":{"id":"created"}}}`)
					if tc.rounds == 2 && responses == 1 {
						body = question2
					}
				}
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK, CredentialSlot: "default", Mcp: &brokerv1.McpResult{Result: body}}}, nil
			}
			build := func() *pipeline.Pipeline {
				var pl *pipeline.Pipeline
				lease := w.idn.NewLease()
				w.svc = w.service(approvals.Config{Lease: lease, Connection: cat.Connection, QuestionVisible: func(ctx context.Context, p core.Principal, a core.Approval, pending mcpwire.Pending) error {
					return pl.ServiceQuestionVisible(ctx, p, a, pending)
				}})
				runtime, err := opruntime.New(opruntime.Config{Registry: reg, Connections: connections, Router: w.broker, Signer: servicePipelineSigner{private}, Approvals: w.svc, Cursors: servicePipelineCursors{}, Clock: w.clock, Issuer: origin})
				if err != nil {
					t.Fatal(err)
				}
				idem, err := idempotency.New(w.store.WithWorkspace, w.clock, 0)
				if err != nil {
					t.Fatal(err)
				}
				starts, err := callstart.New(callstart.Config{Store: w.store, Lease: lease, Audit: w.audit, Approvals: w.svc, Keys: idem, Clock: w.clock})
				if err != nil {
					t.Fatal(err)
				}
				pl, err = pipeline.New(pipeline.Config{Catalog: cat, Runtime: runtime, Planner: runtime, Policy: w.policy, Approvals: w.svc, ServiceQuestions: w.svc, Starts: starts, Filter: &fakes.ContentFilter{}, FieldMaps: cat, Audit: w.audit, Tx: w.store.WithWorkspace, Clock: w.clock, Results: pipeline.NewResults(w.clock, 0, 0), Consents: fakes.NoConsents})
				if err != nil {
					t.Fatal(err)
				}
				return pl
			}
			pl := build()
			result, err := pl.Call(w.ctx, pipeline.CallRequest{Principal: w.agent, Connection: "github", Op: "github.issue.comment.create", Input: json.RawMessage(`{"body":"exact content"}`)})
			if err != nil {
				t.Fatal(err)
			}
			var parent core.ApprovalID
			if ownApproval {
				if result.Approval == nil || result.Approval.Kind == "service" || len(w.broker.Requests) != 0 {
					t.Fatal("kelso's own approval was skipped")
				}
				parent = result.Approval.ID
				if _, err := w.approve(w.owner, w.ownerKey, parent); err != nil {
					t.Fatal(err)
				}
				result, err = pl.ExecuteApproved(w.ctx, w.wsp, parent)
				if err != nil {
					for cause := err; cause != nil; cause = errors.Unwrap(cause) {
						t.Log(cause)
					}
					t.Fatal(err)
				}
			}
			if result.Status != pipeline.StatusApprovalRequired || result.Approval == nil || result.Approval.Kind != "service" || len(w.broker.Requests) != 1 {
				t.Fatal("service question did not become the only next approval", result.Status)
			}
			pl = build()
			id := result.Approval.ID
			view, err := w.svc.View(w.ctx, w.owner, id)
			if err != nil || view.Approval.ServiceQuestion == nil || view.Approval.ServiceQuestion.OriginalApproval != parent {
				t.Fatal("person cannot see the service question or its reason", err)
			}
			if parent != "" {
				a, e := w.svc.Get(w.ctx, w.wsp, parent)
				if e != nil || a.Status != core.ApprovalExecuting {
					t.Fatal("parent permission ended before the action", e)
				}
			}
			zero := 0
			st, err := w.svc.ServiceStatement(w.ctx, w.owner, id, []mcpwire.Answer{{Action: "accept", Choice: &zero}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.svc.Decide(w.ctx, w.owner, w.evidence(w.owner, w.ownerKey, st, []core.ApprovalID{id}, webauthntest.Options{})); err != nil {
				t.Fatal(err)
			}
			work, e := w.store.OpenExecutions(w.ctx, []core.WorkspaceID{w.wsp})
			if e != nil {
				t.Fatal(e)
			}
			discoverable := false
			for _, item := range work {
				if item.Workspace == w.wsp && item.Executor == nil {
					discoverable = true
				}
			}
			if !discoverable {
				t.Fatal("the existing recovery search did not discover the answered service question")
			}
			if tc.refuse {
				w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
					return core.Decision{Outcome: core.OutcomeDeny}
				}
				_, err = pl.ExecuteApproved(w.ctx, w.wsp, id)
				if kelso.CodeOf(err) != problem.PolicyDenied || len(w.broker.Requests) != 1 {
					t.Fatal("withdrawn permission sent the service response", err)
				}
				a, e := w.svc.Get(w.ctx, w.wsp, id)
				if e != nil || a.ServiceStatus != "refused" || a.Status != core.ApprovalFailed {
					t.Fatal("withdrawn permission did not durably end the service question", e)
				}
				stored, found, e := w.svc.StoredServiceResult(w.ctx, w.agent, a)
				if e != nil || !found || stored.Status != "refused" || !strings.Contains(string(stored.Payload), string(problem.PolicyDenied)) {
					t.Fatal("requester lost the reason no response was sent", e)
				}
				clear(stored.Payload)
				if parent != "" {
					a, e := w.svc.Get(w.ctx, w.wsp, parent)
					if e != nil || a.Status != core.ApprovalFailed || a.ServiceStatus != "refused" {
						t.Fatal("kelso's own approval stayed executing after the refusal", e)
					}
				}
				return
			}
			result, err = pl.ExecuteApproved(w.ctx, w.wsp, id)
			if tc.rounds == 2 {
				if err != nil || result.Approval == nil || result.Approval.Kind != "service" || result.Approval.ID == id {
					t.Fatal("another service question was not held", err)
				}
				previous, e := w.svc.Get(w.ctx, w.wsp, id)
				if e != nil || previous.Status != core.ApprovalExecuted || previous.NextApproval != result.Approval.ID {
					t.Fatal("earlier round lost the next question", e)
				}
				id = result.Approval.ID
				pl = build()
				st, err = w.svc.ServiceStatement(w.ctx, w.owner, id, []mcpwire.Answer{{Action: "accept", Choice: &zero}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = w.svc.Decide(w.ctx, w.owner, w.evidence(w.owner, w.ownerKey, st, []core.ApprovalID{id}, webauthntest.Options{})); err != nil {
					t.Fatal(err)
				}
				result, err = pl.ExecuteApproved(w.ctx, w.wsp, id)
			}
			if err != nil || result.Status != pipeline.StatusOK || len(w.broker.Requests) != tc.rounds+1 || string(result.Output) != `{"id":"created"}` {
				t.Fatal("approved continuation did not finish", err, result.Status)
			}
			if _, err := pl.ExecuteApproved(w.ctx, w.wsp, id); err == nil || len(w.broker.Requests) != tc.rounds+1 {
				t.Fatal("duplicate decision dispatched again")
			}
			_ = build()
			a, err := w.svc.Get(w.ctx, w.wsp, id)
			if err != nil {
				t.Fatal(err)
			}
			stored, found, err := w.svc.StoredServiceResult(w.ctx, w.agent, a)
			if err != nil || !found || stored.Status != "completed" || !strings.Contains(string(stored.Payload), "created") {
				t.Fatal("result did not survive a fresh gateway", err)
			}
			clear(stored.Payload)
			if parent != "" {
				a, e := w.svc.Get(w.ctx, w.wsp, parent)
				if e != nil || a.Status != core.ApprovalExecuted {
					t.Fatal("parent permission did not finish with the action", e)
				}
			}
		})
	}
}
