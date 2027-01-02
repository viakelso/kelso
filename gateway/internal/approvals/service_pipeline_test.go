package approvals_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/callstart"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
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

const (
	noBroker       = "no broker to send the answer"
	brokerRefuses  = "a broker that refuses the answer"
	otherConnector = "a connector changed before the answer"
	serviceRefuses = "a service that takes the answer and refuses"
	notAnswered    = "No response to the service's question was sent, so the call stopped there."
)

func TestTheWholeServiceQuestionUsesOneOrTwoHumanApprovalsAndKeepsItsResult(t *testing.T) {
	for _, tc := range []struct {
		own      bool
		rounds   int
		refuse   bool
		endFails bool
		live     string // what becomes of a live session's question
	}{{false, 1, false, false, ""}, {true, 1, false, false, ""}, {false, 2, false, false, ""}, {true, 2, false, false, ""}, {false, 1, true, false, ""}, {true, 1, true, false, ""}, {false, 1, false, true, ""}, {true, 1, false, true, ""},
		{false, 1, false, false, "answered"}, {true, 2, false, false, "answered"}, {true, 1, true, false, "withdrawn"}, {false, 1, false, false, "ended"}, {true, 1, false, false, "ended"}, {false, 1, false, false, "refused"}, {false, 1, false, false, "offline"}, {false, 1, false, false, "not held"},
		{true, 1, false, false, "noticed"}, {true, 1, false, false, "restarted"}, {true, 1, false, false, "expired"},
		{true, 1, false, false, "cancelled"}, {true, 1, false, true, "recovered without consent"}, {true, 1, false, true, "recovered past its rule"}, {true, 1, false, true, "recovered from a broker that refuses"}, {false, 1, false, true, "recovered by a changed connector"},
		{false, 1, false, true, "recovered by a connector that stops early"}, {true, 1, false, true, "recovered to a refusal"}, {false, 1, false, true, "recovered to a saved refusal"}, {true, 1, false, false, noBroker},
		{true, 1, false, false, brokerRefuses}, {false, 1, false, false, otherConnector}, {false, 1, false, false, serviceRefuses}} {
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
		if tc.endFails {
			name += " with a failed closing write"
		}
		onSession := tc.live != "" && !slices.Contains([]string{noBroker, brokerRefuses, otherConnector, serviceRefuses}, tc.live)
		if onSession {
			name += " on a live session, " + tc.live
		} else if tc.live != "" {
			name += " with " + tc.live
		}
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			run := int64(0)
			if onSession {
				run = 3
				w.brokerRun(run)
			}
			closingAudit := &serviceClosingAudit{AuditLog: w.audit}
			var activeStarts *callstart.Records
			w.policy.Func = func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
				if ownApproval && !dc.Approved {
					return core.Decision{Outcome: core.OutcomeAsk}
				}
				return core.Decision{Outcome: core.OutcomeAllow}
			}
			changed := "" // what another version of the connector adds to its request
			stopsEarly := false
			c := kit.Connector{ID: "github", Major: 1, Ops: []kit.AnyOp{kit.Op[servicePipelineInput, servicePipelineOutput]{ID: "github.issue.comment.create", Version: 1, Title: "Create", Summary: "Create {body}", Run: func(ctx kit.Ctx, in servicePipelineInput) (out servicePipelineOutput, err error) {
				if stopsEarly {
					return out, &kit.Error{Class: kit.ErrNotFound}
				}
				return out, kit.CallTool(ctx, "docs/create", map[string]any{"body": in.Body + changed}, &out)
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
			pending := mcpwire.Pending{V: 1, Continuation: strings.Repeat("12", 16), QuestionDigest: strings.Repeat("34", 32), Deadline: w.clock.Now().Add(time.Hour).UnixMilli(), Live: onSession, Questions: []mcpwire.Question{{Message: "Allow this exact request?", Choices: []mcpwire.Choice{{Label: "Once", Lifetime: "once"}}}}}
			if tc.live == "not held" {
				pending.Deadline = w.clock.Now().Add(-time.Second).UnixMilli()
			}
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
			type droppedQuestion struct {
				broker       core.BrokerID
				run          int64
				continuation string
			}
			var dropped []droppedQuestion
			consentGone, refusesLookup := false, false
			w.broker.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				body := question
				if !req.Exec.GetMcp().GetCanAsk() {
					t.Error("the broker was not told that a person can answer")
				}
				if refusesLookup {
					return core.ExecResult{Run: run, Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), CredentialSlot: "default", Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalCredentialMissing}}, nil
				}
				if len(req.Exec.GetMcp().GetReply()) != 0 && tc.live == brokerRefuses {
					return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), CredentialSlot: "default", Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalDefinitionChanged}}, nil
				}
				if raw := req.Exec.GetMcp().GetReply(); len(raw) != 0 && (tc.live == "offline" || tc.live == noBroker || tc.live == "recovered from a broker that refuses" || tc.live == "recovered to a refusal" && len(w.broker.Requests) == 2) {
					return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "no broker")
				} else if len(raw) != 0 && (tc.live == "ended" || tc.live == "refused") {
					res := &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), CredentialSlot: "default", Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionClosed, RefusalDetail: "service_question_no_response"}
					if tc.live == "refused" {
						res.Status, res.Refusal, res.RefusalDetail = brokerv1.ExecResult_REFUSED, grant.RefusalDefinitionChanged, ""
					}
					return core.ExecResult{Run: run, Result: res}, nil
				}
				if raw := req.Exec.GetMcp().GetReply(); len(raw) != 0 {
					reply, err := mcpwire.ReadReply(raw)
					expected := pending
					if responses > 0 {
						expected = pending2
					}
					lookup := err == nil && tc.live == "recovered to a refusal" && reply.Mode == "result" && reply.Continuation == expected.Continuation
					if err != nil || !lookup && expected.CheckAnswer(reply) != nil {
						t.Fatal("invalid human response", err)
					}
					responses++
					body = []byte(`{"result":{"structuredContent":{"id":"created"}}}`)
					if strings.HasSuffix(tc.live, "refusal") || tc.live == serviceRefuses {
						body = []byte(`{"error":{"code":-32602,"message":"no such repository"}}`)
					}
					if tc.rounds == 2 && responses == 1 {
						body = question2
					}
				}
				return core.ExecResult{Run: run, Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK, CredentialSlot: "default", Mcp: &brokerv1.McpResult{Result: body}}}, nil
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
				starts, err := callstart.New(callstart.Config{Store: w.store, Lease: lease, Audit: closingAudit, Approvals: w.svc, Keys: idem, Clock: w.clock})
				if err != nil {
					t.Fatal(err)
				}
				activeStarts = starts
				pl, err = pipeline.New(pipeline.Config{Catalog: cat, Runtime: runtime, Planner: runtime, Policy: w.policy, Approvals: w.svc, ServiceQuestions: w.svc, Starts: starts, Filter: &fakes.ContentFilter{}, FieldMaps: cat, Audit: closingAudit, Tx: w.store.WithWorkspace, Clock: w.clock, Results: pipeline.NewResults(w.clock, 0, 0), DropQuestion: func(wsp core.WorkspaceID, broker core.BrokerID, run int64, continuation string) {
					if wsp != w.wsp {
						t.Error("dropped in another workspace")
					}
					dropped = append(dropped, droppedQuestion{broker, run, continuation})
				}, Consents: func(context.Context, core.WorkspaceID, ...core.ConnectionID) (consents.Known, error) {
					if consentGone {
						return nil, kelso.New(problem.Conflict, "the sign-in was withdrawn")
					}
					return nil, nil
				}})
				if err != nil {
					t.Fatal(err)
				}
				return pl
			}
			pl := build()
			// The broker frees a question nobody will answer, and never hears of one that went well.
			defer func() {
				want := droppedQuestion{broker, run, pending.Continuation}
				if tc.live == "" && !tc.refuse || tc.live == "answered" {
					if len(dropped) != 0 {
						t.Error("an answered question was dropped", dropped)
					}
				} else if len(dropped) == 0 || slices.ContainsFunc(dropped, func(q droppedQuestion) bool { return q != want }) {
					t.Error("the broker was not told to drop exactly this question", dropped)
				}
			}()
			result, err := pl.Call(w.ctx, pipeline.CallRequest{Principal: w.agent, Connection: "github", Op: "github.issue.comment.create", Input: json.RawMessage(`{"body":"exact content"}`)})
			if tc.live == "not held" {
				if kelso.CodeOf(err) != problem.UnknownOutcome || !strings.Contains(err.Error(), "No response to") || len(w.broker.Requests) != 1 {
					t.Fatal("a live question nobody will see has a definite outcome", err)
				}
				return
			}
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
			if result.Approval.Summary != "The service asks for a person's response: Create exact content · on github@github" {
				t.Fatal("the question doesn't name its call", result.Approval.Summary)
			}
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
			if tc.live == "noticed" || tc.live == "restarted" || tc.live == "expired" || tc.live == "cancelled" {
				// Nobody answers: the recovery job alone ends the call, and with it everything that waited for it.
				reason := "no longer waits"
				switch tc.live {
				case "noticed":
					reason = "withdrew"
					err = w.svc.ServiceQuestionEnded(w.ctx, w.wsp, broker, run, &brokerv1.ServiceQuestionEnd{Continuation: pending.Continuation, Reason: brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED})
				case "restarted":
					w.exec(fmt.Sprintf("UPDATE brokers SET runs = %d WHERE workspace_id = '%s' AND id = '%s'", run+1, w.wsp, broker))
					err = w.svc.ServiceBrokerRun(w.ctx, w.wsp, broker, run+1)
				case "cancelled":
					reason = ""
					_, err = w.svc.Cancel(w.ctx, w.agent, id, "")
				case "expired":
					w.clock.Advance(2 * time.Hour)
					_, err = w.svc.Sweep(w.ctx, w.wsp)
				}
				if err != nil {
					t.Fatal(err)
				}
				if left, err := w.svc.LeftOver(w.ctx, []core.WorkspaceID{w.wsp}); err != nil || len(left) != 1 {
					t.Fatal("the recovery search does not find the ended question", left, err)
				}
				if err := pl.MaintainServiceQuestions(w.ctx, w.wsp); err != nil {
					t.Fatal(err)
				}
				if tc.live == "cancelled" {
					return
				}
				w.liveUnanswered(pl, kelso.New(problem.UnknownOutcome, ""), id, parent, reason)
				if open, err := w.store.OpenStarts(w.ctx, []core.WorkspaceID{w.wsp}); err != nil || len(open) != 0 {
					t.Fatal("the call's start record stayed open", open, err)
				}
				ends := 0
				for _, e := range w.audit.Entries() {
					if e.Event == "call.failed" {
						ends++
					}
				}
				if ends != 1 {
					t.Fatal("the call's end is not entered exactly once", ends)
				}
				return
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
				if tc.live != "" {
					w.liveUnanswered(pl, err, id, parent, "")
					return
				}
				if kelso.CodeOf(err) != problem.PolicyDenied || len(w.broker.Requests) != 1 {
					t.Fatal("withdrawn permission sent the service response", err)
				}
				a, e := w.svc.Get(w.ctx, w.wsp, id)
				if e != nil || a.ServiceStatus != "refused" || a.Status != core.ApprovalFailed {
					t.Fatal("withdrawn permission did not durably end the service question", e)
				}
				if a.ServiceDetail != "Kelso's rules no longer allow this call. "+notAnswered || a.Result == nil || a.Result.Summary != a.ServiceDetail {
					t.Fatal("the person does not read why nothing was sent", a.ServiceDetail)
				}
				stored, found, e := w.svc.StoredServiceResult(w.ctx, w.agent, a)
				if e != nil || !found || stored.Status != "refused" || !strings.Contains(string(stored.Payload), string(problem.PolicyDenied)) || !strings.Contains(string(stored.Payload), `"Unanswered":true`) {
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
			closingAudit.fail.Store(tc.endFails)
			if tc.live == otherConnector {
				changed = " again"
			}
			result, err = pl.ExecuteApproved(w.ctx, w.wsp, id)
			if why, ok := map[string]string{brokerRefuses: "The service changed the tool after it asked. ", otherConnector: "The call no longer takes the same steps as when the service asked. "}[tc.live]; ok {
				var ke *kelso.Error
				if !errors.As(err, &ke) || !ke.Unanswered || ke.Detail != why+notAnswered || responses != 0 {
					t.Fatal("the agent does not read that no answer was sent", err)
				}
				return
			}
			if tc.live == serviceRefuses {
				if err == nil || strings.Contains(err.Error(), "No response to") || responses != 1 {
					t.Fatal("an answer the service refused is called unsent", err)
				}
				return
			}
			if tc.live == noBroker {
				var ke *kelso.Error
				if !errors.As(err, &ke) || ke.Code != problem.BrokerUnavailable || !ke.Unanswered || ke.Detail != "No broker. "+notAnswered || responses != 0 {
					t.Fatal("the agent does not read that no answer was sent", err)
				}
				return
			}
			if tc.live != "" && tc.live != "answered" && !tc.endFails {
				w.liveUnanswered(pl, err, id, parent, map[string]string{"ended": "no longer waits"}[tc.live])
				return
			}
			if tc.endFails {
				if err == nil {
					t.Fatal("failed closing write was reported committed")
				}
				closingAudit.fail.Store(false)
				if tc.live != "" {
					w.recovered(pl, id, tc.live, func() { consentGone = true }, func() { refusesLookup = true }, func() { changed = " again" }, func() { stopsEarly = true })
					return
				}
				if _, err := activeStarts.Recover(w.ctx, w.wsp); err != nil {
					t.Fatal(err)
				}
				if err := pl.MaintainServiceQuestions(w.ctx, w.wsp); err != nil {
					t.Fatal(err)
				}
				a, err := w.svc.Get(w.ctx, w.wsp, id)
				if err != nil || a.ServiceStatus != "completed" || a.Status != core.ApprovalExecuted {
					t.Fatal("a healthy gateway stranded its finished service call", err, a.Status, a.ServiceStatus)
				}
				if parent != "" {
					permission, e := w.svc.Get(w.ctx, w.wsp, parent)
					if e != nil || permission.Status != core.ApprovalExecuted {
						t.Fatal("recovery did not end kelso's own permission", e)
					}
				}
				saved, found, err := w.svc.StoredServiceResult(w.ctx, w.agent, a)
				if err != nil || !found || !strings.Contains(string(saved.Payload), "created") {
					t.Fatal("recovery lost the requester's completed result", err)
				}
				clear(saved.Payload)
				if responses != 1 || len(w.broker.Requests) != 2 {
					t.Fatal("closing-write recovery dispatched another service response")
				}
				return
			}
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
			if a.ServiceCode != "" || a.ServiceDetail != "" {
				t.Fatal("a completed call has an error", a.ServiceCode, a.ServiceDetail)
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

// liveUnanswered checks the end of a live question whose answer never reached the service: the person and the agent
// read that nothing was sent and that the original call, which had begun, is unknown; and no later run sends anything.
func (w *world) liveUnanswered(pl *pipeline.Pipeline, err error, id, parent core.ApprovalID, reason string) {
	w.t.Helper()
	sent := len(w.broker.Requests)
	if kelso.CodeOf(err) != problem.UnknownOutcome {
		w.t.Fatal("an interrupted live call has a definite outcome", err)
	}
	ids := []core.ApprovalID{id}
	if parent != "" {
		ids = append(ids, parent)
	}
	for _, id := range ids {
		a, err := w.svc.Get(w.ctx, w.wsp, id)
		if err != nil || a.Status != core.ApprovalUnknown && a.Status != core.ApprovalExpired || a.ServiceStatus != "unknown" {
			w.t.Fatal("the interrupted live call did not end as unknown", err, a.Status, a.ServiceStatus)
		}
		for _, want := range []string{"No response to", "was sent", "do not repeat it", reason} {
			if !strings.Contains(a.ServiceDetail, want) {
				w.t.Fatalf("the person is not told %q: %s", want, a.ServiceDetail)
			}
		}
		if strings.Contains(a.ServiceDetail, "service_call_journal") {
			w.t.Fatal("the person reads an internal code", a.ServiceDetail)
		}
		stored, found, err := w.svc.StoredServiceResult(w.ctx, w.agent, a)
		if err != nil || !found || stored.Status != "unknown" || !strings.Contains(string(stored.Payload), "No response to") {
			w.t.Fatal("the agent is not told that nothing was sent", err)
		}
		clear(stored.Payload)
	}
	if _, err := pl.ExecuteApproved(w.ctx, w.wsp, id); err == nil {
		w.t.Fatal("an ended question ran again")
	}
	if err := pl.MaintainServiceQuestions(w.ctx, w.wsp); err != nil {
		w.t.Fatal(err)
	}
	if len(w.broker.Requests) != sent {
		w.t.Fatal("recovery sent an ended question's answer")
	}
}

// recovered ends a call whose answer was sent. Where kelso refuses its recovery nobody may read that it wasn't sent, and
// what the service itself answered is no unknown outcome.
func (w *world) recovered(pl *pipeline.Pipeline, id core.ApprovalID, why string, withdraw, refuse, change, stop func()) {
	w.t.Helper()
	sent := len(w.broker.Requests)
	switch why {
	case "recovered without consent":
		withdraw()
	case "recovered from a broker that refuses":
		refuse()
		sent++ // it is asked for the result
	case "recovered by a changed connector":
		change()
	case "recovered by a connector that stops early":
		stop()
	case "recovered to a refusal":
		sent++ // it is asked for the result
	case "recovered to a saved refusal":
	default:
		w.policy.Func = func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
			return core.Decision{Outcome: core.OutcomeDeny}
		}
	}
	ends := problem.UnknownOutcome
	if strings.HasSuffix(why, "refusal") {
		ends = problem.InvalidInput
	}
	if err := pl.MaintainServiceQuestions(w.ctx, w.wsp); err != nil && kelso.CodeOf(err) != ends {
		w.t.Fatal(err)
	}
	a, err := w.svc.Get(w.ctx, w.wsp, id)
	if strings.HasSuffix(why, "refusal") {
		if err != nil || a.Status != core.ApprovalFailed || a.ServiceStatus != "refused" || len(w.broker.Requests) != sent {
			w.t.Fatal("the service's own refusal was not kept", err, a.Status, a.ServiceStatus, a.ServiceDetail)
		}
		stored, found, err := w.svc.StoredServiceResult(w.ctx, w.agent, a)
		if err != nil || !found || !strings.Contains(string(stored.Payload), string(problem.InvalidInput)) || !strings.Contains(string(stored.Payload), "rejected by the service") {
			w.t.Fatal("the agent is not told what the service said", err, string(stored.Payload))
		}
		clear(stored.Payload)
		return
	}
	if err != nil || a.ServiceStatus != "unknown" {
		w.t.Fatal("a recovered call ended with a definite outcome", err, a.Status, a.ServiceStatus)
	}
	if strings.Contains(a.ServiceDetail, "was sent") || strings.Contains(a.ServiceDetail, "nothing was") || !strings.Contains(a.ServiceDetail, "unknown") {
		w.t.Fatal("a sent response was called unsent", a.ServiceDetail)
	}
	if len(w.broker.Requests) != sent {
		w.t.Fatal("recovery sent something")
	}
}

type serviceClosingAudit struct {
	core.AuditLog
	fail atomic.Bool
}

func (a *serviceClosingAudit) Append(ctx context.Context, q *store.Queries, entry core.AuditEntry) error {
	if a.fail.Load() && (entry.Event == "call.completed" || entry.Event == "call.failed") {
		return errors.New("test closing write unavailable")
	}
	return a.AuditLog.Append(ctx, q, entry)
}
