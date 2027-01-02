package opruntime_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/mcpwire"
)

type serviceGrantCounter struct {
	returned []core.ApprovalID
	core.ApprovalService
	calls int
}

func (s *serviceGrantCounter) UseGrant(context.Context, core.WorkspaceID, core.ApprovalID) error {
	s.calls++
	return nil
}

func (s *serviceGrantCounter) ReturnGrant(_ context.Context, _ core.WorkspaceID, id core.ApprovalID) error {
	s.returned = append(s.returned, id)
	return nil
}

func questionRuntime(t *testing.T, ignore bool, skip ...*bool) (*capEnv, *serviceGrantCounter, mcpwire.Pending) {
	t.Helper()
	counter := &serviceGrantCounter{}
	run := func(ctx kit.Ctx, in toolIn) (toolOut, error) {
		if len(skip) > 0 && *skip[0] {
			return toolOut{ID: "guessed"}, nil
		}
		var first, second toolOut
		if err := kit.CallTool(ctx, "docs/create", map[string]any{"name": in.Title}, &first); err != nil {
			return first, err
		}
		err := kit.CallTool(ctx, "docs/create", map[string]any{"name": first.ID}, &second)
		if ignore {
			_ = kit.CallTool(ctx, "docs/create", map[string]any{"name": "later"}, &second)
			return second, nil
		}
		return second, err
	}
	c := kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{kit.Op[toolIn, toolOut]{ID: "demo.page.create", Version: 1, Title: "Create", Summary: "Create {title}", Run: run,
		Preview: func(kit.Ctx, toolIn) (kit.Preview, error) { return kit.Preview{Text: "Create"}, nil }}}}
	m := manifest.Manifest{ID: "demo", Version: "1.0.0", Contract: manifest.ContractVersion,
		Auth: manifest.Auth{Variants: []manifest.AuthVariant{{ID: "token", Kind: "bearer"}}}, Fence: map[string][]string{"default": {"https://mcp.demo.example/docs"}},
		MCP: manifest.MCPServers{{ID: "docs", URL: "https://mcp.demo.example/docs"}},
		Ops: []manifest.Op{{ID: "demo.page.create", Version: 1, Kind: manifest.KindWrite, Risk: 2, Effects: []string{}, Wire: manifest.WireMulti,
			Idempotency: manifest.IdempotencyAtMostOnce, Routes: []manifest.Route{{Tool: &manifest.ToolRoute{Name: "docs/create", Returns: map[string]string{"id": "string"}}}}}}}
	e := newCapEnv(t, c, m, nil, func(cfg *opruntime.Config) { cfg.Approvals = counter })
	pending := mcpwire.Pending{V: 1, Continuation: "12345678901234567890123456789012", QuestionDigest: "1234567890123456789012345678901234567890123456789012345678901234", Deadline: time.Now().Add(time.Hour).UnixMilli(),
		Questions: []mcpwire.Question{{Message: "Allow?", Choices: []mcpwire.Choice{{Label: "This time", Lifetime: "once"}}}}}
	raw, err := pending.Encode()
	if err != nil {
		t.Fatal(err)
	}
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		n := len(e.router.Requests)
		body := []byte(`{"result":{"structuredContent":{"id":"created"}}}`)
		if n == 2 {
			body = raw
		}
		if n > 3 {
			t.Error("sent after a question or repeated an earlier write")
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.ExecId, Status: brokerv1.ExecResult_OK, CredentialSlot: "default", Mcp: &brokerv1.McpResult{Result: body}}}, nil
	}
	return e, counter, pending
}

func TestAServiceAnswerResumesOnlyTheHeldRuntimeStep(t *testing.T) {
	e, counter, pending := questionRuntime(t, false)
	journal := core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)
	flow := &core.ServiceCall{Journal: journal}
	first, err := e.runIn(core.WithServiceCall(t.Context(), flow), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if !errors.Is(err, core.ErrJournalWaiting) || first.ServiceQuestion == nil || e.sent() != 2 {
		t.Fatal("question was not held", err)
	}
	raw, err := journal.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	held, err := core.RestoreCallJournal(raw, core.ServiceCallJournalMaxBytes, func(context.Context, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	held.AnswerReady()
	index := 0
	reply, err := (mcpwire.Reply{V: 1, Mode: "answer", Continuation: pending.Continuation, QuestionDigest: pending.QuestionDigest, Answers: []mcpwire.Answer{{Action: "accept", Choice: &index}}}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	flow = &core.ServiceCall{Journal: held, Reply: reply, Approval: "appr_service"}
	result, err := e.runIn(core.WithServiceCall(t.Context(), flow), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if err != nil || e.sent() != 3 || counter.calls != 1 || string(result.Output) != `{"id":"created"}` {
		t.Fatalf("resume: %v, sent %d, counted %d", err, e.sent(), counter.calls)
	}
	if len(result.Grants) != 3 || !bytes.Equal(first.Grants[0], result.Grants[0]) {
		t.Fatal("earlier execution provenance replaced")
	}
	request := e.router.Requests[2]
	if !bytes.Equal(request.Exec.GetMcp().Reply, reply) || string(request.Exec.GetMcp().Arguments) != `{"name":"created"}` {
		t.Fatal("changed held request")
	}
	signed, err := grant.Verify(request.Exec.Grant, grant.Keyset{V: 1, Wsp: "wsp_t", Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.pub}}})
	sum, _ := grant.JSONHash(reply)
	if err != nil || !bytes.Equal(signed.Act.Reply, sum) {
		t.Fatal("response not bound by grant", err)
	}
}

func TestAConnectorCannotIgnoreAServiceQuestionAndSendAnotherWrite(t *testing.T) {
	e, _, _ := questionRuntime(t, true)
	flow := &core.ServiceCall{Journal: core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)}
	result, err := e.runIn(core.WithServiceCall(t.Context(), flow), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if !errors.Is(err, core.ErrJournalWaiting) || result.ServiceQuestion == nil || e.sent() != 2 || len(result.Output) != 0 {
		t.Fatal("question ignored", err)
	}
}

func TestALostServiceAnswerCanOnlyRetrieveItsRetainedResult(t *testing.T) {
	e, counter, pending := questionRuntime(t, false)
	journal := core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)
	_, err := e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: journal}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if !errors.Is(err, core.ErrJournalWaiting) {
		t.Fatal(err)
	}
	raw, err := journal.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var persisted []byte
	save := func(_ context.Context, b []byte) error { persisted = bytes.Clone(b); return nil }
	held, err := core.RestoreCallJournal(raw, core.ServiceCallJournalMaxBytes, save)
	if err != nil {
		t.Fatal(err)
	}
	held.AnswerReady()
	index := 0
	reply, err := (mcpwire.Reply{V: 1, Mode: "answer", Continuation: pending.Continuation, QuestionDigest: pending.QuestionDigest, Answers: []mcpwire.Answer{{Action: "accept", Choice: &index}}}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	e.router.Func = func(core.ExecRequest) (core.ExecResult, error) { return core.ExecResult{}, context.DeadlineExceeded }
	_, err = e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: held, Reply: reply, Approval: "appr_service"}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if kelso.CodeOf(err) != problem.UnknownOutcome || counter.calls != 1 {
		t.Fatal("lost response did not stay unknown", err)
	}
	restored, err := core.RestoreCallJournal(persisted, core.ServiceCallJournalMaxBytes, save)
	if err != nil {
		t.Fatal(err)
	}
	restored.RecoveryReady()
	e.router.Func = func(request core.ExecRequest) (core.ExecResult, error) {
		lookup, err := mcpwire.ReadReply(request.Exec.GetMcp().Reply)
		if err != nil || lookup.Mode != "result" || len(lookup.Answers) != 0 {
			t.Fatal("recovery sent another response", err)
		}
		sum, _ := grant.JSONHash(reply)
		if lookup.AnswerDigest != hex.EncodeToString(sum) {
			t.Fatal("recovery lost response binding")
		}
		// The fake router includes the recovery lookup as its fourth tunnel request. Only the broker decides whether
		// the retained result is known; this response represents a result already recorded before tunnel delivery.
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: request.Exec.ExecId, Status: brokerv1.ExecResult_OK, CredentialSlot: "default", Mcp: &brokerv1.McpResult{Result: []byte(`{"result":{"structuredContent":{"id":"created"}}}`)}}}, nil
	}
	result, err := e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: restored, Reply: reply, Approval: "appr_service"}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if err != nil || string(result.Output) != `{"id":"created"}` || counter.calls != 1 || e.sent() != 4 {
		t.Fatal("recovery dispatched or counted another answer", err)
	}
	lost, err := grant.Verify(e.router.Requests[2].Exec.Grant, grant.Keyset{V: 1, Wsp: "wsp_t", Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.pub}}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i, gid := range result.Grants {
		if bytes.Equal(gid, lost.Gid) {
			found = true
			if len(result.Receipts[i]) != 0 {
				t.Fatal("lost response invented a receipt")
			}
		}
	}
	if !found || len(result.Grants) != 4 {
		t.Fatal("result lookup replaced the original answer's execution provenance")
	}
}

func TestARefusedServiceResponseIsNeverPacedAsTheOriginalTool(t *testing.T) {
	e, counter, pending := questionRuntime(t, false)
	journal := core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)
	_, err := e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: journal}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if !errors.Is(err, core.ErrJournalWaiting) {
		t.Fatal(err)
	}
	raw, err := journal.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	held, err := core.RestoreCallJournal(raw, core.ServiceCallJournalMaxBytes, func(context.Context, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	held.AnswerReady()
	index := 0
	reply, err := (mcpwire.Reply{V: 1, Mode: "answer", Continuation: pending.Continuation, QuestionDigest: pending.QuestionDigest, Answers: []mcpwire.Answer{{Action: "accept", Choice: &index}}}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	e.router.Func = func(request core.ExecRequest) (core.ExecResult, error) {
		if len(e.router.Requests) > 3 || len(request.Exec.GetMcp().Reply) == 0 {
			t.Fatal("retried an original tool call after the person's response")
		}
		if request.Exec.ExecId == e.router.Requests[1].Exec.ExecId {
			t.Fatal("reused the held execution id")
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: request.Exec.ExecId, Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited, RetryAfterMs: 1}}, nil
	}
	_, err = e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: held, Reply: reply, Approval: "appr_service"}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if err == nil || e.sent() != 3 || counter.calls != 1 {
		t.Fatal("response was repeated", err)
	}
}

func TestAServiceResponseNeverRefundsItsOriginalKelsoApproval(t *testing.T) {
	for _, stopAtStart := range []bool{false, true} {
		t.Run(map[bool]string{false: "router refused", true: "start not recorded"}[stopAtStart], func(t *testing.T) {
			e, counter, pending := questionRuntime(t, false)
			input := json.RawMessage(`{"title":"first"}`)
			def, op, err := e.cat.Resolve(t.Context(), principal, e.conn, "demo.page.create", 0)
			if err != nil {
				t.Fatal(err)
			}
			descriptor, _, err := e.rt.Describe(t.Context(), principal, def, op, input)
			if err != nil {
				t.Fatal(err)
			}
			request := core.RunRequest{Call: "call_1", Descriptor: descriptor, Def: def, Op: op, Input: input, DH: [32]byte{1}, Approval: "apr_parent", Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}}}
			journal := core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)
			_, err = e.rt.Run(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: journal}), request)
			if !errors.Is(err, core.ErrJournalWaiting) {
				t.Fatal(err)
			}
			raw, err := journal.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			restored, err := core.RestoreCallJournal(raw, core.ServiceCallJournalMaxBytes, func(context.Context, []byte) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			restored.AnswerReady()
			index := 0
			reply, err := (mcpwire.Reply{V: 1, Mode: "answer", Continuation: pending.Continuation, QuestionDigest: pending.QuestionDigest, Answers: []mcpwire.Answer{{Action: "accept", Choice: &index}}}).Encode()
			if err != nil {
				t.Fatal(err)
			}
			if stopAtStart {
				request.Started = func(context.Context, core.BrokerID, []byte) error { return errors.New("store unavailable") }
			} else {
				e.router.Func = func(core.ExecRequest) (core.ExecResult, error) {
					return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "")
				}
			}
			_, err = e.rt.Run(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: restored, Reply: reply, Approval: "apr_service"}), request)
			if err == nil || counter.calls != 3 || len(counter.returned) != 0 {
				t.Fatal("wrong approval budget was returned", err, counter.calls, counter.returned)
			}
		})
	}
}

func TestChangedConnectorCodeCannotSkipTheHeldRequestAndReportSuccess(t *testing.T) {
	skip := false
	e, _, _ := questionRuntime(t, false, &skip)
	journal := core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)
	_, err := e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: journal}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if !errors.Is(err, core.ErrJournalWaiting) {
		t.Fatal(err)
	}
	raw, err := journal.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := core.RestoreCallJournal(raw, core.ServiceCallJournalMaxBytes, func(context.Context, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	restored.AnswerReady()
	skip = true
	result, err := e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: restored}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if err == nil || len(result.Output) != 0 || e.sent() != 2 {
		t.Fatal("unfinished held call became success", err)
	}
}

// declaredReadRuntime is a write whose declared read is a tool call of its own.
func declaredReadRuntime(t *testing.T) (*capEnv, *serviceGrantCounter) {
	t.Helper()
	counter, sink := &serviceGrantCounter{}, &auditSink{}
	c := kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{
		kit.Op[toolIn, toolOut]{ID: "demo.page.get", Version: 1, Title: "Get", Summary: "Get {title}", Run: func(ctx kit.Ctx, in toolIn) (out toolOut, err error) {
			return out, kit.CallTool(ctx, "docs/get", map[string]any{"name": in.Title}, &out)
		}},
		kit.Op[toolIn, toolOut]{ID: "demo.page.create", Version: 1, Title: "Create", Summary: "Create {title}", Run: func(ctx kit.Ctx, in toolIn) (out toolOut, err error) {
			return out, kit.ReadOp(ctx, "demo.page.get", in, &out)
		}, Preview: func(kit.Ctx, toolIn) (kit.Preview, error) { return kit.Preview{Text: "Create"}, nil }},
	}}
	m := ruleManifest()
	m.ProviderRules = nil
	m.Ops = []manifest.Op{
		{ID: "demo.page.get", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{}, Routes: []manifest.Route{{Tool: &manifest.ToolRoute{Name: "docs/get", Hints: map[string]bool{"readOnlyHint": true}, Returns: map[string]string{"id": "string"}}}}},
		{ID: "demo.page.create", Version: 1, Kind: manifest.KindWrite, Risk: 2, Effects: []string{}, Wire: manifest.WireSingle, Reads: []string{"demo.page.get"}, Idempotency: manifest.IdempotencyAtMostOnce, Routes: []manifest.Route{{Tool: &manifest.ToolRoute{Name: "docs/create"}}}},
	}
	e := newCapEnv(t, c, m, nil, func(cfg *opruntime.Config) { cfg.Approvals, cfg.Audit = counter, sink.append })
	return e, counter
}

func TestALostDeclaredReadResponseKeepsItsOwnAuditGrant(t *testing.T) {
	e, counter := declaredReadRuntime(t)
	pending := mcpwire.Pending{V: 1, Continuation: "12345678901234567890123456789012", QuestionDigest: "1234567890123456789012345678901234567890123456789012345678901234", Deadline: time.Now().Add(time.Hour).UnixMilli(), Questions: []mcpwire.Question{{Message: "Allow?", Choices: []mcpwire.Choice{{Label: "Once", Lifetime: "once"}}}}}
	question, _ := pending.Encode()
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, CredentialSlot: "default", Mcp: &brokerv1.McpResult{Result: question}}}, nil
	}
	journal := core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)
	_, err := e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: journal}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if !errors.Is(err, core.ErrJournalWaiting) {
		t.Fatal("declared read was not held", err)
	}
	raw, err := journal.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var persisted []byte
	save := func(_ context.Context, b []byte) error { persisted = bytes.Clone(b); return nil }
	held, err := core.RestoreCallJournal(raw, core.ServiceCallJournalMaxBytes, save)
	if err != nil {
		t.Fatal(err)
	}
	held.AnswerReady()
	index := 0
	reply, _ := (mcpwire.Reply{V: 1, Mode: "answer", Continuation: pending.Continuation, QuestionDigest: pending.QuestionDigest, Answers: []mcpwire.Answer{{Action: "accept", Choice: &index}}}).Encode()
	e.router.Func = func(core.ExecRequest) (core.ExecResult, error) { return core.ExecResult{}, context.DeadlineExceeded }
	_, err = e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: held, Reply: reply, Approval: "appr_service"}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if kelso.CodeOf(err) != problem.UnknownOutcome || counter.calls != 1 {
		t.Fatal("lost read did not stay unknown", err)
	}
	entries, err := opruntime.JournalReadAudits(persisted)
	if err != nil || len(entries) != 1 || entries[0].ID == "" {
		t.Fatal("read dispatch audit was not durable", err)
	}
	request := e.router.Requests[len(e.router.Requests)-1]
	signed, err := grant.Verify(request.Exec.Grant, grant.Keyset{V: 1, Wsp: "wsp_t", Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.pub}}})
	if err != nil || entries[0].Fields["grant"] != hex.EncodeToString(signed.Gid) {
		t.Fatal("durable audit lost the original read grant", err)
	}
	prefix, err := opruntime.JournalExecution(persisted, core.RunResult{Grants: [][]byte{{9}}})
	if err != nil || len(prefix.Grants) != 1 || !bytes.Equal(prefix.Grants[0], []byte{9}) {
		t.Fatal("declared read replaced the parent execution", err)
	}
	restored, err := core.RestoreCallJournal(persisted, core.ServiceCallJournalMaxBytes, save)
	if err != nil {
		t.Fatal(err)
	}
	restored.RecoveryReady()
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		lookup, err := mcpwire.ReadReply(req.Exec.GetMcp().Reply)
		if err != nil || lookup.Mode != "result" {
			t.Fatal("repeated the read response", err)
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, CredentialSlot: "default", Mcp: &brokerv1.McpResult{Result: []byte(`{"result":{"structuredContent":{"id":"known"}}}`)}}}, nil
	}
	result, err := e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: restored, Reply: reply, Approval: "appr_service"}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if err != nil || string(result.Output) != `{"id":"known"}` || counter.calls != 1 {
		t.Fatal("read recovery failed", err)
	}
	entries, err = opruntime.JournalReadAudits(persisted)
	if err != nil || len(entries) != 2 || entries[0].ID == entries[1].ID {
		t.Fatal("read and lookup audits were merged", err)
	}
}

func TestALiveQuestionNamesTheExecutingBrokerRun(t *testing.T) {
	e, _, pending := questionRuntime(t, false)
	pending.Live = true
	raw, err := pending.Encode()
	if err != nil {
		t.Fatal(err)
	}
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		body := []byte(`{"result":{"structuredContent":{"id":"created"}}}`)
		if len(e.router.Requests) == 2 {
			body = raw
		}
		return core.ExecResult{Run: 7, Result: &brokerv1.ExecResult{ExecId: req.Exec.ExecId, Status: brokerv1.ExecResult_OK, CredentialSlot: "default", Mcp: &brokerv1.McpResult{Result: body}}}, nil
	}
	flow := &core.ServiceCall{Journal: core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)}
	if _, err := e.runIn(core.WithServiceCall(t.Context(), flow), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow); !errors.Is(err, core.ErrJournalWaiting) {
		t.Fatal(err)
	}
	if question := flow.Question(); question == nil || question.Run != 7 {
		t.Fatal("live question lost the executing run")
	}
}

func TestALiveQuestionWithoutABrokerRunCannotBecomeAnApproval(t *testing.T) {
	e, _, pending := questionRuntime(t, false)
	pending.Live = true
	raw, err := pending.Encode()
	if err != nil {
		t.Fatal(err)
	}
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.ExecId, Status: brokerv1.ExecResult_OK, CredentialSlot: "default", Mcp: &brokerv1.McpResult{Result: raw}}}, nil
	}
	flow := &core.ServiceCall{Journal: core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)}
	_, err = e.runIn(core.WithServiceCall(t.Context(), flow), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
	if kelso.CodeOf(err) != problem.UnknownOutcome || flow.Question() != nil || e.sent() != 1 {
		t.Fatal("a live question with no executing run was published", err)
	}
}

func TestTheBrokerLearnsWhetherAPersonCouldAnswerThisRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		flow *core.ServiceCall
		want bool
	}{
		"call that can't be held":     {nil, false},
		"call whose trace overflowed": {&core.ServiceCall{Journal: core.NewCallJournal(time.Now(), 0)}, false},
		"call that can be held":       {&core.ServiceCall{Journal: core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)}, true},
	} {
		t.Run(name, func(t *testing.T) {
			e, _, _ := questionRuntime(t, false)
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.ExecId, Status: brokerv1.ExecResult_OK, CredentialSlot: "default", Mcp: &brokerv1.McpResult{Result: []byte(`{"result":{"structuredContent":{"id":"created"}}}`)}}}, nil
			}
			ctx := t.Context()
			if tc.flow != nil {
				ctx = core.WithServiceCall(ctx, tc.flow)
			}
			if _, err := e.runIn(ctx, t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow); err != nil {
				t.Fatal(err)
			}
			if len(e.router.Requests) != 2 {
				t.Fatal("want both steps of the operation", len(e.router.Requests))
			}
			for i, req := range e.router.Requests {
				if req.Exec.GetMcp().GetCanAsk() != tc.want {
					t.Error("request", i, "told the broker otherwise")
				}
			}
		})
	}
}

func TestALiveQuestionOfADeclaredReadStaysUnknownWhenItsAnswerIsRefused(t *testing.T) {
	e, _ := declaredReadRuntime(t)
	pending := mcpwire.Pending{V: 1, Continuation: "12345678901234567890123456789012", QuestionDigest: "1234567890123456789012345678901234567890123456789012345678901234", Deadline: time.Now().Add(time.Hour).UnixMilli(), Live: true, Questions: []mcpwire.Question{{Message: "Allow?", Choices: []mcpwire.Choice{{Label: "Once", Lifetime: "once"}}}}}
	question, _ := pending.Encode()
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		if !req.Exec.GetMcp().GetCanAsk() {
			t.Error("the broker was not told that a person can answer a declared read")
		}
		return core.ExecResult{Run: 7, Result: &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, CredentialSlot: "default", Mcp: &brokerv1.McpResult{Result: question}}}, nil
	}
	flow := &core.ServiceCall{Journal: core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)}
	if _, err := e.runIn(core.WithServiceCall(t.Context(), flow), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow); !errors.Is(err, core.ErrJournalWaiting) || flow.Question() == nil || flow.Question().Run != 7 {
		t.Fatal("the read's question was not held with its broker run", err)
	}
	raw, err := flow.Journal.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	index := 0
	reply, _ := (mcpwire.Reply{V: 1, Mode: "answer", Continuation: pending.Continuation, QuestionDigest: pending.QuestionDigest, Answers: []mcpwire.Answer{{Action: "accept", Choice: &index}}}).Encode()
	e.router.Func = func(core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Run: 7, Result: &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalCredentialMissing}}, nil
	}
	var persisted []byte
	// The first run's answer is refused. A recovering run can't tell whether the answer left before it.
	for _, recovery := range []bool{false, true} {
		held, err := core.RestoreCallJournal(raw, core.ServiceCallJournalMaxBytes, func(_ context.Context, b []byte) error { persisted = bytes.Clone(b); return nil })
		if err != nil {
			t.Fatal(err)
		}
		if held.AnswerReady(); recovery {
			held.RecoveryReady()
		}
		_, err = e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: held, Reply: reply, Approval: "appr_service"}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
		if kelso.CodeOf(err) != problem.UnknownOutcome || strings.Contains(err.Error(), "No response to") == recovery {
			t.Fatal("recovery", recovery, err)
		}
		raw = persisted
	}
}

// heldAnswer holds a call at the question that reached it, and returns its journal and a person's reply.
func heldAnswer(t *testing.T, e *capEnv, pending mcpwire.Pending) (journal, reply []byte) {
	t.Helper()
	flow := &core.ServiceCall{Journal: core.NewCallJournal(time.Now(), core.ServiceCallJournalMaxBytes)}
	if _, err := e.runIn(core.WithServiceCall(t.Context(), flow), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow); !errors.Is(err, core.ErrJournalWaiting) {
		t.Fatal(err)
	}
	journal, err := flow.Journal.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	index := 0
	reply, err = (mcpwire.Reply{V: 1, Mode: "answer", Continuation: pending.Continuation, QuestionDigest: pending.QuestionDigest, Answers: []mcpwire.Answer{{Action: "accept", Choice: &index}}}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return journal, reply
}

// A broker that refuses a person's answer didn't send it, whatever its reason; one that doesn't know, or was given the
// grant before, may have. A later run finds only what became of the answer, and never says that none was sent.
func TestARefusedAnswerWasNotSent(t *testing.T) {
	const unsent, stays = "No response to the service's question was sent", "Anything it did before the question stays done."
	refused, unknown := brokerv1.ExecResult_REFUSED, brokerv1.ExecResult_UNKNOWN_OUTCOME
	for _, tc := range []struct {
		code   string
		status brokerv1.ExecResult_Status
		says   string // "": the answer may have been sent
		router error  // in place of the broker's result
	}{
		{grant.RefusalUseNotPermitted, refused, "The broker doesn't permit this use", nil},
		{grant.RefusalCredentialMissing, refused, "credential was removed or replaced", nil},
		{grant.RefusalDefinitionChanged, refused, "changed the tool after it asked", nil},
		{grant.RefusalServiceQuestionExpired, refused, "time to answer had run out", nil},
		{grant.RefusalServiceQuestionClosed, refused, "no longer holds this question", nil},
		{grant.RefusalOAuthRefreshRejected, refused, "no longer accepts the connection's sign-in", nil},
		{grant.RefusalStoreUnavailable, refused, "can't read its store", nil},
		{grant.RefusalRequestMismatch, refused, "(request_mismatch)", nil},
		{grant.RefusalGrantReplayed, refused, "", nil},
		{grant.RefusalCredentialMissing, unknown, "", nil},
		{grant.RefusalUpstreamError, unknown, "", nil},
		{grant.RefusalUpstreamError, brokerv1.ExecResult_FAILED, "", nil},
		{"", 0, "broker could not be reached", kelso.New(problem.BrokerUnavailable, "")},
		{"", 0, "", context.DeadlineExceeded},
	} {
		for _, read := range []bool{false, true} {
			for _, recovery := range []bool{false, true} {
				var e *capEnv
				pending := mcpwire.Pending{}
				if read {
					e, _ = declaredReadRuntime(t)
					pending = mcpwire.Pending{V: 1, Continuation: "12345678901234567890123456789012", QuestionDigest: "1234567890123456789012345678901234567890123456789012345678901234", Deadline: time.Now().Add(time.Hour).UnixMilli(),
						Questions: []mcpwire.Question{{Message: "Allow?", Choices: []mcpwire.Choice{{Label: "This time", Lifetime: "once"}}}}}
					question, _ := pending.Encode()
					e.router.Func = func(core.ExecRequest) (core.ExecResult, error) {
						return core.ExecResult{Result: &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, CredentialSlot: "default", Mcp: &brokerv1.McpResult{Result: question}}}, nil
					}
				} else {
					e, _, pending = questionRuntime(t, false)
				}
				raw, reply := heldAnswer(t, e, pending)
				answers := 0
				e.router.Func = func(core.ExecRequest) (core.ExecResult, error) {
					if answers++; recovery && answers == 1 { // the first run's answer is lost
						return core.ExecResult{Result: &brokerv1.ExecResult{Status: unknown}}, nil
					}
					if tc.router != nil {
						return core.ExecResult{}, tc.router
					}
					return core.ExecResult{Result: &brokerv1.ExecResult{Status: tc.status, Refusal: tc.code}}, nil
				}
				answer := func(recovering bool) error {
					held, err := core.RestoreCallJournal(raw, core.ServiceCallJournalMaxBytes, func(_ context.Context, b []byte) error { raw = bytes.Clone(b); return nil })
					if err != nil {
						t.Fatal(err)
					}
					if held.AnswerReady(); recovering {
						held.RecoveryReady()
					}
					_, err = e.runIn(core.WithServiceCall(t.Context(), &core.ServiceCall{Journal: held, Reply: reply, Approval: "appr_service"}), t, "demo.page.create", `{"title":"first"}`, core.OutcomeAllow)
					return err
				}
				err := answer(false)
				if recovery {
					err = answer(true)
				}
				ke, _ := errors.AsType[*kelso.Error](err)
				if ke == nil {
					t.Fatalf("%s read %v recovery %v: %v", tc.code, read, recovery, err)
				}
				if want := tc.says != "" && !recovery; ke.Unanswered != want || strings.Contains(ke.Detail, unsent) != want ||
					want && (!strings.Contains(ke.Detail, tc.says) || ke.Code == problem.UnknownOutcome || strings.Contains(ke.Detail, stays) == read) {
					t.Errorf("%s %s read %v recovery %v: %+v", tc.code, tc.status, read, recovery, ke)
				}
				if tc.says == "" && tc.status != brokerv1.ExecResult_FAILED && ke.Code != problem.UnknownOutcome {
					t.Errorf("%s %s: an answer that may have been sent ended as %s", tc.code, tc.status, ke.Code)
				}
			}
		}
	}
}
