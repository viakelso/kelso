package opruntime_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/jcs"
	"viakelso.com/kelso/pkg/manifest"
)

type toolIn struct {
	Title string `json:"title" doc:"The title." kelso:"summary"`
}

type toolOut struct {
	ID string `json:"id"`
}

// toolEnv is a connector whose operations are carried out by tools; answer plays the broker.
func toolEnv(t *testing.T, answer func(n int, c *brokerv1.McpCall) *brokerv1.ExecResult) *capEnv {
	run := func(tool string) func(kit.Ctx, toolIn) (toolOut, error) {
		return func(ctx kit.Ctx, in toolIn) (out toolOut, err error) {
			return out, kit.CallTool(ctx, tool, map[string]any{"name": in.Title}, &out)
		}
	}
	c := kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{
		kit.Op[toolIn, toolOut]{ID: "demo.page.find", Version: 1, Title: "Find", Summary: "Find {title}", Run: run("docs/find")},
		kit.Op[toolIn, toolOut]{ID: "demo.page.create", Version: 1, Title: "Create", Summary: "Create {title}", Run: run("docs/create"),
			Preview: func(_ kit.Ctx, in toolIn) (kit.Preview, error) { return kit.Preview{Text: in.Title}, nil }},
		kit.Op[toolIn, toolOut]{ID: "demo.page.stray", Version: 1, Title: "Stray", Summary: "Stray {title}", Run: run("docs/create")},
	}}
	route := func(tool string) []manifest.Route {
		return []manifest.Route{{Tool: &manifest.ToolRoute{Name: tool, Returns: map[string]string{"id": "string"}}}}
	}
	m := manifest.Manifest{ID: "demo", Version: "1.0.0", Contract: manifest.ContractVersion,
		Auth:  manifest.Auth{Variants: []manifest.AuthVariant{{ID: "token", Kind: "bearer"}}},
		Fence: map[string][]string{"default": {"https://mcp.demo.example/docs"}},
		MCP:   manifest.MCPServers{{ID: "docs", URL: "https://mcp.demo.example/docs"}},
		Ops: []manifest.Op{
			{ID: "demo.page.find", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{}, Routes: route("docs/find")},
			{ID: "demo.page.create", Version: 1, Kind: manifest.KindWrite, Risk: 2, Effects: []string{}, Wire: manifest.WireSingle,
				Idempotency: manifest.IdempotencyAtMostOnce, Routes: route("docs/create")},
			{ID: "demo.page.stray", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{}, Routes: route("docs/find")},
		}}
	e := newCapEnv(t, c, m, nil)
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		r := answer(len(e.router.Requests), req.Exec.GetMcp())
		r.ExecId = req.Exec.GetExecId()
		return core.ExecResult{Result: r}, nil
	}
	return e
}

func toolResult(s string) *brokerv1.ExecResult {
	return &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, Mcp: &brokerv1.McpResult{Result: []byte(s)}}
}

// TestToolRun: an operation calls its tool under a grant that names the operation, with no pin, and returns the structured
// answer. A tool that isn't one of its routes is never sent.
func TestToolRun(t *testing.T) {
	e := toolEnv(t, func(_ int, c *brokerv1.McpCall) *brokerv1.ExecResult {
		if c.GetServer() != "demo/docs" || c.GetTool() != "find" || string(c.GetArguments()) != `{"name":"a"}` ||
			c.GetEgress() != "read" || len(c.GetToolDefinitionHash()) != 0 {
			t.Errorf("call %v", c)
		}
		return toolResult(`{"result":{"structuredContent":{"id":"p1"}}}`)
	})
	res, err := e.run(t, "demo.page.find", `{"title":"a"}`, core.OutcomeAllow)
	if err != nil || string(res.Output) != `{"id":"p1"}` {
		t.Fatalf("%s, %v", res.Output, err)
	}
	g, err := grant.Verify(e.router.Requests[0].Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
		Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.pub}}})
	if err != nil {
		t.Fatal(err)
	}
	if a := g.Act; a.K != grant.ActionMCP || a.Op != "demo.page.find@1" || a.TDH != nil || len(a.DH) != 32 || g.Cls.Kind != "read" {
		t.Errorf("action %+v", a)
	}
	if _, err := e.run(t, "demo.page.stray", `{"title":"a"}`, core.OutcomeAllow); kelso.CodeOf(err) != problem.Internal || e.sent() != 1 {
		t.Errorf("a tool outside the routes: %v, %d sent", err, e.sent())
	}
}

// TestToolRunErrors: what a caller is told about a call that didn't end well. A write whose tool may have run is never one
// to repeat, and a tool that was never called is never an unknown outcome.
func TestToolRunErrors(t *testing.T) {
	refused := func(code, detail string) *brokerv1.ExecResult {
		return &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: code, RefusalDetail: detail}
	}
	for name, c := range map[string]struct {
		res         *brokerv1.ExecResult
		read, write problem.Code
		detail      string
	}{
		"the tool failed": {toolResult(`{"result":{"isError":true,"content":[{"type":"text","text":"no"}]}}`),
			problem.InvalidInput, problem.UnknownOutcome, ""},
		"arguments refused": {toolResult(`{"error":{"code":-32602,"message":"no"}}`), problem.InvalidInput, problem.InvalidInput, ""},
		"server error":      {toolResult(`{"error":{"code":-32603,"message":"no"}}`), problem.InvalidInput, problem.UnknownOutcome, ""},
		"no answer in it":   {toolResult(`{"result":{"content":[]}}`), problem.UpstreamError, problem.UnknownOutcome, ""},
		"an empty answer":   {toolResult(`{"result":{"structuredContent":{}}}`), "", problem.UnknownOutcome, ""},
		"a question": {toolResult(`{"input_required":{"questions":[{"message":"sure?"}]}}`),
			problem.SourceForbidden, problem.SourceForbidden, "confirm"},
		"a question it can't ask": {toolResult(`{"error":{"code":-32021,"message":"no"}}`),
			problem.SourceForbidden, problem.SourceForbidden, "confirm"},
		"the tool changed": {refused(grant.RefusalDefinitionChanged, "its answer no longer has id (string)"),
			problem.DefinitionChanged, problem.DefinitionChanged, "didn't call it: its answer no longer has id (string)"},
		"no credential": {refused(grant.RefusalCredentialMissing, ""), problem.BrokerRefused, problem.BrokerRefused, "--slot default"},
		"retained answer exceeded its bound": {&brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionResultUnavailable},
			problem.UnknownOutcome, problem.UnknownOutcome, "mcp_continuation_max_bytes"},
		"retained answer exceeds current delivery allowance": {&brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionResultUnavailable, RefusalDetail: "mcp_response_max_bytes"}, problem.UnknownOutcome, problem.UnknownOutcome, "the service already answered"},
		"waiting service sessions reached their bound":       {&brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionLimit, RefusalDetail: "mcp_live_sessions"}, problem.UnknownOutcome, problem.UnknownOutcome, "mcp_live_sessions"},
		"more than a choice":                                 {&brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionUnsupported, RefusalDetail: "confirmation schema is not supported"}, problem.UnknownOutcome, problem.UnknownOutcome, "asked for more than a choice"},
		"unreadable question":                                {&brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionUnsupported, RefusalDetail: "confirmation is not UTF-8"}, problem.UnknownOutcome, problem.UnknownOutcome, "could not be shown to a person"},
		"question reached its bound":                         {&brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionLimit, RefusalDetail: "mcp_question_max_bytes"}, problem.UnknownOutcome, problem.UnknownOutcome, "mcp_question_max_bytes"},
		"live question ended before a response":              {&brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionClosed, RefusalDetail: "service_question_no_response"}, problem.UnknownOutcome, problem.UnknownOutcome, "No response to this question was sent"},
		"original service session ended":                     {&brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionClosed}, problem.UnknownOutcome, problem.UnknownOutcome, "original MCP session is no longer available"},
		"live response exceeded its bound":                   {&brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalResponseTooLarge}, problem.UnknownOutcome, problem.UnknownOutcome, "mcp_response_max_bytes"},
		"answer lost": {&brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalUpstreamError},
			problem.UnknownOutcome, problem.UnknownOutcome, ""},
	} {
		t.Run(name, func(t *testing.T) {
			for op, want := range map[string]problem.Code{"demo.page.find": c.read, "demo.page.create": c.write} {
				e := toolEnv(t, func(int, *brokerv1.McpCall) *brokerv1.ExecResult { return c.res })
				_, err := e.run(t, op, `{"title":"a"}`, core.OutcomeAllow)
				var ke *kelso.Error
				if errors.As(err, &ke); kelso.CodeOf(err) != want && (want != "" || err != nil) || c.detail != "" && !strings.Contains(ke.Detail, c.detail) {
					t.Errorf("%s: %v, want %q with %q", op, err, want, c.detail)
				}
				if e.sent() != 1 {
					t.Errorf("%s: sent %d times", op, e.sent())
				}
			}
		})
	}
}

// TestToolRunPaced: a call the broker's limiter turned away was not made, so it goes out again under a new grant.
func TestToolRunPaced(t *testing.T) {
	e := toolEnv(t, func(n int, _ *brokerv1.McpCall) *brokerv1.ExecResult {
		if n < 3 {
			return &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited, RetryAfterMs: 1}
		}
		return toolResult(`{"result":{"structuredContent":{"id":"p1"}}}`)
	})
	if _, err := e.run(t, "demo.page.create", `{"title":"a"}`, core.OutcomeAllow); err != nil || e.sent() != 3 {
		t.Fatalf("%v after %d", err, e.sent())
	}
}

// TestToolPlan: the plan of a held write sends nothing, and gives the approval the hash of the arguments and the arguments
// to bind.
func TestToolPlan(t *testing.T) {
	e := toolEnv(t, func(int, *brokerv1.McpCall) *brokerv1.ExecResult { panic("sent") })
	ctx := context.Background()
	def, op, err := e.cat.Resolve(ctx, principal, e.conn, "demo.page.create", 0)
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.rt.Plan(ctx, principal, def, op, json.RawMessage(`{"title":"a"}`))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := grant.JSONHash([]byte(`{"name":"a"}`))
	if !grant.EqualHash(p.RH, want) || len(p.Requests) != 1 || jcs.Valid(p.Requests[0].Body) != nil || string(p.Requests[0].Body) != `{"name":"a"}` {
		t.Errorf("plan %+v", p)
	}
}

func TestUnknownServiceQuestionLimitsDoNotBecomeErrorText(t *testing.T) {
	for _, op := range []string{"demo.page.find", "demo.page.create"} {
		e := toolEnv(t, func(int, *brokerv1.McpCall) *brokerv1.ExecResult {
			return &brokerv1.ExecResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionLimit, RefusalDetail: "synthetic-service-text"}
		})
		_, err := e.run(t, op, `{"title":"a"}`, core.OutcomeAllow)
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.UnknownOutcome || ke.Detail != "broker" {
			t.Fatalf("unrecognized limit became error text: %v", err)
		}
	}
}
