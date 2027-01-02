package verify_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/mcpwire"
)

func (w *mcpWorld) answerQuestion(con, tool, kind string, pin []byte, args string, reply mcpwire.Reply, edit func(*grant.Grant, *brokerv1.McpCall)) verify.Result {
	w.t.Helper()
	raw, err := reply.Encode()
	if err != nil {
		w.t.Fatal(err)
	}
	ah, _ := grant.JSONHash([]byte(args))
	rh, _ := grant.JSONHash(raw)
	g := w.baseGrant(con, "x", issueGet())
	g.Act = grant.Action{K: grant.ActionMCP, Srv: fakes.ServiceGitHub, Tool: tool, Egress: kind, TDH: pin, AH: ah, Reply: rh}
	g.Cls = grant.Class{Kind: kind, Eff: []grant.Effect{}}
	c := &brokerv1.McpCall{Server: g.Act.Srv, Tool: tool, Egress: kind, ToolDefinitionHash: pin, Arguments: []byte(args), Reply: raw, CanAsk: true}
	if edit != nil {
		edit(&g, c)
	}
	return w.deliver(w.harness.exec.Exec(w.ctx, &brokerv1.ExecRequest{ExecId: "answer", Grant: w.sign(w.gk, g), Action: &brokerv1.ExecRequest_Mcp{Mcp: c}}, nil))
}

// deliver is the tunnel sending r.
func (w *mcpWorld) deliver(r verify.Result) verify.Result {
	if r.Sent != nil && !w.undelivered {
		r.Sent(verify.Sent)
	}
	return r
}

// A fake service's finite question has a private state and two equal-looking labels. Only the exact original
// second value may be sent when the person chose position two; declining sends the protocol action instead.
func questionService(t *testing.T, w *mcpWorld, message string, fail *atomic.Bool) *atomic.Int32 {
	t.Helper()
	w.env.GitHubMCP.SetStateless()
	next := w.out.answer
	sent := new(atomic.Int32)
	opaque := canary.New("opaque-service-state")
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		var request struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				State     string `json:"requestState"`
				Responses map[string]struct {
					Action  string            `json:"action"`
					Content map[string]string `json:"content"`
				} `json:"inputResponses"`
			} `json:"params"`
		}
		if json.Unmarshal(c.Body, &request) != nil {
			t.Fatal("bad request")
		}
		if request.Method != "tools/call" {
			return next(c, secret)
		}
		if request.Params.Responses == nil {
			body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": map[string]any{
				"resultType": "input_required", "requestState": opaque, "inputRequests": map[string]any{"confirmation": map[string]any{
					"method": "elicitation/create", "params": map[string]any{"mode": "form", "message": message, "requestedSchema": map[string]any{
						"type": "object", "properties": map[string]any{"choice": map[string]any{"type": "string", "enum": []string{"ONCE", "SAVED"}, "enumNames": []string{"same", "same"}}}, "required": []string{"choice"}}}}}}})
			return &verify.Response{Status: 200, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: body, Injected: [][]byte{bytes.Clone(secret)}}, nil
		}
		sent.Add(1)
		if request.Params.State != opaque || len(request.Params.Responses) != 1 {
			t.Error("continuation state changed")
		}
		answer := request.Params.Responses["confirmation"]
		if answer.Action == "decline" {
			if len(answer.Content) != 0 {
				t.Error("invented refusal content")
			}
			body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": map[string]any{"resultType": "complete", "content": []any{}}})
			return &verify.Response{Status: 200, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: body}, nil
		}
		if answer.Action != "accept" || answer.Content["choice"] != "SAVED" {
			t.Error("wrong original choice")
		}
		response, err := next(c, secret)
		if fail != nil && fail.Load() {
			return nil, &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: true}
		}
		return response, err
	}
	return sent
}

func heldQuestion(t *testing.T, w *mcpWorld, con, tool, kind string, pin []byte, args string) *mcpwire.Pending {
	t.Helper()
	result := w.exec(con, tool, kind, pin, args)
	expectStatus(t, result, brokerv1.ExecResult_OK, "")
	pending, err := mcpwire.ReadPending(result.Frame.GetMcp().GetResult())
	if err != nil {
		t.Fatal("missing sealed question handle", err)
	}
	if strings.Contains(string(result.Frame.GetMcp().GetResult()), "opaque-service-state") || strings.Contains(string(result.Frame.GetMcp().GetResult()), "requestState") {
		t.Fatal("opaque state escaped")
	}
	return pending
}
func selected(p *mcpwire.Pending, decline bool) mcpwire.Reply {
	choice := 1
	a := mcpwire.Answer{Action: "accept", Choice: &choice}
	if decline {
		a = mcpwire.Answer{Action: "decline"}
	}
	return mcpwire.Reply{V: mcpwire.Protocol, Mode: "answer", Continuation: p.Continuation, QuestionDigest: p.QuestionDigest, Answers: []mcpwire.Answer{a}}
}

func TestServiceQuestionContinuesOnceAndRetainsItsResult(t *testing.T) {
	for _, decline := range []bool{false, true} {
		t.Run(map[bool]string{false: "accept", true: "decline"}[decline], func(t *testing.T) {
			w := newMCPWorld(t, nil)
			w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 24*time.Hour)
			continued := questionService(t, w, "Choose **literally** \u202e", nil)
			con, tool, args := w.cons["allow"], fakes.MCPToolWrite, `{"title":"synthetic"}`
			pin := w.toolHash(tool)
			p := heldQuestion(t, w, con, tool, manifest.KindWrite, pin, args)
			r := selected(p, decline)
			result := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, r, nil)
			expectStatus(t, result, brokerv1.ExecResult_OK, "")
			before := w.out.count()
			again := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, r, nil)
			expectStatus(t, again, brokerv1.ExecResult_OK, "")
			raw, _ := r.Encode()
			digest, _ := grant.JSONHash(raw)
			lookup := mcpwire.Reply{V: mcpwire.Protocol, Mode: "result", Continuation: r.Continuation, QuestionDigest: r.QuestionDigest, AnswerDigest: hex.EncodeToString(digest)}
			kept := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, lookup, nil)
			expectStatus(t, kept, brokerv1.ExecResult_OK, "")
			if !bytes.Equal(result.Frame.GetMcp().GetResult(), kept.Frame.GetMcp().GetResult()) || w.out.count() != before || continued.Load() != 1 {
				t.Fatal("duplicate answer or lookup dispatched again")
			}
			want := 1
			if decline {
				want = 0
			}
			if w.env.GitHubMCP.CallCount(tool) != want {
				t.Fatal("unexpected tool execution")
			}
		})
	}
}

// A question that isn't bound to a session keeps its place until the gateway gives it up. One that was answered keeps its result.
func TestAQuestionTheGatewayGivesUpFreesItsPlaceWithoutASession(t *testing.T) {
	w := newMCPWorld(t, nil)
	w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 24*time.Hour)
	continued := questionService(t, w, "Allow?", nil)
	con, tool, args := w.cons["allow"], fakes.MCPToolWrite, `{"title":"synthetic"}`
	pin := w.toolHash(tool)
	given, answered := heldQuestion(t, w, con, tool, manifest.KindWrite, pin, args), heldQuestion(t, w, con, tool, manifest.KindWrite, pin, args)
	expectStatus(t, w.answerQuestion(con, tool, manifest.KindWrite, pin, args, selected(answered, false), nil), brokerv1.ExecResult_OK, "")
	for _, id := range []string{strings.Repeat("0", 32), answered.Continuation} {
		w.harness.exec.DropServiceQuestion(id)
		if n := w.keptQuestions(con); n != 2 {
			t.Fatal("another question or a kept result was dropped", n)
		}
	}
	w.harness.exec.DropServiceQuestion(given.Continuation)
	if n := w.keptQuestions(con); n != 1 {
		t.Fatal("the question kept its place", n)
	}
	before := w.out.count()
	if r := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, selected(given, false), nil); r.Frame.GetStatus() == brokerv1.ExecResult_OK || w.out.count() != before || continued.Load() != 1 {
		t.Fatal("a dropped question took an answer", r.Frame.GetStatus())
	}
}

// Losing the result after the service executed leaves the durable claim unknown, including for a read. Neither a
// duplicate answer nor a result lookup may send it again merely to find out what happened.
func TestAServiceAnswerWithNoKnownResultIsNotRepeated(t *testing.T) {
	for _, kind := range []string{manifest.KindRead, manifest.KindWrite} {
		t.Run(kind, func(t *testing.T) {
			w := newMCPWorld(t, nil)
			w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 0)
			fail := new(atomic.Bool)
			continued := questionService(t, w, "Allow?", fail)
			tool := fakes.MCPToolWrite
			args := `{"title":"synthetic"}`
			if kind == manifest.KindRead {
				tool = fakes.MCPToolRead
				args = `{"issue_number":1}`
			}
			con := w.cons["allow"]
			pin := w.toolHash(tool)
			p := heldQuestion(t, w, con, tool, kind, pin, args)
			r := selected(p, false)
			fail.Store(true)
			service := w.out.answer
			w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) { // a gateway without the path connects meanwhile
				w.harness.exec.SetServiceQuestions(0, 0)
				return service(c, secret)
			}
			expectStatus(t, w.answerQuestion(con, tool, kind, pin, args, r, nil), brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalUpstreamError)
			w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 0)
			before := w.out.count()
			expectStatus(t, w.answerQuestion(con, tool, kind, pin, args, r, nil), brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalUpstreamError)
			if continued.Load() != 1 || w.out.count() != before || w.env.GitHubMCP.CallCount(tool) != 1 {
				t.Fatal("uncertain continuation repeated")
			}
		})
	}
}

func TestAServiceAnswerCannotChangeTheHeldCall(t *testing.T) {
	w := newMCPWorld(t, nil)
	w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 0)
	continued := questionService(t, w, "Allow?", nil)
	con, tool, args := w.cons["allow"], fakes.MCPToolWrite, `{"title":"synthetic"}`
	pin := w.toolHash(tool)
	p := heldQuestion(t, w, con, tool, manifest.KindWrite, pin, args)
	r := selected(p, false)
	before := w.out.count()
	expectStatus(t, w.answerQuestion(con, tool, manifest.KindWrite, pin, `{"title":"another"}`, r, nil), brokerv1.ExecResult_REFUSED, grant.RefusalRequestMismatch)
	expectStatus(t, w.answerQuestion(con, tool, manifest.KindWrite, pin, args, r, func(_ *grant.Grant, c *brokerv1.McpCall) { c.Reply = []byte(`{}`) }), brokerv1.ExecResult_REFUSED, grant.RefusalRequestMismatch)
	if continued.Load() != 0 || w.out.count() != before {
		t.Fatal("changed call reached service")
	}
}

func TestAServiceAnswerAfterExpirySendsNothing(t *testing.T) {
	w := newMCPWorld(t, nil)
	w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 0)
	continued := questionService(t, w, "Allow?", nil)
	con, tool, args := w.cons["allow"], fakes.MCPToolWrite, `{"title":"synthetic"}`
	pin := w.toolHash(tool)
	p := heldQuestion(t, w, con, tool, manifest.KindWrite, pin, args)
	before := w.out.count()
	w.clock.Advance(24*time.Hour + time.Second)
	expectStatus(t, w.answerQuestion(con, tool, manifest.KindWrite, pin, args, selected(p, false), nil), brokerv1.ExecResult_REFUSED, grant.RefusalServiceQuestionExpired)
	if continued.Load() != 0 || w.out.count() != before {
		t.Fatal("expired answer reached service")
	}
}

func TestAServiceCannotShowAHeldCredentialInItsQuestion(t *testing.T) {
	w := newMCPWorld(t, nil)
	w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 0)
	continued := questionService(t, w, "The question contains "+w.secret, nil)
	tool := fakes.MCPToolWrite
	result := w.exec(w.cons["allow"], tool, manifest.KindWrite, w.toolHash(tool), `{"title":"synthetic"}`)
	expectStatus(t, result, brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalServiceQuestionContainsCredential)
	raw, _ := json.Marshal(result.Frame)
	if bytes.Contains(raw, []byte(w.secret)) || continued.Load() != 0 || result.Frame.GetMcp() != nil {
		t.Fatal("credential-bearing question escaped or was answered")
	}
}

func TestAnUnavailableRetainedServiceResponseIsNotReportedAsARefusedActionOrRepeated(t *testing.T) {
	w := newMCPWorld(t, func(m *manifest.Manifest) { m.Limits = nil })
	w.harness.exec.SetMaxResponse(8 << 20)
	w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 0)
	continued := questionService(t, w, "Allow?", nil)
	next := w.out.answer
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		response, err := next(c, secret)
		var request struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
		}
		if err != nil || json.Unmarshal(c.Body, &request) != nil || request.Method != "tools/call" || continued.Load() == 0 {
			return response, err
		}
		body := map[string]json.RawMessage{"jsonrpc": json.RawMessage(`"2.0"`), "id": request.ID}
		response.Header = map[string][]string{"Content-Type": {"application/json"}}
		body["result"], _ = json.Marshal(map[string]any{"resultType": "complete", "content": []any{map[string]any{"type": "text", "text": strings.Repeat("x", 2<<20)}}})
		response.Body, _ = json.Marshal(body)
		return response, nil
	}
	con, tool, args := w.cons["allow"], fakes.MCPToolWrite, `{"title":"synthetic"}`
	pin := w.toolHash(tool)
	pending := heldQuestion(t, w, con, tool, manifest.KindWrite, pin, args)
	reply := selected(pending, false)
	expectStatus(t, w.answerQuestion(con, tool, manifest.KindWrite, pin, args, reply, nil), brokerv1.ExecResult_OK, "")
	before := w.out.count()
	expectStatus(t, w.answerQuestion(con, tool, manifest.KindWrite, pin, args, reply, nil), brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalServiceQuestionResultUnavailable)
	if continued.Load() != 1 || w.out.count() != before || w.env.GitHubMCP.CallCount(tool) != 1 {
		t.Fatal("unavailable response caused another dispatch")
	}
}

func TestRetainedServiceRepliesRespectTheCurrentDeliveryAllowance(t *testing.T) {
	for _, mode := range []string{"answer", "result"} {
		for _, allowance := range []string{"grant", "welcome"} {
			t.Run(mode+" "+allowance, func(t *testing.T) {
				w := newMCPWorld(t, nil)
				w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 24*time.Hour)
				if allowance == "welcome" {
					tool, _ := w.env.GitHubMCP.Tool(fakes.MCPToolWrite)
					tool.Answer = func(map[string]any) (string, map[string]any, bool) { return strings.Repeat("x", 1300000), nil, false }
					w.env.GitHubMCP.SetTool(tool)
				}
				continued := questionService(t, w, "Choose", nil)
				con, tool, args := w.cons["allow"], fakes.MCPToolWrite, `{"title":"synthetic"}`
				pin := w.toolHash(tool)
				pending := heldQuestion(t, w, con, tool, manifest.KindWrite, pin, args)
				answer := selected(pending, false)
				first := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, answer, nil)
				expectStatus(t, first, brokerv1.ExecResult_OK, "")
				reply := answer
				if mode == "result" {
					raw, _ := answer.Encode()
					digest, _ := grant.JSONHash(raw)
					reply = mcpwire.Reply{V: mcpwire.Protocol, Mode: "result", Continuation: answer.Continuation, QuestionDigest: answer.QuestionDigest, AnswerDigest: hex.EncodeToString(digest)}
				}
				before := w.out.count()
				var edit func(*grant.Grant, *brokerv1.McpCall)
				if allowance == "grant" {
					edit = func(g *grant.Grant, _ *brokerv1.McpCall) { limit := uint64(1); g.Lim = &grant.Limits{MaxB: &limit} }
				} else {
					w.harness.exec.SetMaxResponse(1 << 20)
				}
				limited := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, reply, edit)
				expectStatus(t, limited, brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalServiceQuestionResultUnavailable)
				if len(limited.Frame.GetMcp().GetResult()) != 0 || limited.Frame.GetRefusalDetail() != "mcp_response_max_bytes" {
					t.Fatal("retained body escaped its current delivery bound")
				}
				receipt, err := grant.VerifyReceipt(limited.Frame.GetReceipt(), w.idPub)
				if err != nil {
					t.Fatal(err)
				}
				empty := sha256.Sum256(nil)
				if receipt.Out != "unknown" || !bytes.Equal(receipt.RespD, empty[:]) {
					t.Fatal("delivery receipt signed an undelivered result")
				}
				w.harness.exec.SetMaxResponse(20 << 20)
				restored := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, reply, nil)
				expectStatus(t, restored, brokerv1.ExecResult_OK, "")
				if !bytes.Equal(first.Frame.GetMcp().GetResult(), restored.Frame.GetMcp().GetResult()) || w.out.count() != before || continued.Load() != 1 {
					t.Fatal("limited delivery changed the original result or repeated the service")
				}
			})
		}
	}
}
