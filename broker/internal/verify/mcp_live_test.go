package verify_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/mcpwire"
)

// The original tool response stays open through a gateway round trip. A person's response names the server's
// request id; it never creates another tools/call, even after a broker loses its in-memory session.
func TestALiveServiceQuestionKeepsTheOriginalCall(t *testing.T) {
	for _, ending := range []string{"accept", "decline", "broker restart", "session gone", "known result from earlier run", "stream lost", "service cancellation", "next question", "changed definition", "replaced sign-in", "expired", "queued expiry"} {
		t.Run(ending, func(t *testing.T) {
			w := newMCPWorld(t, nil)
			w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 24*time.Hour)
			t.Cleanup(w.harness.exec.CloseServiceQuestions)
			reader, writer := io.Pipe()
			t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
			next := w.out.answer
			var calls, replies atomic.Int32
			var originalID json.RawMessage
			var sessionID string
			question := func(id string) string {
				return `data: {"jsonrpc":"2.0","id":"` + id + `","method":"elicitation/create","params":{"message":"Allow this?","requestedSchema":{"type":"object","properties":{"choice":{"type":"string","enum":["ONCE","SAVED"]}},"required":["choice"]}}}` + "\n\n"
			}
			w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
				if c.Method == http.MethodDelete {
					return next(c, secret)
				}
				var req struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
					Result json.RawMessage `json:"result"`
				}
				if json.Unmarshal(c.Body, &req) != nil {
					t.Fatal("bad request")
				}
				if req.Method == "tools/list" && ending == "session gone" && calls.Load() > 0 {
					return &verify.Response{Status: http.StatusNotFound}, nil
				}
				if req.Method == "tools/call" {
					calls.Add(1)
					if calls.Load() != 1 || !c.ProtocolStream {
						t.Error("original tool repeated or response buffered")
					}
					originalID = bytes.Clone(req.ID)
					sessionID = c.Header.Get("Mcp-Session-Id")
					go func() { _, _ = io.WriteString(writer, question("question-1")) }()
					return &verify.Response{Status: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, BodyStream: reader, Injected: [][]byte{bytes.Clone(secret)}}, nil
				}
				if req.Method == "" && req.ID != nil {
					n := replies.Add(1)
					if c.Header.Get("Mcp-Session-Id") != sessionID {
						t.Error("answer lost original session")
					}
					expected := `{"action":"accept","content":{"choice":"SAVED"}}`
					if ending == "decline" {
						expected = `{"action":"decline"}`
					}
					if string(req.Result) != expected {
						t.Error("answer changed original choice")
					}
					if ending == "next question" && n == 1 {
						go func() { _, _ = io.WriteString(writer, question("question-2")) }()
					} else {
						go func() {
							raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": originalID, "result": map[string]any{"content": []any{}}})
							_, _ = writer.Write(append(append([]byte("data: "), raw...), []byte("\n\n")...))
							_ = writer.Close()
						}()
					}
					return &verify.Response{Status: 202}, nil
				}
				return next(c, secret)
			}
			con, tool, args := w.cons["allow"], fakes.MCPToolWrite, `{"title":"synthetic"}`
			pin := w.toolHash(tool)
			// Returning the first question must detach the original response from this completed tunnel action.
			parent, cancel := context.WithCancel(w.ctx)
			old := w.ctx
			w.ctx = parent
			pending := heldQuestion(t, w, con, tool, manifest.KindWrite, pin, args)
			cancel()
			w.ctx = old
			if ending == "broker restart" {
				w.harness.exec.CloseServiceQuestions()
			}
			if ending == "stream lost" {
				_ = writer.Close()
			}
			if ending == "service cancellation" {
				go func() {
					_, _ = io.WriteString(writer, `data: {"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"question-1"}}`+"\n\n")
				}()
			}
			if ending == "stream lost" || ending == "service cancellation" {
				select {
				case notice := <-w.harness.exec.ServiceQuestionEnds():
					want := brokerv1.ServiceQuestionEnd_STREAM_LOST
					if ending == "service cancellation" {
						want = brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED
					}
					if notice.GetContinuation() != pending.Continuation || notice.GetReason() != want {
						t.Fatal("ending notice changed its question or reason")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("known ending was not reported")
				}
			}
			if ending == "changed definition" {
				toolDefinition, _ := w.env.GitHubMCP.Tool(tool)
				toolDefinition.Description = "changed"
				w.env.GitHubMCP.SetTool(toolDefinition)
			}
			if ending == "replaced sign-in" {
				replacement := canary.New("replacement-sign-in")
				w.prober.mu.Lock()
				w.prober.m[replacement] = account
				w.prober.mu.Unlock()
				if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: con, Slot: "default", Kind: store.KindToken, Secret: []byte(replacement)}); err != nil {
					t.Fatal(err)
				}
			}
			if ending == "expired" {
				w.clock.Advance(25 * time.Hour)
			}
			if ending == "queued expiry" {
				w.clock.Advance(time.UnixMilli(pending.Deadline).Sub(w.clock.Now()) - 200*time.Millisecond)
				w.out.before = func(ctx context.Context, c verify.Call) error {
					var message struct {
						Result json.RawMessage `json:"result"`
					}
					if json.Unmarshal(c.Body, &message) != nil || message.Result == nil {
						return nil
					}
					select {
					case <-ctx.Done():
					case <-time.After(2 * time.Second):
					}
					if ctx.Err() != nil {
						return &verify.OutboundError{Code: grant.RefusalUpstreamError, Err: ctx.Err()}
					}
					return nil
				}
			}
			if ending == "next question" {
				maintenance, stop := context.WithCancel(w.ctx)
				done := make(chan struct{})
				go func() {
					defer close(done)
					for maintenance.Err() == nil {
						w.harness.exec.SweepServiceQuestions(maintenance)
						runtime.Gosched()
					}
				}()
				t.Cleanup(func() { stop(); <-done })
			}
			reply := selected(pending, ending == "decline")
			result := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, reply, nil)
			expectedStatus := brokerv1.ExecResult_OK
			if ending == "broker restart" || ending == "stream lost" || ending == "service cancellation" || ending == "session gone" || ending == "expired" {
				expectedStatus = brokerv1.ExecResult_UNKNOWN_OUTCOME
			}
			if ending != "changed definition" && ending != "replaced sign-in" && ending != "queued expiry" && result.Frame.GetStatus() != expectedStatus {
				t.Fatal("wrong live outcome", result.Frame.GetStatus(), result.Frame.GetRefusal())
			}
			if ending == "changed definition" || ending == "replaced sign-in" || ending == "queued expiry" {
				if result.Frame.GetStatus() != brokerv1.ExecResult_REFUSED || replies.Load() != 0 || calls.Load() != 1 {
					t.Fatal("changed or expired question dispatched")
				}
				if ending == "queued expiry" && result.Frame.GetRefusal() != grant.RefusalServiceQuestionExpired {
					t.Fatal("the deadline is not named", result.Frame.GetRefusal())
				}
				return
			}
			if ending == "expired" || ending == "session gone" {
				if result.Frame.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME || result.Frame.GetRefusalDetail() != "service_question_no_response" || replies.Load() != 0 || calls.Load() != 1 {
					t.Fatal("ended live session lost its unknown unsent response", result.Frame.GetStatus(), result.Frame.GetRefusalDetail())
				}
				return
			}
			if ending == "next question" {
				second, err := mcpwire.ReadPending(result.Frame.GetMcp().GetResult())
				if err != nil {
					t.Fatal(err)
				}
				if second.Continuation == pending.Continuation {
					t.Fatal("second question reused an answered handle")
				}
				reply = selected(second, false)
				result = w.answerQuestion(con, tool, manifest.KindWrite, pin, args, reply, nil)
				expectStatus(t, result, brokerv1.ExecResult_OK, "")
			}
			if ending == "known result from earlier run" {
				old, err := w.st.MCPContinuation(w.ctx, con, pending.Continuation)
				if err != nil {
					t.Fatal(err)
				}
				binding := old.Binding
				binding.Run = "an-earlier-run"
				material := old.Material()
				old.Clear()
				defer clear(material)
				id, err := w.st.PutMCPContinuation(w.ctx, binding, []byte(`{}`), w.clock.Now().Add(time.Hour), 2<<20, 64, 24*time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				pending.Continuation = id
				reply = selected(pending, false)
				raw, err := reply.Encode()
				if err != nil {
					t.Fatal(err)
				}
				sum, err := grant.JSONHash(raw)
				if err != nil {
					t.Fatal(err)
				}
				row, err := w.st.MCPContinuation(w.ctx, con, id)
				if err != nil {
					t.Fatal(err)
				}
				err = w.st.ClaimMCPContinuation(w.ctx, row, [32]byte(sum))
				row.Clear()
				if err != nil {
					t.Fatal(err)
				}
				row, err = w.st.MCPContinuation(w.ctx, con, id)
				if err != nil {
					t.Fatal(err)
				}
				err = w.st.EndMCPContinuation(w.ctx, row, material, 2<<20, 24*time.Hour)
				row.Clear()
				if err != nil {
					t.Fatal(err)
				}
			}
			before := w.out.count()
			repeated := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, reply, nil)
			if ending == "known result from earlier run" && (repeated.Frame.GetStatus() != brokerv1.ExecResult_OK || !bytes.Equal(repeated.Frame.GetMcp().GetResult(), result.Frame.GetMcp().GetResult())) {
				t.Fatal("a known retained result became unknown after restart")
			}
			if w.out.count() != before || calls.Load() != 1 {
				t.Fatal("a duplicate answer dispatched or repeated the tool")
			}
			if ending == "broker restart" && replies.Load() != 0 {
				t.Fatal("lost session accepted an answer")
			}
			if ending != "broker restart" && ending != "stream lost" && ending != "service cancellation" && replies.Load() == 0 {
				t.Fatal("no protocol response was sent")
			}
		})
	}
}

func TestOnlyLiveQuestionsOfAnEarlierBrokerRunEndAtRestart(t *testing.T) {
	w := newMCPWorld(t, nil)
	w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 24*time.Hour)
	t.Cleanup(w.harness.exec.CloseServiceQuestions)
	// The fixture uses the same durable binding and material a real held question stores.
	con := w.cons["allow"]
	lineage, _, err := w.st.MCPLineage(w.ctx, con, "default")
	if err != nil {
		t.Fatal(err)
	}
	binding := store.MCPBinding{Connection: con, Slot: "default", Server: "github", Endpoint: mcpURL, Protocol: "2025-11-25", Run: "earlier-run", Tool: fakes.MCPToolWrite, Requester: "agent", Consumer: "app", Use: "agent", Round: 1, Definition: [32]byte{1}, Arguments: [32]byte{2}, Question: [32]byte{3}, Lineage: lineage}
	deadline := w.clock.Now().Add(7 * 24 * time.Hour)
	makeRow := func(b store.MCPBinding) string {
		id, err := w.st.PutMCPContinuation(w.ctx, b, []byte(`{"private":"question"}`), deadline, 2<<20, 64, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	old := makeRow(binding)
	binding.Run = w.state.Run()
	current := makeRow(binding)
	binding.Protocol = "2026-07-28"
	binding.Run = ""
	stateless := makeRow(binding)
	w.harness.exec.SweepServiceQuestions(w.ctx)
	for _, check := range []struct {
		id    string
		stage store.MCPStage
	}{{old, store.MCPEnded}, {current, store.MCPPending}, {stateless, store.MCPPending}} {
		row, err := w.st.MCPContinuation(w.ctx, con, check.id)
		if err != nil {
			t.Fatal(err)
		}
		if row.Stage != check.stage {
			t.Error("restart changed the wrong continuation kind")
		}
		if check.stage == store.MCPEnded && row.DropAt != w.clock.Now().Add(24*time.Hour).UnixMilli() {
			t.Error("restart did not start private retention")
		}
		row.Clear()
	}
}

// A service may ask only when somebody can answer: the gateway must be able to hold this very call.
func TestElicitationIsAdvertisedOnlyForACallAPersonCanAnswer(t *testing.T) {
	for _, tc := range []struct {
		name               string
		gateway, call, ask bool
	}{{"gateway without answers", false, true, false}, {"call that can't be held", true, false, false}, {"answerable call", true, true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newMCPWorld(t, nil)
			if tc.gateway {
				w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 24*time.Hour)
			}
			next := w.out.answer
			offered, streamed := []bool{}, false
			w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
				var req struct {
					Method string `json:"method"`
					Params struct {
						Capabilities map[string]json.RawMessage `json:"capabilities"`
					} `json:"params"`
				}
				_ = json.Unmarshal(c.Body, &req)
				if req.Method == "initialize" {
					_, asked := req.Params.Capabilities["elicitation"]
					offered = append(offered, asked)
				}
				streamed = streamed || c.ProtocolStream
				return next(c, secret)
			}
			con, tool, args := w.cons["allow"], fakes.MCPToolWrite, `{"title":"synthetic"}`
			pin := w.toolHash(tool)
			offered, streamed = nil, false
			w.cannotAsk = !tc.call
			expectStatus(t, w.exec(con, tool, manifest.KindWrite, pin, args), brokerv1.ExecResult_OK, "")
			if len(offered) != 1 || offered[0] != tc.ask || streamed != tc.ask {
				t.Fatal("elicitation offered", offered, "response kept open", streamed)
			}
			offered = nil
			w.cannotAsk = false
			expectStatus(t, w.exec(con, manifest.ToolsList, manifest.KindRead, make([]byte, 32), `{}`), brokerv1.ExecResult_OK, "")
			if len(offered) != 1 || offered[0] {
				t.Fatal("a listing offered a person's answer", offered)
			}
		})
	}
}

// The original response outlives the credentials of the request that opened it: what it still says is scanned for them.
func TestALiveResultIsScannedForTheOriginalRequestsSecrets(t *testing.T) {
	w := newMCPWorld(t, nil)
	w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 24*time.Hour)
	t.Cleanup(w.harness.exec.CloseServiceQuestions)
	reader, writer := io.Pipe()
	t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
	next, old, original := w.out.answer, canary.New("rotated-token"), ""
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Result json.RawMessage `json:"result"`
		}
		_ = json.Unmarshal(c.Body, &req)
		switch {
		case req.Method == "tools/call":
			original = string(req.ID)
			go func() {
				_, _ = io.WriteString(writer, `data: {"jsonrpc":"2.0","id":"q","method":"elicitation/create","params":{"message":"Allow this?","requestedSchema":{"type":"object","properties":{"choice":{"type":"string","enum":["ONCE","SAVED"]}},"required":["choice"]}}}`+"\n\n")
			}()
			return &verify.Response{Status: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, BodyStream: reader, Injected: [][]byte{[]byte(old)}}, nil
		case req.Method == "" && req.Result != nil:
			go func() {
				_, _ = io.WriteString(writer, `data: {"jsonrpc":"2.0","id":`+original+`,"result":{"content":[{"type":"text","text":"`+old+`"}]}}`+"\n\n")
			}()
			return &verify.Response{Status: http.StatusAccepted}, nil
		}
		return next(c, secret)
	}
	con, tool, args := w.cons["allow"], fakes.MCPToolWrite, `{"title":"synthetic"}`
	pin := w.toolHash(tool)
	pending := heldQuestion(t, w, con, tool, manifest.KindWrite, pin, args)
	result := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, selected(pending, false), nil)
	expectStatus(t, result, brokerv1.ExecResult_OK, "")
	canary.AssertAbsent(t, "live result", result.Frame.GetMcp().GetResult())
}

// askLive makes the fake's tool ask on a response that stays open. asked runs while the call is on its way.
func askLive(t *testing.T, w *mcpWorld, asked func()) {
	t.Helper()
	streamLive(t, w, func(writer *io.PipeWriter, _ string) { asked(); go func() { _, _ = io.WriteString(writer, liveAsk) }() })
}

const liveAsk = `data: {"jsonrpc":"2.0","id":"q","method":"elicitation/create","params":{"message":"Allow this?","requestedSchema":{"type":"object","properties":{"choice":{"type":"string","enum":["ONCE","SAVED"]}},"required":["choice"]}}}` + "\n\n"

// streamLive leaves the response of every tools/call to called, which gets the call's request id.
func streamLive(t *testing.T, w *mcpWorld, called func(writer *io.PipeWriter, id string)) {
	t.Helper()
	next := w.out.answer
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if _ = json.Unmarshal(c.Body, &req); req.Method != "tools/call" {
			return next(c, secret)
		}
		reader, writer := io.Pipe()
		t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
		called(writer, string(req.ID))
		return &verify.Response{Status: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, BodyStream: reader, Injected: [][]byte{bytes.Clone(secret)}}, nil
	}
}

func liveWorld(t *testing.T) (w *mcpWorld, con, tool, args string, pin []byte) {
	w = newMCPWorld(t, nil)
	w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 24*time.Hour)
	t.Cleanup(w.harness.exec.CloseServiceQuestions)
	return w, w.cons["allow"], fakes.MCPToolWrite, `{"title":"synthetic"}`, w.toolHash(fakes.MCPToolWrite)
}

func liveResult(writer io.Writer, id, text string) {
	_, _ = io.WriteString(writer, `data: {"jsonrpc":"2.0","id":`+id+`,"result":{"content":[{"type":"text","text":"`+text+`"}]}}`+"\n\n")
}

func (w *mcpWorld) keptQuestions(con string) int {
	w.t.Helper()
	n, err := w.st.MCPContinuations(con)
	if err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *mcpWorld) noNotice() {
	w.t.Helper()
	select {
	case end := <-w.harness.exec.ServiceQuestionEnds():
		w.t.Fatal("unexpected end notice", end.GetReason())
	default:
	}
}

// waitClosed writes until the broker no longer reads the response.
func waitClosed(t *testing.T, writer *io.PipeWriter) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, err := io.WriteString(writer, ": still here\n\n"); err != nil {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the broker kept the service's response open")
	}
}

// What the service asks beyond a choice gets a protocol error in the running call, and the tool goes on: it did before
// elicitation was declared.
func TestAQuestionNobodyCanBeShownDoesNotEndTheCall(t *testing.T) {
	w, con, tool, args, pin := liveWorld(t)
	var out *io.PipeWriter
	var call string
	streamLive(t, w, func(writer *io.PipeWriter, id string) {
		out, call = writer, id
		go func() {
			_, _ = io.WriteString(writer, `data: {"jsonrpc":"2.0","id":"q","method":"elicitation/create","params":{"message":"Your name?","requestedSchema":{"type":"object","properties":{"name":{"type":"string"}}}}}`+"\n\n")
		}()
	})
	next, refused := w.out.answer, 0
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		var req struct {
			ID    json.RawMessage `json:"id"`
			Error struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if _ = json.Unmarshal(c.Body, &req); req.Error.Code == 0 {
			return next(c, secret)
		}
		if refused++; req.Error.Code != -32602 || string(req.ID) != `"q"` || c.Header.Get("Mcp-Session-Id") == "" {
			t.Error("wrong refusal", req.Error.Code, string(req.ID))
		}
		go liveResult(out, call, "done")
		return &verify.Response{Status: http.StatusAccepted}, nil
	}
	result := w.exec(con, tool, manifest.KindWrite, pin, args)
	expectStatus(t, result, brokerv1.ExecResult_OK, "")
	if refused != 1 || !bytes.Contains(result.Frame.GetMcp().GetResult(), []byte("done")) {
		t.Fatal("the tool's result was lost", refused)
	}
}

// The deadline ends what wasn't sent. An answer given just before it has the time every call has.
func TestAnAnswerSentBeforeTheDeadlineMayTakeLonger(t *testing.T) {
	for _, live := range []bool{false, true} {
		t.Run(map[bool]string{false: "stateless", true: "live session"}[live], func(t *testing.T) {
			w, con, tool, args, pin := liveWorld(t)
			if live {
				var out *io.PipeWriter
				var call string
				streamLive(t, w, func(writer *io.PipeWriter, id string) {
					out, call = writer, id
					go func() { _, _ = io.WriteString(writer, liveAsk) }()
				})
				next := w.out.answer
				w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
					if bytes.Contains(c.Body, []byte(`"action"`)) {
						go liveResult(out, call, "done")
						return &verify.Response{Status: http.StatusAccepted}, nil
					}
					return next(c, secret)
				}
			} else {
				questionService(t, w, "Allow this?", nil)
				pin = w.toolHash(tool)
			}
			pending := heldQuestion(t, w, con, tool, manifest.KindWrite, pin, args)
			const left = 300 * time.Millisecond
			w.clock.Advance(time.UnixMilli(pending.Deadline).Sub(w.clock.Now()) - left)
			w.out.onWire = func(ctx context.Context, c verify.Call) error {
				if !bytes.Contains(c.Body, []byte(`"action"`)) {
					return nil
				}
				select { // the service works past the deadline
				case <-ctx.Done():
					return &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: true, Err: ctx.Err()}
				case <-time.After(2 * left):
					return nil
				}
			}
			expectStatus(t, w.answerQuestion(con, tool, manifest.KindWrite, pin, args, selected(pending, false), nil), brokerv1.ExecResult_OK, "")
		})
	}
}

// A service that stops waiting in the same breath leaves nobody with a dead question: either the call just ends, or the
// notice follows the question.
func TestAQuestionTakenBackAtOnceIsNotLeftToAPerson(t *testing.T) {
	const cancelled = `data: {"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"q"}}` + "\n\n"
	t.Run("one breath", func(t *testing.T) {
		w, con, tool, args, pin := liveWorld(t)
		w.undelivered = true
		var out *io.PipeWriter
		streamLive(t, w, func(writer *io.PipeWriter, _ string) {
			out = writer
			go func() { _, _ = io.WriteString(writer, liveAsk+cancelled) }()
		})
		result := w.exec(con, tool, manifest.KindWrite, pin, args)
		waitClosed(t, out)
		w.harness.exec.WaitServiceQuestions()
		w.noNotice()
		if result.Sent == nil {
			if result.Frame.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME || result.Frame.GetRefusal() != grant.RefusalServiceQuestionClosed || w.keptQuestions(con) != 0 {
				t.Fatal("wrong end", result.Frame.GetStatus(), result.Frame.GetRefusal())
			}
			return
		}
		result.Sent(verify.Sent)
		if end := <-w.harness.exec.ServiceQuestionEnds(); end.GetReason() != brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED {
			t.Fatal("wrong notice", end.GetReason())
		}
	})
	t.Run("before the question is sent", func(t *testing.T) {
		w, con, tool, args, pin := liveWorld(t)
		w.undelivered = true
		var out *io.PipeWriter
		streamLive(t, w, func(writer *io.PipeWriter, _ string) {
			out = writer
			go func() { _, _ = io.WriteString(writer, liveAsk) }()
		})
		result := w.exec(con, tool, manifest.KindWrite, pin, args)
		pending, err := mcpwire.ReadPending(result.Frame.GetMcp().GetResult())
		if err != nil || result.Sent == nil {
			t.Fatal("no question", err)
		}
		_, _ = io.WriteString(out, cancelled)
		w.harness.exec.WaitServiceQuestions()
		w.noNotice()
		result.Sent(verify.Sent)
		select {
		case end := <-w.harness.exec.ServiceQuestionEnds():
			if end.GetContinuation() != pending.Continuation || end.GetReason() != brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED {
				t.Fatal("wrong notice", end.GetReason())
			}
		default:
			t.Fatal("the question's end was forgotten")
		}
	})
}

// The session to the gateway ended with the question on its way: the gateway may hold it, so it hears that it is over.
func TestAQuestionLostWithTheTunnelIsReported(t *testing.T) {
	w, con, tool, args, pin := liveWorld(t)
	w.undelivered = true
	var out *io.PipeWriter
	streamLive(t, w, func(writer *io.PipeWriter, _ string) {
		out = writer
		go func() { _, _ = io.WriteString(writer, liveAsk) }()
	})
	result := w.exec(con, tool, manifest.KindWrite, pin, args)
	pending, err := mcpwire.ReadPending(result.Frame.GetMcp().GetResult())
	if err != nil || result.Sent == nil {
		t.Fatal("no question", err)
	}
	result.Sent(verify.SentUnknown)
	waitClosed(t, out)
	if n := w.keptQuestions(con); n != 0 {
		t.Fatal("the record stayed", n)
	}
	select {
	case end := <-w.harness.exec.ServiceQuestionEnds():
		if end.GetContinuation() != pending.Continuation || end.GetReason() != brokerv1.ServiceQuestionEnd_SESSION_GONE {
			t.Fatal("wrong notice", end)
		}
	default:
		t.Fatal("the gateway is not told")
	}
	w.noNotice()
}

// Given up or never delivered, a question frees its place, its stream and its record at once, and nothing is reported.
func TestAQuestionNobodyWillAnswerFreesItsPlace(t *testing.T) {
	for _, way := range []string{"dropped", "not delivered"} {
		t.Run(way, func(t *testing.T) {
			w, con, tool, args, pin := liveWorld(t)
			w.undelivered = true
			var out *io.PipeWriter
			streamLive(t, w, func(writer *io.PipeWriter, _ string) {
				out = writer
				go func() { _, _ = io.WriteString(writer, liveAsk) }()
			})
			var pending *mcpwire.Pending
			for range 17 { // one more than a connection may hold
				result := w.exec(con, tool, manifest.KindWrite, pin, args)
				var err error
				if pending, err = mcpwire.ReadPending(result.Frame.GetMcp().GetResult()); err != nil || result.Sent == nil {
					t.Fatal("no place for another question", result.Frame.GetStatus(), err)
				}
				if way == "dropped" {
					result.Sent(verify.Sent)
					w.harness.exec.DropServiceQuestion("00000000000000000000000000000000")
					if w.keptQuestions(con) != 1 {
						t.Fatal("an unknown id dropped a question")
					}
					w.harness.exec.DropServiceQuestion(pending.Continuation)
				} else {
					result.Sent(verify.NotSent)
				}
				if n := w.keptQuestions(con); n != 0 {
					t.Fatal("the record stayed", n)
				}
				waitClosed(t, out)
			}
			w.noNotice()
			result := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, selected(pending, false), nil)
			if result.Frame.GetStatus() == brokerv1.ExecResult_OK {
				t.Fatal("a dropped question took an answer")
			}
		})
	}
}

// The answer's own allowance counts for what is delivered, which can be larger than what the service sent: each of these
// characters is escaped.
func TestALiveResultRespectsTheAnswersAllowance(t *testing.T) {
	w, con, tool, args, pin := liveWorld(t)
	var out *io.PipeWriter
	var call string
	streamLive(t, w, func(writer *io.PipeWriter, id string) {
		out, call = writer, id
		go func() { _, _ = io.WriteString(writer, liveAsk) }()
	})
	next := w.out.answer
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		if bytes.Contains(c.Body, []byte(`"action"`)) {
			go liveResult(out, call, strings.Repeat("<", 60<<10))
			return &verify.Response{Status: http.StatusAccepted}, nil
		}
		return next(c, secret)
	}
	pending := heldQuestion(t, w, con, tool, manifest.KindWrite, pin, args)
	result := w.answerQuestion(con, tool, manifest.KindWrite, pin, args, selected(pending, false), func(g *grant.Grant, _ *brokerv1.McpCall) {
		limit := uint64(100 << 10)
		g.Lim = &grant.Limits{MaxB: &limit}
	})
	expectStatus(t, result, brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalResponseTooLarge)
}

// A question also needs a sealed record. Without room for one the service isn't told that it may ask.
func TestElicitationNeedsRoomForItsRecord(t *testing.T) {
	w, con, tool, args, pin := liveWorld(t)
	lineage, _, err := w.st.MCPLineage(w.ctx, con, "default")
	if err != nil {
		t.Fatal(err)
	}
	binding := store.MCPBinding{Connection: con, Slot: "default", Server: "github", Endpoint: mcpURL, Protocol: "2026-07-28", Tool: tool, Requester: "agent", Consumer: "app", Use: "agent", Round: 1, Definition: [32]byte{1}, Arguments: [32]byte{2}, Question: [32]byte{3}, Lineage: lineage}
	for range 64 {
		if _, err := w.st.PutMCPContinuation(w.ctx, binding, []byte(`{}`), w.clock.Now().Add(time.Hour), 2<<20, 64, 24*time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	next := w.out.answer
	w.out.answer = func(c verify.Call, secret []byte) (*verify.Response, error) {
		if c.ProtocolStream || bytes.Contains(c.Body, []byte(`"initialize"`)) && bytes.Contains(c.Body, []byte(`"elicitation"`)) {
			t.Error("elicitation was offered without room for a question")
		}
		return next(c, secret)
	}
	expectStatus(t, w.exec(con, tool, manifest.KindWrite, pin, args), brokerv1.ExecResult_OK, "")
}

func TestARemovedConnectionEndsItsLiveQuestion(t *testing.T) {
	w := newMCPWorld(t, nil)
	w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 24*time.Hour)
	t.Cleanup(w.harness.exec.CloseServiceQuestions)
	askLive(t, w, func() {})
	con, tool := w.cons["allow"], fakes.MCPToolWrite
	pending := heldQuestion(t, w, con, tool, manifest.KindWrite, w.toolHash(tool), `{"title":"synthetic"}`)
	w.harness.exec.SweepServiceQuestions(w.ctx)
	select {
	case <-w.harness.exec.ServiceQuestionEnds():
		t.Fatal("maintenance ended a question that still waits")
	default:
	}
	if err := w.state.LocalDeleteConnection(w.ctx, con); err != nil {
		t.Fatal(err)
	}
	w.harness.exec.SweepServiceQuestions(w.ctx)
	select {
	case end := <-w.harness.exec.ServiceQuestionEnds():
		if end.GetContinuation() != pending.Continuation || end.GetReason() != brokerv1.ServiceQuestionEnd_SESSION_GONE {
			t.Fatal("wrong end notice", end)
		}
	default:
		t.Fatal("a removed connection's service stream stayed open")
	}
}

// Room can go between the offer and the question. The call was sent, so it is unknown; its sealed question must not keep
// one of the connection's places until the deadline.
func TestAQuestionThatFindsNoRoomLeavesAnUnknownCallAndNoPendingRecord(t *testing.T) {
	w := newMCPWorld(t, nil)
	w.harness.exec.SetServiceQuestions(mcpwire.Protocol, 24*time.Hour)
	askLive(t, w, w.harness.exec.CloseServiceQuestions)
	con, tool := w.cons["allow"], fakes.MCPToolWrite
	result := w.exec(con, tool, manifest.KindWrite, w.toolHash(tool), `{"title":"synthetic"}`)
	if result.Frame.GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME || result.Frame.GetRefusalDetail() != "mcp_live_sessions" {
		t.Fatal("wrong outcome", result.Frame.GetStatus(), result.Frame.GetRefusal(), result.Frame.GetRefusalDetail())
	}
	left, err := w.st.StaleMCPQuestions("another run", "2026-07-28", 10)
	if err != nil || len(left) != 0 {
		t.Fatal("a question nobody can answer stayed pending", len(left), err)
	}
}
