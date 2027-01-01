package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// A held stateless call resumes with only the person's selected value and the untouched state. A restored client
// still uses a new JSON-RPC id; no original call is repeated to reconstruct the question.
func TestStatelessConfirmationCanContinueAfterClientRestart(t *testing.T) {
	for _, withState := range []bool{false, true} {
		t.Run(map[bool]string{false: "without state", true: "with state"}[withState], func(t *testing.T) {
			ctx := context.Background()
			srv := newStateless(t)
			token := canary.GitHubPAT("held-question")
			var state *string
			if withState {
				state = &token
			}
			packet := confirmationPacket(t, buttonSchema(), state)
			var firstID json.RawMessage
			calls := 0
			srv.answers["tools/call"] = func(id, raw json.RawMessage) *Response {
				calls++
				var p struct {
					Name      string          `json:"name"`
					Arguments json.RawMessage `json:"arguments"`
					State     *string         `json:"requestState"`
					Responses map[string]struct {
						Action  string            `json:"action"`
						Content map[string]string `json:"content"`
					} `json:"inputResponses"`
					Meta map[string]json.RawMessage `json:"_meta"`
				}
				if json.Unmarshal(raw, &p) != nil || p.Name != "read" || string(p.Arguments) != `{"item":"a"}` {
					t.Fatal("original request changed")
				}
				var capabilities struct {
					Elicitation *struct {
						Form *struct{} `json:"form"`
					} `json:"elicitation"`
				}
				if json.Unmarshal(p.Meta[metaPrefix+"clientCapabilities"], &capabilities) != nil || capabilities.Elicitation == nil || capabilities.Elicitation.Form == nil {
					t.Fatal("missing form capability")
				}
				if calls == 1 {
					firstID = append(json.RawMessage(nil), id...)
					if p.State != nil || p.Responses != nil {
						t.Fatal("invented continuation")
					}
					return jsonAnswer(id, string(packet))
				}
				if string(id) == string(firstID) {
					t.Fatal("continuation reused original id")
				}
				if withState && (p.State == nil || *p.State != token) || !withState && p.State != nil {
					t.Fatal("opaque state changed")
				}
				if len(p.Responses) != 1 || p.Responses["decision"].Action != "accept" || p.Responses["decision"].Content["answer"] != "ONCE" {
					t.Fatal("selected value changed")
				}
				return jsonAnswer(id, `{"resultType":"complete","content":[]}`)
			}
			opts := Options{Protocol: StatelessVersion, Confirmations: &confirmationBounds}
			client, _, err := Open(ctx, srv.do, opts)
			if err != nil {
				t.Fatal(err)
			}
			held, err := client.CallToolForPerson(ctx, "read", json.RawMessage(`{"item":"a"}`), false)
			if err != nil || held.Question == nil || held.Result != nil {
				t.Fatalf("question: %v", err)
			}
			defer held.Question.ClearState()
			restored, _, err := Open(ctx, srv.do, opts)
			if err != nil {
				t.Fatal(err)
			}
			zero := 0
			got, err := restored.ContinueTool(ctx, "read", json.RawMessage(`{"item":"a"}`), false, held.Question, map[string]ConfirmationAnswer{"decision": {Action: "accept", Choice: &zero}})
			if err != nil || got.Question != nil || string(got.Result) != `{"result":{"resultType":"complete","content":[]}}` {
				t.Fatalf("completion: %v", err)
			}
			if calls != 2 || len(srv.requests) != 2 {
				t.Fatal("extra request")
			}
		})
	}
}

// Enabling the primitive is explicit and stateless-only. An invalid decision sends nothing; a transport failure is
// returned after one attempt, without guessing whether the service executed it.
func TestConfirmationWireDoesNotGuessOrRetry(t *testing.T) {
	ctx := context.Background()
	srv := newStateless(t)
	client, _, err := Open(ctx, srv.do, Options{Protocol: StatelessVersion})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CallToolForPerson(ctx, "read", nil, false); err == nil || len(srv.requests) != 0 {
		t.Fatal("disabled answering sent a call")
	}
	legacy := newServer(t)
	client, _, err = Open(ctx, legacy.do, Options{Confirmations: &confirmationBounds})
	if err != nil {
		t.Fatal(err)
	}
	before := len(legacy.requests)
	if _, err := client.CallToolForPerson(ctx, "read", nil, false); err == nil || len(legacy.requests) != before {
		t.Fatal("legacy answering sent a call")
	}
	q, err := ReadConfirmation(confirmationPacket(t, buttonSchema(), nil), confirmationBounds)
	if err != nil {
		t.Fatal(err)
	}
	q.RequestID = 7
	expected := errors.New("transport interrupted")
	attempts := 0
	client, _, err = Open(ctx, func(context.Context, Request) (*Response, error) { attempts++; return nil, expected }, Options{Protocol: StatelessVersion, Confirmations: &confirmationBounds})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ContinueTool(ctx, "read", nil, false, q, nil); err == nil || attempts != 0 {
		t.Fatal("missing decision sent a call")
	}
	if _, err := client.ContinueTool(ctx, "read", nil, false, q, map[string]ConfirmationAnswer{"decision": {Action: "decline"}}); !errors.Is(err, expected) || attempts != 1 {
		t.Fatal("uncertain call retried or lost its error")
	}
}

// A server-initiated live-session question cannot be mistaken for another tool result or silently skipped.
func TestLiveSessionQuestionIsClearlyUnsupported(t *testing.T) {
	for _, media := range []string{"application/json", "text/event-stream"} {
		t.Run(media, func(t *testing.T) {
			body := `{"jsonrpc":"2.0","id":"service-question","method":"elicitation/create","params":{"message":"Allow?"}}`
			if media == "text/event-stream" {
				body = "data: " + body + "\n\n"
			}
			_, err := answer(&Response{Status: 200, Header: map[string][]string{"Content-Type": {media}}, Body: []byte(body)}, 1)
			e, ok := errors.AsType[*Error](err)
			if !ok || !e.Sent || e.Reason != "live-session elicitation is not supported" {
				t.Fatalf("unsupported question: %v", err)
			}
		})
	}
}
