package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestALiveQuestionAnswersTheServerAndNeverRepeatsTheTool(t *testing.T) {
	for _, version := range []string{"2025-06-18", "2025-11-25"} {
		for _, decline := range []bool{false, true} {
			t.Run(version+map[bool]string{false: " accept", true: " decline"}[decline], func(t *testing.T) {
				body, writer := io.Pipe()
				defer body.Close()
				defer writer.Close()
				calls, replies := 0, 0
				transport := func(_ context.Context, r Request) (*Response, error) {
					var m struct {
						ID     json.RawMessage `json:"id"`
						Method string          `json:"method"`
						Params json.RawMessage `json:"params"`
						Result json.RawMessage `json:"result"`
					}
					if json.Unmarshal(r.Body, &m) != nil {
						t.Fatal("invalid request")
					}
					if m.Method == "initialize" {
						var p struct {
							Capabilities struct {
								Elicitation json.RawMessage `json:"elicitation"`
							} `json:"capabilities"`
						}
						if json.Unmarshal(m.Params, &p) != nil || len(p.Capabilities.Elicitation) == 0 {
							t.Fatal("missing elicitation capability")
						}
						response := jsonAnswer(m.ID, `{"protocolVersion":"`+version+`","serverInfo":{"name":"fake"}}`)
						response.Header.Set(HeaderSession, "test-session")
						return response, nil
					}
					if m.Method == "notifications/initialized" {
						return &Response{Status: 202}, nil
					}
					if r.Header.Get(HeaderSession) != "test-session" || r.Header.Get(HeaderProtocol) != version {
						t.Fatal("lost original session")
					}
					if m.Method == "tools/call" {
						calls++
						if calls > 1 || !r.Stream {
							t.Fatal("tool repeated or response buffered")
						}
						go func() {
							_, _ = io.WriteString(writer, `data: {"jsonrpc":"2.0","id":"service-question","method":"elicitation/create","params":{"message":"Allow this?","requestedSchema":{"type":"object","properties":{"answer":{"type":"string","enum":["ONCE","ALWAYS"]}},"required":["answer"]}}}`+"\n\n")
						}()
						return &Response{Status: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, BodyStream: body}, nil
					}
					if m.Method == "" && string(m.ID) == `"service-question"` {
						replies++
						expected := `{"action":"accept","content":{"answer":"ONCE"}}`
						if decline {
							expected = `{"action":"decline"}`
						}
						if string(m.Result) != expected {
							t.Fatal("answer is not the selected original value or protocol refusal")
						}
						go func() {
							_, _ = io.WriteString(writer, `data: {"jsonrpc":"2.0","id":2,"result":{"content":[]}}`+"\n\n")
							_ = writer.Close()
						}()
						return &Response{Status: 202}, nil
					}
					t.Fatal("unexpected request")
					return nil, nil
				}
				session, _, err := Open(context.Background(), transport, Options{Protocol: version, Budget: 4096, Confirmations: &confirmationBounds, LiveConfirmations: true})
				if err != nil {
					t.Fatal(err)
				}
				got, err := session.CallToolForPerson(context.Background(), "read", nil, false)
				if err != nil || got.Question == nil || !session.HeldLive() {
					t.Fatalf("question: %v", err)
				}
				defer got.Question.ClearState()
				wrong := *got.Question
				wrong.Digest = []byte("different")
				choice := 0
				answer := ConfirmationAnswer{Action: "accept", Choice: &choice}
				if decline {
					answer = ConfirmationAnswer{Action: "decline"}
				}
				decisions := map[string]ConfirmationAnswer{"elicitation": answer}
				if _, err := session.ContinueTool(context.Background(), "read", nil, false, &wrong, decisions); err == nil || replies != 0 {
					t.Fatal("unbound answer sent")
				}
				result, err := session.ContinueTool(context.Background(), "read", nil, false, got.Question, decisions)
				if err != nil || result.Question != nil || string(result.Result) != `{"result":{"content":[]}}` {
					t.Fatalf("result: %v", err)
				}
				if _, err := session.ContinueTool(context.Background(), "read", nil, false, got.Question, decisions); err == nil || calls != 1 || replies != 1 {
					t.Fatal("late answer repeated an action")
				}
			})
		}
	}
}

func TestALiveQuestionStreamFailureIsNotAnExecutionFailure(t *testing.T) {
	session := &Session{live: true, confirmation: &confirmationBounds, Budget: 512}
	_, err := session.startLive(context.Background(), &Response{BodyStream: io.NopCloser(strings.NewReader(": only a heartbeat\n\n"))}, 7)
	var protocol *Error
	if !errors.As(err, &protocol) || !protocol.Sent || session.held != nil {
		t.Fatal("lost stream did not report an already-sent call")
	}
}

func TestALiveStreamCannotResetItsBudgetBetweenQuestions(t *testing.T) {
	question := `data: {"jsonrpc":"2.0","id":"q","method":"elicitation/create","params":{"message":"Allow?","requestedSchema":{"type":"object"}}}` + "\n\n"
	for _, limit := range []int64{int64(len(question) - 1), int64(len(question) + 8)} {
		t.Run(map[bool]string{true: "question exceeds limit", false: "final response exceeds remaining allowance"}[limit < int64(len(question))], func(t *testing.T) {
			reader, writer := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			session := &Session{live: true, confirmation: &confirmationBounds, Budget: limit}
			go func() { _, _ = io.WriteString(writer, question) }()
			raw, err := session.startLive(context.Background(), &Response{BodyStream: reader}, 7)
			if limit < int64(len(question)) {
				var refusal *Error
				if !errors.As(err, &refusal) || !refusal.ResponseLimit {
					t.Fatal("oversized live question passed", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			pending, err := ReadConfirmation(raw.Result, confirmationBounds)
			if err != nil {
				t.Fatal(err)
			}
			defer pending.ClearState()
			pending.RequestID = 7
			session.t = func(_ context.Context, r Request) (*Response, error) {
				go func() {
					_, _ = io.WriteString(writer, "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n")
					_ = writer.Close()
				}()
				return &Response{Status: 202}, nil
			}
			if err := session.Rebind(session.t, 4096); err != nil {
				t.Fatal(err)
			}
			_, err = session.ContinueTool(context.Background(), "read", nil, false, pending, map[string]ConfirmationAnswer{"elicitation": {Action: "accept"}})
			var refusal *Error
			if !errors.As(err, &refusal) || !refusal.ResponseLimit {
				t.Fatal("answer received a fresh response allowance", err)
			}
		})
	}
}

// A server that asks for more than a person can be shown learns it, and its tool goes on. Before elicitation was declared
// it never asked, and the call worked.
func TestAnUnsupportedLiveQuestionIsRefusedAndTheToolGoesOn(t *testing.T) {
	const ask = `{"jsonrpc":"2.0","id":"q","method":"elicitation/create","params":`
	for name, request := range map[string]string{
		"url":         ask + `{"mode":"url","message":"Open it","url":"https://example.org/"}}`,
		"text":        ask + `{"message":"Enter it","requestedSchema":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}}}`,
		"number":      ask + `{"message":"How many?","requestedSchema":{"type":"object","properties":{"n":{"type":"integer"}}}}}`,
		"two fields":  ask + `{"message":"Which?","requestedSchema":{"type":"object","properties":{"a":{"type":"boolean"},"b":{"type":"boolean"}}}}}`,
		"ambiguous":   `{"jsonrpc":"2.0","id":"q","method":"other","method":"elicitation/create","params":{"message":"Allow?","requestedSchema":{"type":"object"}}}`,
		"without id":  `{"jsonrpc":"2.0","id":null,"method":"elicitation/create","params":{"message":"Allow?","requestedSchema":{"type":"object"}}}`,
		"large":       ask + `{"message":"` + strings.Repeat("x", confirmationBounds.Bytes) + `","requestedSchema":{"type":"object"}}}`,
		"later fails": ask + `{"mode":"url","message":"Open it"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var refusals []string
			session := &Session{live: true, confirmation: &confirmationBounds, Budget: 4 << 20, id: "session"}
			session.t = func(_ context.Context, r Request) (*Response, error) {
				if r.Call || r.Header.Get(HeaderSession) != "session" {
					t.Error("the refusal counted as a person's answer, or left the session")
				}
				refusals = append(refusals, string(r.Body))
				if name == "later fails" {
					return nil, errors.New("not delivered")
				}
				return &Response{Status: http.StatusAccepted}, nil
			}
			stream := "data: " + request + "\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[]}}\n\n"
			got, err := session.startLive(context.Background(), &Response{BodyStream: io.NopCloser(strings.NewReader(stream))}, 7)
			if err != nil || got.asked || string(got.Result) != `{"content":[]}` {
				t.Fatal("an unsupported question ended a call that works", err)
			}
			if name == "without id" {
				if len(refusals) != 0 {
					t.Fatal("answered a request without an id")
				}
				return
			}
			if len(refusals) != 1 || !strings.Contains(refusals[0], `"code":-32602`) || !strings.Contains(refusals[0], `"id":"q"`) || strings.Contains(refusals[0], "result") {
				t.Fatal("the service wasn't told", refusals)
			}
		})
	}
}

func TestAServiceCannotMakeTheBrokerRefuseForEver(t *testing.T) {
	sent := 0
	session := &Session{live: true, confirmation: &confirmationBounds, Budget: 4 << 20, t: func(context.Context, Request) (*Response, error) {
		sent++
		return &Response{Status: http.StatusAccepted}, nil
	}}
	stream := strings.Repeat(`data: {"jsonrpc":"2.0","id":"q","method":"elicitation/create","params":{"mode":"url"}}`+"\n\n", maxRefusedQuestions+1)
	_, err := session.startLive(context.Background(), &Response{BodyStream: io.NopCloser(strings.NewReader(stream))}, 7)
	var refusal *Error
	if !errors.As(err, &refusal) || !refusal.Confirmation || sent != maxRefusedQuestions {
		t.Fatal("unbounded refusals", sent, err)
	}
}

// The answer was delivered: another acknowledgement than an empty 202 must not throw its result away.
func TestAnAnswersAcknowledgementIsReadLikeANotifications(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		ok     bool
	}{{200, `{}`, true}, {202, "accepted", true}, {204, "", true}, {400, "", false}, {404, "", false}} {
		session, pending, say := heldLive(t, 4096)
		session.t = func(context.Context, Request) (*Response, error) {
			say(`{"jsonrpc":"2.0","id":7,"result":{}}`)
			return &Response{Status: tc.status, Body: []byte(tc.body)}, nil
		}
		_, err := session.ContinueTool(context.Background(), "read", nil, false, pending, map[string]ConfirmationAnswer{"elicitation": {Action: "accept"}})
		if (err == nil) != tc.ok {
			t.Error(tc.status, err)
		}
	}
}

// What ended before anybody was asked is the call's end, also when that is the tool's own result.
func TestAQuestionTheServiceOvertookIsTheCallsEnd(t *testing.T) {
	session, _, _ := heldLive(t, 4096)
	if _, over, err := session.Overtaken(context.Background()); over || err != nil {
		t.Fatal("a waiting question was taken for an ended one", err)
	}
	for _, line := range []string{`{"jsonrpc":"2.0","id":7,"result":{"content":[]}}`, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"q"}}`} {
		session, _, say := heldLive(t, 4096)
		say(line)
		select {
		case <-session.LiveEnding().Done():
		case <-time.After(5 * time.Second):
			t.Fatal("the end was not noticed")
		}
		got, over, err := session.Overtaken(context.Background())
		var ended *Error
		if result := strings.Contains(line, "result"); !over || result && (err != nil || string(got.Result) != `{"result":{"content":[]}}`) || !result && (!errors.As(err, &ended) || !ended.LiveEnded) {
			t.Fatal("wrong end", line, over, err)
		}
	}
}

// A stream keeps the smaller bound: the transport's own one counts although the session's budget is larger.
func TestALiveStreamKeepsTheTransportsBound(t *testing.T) {
	session := &Session{live: true, confirmation: &confirmationBounds, Budget: 1 << 20}
	_, err := session.startLive(context.Background(), &Response{StreamBytes: 64, BodyStream: io.NopCloser(strings.NewReader(
		`data: {"jsonrpc":"2.0","id":7,"result":{"text":"` + strings.Repeat("x", 100) + `"}}` + "\n\n"))}, 7)
	var refusal *Error
	if !errors.As(err, &refusal) || !refusal.ResponseLimit {
		t.Fatal("the transport's bound was ignored", err)
	}
}

// A session that ends while its tool still runs says so: a server may go on after the stream is gone.
func TestClosingAnUnansweredCallCancelsIt(t *testing.T) {
	session, _, _ := heldLive(t, 4096)
	var sent []string
	session.t = func(_ context.Context, r Request) (*Response, error) {
		sent = append(sent, string(r.Body))
		return &Response{Status: http.StatusAccepted}, nil
	}
	if err := session.Close(context.Background()); err != nil || len(sent) != 1 || !strings.Contains(sent[0], "notifications/cancelled") || !strings.Contains(sent[0], `"requestId":7`) {
		t.Fatal("the running tool was not cancelled", err, sent)
	}
}

func TestAKnownServiceCancellationOrLostStreamSendsNoLateAnswer(t *testing.T) {
	for _, ending := range []string{"cancelled", "closed", "already answered"} {
		t.Run(ending, func(t *testing.T) {
			reader, writer := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			session := &Session{live: true, confirmation: &confirmationBounds, Budget: 4096}
			go func() {
				_, _ = io.WriteString(writer, "data: {\"jsonrpc\":\"2.0\",\"id\":\"q\",\"method\":\"elicitation/create\",\"params\":{\"message\":\"Allow?\",\"requestedSchema\":{\"type\":\"object\"}}}\n\n")
			}()
			raw, err := session.startLive(context.Background(), &Response{BodyStream: reader}, 7)
			if err != nil {
				t.Fatal(err)
			}
			pending, err := ReadConfirmation(raw.Result, confirmationBounds)
			if err != nil {
				t.Fatal(err)
			}
			defer pending.ClearState()
			pending.RequestID = 7
			switch ending {
			case "closed":
				_ = writer.Close()
			case "cancelled":
				go func() {
					_, _ = io.WriteString(writer, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":\"\\u0071\"}}\n\n")
				}()
			default:
				go func() { _, _ = io.WriteString(writer, "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n") }()
			}
			select {
			case <-session.LiveEnding().Done():
			case <-time.After(time.Second):
				t.Fatal("service ending was not observed while the person waited")
			}
			session.t = func(context.Context, Request) (*Response, error) {
				t.Fatal("late response sent after the service ended its question")
				return nil, nil
			}
			_, err = session.ContinueTool(context.Background(), "read", nil, false, pending, map[string]ConfirmationAnswer{"elicitation": {Action: "accept"}})
			var refusal *Error
			if !errors.As(err, &refusal) || !refusal.LiveEnded || !refusal.Sent {
				t.Fatal("ended original call did not remain uncertain", err)
			}
		})
	}
}

func TestAServerCancellationStopsAnAnswerStillWaitingToSend(t *testing.T) {
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	session := &Session{live: true, confirmation: &confirmationBounds, Budget: 4096}
	go func() {
		_, _ = io.WriteString(writer, `data: {"jsonrpc":"2.0","id":"q","method":"elicitation/create","params":{"message":"Allow?","requestedSchema":{"type":"object"}}}`+"\n\n")
	}()
	raw, err := session.startLive(context.Background(), &Response{BodyStream: reader}, 7)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := ReadConfirmation(raw.Result, confirmationBounds)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.ClearState()
	pending.RequestID = 7
	entered := make(chan context.Context, 1)
	release := make(chan struct{})
	var sent atomic.Int32
	session.t = func(ctx context.Context, _ Request) (*Response, error) {
		entered <- ctx
		<-release
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sent.Add(1)
		return &Response{Status: http.StatusAccepted}, nil
	}
	finished := make(chan error, 1)
	go func() {
		_, err := session.ContinueTool(context.Background(), "read", nil, false, pending, map[string]ConfirmationAnswer{"elicitation": {Action: "accept"}})
		finished <- err
	}()
	var sending context.Context
	select {
	case sending = <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("answer did not reach admission")
	}
	go func() {
		_, _ = io.WriteString(writer, `data: {"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"q"}}`+"\n\n")
	}()
	cancelled := false
	select {
	case <-sending.Done():
		cancelled = true
	case <-time.After(2 * time.Second):
	}
	close(release)
	select {
	case err = <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled answer did not finish")
	}
	var refusal *Error
	if !cancelled || sent.Load() != 0 || !errors.As(err, &refusal) || !refusal.LiveEnded {
		t.Fatal("the known cancellation did not stop the queued service response", sent.Load(), err)
	}
}

func TestStatelessAnsweringDoesNotOpenALegacyResponseStream(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary result", true: "unexpected stream"}[stream], func(t *testing.T) {
			transport := func(_ context.Context, req Request) (*Response, error) {
				if req.Stream {
					t.Fatal("stateless call requested a legacy stream")
				}
				var message struct {
					ID json.RawMessage `json:"id"`
				}
				if json.Unmarshal(req.Body, &message) != nil {
					t.Fatal("invalid request")
				}
				if stream {
					return &Response{Status: 200, BodyStream: io.NopCloser(strings.NewReader("data: {}\n\n"))}, nil
				}
				return jsonAnswer(message.ID, `{"content":[]}`), nil
			}
			session, _, err := Open(context.Background(), transport, Options{Protocol: StatelessVersion, Budget: 4096, Confirmations: &confirmationBounds, LiveConfirmations: true})
			if err != nil {
				t.Fatal(err)
			}
			result, err := session.CallToolForPerson(context.Background(), "read", nil, false)
			if stream {
				if err == nil || result.Question != nil {
					t.Fatal("stateless server opened a legacy question")
				}
			} else if err != nil || len(result.Result) == 0 {
				t.Fatal("stateless result changed", err)
			}
		})
	}
}

const liveQuestion = `{"jsonrpc":"2.0","id":"q","method":"elicitation/create","params":{"message":"Allow?","requestedSchema":{"type":"object"}}}`

// heldLive is a session whose tool asked liveQuestion; say adds an event to the still open response.
func heldLive(t *testing.T, budget int64, before ...string) (*Session, *ConfirmationRound, func(string)) {
	t.Helper()
	reader, writer := io.Pipe()
	t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
	lines := make(chan string, 8)
	t.Cleanup(func() { close(lines) })
	go func() {
		for line := range lines {
			_, _ = io.WriteString(writer, "data: "+line+"\n\n")
		}
	}()
	for _, line := range append(before, liveQuestion) {
		lines <- line
	}
	session := &Session{live: true, confirmation: &confirmationBounds, Budget: budget}
	raw, err := session.startLive(context.Background(), &Response{BodyStream: reader}, 7)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := ReadConfirmation(raw.Result, confirmationBounds)
	if err != nil {
		t.Fatal(err)
	}
	pending.RequestID = 7
	return session, pending, func(line string) { lines <- line }
}

// A server may ping, notify or ask for roots while its tool waits. Before questions were supported none of that changed
// a call's result.
func TestOtherServerMessagesDoNotEndALiveCall(t *testing.T) {
	noise := []string{`{"jsonrpc":"2.0","id":1,"method":"ping"}`, `{"jsonrpc":"2.0","id":2,"method":"roots/list"}`, `{"jsonrpc":"2.0","method":"notifications/progress"}`, `not JSON`}
	session, pending, say := heldLive(t, 4096, noise...)
	for _, line := range noise {
		say(line)
	}
	session.t = func(context.Context, Request) (*Response, error) {
		for _, line := range append(noise, `{"jsonrpc":"2.0","id":7,"result":{"content":[]}}`) {
			say(line)
		}
		return &Response{Status: http.StatusAccepted}, nil
	}
	got, err := session.ContinueTool(context.Background(), "read", nil, false, pending, map[string]ConfirmationAnswer{"elicitation": {Action: "accept"}})
	if err != nil || string(got.Result) != `{"result":{"content":[]}}` {
		t.Fatal("another server message changed the result", err)
	}
}

func TestACancellationAfterOtherMessagesIsStillNoticed(t *testing.T) {
	session, _, say := heldLive(t, 4096)
	say(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	say(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"another"}}`)
	say(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"q"}}`)
	select {
	case <-session.LiveEnding().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a ping stopped the watch over the question")
	}
	if !errors.Is(context.Cause(session.LiveEnding()), ErrServiceCancelled) {
		t.Fatal("the service's own cancellation was not named", context.Cause(session.LiveEnding()))
	}
}

// A second question asked before the first is answered waits its turn; it is neither lost nor answered with the first.
func TestASecondQuestionWaitsForTheFirstAnswer(t *testing.T) {
	session, pending, say := heldLive(t, 4096)
	say(strings.Replace(liveQuestion, `"q"`, `"second"`, 1))
	var answered []string
	session.t = func(_ context.Context, r Request) (*Response, error) {
		var m struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(r.Body, &m)
		if answered = append(answered, m.ID); m.ID == "second" {
			say(`{"jsonrpc":"2.0","id":7,"result":{}}`)
		}
		return &Response{Status: http.StatusAccepted}, nil
	}
	accept := map[string]ConfirmationAnswer{"elicitation": {Action: "accept"}}
	got, err := session.ContinueTool(context.Background(), "read", nil, false, pending, accept)
	if err != nil || got.Question == nil || len(answered) != 1 {
		t.Fatal("the second question was lost or answered by itself", err, answered)
	}
	got, err = session.ContinueTool(context.Background(), "read", nil, false, got.Question, accept)
	if err != nil || got.Question != nil || strings.Join(answered, " ") != "q second" {
		t.Fatal("the questions were not answered in order", err, answered)
	}
}

// Many streams wait at once, so what one of them may buffer meanwhile is bounded far below a response's allowance.
func TestAWaitingStreamCannotBufferALargeMessage(t *testing.T) {
	session, _, say := heldLive(t, 4<<20)
	say(`{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"` + strings.Repeat("x", confirmationBounds.Bytes) + `"}}`)
	select {
	case <-session.LiveEnding().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a waiting stream buffered an unbounded message")
	}
	var refusal *Error
	if err := session.Rebind(nil, 4096); !errors.As(err, &refusal) || !refusal.LiveEnded || !refusal.ResponseLimit {
		t.Fatal("the named limit was lost", err)
	}
}

func TestHeartbeatsDoNotFillAWaitingStreamsMessageBound(t *testing.T) {
	stream, err := newEventStream(io.NopCloser(strings.NewReader(strings.Repeat(": ping\n", 100)+"data: {}\n\n")), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	stream.maxEvent = 32
	if got, err := stream.next(); err != nil || string(got) != "{}" {
		t.Fatal("comments counted as one large message", err)
	}
}
