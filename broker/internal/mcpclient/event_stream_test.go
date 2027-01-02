package mcpclient

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestAnEventQuestionDoesNotWaitForTheOriginalToolResult(t *testing.T) {
	for name, ending := range map[string]string{"LF": "\n", "CR": "\r", "CRLF": "\r\n"} {
		t.Run(name, func(t *testing.T) {
			reader, writer := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			stream, err := newEventStream(reader, 1024)
			if err != nil {
				t.Fatal(err)
			}
			question := []byte(`{"jsonrpc":"2.0","id":"confirmation","method":"elicitation/create"}`)
			written := make(chan error, 1)
			go func() {
				_, err := writer.Write(append(append([]byte("data: "), question...), []byte(ending+ending)...))
				written <- err
			}()
			result := make(chan []byte, 1)
			failure := make(chan error, 1)
			go func() {
				raw, err := stream.next()
				if err != nil {
					failure <- err
					return
				}
				result <- raw
			}()
			select {
			case got := <-result:
				if !bytes.Equal(got, question) {
					t.Fatal("question changed")
				}
			case err := <-failure:
				t.Fatal(err)
			case <-time.After(5 * time.Second):
				t.Fatal("question waited for the tool's still-open response")
			}
			if err := <-written; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEventCommentsAndAllChunksUseTheSameByteAllowance(t *testing.T) {
	body := ":" + strings.Repeat("x", 40) + "\n\ndata: {\"id\":1}\n\n"
	stream, err := newEventStream(io.NopCloser(strings.NewReader(body)), 50)
	if err != nil {
		t.Fatal(err)
	}
	_, err = stream.next()
	var protocol *Error
	if !errors.As(err, &protocol) || !protocol.ResponseLimit {
		t.Fatal("comment bytes bypassed the response limit", err)
	}
}

func TestEventDataLinesStayInTheirOriginalOrder(t *testing.T) {
	stream, err := newEventStream(io.NopCloser(strings.NewReader(": ignored\r\nevent: message\r\ndata: {\"id\":1,\r\ndata: \"result\":{}}\r\n\r\ndata: {\"id\":2}")), 1024)
	if err != nil {
		t.Fatal(err)
	}
	first, err := stream.next()
	if err != nil || string(first) != "{\"id\":1,\n\"result\":{}}" {
		t.Fatal("joined data changed", err)
	}
	second, err := stream.next()
	if err != nil || string(second) != `{"id":2}` {
		t.Fatal("last event was lost", err)
	}
	if _, err := stream.next(); !errors.Is(err, io.EOF) {
		t.Fatal("ended stream continued", err)
	}
}

func TestAnEventStreamCannotTurnAnExhaustedBudgetIntoAnUnlimitedOne(t *testing.T) {
	for _, limit := range []int64{0, -1, maxEventStreamBytes + 1} {
		if _, err := newEventStream(io.NopCloser(strings.NewReader("data: {}\n\n")), limit); err == nil {
			t.Fatal("invalid response allowance was accepted")
		}
	}
}

func FuzzBoundedEventStream(f *testing.F) {
	f.Add([]byte("data: {}\n\n"))
	f.Add([]byte(": comment\r\ndata: [\r\ndata: ]\r\n\r\n"))
	f.Fuzz(func(t *testing.T, body []byte) {
		stream, err := newEventStream(io.NopCloser(bytes.NewReader(body)), 256)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		for i := 0; i < 256; i++ {
			event, err := stream.next()
			if err != nil {
				return
			}
			if len(event) > 256 {
				t.Fatal("event escaped the input allowance")
			}
		}
		t.Fatal("bounded stream did not terminate")
	})
}

func TestEventPrimingDoesNotBecomeAProtocolMessage(t *testing.T) {
	for _, ending := range []string{"\r", "\n", "\r\n"} {
		t.Run(ending, func(t *testing.T) {
			body := "\ufeffid: first" + ending + "data:" + ending + ending + ": keep alive" + ending + ending + `data: {"jsonrpc":"2.0","id":1,"result":{}}` + ending + ending
			stream, err := newEventStream(io.NopCloser(strings.NewReader(body)), 1024)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := stream.next()
			if err != nil || string(raw) != `{"jsonrpc":"2.0","id":1,"result":{}}` {
				t.Fatal("priming or line endings changed the message", err)
			}
			if stream.read.Load() != int64(len(body)) {
				t.Fatal("priming bytes escaped the budget")
			}
		})
	}
}
