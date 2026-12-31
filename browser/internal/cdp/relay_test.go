package cdp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// pair returns the two ends of a WebSocket.
func pair(t *testing.T) (client, server *websocket.Conn) {
	t.Helper()
	got := make(chan *websocket.Conn, 1)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		got <- c
		<-r.Context().Done()
	}))
	t.Cleanup(hs.Close)
	client, _, err := websocket.Dial(t.Context(), hs.URL, nil) //nolint:bodyclose // the library closes it
	if err != nil {
		t.Fatal(err)
	}
	server = <-got
	t.Cleanup(func() { _ = client.CloseNow(); _ = server.CloseNow() })
	return client, server
}

func send(t *testing.T, c *websocket.Conn, msg string) {
	t.Helper()
	if err := c.Write(t.Context(), websocket.MessageText, []byte(msg)); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, c *websocket.Conn) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	_, b, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRelay(t *testing.T) {
	agent, agentSide := pair(t)
	browserSide, browser := pair(t)
	browser.SetReadLimit(-1)
	agent.SetReadLimit(-1)
	ctx, end := context.WithCancelCause(t.Context())
	var seen []string
	done := make(chan error, 1)
	go func() {
		done <- Relay(ctx, WebSocket(agentSide), browserSide, &Filter{}, journalFunc(func(c Record) error {
			seen = append(seen, c.Method)
			return nil
		}), &Fence{})
	}()
	send(t, agent, `{"id":1,"method":"Storage.getCookies"}`)
	if got := read(t, agent); !strings.Contains(got, "blocked by kelso") {
		t.Errorf("the agent got %s", got)
	}
	// Two targets on one connection: the browser gets each command with its session, and nothing of the refused one.
	send(t, agent, `{"id":2,"method":"Page.enable","sessionId":"`+sessionA+`"}`)
	send(t, agent, `{"id":3,"method":"Page.enable","sessionId":"`+sessionB+`"}`)
	if a, b := read(t, browser), read(t, browser); !strings.Contains(a, sessionA) || !strings.Contains(b, sessionB) {
		t.Errorf("the browser got %s and %s", a, b)
	}
	// Events come back unchanged, however large: a screenshot is larger than any command may be.
	event := `{"method":"Page.screencastFrame","params":{"data": "` + strings.Repeat("a", MaxCommand+1) + `"}}`
	go func() { _ = browser.Write(context.WithoutCancel(ctx), websocket.MessageText, []byte(event)) }()
	if got := read(t, agent); got != event {
		t.Errorf("an event of %d bytes arrived with %d", len(event), len(got))
	}

	why := errors.New("taken over")
	end(why)
	if err := <-done; !errors.Is(err, why) {
		t.Errorf("ended with %v", err)
	}
	if got := strings.Join(seen, " "); got != "Storage.getCookies Page.enable Page.enable" {
		t.Errorf("recorded %s", got)
	}
	// The browser's side is closed, the agent's open for the reason.
	if _, _, err := browser.Read(t.Context()); err == nil {
		t.Error("the browser's connection is open")
	}
	go func() { _ = agentSide.Close(websocket.StatusTryAgainLater, "why") }()
	if _, _, err := agent.Read(t.Context()); websocket.CloseStatus(err) != websocket.StatusTryAgainLater {
		t.Errorf("the agent's connection ended with %v", err)
	}
}

func TestRelayEnds(t *testing.T) {
	full := errors.New("disk full")
	write := func(typ websocket.MessageType, msg string) func(a, b *websocket.Conn) {
		return func(a, _ *websocket.Conn) { _ = a.Write(context.Background(), typ, []byte(msg)) }
	}
	for name, c := range map[string]struct {
		do     func(agent, browser *websocket.Conn)
		record error
		want   error // nil: any but ErrAgent
	}{
		"the agent leaves":     {func(a, _ *websocket.Conn) { _ = a.CloseNow() }, nil, ErrAgent},
		"not recorded":         {write(websocket.MessageText, `{"method":"Page.enable"}`), full, full},
		"not a command":        {write(websocket.MessageText, `{}`), nil, ErrMessage},
		"a binary message":     {write(websocket.MessageBinary, `{"method":"Page.enable"}`), nil, ErrMessage},
		"too large":            {write(websocket.MessageText, `{"method":"`+strings.Repeat("a", MaxCommand)+`"}`), nil, ErrAgent},
		"the browser goes off": {func(_, b *websocket.Conn) { _ = b.CloseNow() }, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			agent, agentSide := pair(t)
			browserSide, browser := pair(t)
			go c.do(agent, browser)
			done := make(chan error, 1)
			go func() {
				done <- Relay(t.Context(), WebSocket(agentSide), browserSide, &Filter{}, journalFunc(func(Record) error { return c.record }), &Fence{})
			}()
			if _, b, err := browser.Read(t.Context()); err == nil {
				t.Fatalf("the browser got %s", b)
			}
			err := <-done
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) || (c.want == nil && errors.Is(err, ErrAgent)) {
				t.Errorf("ended with %v", err)
			}
		})
	}
}

// What is recorded can be written down in any way and shows nothing of what was typed, run or read.
func TestRecordHasNoContent(t *testing.T) {
	agent, agentSide := pair(t)
	browserSide, browser := pair(t)
	go func() {
		_, _ = io.Copy(io.Discard, websocket.NetConn(context.Background(), browser, websocket.MessageText))
	}()
	written := make(chan string, 1)
	go func() {
		_ = Relay(t.Context(), WebSocket(agentSide), browserSide, &Filter{}, journalFunc(func(c Record) error {
			var b strings.Builder
			for _, v := range []any{c, &c} {
				fmt.Fprintf(&b, "%v %+v %#v %s %x\n", v, v, v, v, v)
				slog.New(slog.NewTextHandler(&b, nil)).Info("command", "command", v)
				slog.New(slog.NewJSONHandler(&b, nil)).Info("command", "command", v)
			}
			written <- b.String()
			return nil
		}), &Fence{})
	}()
	const content = "canary-content"
	forms := []string{content, fmt.Sprintf("%x", content), base64.StdEncoding.EncodeToString([]byte(content)), strings.Trim(fmt.Sprintf("%d", []byte(content)), "[]")}
	for method, params := range map[string]string{
		"Input.insertText":        `{"text":"canary-content"}`,
		"Runtime.evaluate":        `{"expression":"canary-content"}`,
		"Network.setCookie":       `{"name":"a","value":"canary-content"}`,
		"Page.navigate":           `{"url":"https://canary-content:canary-content@a.test/canary-content?canary-content#canary-content"}`,
		"Target.createTarget":     `{"url":"file:///canary-content"}`,
		"DOM.setFileInputFiles":   `{"files":["/canary-content"]}`,
		"Storage.getCookies":      `{"browserContextId":"canary-content"}`,
		"Page.setDocumentContent": `{"html":"canary-content"}`,
	} {
		for _, msg := range []string{cmd(method, params), nest(cmd(method, params))} {
			send(t, agent, msg)
			got := <-written
			if !strings.Contains(got, method) {
				t.Errorf("%s isn't in the record: %s", method, got)
			}
			for _, f := range forms {
				if strings.Contains(got, f) {
					t.Errorf("%s: the record has %q: %s", method, f, got)
				}
			}
		}
	}
}

// Whoever has control next gets no command of the last holder: what the agent sends on its connection, which is still
// open, after Relay has returned never reaches the browser, and the journal says so.
func TestNothingAfterTheEnd(t *testing.T) {
	for name, stop := range map[string]func(end context.CancelCauseFunc, browser *websocket.Conn){
		"control is taken":  func(end context.CancelCauseFunc, _ *websocket.Conn) { end(errors.New("taken over")) },
		"the browser stops": func(_ context.CancelCauseFunc, b *websocket.Conn) { _ = b.CloseNow() },
	} {
		t.Run(name, func(t *testing.T) {
			agent, agentSide := pair(t)
			browserSide, browser := pair(t)
			ctx, end := context.WithCancelCause(t.Context())
			defer end(nil)
			j := &book{}
			done := make(chan error, 1)
			go func() { done <- Relay(ctx, WebSocket(agentSide), browserSide, &Filter{}, j, &Fence{}) }()
			send(t, agent, `{"method":"Page.enable"}`)
			if _, _, err := browser.Read(t.Context()); err != nil {
				t.Fatal(err)
			}
			stop(end, browser)
			if err := <-done; err == nil {
				t.Error("ended without a reason")
			}
			send(t, agent, `{"method":"Input.insertText","params":{"text":"late"}}`)
			time.Sleep(200 * time.Millisecond)
			if m, u := j.said(); len(m) != len(u)+1 {
				t.Errorf("written down %v, of them unsent %v", m, u)
			}
		})
	}
}

// Control moves while a command is being written down: the fence closes without waiting for the journal, and once it
// is closed the browser never gets the command, which the journal then has as unsent.
func TestCommandInHandIsDropped(t *testing.T) {
	agent, agentSide := pair(t)
	browserSide, browser := pair(t)
	recording, goOn := make(chan struct{}), make(chan struct{})
	j := &book{hold: func() { close(recording); <-goOn }}
	fence := &Fence{}
	go func() { _ = Relay(t.Context(), WebSocket(agentSide), browserSide, &Filter{}, j, fence) }()
	send(t, agent, `{"method":"Input.insertText","params":{"text":"late"}}`)
	<-recording
	closed := make(chan struct{})
	go func() { fence.Close(); close(closed) }() // as the host does when the number rises
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the fence waits for the journal")
	}
	close(goOn)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, b, err := browser.Read(ctx); err == nil {
		t.Errorf("the browser got %s", b)
	}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, u := j.said(); len(u) == 1 && u[0] == 1 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the journal doesn't say that the command wasn't sent")
		}
	}
}

// A browser that has stopped reading holds a command in the middle of its sending. The end doesn't wait for it.
func TestEndDoesNotWaitForTheBrowser(t *testing.T) {
	agent, agentSide := pair(t)
	browserSide, _ := pair(t)
	ctx, end := context.WithCancelCause(t.Context())
	recorded := make(chan struct{}, 64)
	go func() {
		big := []byte(`{"method":"Page.enable","x":"` + strings.Repeat("a", MaxCommand/2) + `"}`)
		for agent.Write(context.Background(), websocket.MessageText, big) == nil {
		}
	}()
	done := make(chan error, 1)
	go func() {
		done <- Relay(ctx, WebSocket(agentSide), browserSide, &Filter{}, journalFunc(func(Record) error { recorded <- struct{}{}; return nil }), &Fence{})
	}()
	<-recorded
	why := errors.New("taken over")
	end(why)
	select {
	case err := <-done:
		if !errors.Is(err, why) {
			t.Errorf("ended with %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the relay is still running")
	}
}

// An agent that has stopped reading holds an event in the middle of its sending. The end doesn't wait for that either.
func TestEndDoesNotWaitForTheAgent(t *testing.T) {
	_, agentSide := pair(t)
	browserSide, browser := pair(t)
	ctx, end := context.WithCancelCause(t.Context())
	sent := make(chan struct{})
	go func() {
		big := []byte(`{"method":"Page.screencastFrame","x":"` + strings.Repeat("a", MaxCommand/2) + `"}`)
		for browser.Write(context.Background(), websocket.MessageText, big) == nil {
			sent <- struct{}{}
		}
	}()
	done := make(chan error, 1)
	go func() {
		done <- Relay(ctx, WebSocket(agentSide), browserSide, &Filter{}, journalFunc(func(Record) error { return nil }), &Fence{})
	}()
	for stuck := false; !stuck; {
		select {
		case <-sent:
		case <-time.After(500 * time.Millisecond):
			stuck = true
		}
	}
	why := errors.New("taken over")
	end(why)
	select {
	case err := <-done:
		if !errors.Is(err, why) {
			t.Errorf("ended with %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the relay is still running")
	}
}

// journalFunc is a journal that calls itself for every command, and counts them.
type journalFunc func(Record) error

func (f journalFunc) Command(r Record) (int, error) { return 0, f(r) }
func (f journalFunc) Unsent(int) error              { return nil }

// book is a journal that keeps what it is told. hold, if set, is called while the first command is written down.
type book struct {
	mu      sync.Mutex
	methods []string
	unsent  []int
	hold    func()
}

func (b *book) Command(r Record) (int, error) {
	b.mu.Lock()
	b.methods = append(b.methods, r.Method)
	n, hold := len(b.methods), b.hold
	b.hold = nil
	b.mu.Unlock()
	if hold != nil {
		hold()
	}
	return n, nil
}

func (b *book) Unsent(n int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.unsent = append(b.unsent, n)
	return nil
}

func (b *book) said() (methods []string, unsent []int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.methods), slices.Clone(b.unsent)
}
