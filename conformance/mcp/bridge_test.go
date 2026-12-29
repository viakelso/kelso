package mcp

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stdioServer is a scripted stdio MCP server on pipes. Each request's method decides the answer:
//
//	echo       result {seen: the id it got, params}
//	slow       echo after 200 ms
//	hang       never answers (a request in flight until the server ends)
//	progress   a notifications/progress for the request's progress token, then echo
//	ask        a request to the client (sampling/createMessage), then echo once the client answered it
//	limited    a rate-limited refusal the first time (as `kelso mcp` relays it), then echo
//	subscriptions/listen  a notifications/tools/list_changed, then nothing until cancelled
//	quit       ends its output
type stdioServer struct {
	inR  *io.PipeReader // bridge -> server
	inW  *io.PipeWriter
	outR *io.PipeReader // server -> bridge
	outW *io.PipeWriter

	wmu     sync.Mutex
	mu      sync.Mutex
	got     []map[string]any // every message the server read
	limited atomic.Int32
	answers chan map[string]any // the client's answers to server requests
}

func newStdioServer(t *testing.T) *stdioServer {
	t.Helper()
	s := &stdioServer{answers: make(chan map[string]any, 4)}
	s.inR, s.inW = io.Pipe()
	s.outR, s.outW = io.Pipe()
	go s.loop()
	t.Cleanup(func() { _ = s.inW.Close(); _ = s.outW.Close() })
	return s
}

func (s *stdioServer) send(v any) {
	b, _ := json.Marshal(v)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, _ = s.outW.Write(append(b, '\n'))
}

func (s *stdioServer) received() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.got...)
}

func (s *stdioServer) loop() {
	sc := bufio.NewScanner(s.inR)
	sc.Buffer(make([]byte, 64<<10), MaxBridgeMessage+1)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		s.mu.Lock()
		s.got = append(s.got, m)
		s.mu.Unlock()
		if m["method"] == nil {
			s.answers <- m
			continue
		}
		if m["id"] == nil {
			continue // a notification
		}
		go s.answer(m)
	}
}

func (s *stdioServer) answer(m map[string]any) {
	echo := func() {
		s.send(map[string]any{"jsonrpc": "2.0", "id": m["id"], "result": map[string]any{"seen": m["id"], "params": m["params"]}})
	}
	params, _ := m["params"].(map[string]any)
	switch m["method"] {
	case "slow":
		time.Sleep(200 * time.Millisecond)
		echo()
	case "progress":
		meta, _ := params["_meta"].(map[string]any)
		s.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/progress",
			"params": map[string]any{"progressToken": meta["progressToken"], "progress": 1}})
		echo()
	case "ask":
		s.send(map[string]any{"jsonrpc": "2.0", "id": "srv-1", "method": "sampling/createMessage", "params": map[string]any{}})
		<-s.answers
		echo()
	case "limited":
		if s.limited.Add(1) == 1 {
			s.send(map[string]any{"jsonrpc": "2.0", "id": m["id"], "error": map[string]any{"code": -32000,
				"message": "the kelso gateway asks to retry later",
				"data":    map[string]any{"code": "rate_limited", "problem": map[string]any{"retry_after": 0}}}})
			return
		}
		echo()
	case "subscriptions/listen":
		s.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
	case "hang":
	case "quit":
		_ = s.outW.Close()
	default:
		echo()
	}
}

func startBridge(t *testing.T) (*Bridge, *stdioServer) {
	t.Helper()
	s := newStdioServer(t)
	b := NewBridge(s.inW, s.outR)
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b, s
}

func rpc(t *testing.T, u, body string, accept string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, u, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(b)
}

func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("not one JSON message: %q", s)
	}
	return m
}

// TestBridgeRenumbersConcurrentRequests: many clients using the same ids at once each get their own response with
// their own id; the server sees each request under a distinct id of the bridge's.
func TestBridgeRenumbersConcurrentRequests(t *testing.T) {
	b, s := startBridge(t)
	const n = 24
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			method := "echo"
			if i%3 == 0 {
				method = "slow"
			}
			id := `1`
			if i%2 == 0 {
				id = `"same"`
			}
			body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"%s","params":{"client":%d}}`, id, method, i)
			code, hdr, out := rpc(t, b.URL(), body, "application/json")
			m := decode(t, out)
			if code != http.StatusOK || hdr.Get("Content-Type") != "application/json" {
				t.Errorf("client %d: %d %v", i, code, hdr)
			}
			if got, _ := json.Marshal(m["id"]); string(got) != id {
				t.Errorf("client %d: id %s, want %s", i, got, id)
			}
			res, _ := m["result"].(map[string]any)
			params, _ := res["params"].(map[string]any)
			if params["client"] != float64(i) {
				t.Errorf("client %d got the answer for %v", i, params["client"])
			}
		})
	}
	wg.Wait()
	ids := map[string]bool{}
	for _, m := range s.received() {
		b, _ := json.Marshal(m["id"])
		if ids[string(b)] {
			t.Fatalf("the server saw id %s twice", b)
		}
		ids[string(b)] = true
	}
	if len(ids) != n {
		t.Fatalf("the server saw %d requests, want %d", len(ids), n)
	}
}

// TestBridgeNotificationsAndServerRequests: a client notification is accepted (202) and reaches the server; a
// progress notification streams to the request that set its token (SSE); a request from the server is refused by
// the bridge itself, and the client's request still completes.
func TestBridgeNotificationsAndServerRequests(t *testing.T) {
	b, s := startBridge(t)
	if code, _, _ := rpc(t, b.URL(), `{"jsonrpc":"2.0","method":"notifications/initialized"}`, ""); code != http.StatusAccepted {
		t.Fatalf("notification: %d", code)
	}
	code, hdr, out := rpc(t, b.URL(), `{"jsonrpc":"2.0","id":7,"method":"progress","params":{"_meta":{"progressToken":"tok"}}}`,
		"application/json, text/event-stream")
	if code != http.StatusOK || hdr.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("progress: %d %v", code, hdr)
	}
	if i, j := strings.Index(out, `"notifications/progress"`), strings.Index(out, `"result"`); i < 0 || j < i ||
		!strings.Contains(out, `"progressToken":"tok"`) || !strings.Contains(out, `"id":7`) {
		t.Fatalf("progress stream %q", out)
	}
	if _, _, out := rpc(t, b.URL(), `{"jsonrpc":"2.0","id":8,"method":"ask"}`, "application/json"); !strings.Contains(out, `"seen"`) {
		t.Fatalf("ask: %q", out)
	}
	var refused bool
	for _, m := range s.received() {
		if m["id"] == "srv-1" && m["error"] != nil {
			refused = true
		}
		if m["method"] == "notifications/initialized" && m["id"] != nil {
			t.Fatal("the notification got an id")
		}
	}
	if !refused {
		t.Fatal("the server's request wasn't refused")
	}
}

// TestBridgeRetriesRateLimited: kelso's rate-limited refusal isn't passed to the client; the request is sent again.
func TestBridgeRetriesRateLimited(t *testing.T) {
	b, s := startBridge(t)
	_, _, out := rpc(t, b.URL(), `{"jsonrpc":"2.0","id":1,"method":"limited"}`, "application/json")
	if m := decode(t, out); m["result"] == nil || s.limited.Load() != 2 {
		t.Fatalf("%q after %d attempts", out, s.limited.Load())
	}
	if b.RateLimited() != 1 {
		t.Fatalf("RateLimited %d, want 1", b.RateLimited())
	}
}

func TestRateLimitedIsOnlyKelsosRefusal(t *testing.T) {
	for msg, want := range map[string]bool{
		`{"error":{"code":-32000,"data":{"code":"rate_limited","problem":{"retry_after":2}}}}`: true,
		`{"error":{"code":-32000,"data":{"code":"unavailable"}}}`:                              false,
		`{"result":{"data":{"code":"rate_limited"}}}`:                                          false,
		`{"error":{"code":-32000,"data":"rate_limited"}}`:                                      false,
		`not json`: false,
	} {
		if _, got := rateLimited([]byte(msg)); got != want {
			t.Errorf("rateLimited(%s) = %v", msg, got)
		}
	}
	if d, _ := rateLimited([]byte(`{"error":{"data":{"code":"rate_limited","problem":{"retry_after":2}}}}`)); d != 2*time.Second {
		t.Errorf("wait %v", d)
	}
}

// TestBridgeListenAndCancel: a listen request streams the server's other notifications; when its client goes away,
// the server is told with notifications/cancelled for the bridge's id.
func TestBridgeListenAndCancel(t *testing.T) {
	b, s := startBridge(t)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, b.URL(),
		strings.NewReader(`{"jsonrpc":"2.0","id":"L","method":"subscriptions/listen"}`))
	req.Header.Set("Accept", "text/event-stream")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(res.Body)
	for sc.Scan() && !strings.Contains(sc.Text(), "list_changed") {
	}
	if !strings.Contains(sc.Text(), "notifications/tools/list_changed") {
		t.Fatalf("listen stream: %q %v", sc.Text(), sc.Err())
	}
	_ = res.Body.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, m := range s.received() {
			if m["method"] == "notifications/cancelled" {
				p, _ := m["params"].(map[string]any)
				if p["requestId"] == float64(1) {
					return
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no cancellation reached the server: %v", s.received())
}

// TestBridgeRefusesWhatIsntOneMessage: only POST; one JSON object; bounded; a server that's gone is a 502.
func TestBridgeRefusesWhatIsntOneMessage(t *testing.T) {
	b, _ := startBridge(t)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, b.URL(), nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != "POST" {
		t.Fatalf("GET: %d %v", res.StatusCode, res.Header)
	}
	for body, want := range map[string]int{
		``: http.StatusBadRequest, `[{"jsonrpc":"2.0","id":1,"method":"echo"}]`: http.StatusBadRequest,
		`{"jsonrpc":`: http.StatusBadRequest, `"x"`: http.StatusBadRequest,
		`{"jsonrpc":"2.0","id":1,"method":"echo","params":"` + strings.Repeat("a", MaxBridgeMessage) + `"}`: http.StatusRequestEntityTooLarge,
	} {
		if code, _, _ := rpc(t, b.URL(), body, ""); code != want {
			t.Errorf("%.40q: %d, want %d", body, code, want)
		}
	}
}

// waitReceived waits until the server has read a request with method, or fails the test after 10 s.
func waitReceived(t *testing.T, s *stdioServer, method string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, m := range s.received() {
			if m["method"] == method {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the server never read %s: %v", method, s.received())
}

// TestBridgeServerGone: a request in flight when the server ends, and any after it, get a 502 with their own id.
// The in-flight request never answers on its own, and the server ends only once it has read it, so the outcome
// doesn't depend on timing.
func TestBridgeServerGone(t *testing.T) {
	b, s := startBridge(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		code, _, out := rpc(t, b.URL(), `{"jsonrpc":"2.0","id":1,"method":"hang"}`, "application/json")
		if code != http.StatusBadGateway || !strings.Contains(out, `"id":1`) {
			t.Errorf("in flight when the server ended: %d %s", code, out)
		}
	}()
	waitReceived(t, s, "hang")
	rpc(t, b.URL(), `{"jsonrpc":"2.0","id":2,"method":"quit"}`, "application/json")
	<-done
	if code, _, _ := rpc(t, b.URL(), `{"jsonrpc":"2.0","id":3,"method":"echo"}`, "application/json"); code != http.StatusBadGateway {
		t.Fatalf("after the server ended: %d", code)
	}
}

func TestReadBoundedLine(t *testing.T) {
	in := "short\n" + strings.Repeat("x", 100) + "\nlast"
	r := bufio.NewReaderSize(strings.NewReader(in), 16)
	if l, err := readBoundedLine(r, 50); string(l) != "short\n" || err != nil {
		t.Fatalf("%q %v", l, err)
	}
	if l, err := readBoundedLine(r, 50); l != nil || err == nil {
		t.Fatalf("long line: %q %v", l, err)
	}
	if l, err := readBoundedLine(r, 50); string(l) != "last" || !errors.Is(err, io.EOF) {
		t.Fatalf("%q %v", l, err)
	}
}

func TestAcceptsSSE(t *testing.T) {
	for v, want := range map[string]bool{
		"text/event-stream": true, "application/json, text/event-stream": true, "text/event-stream;q=0.5": true,
		"application/json": false, "": false, "text/event-streams": false,
	} {
		if got := acceptsSSE([]string{v}); got != want {
			t.Errorf("acceptsSSE(%q) = %v", v, got)
		}
	}
}

// FuzzBridgeRequest: whatever a client posts, the bridge answers with a status it means and, for a request it
// forwards, exactly the client's id; it never panics.
func FuzzBridgeRequest(f *testing.F) {
	for _, s := range []string{`{"jsonrpc":"2.0","id":1,"method":"echo"}`, `{"jsonrpc":"2.0","method":"n"}`,
		`{"id":"x","method":"echo","params":{"_meta":{"progressToken":1}}}`, `{"id":null,"method":"echo"}`,
		`{"id":{"a":1},"method":"echo"}`, `{"result":{},"id":1}`, `[]`, `{`, ``, `{"id":1,"method":""}`} {
		f.Add(s)
	}
	s := &stdioServer{answers: make(chan map[string]any, 1024)}
	s.inR, s.inW = io.Pipe()
	s.outR, s.outW = io.Pipe()
	go s.loop()
	b := NewBridge(s.inW, s.outR)
	go b.readLoop()
	f.Fuzz(func(t *testing.T, body string) {
		select {
		case <-s.answers: // keep the channel drained of client "answers"
		default:
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/mcp", strings.NewReader(body))
		w := httptest.NewRecorder()
		b.serveHTTP(w, req)
		switch w.Code {
		case http.StatusOK, http.StatusAccepted, http.StatusBadRequest, http.StatusRequestEntityTooLarge,
			http.StatusBadGateway, http.StatusGatewayTimeout:
		default:
			t.Fatalf("status %d for %q", w.Code, body)
		}
		var m message
		if w.Code == http.StatusOK && json.Unmarshal([]byte(body), &m) == nil {
			var out map[string]json.RawMessage
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatalf("answer %q isn't JSON", w.Body.String())
			}
			if string(compact(out["id"])) != string(compact(m.ID)) {
				t.Fatalf("id %s for a request with id %s", out["id"], m.ID)
			}
		}
	})
}

func compact(b []byte) []byte {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return b
	}
	out, _ := json.Marshal(v)
	return out
}

// TestBridgeDropsClientCancellations: a client's notifications/cancelled names the client's id, which the server
// never saw, so it is accepted and not forwarded.
func TestBridgeDropsClientCancellations(t *testing.T) {
	b, s := startBridge(t)
	code, _, _ := rpc(t, b.URL(), `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`, "")
	rpc(t, b.URL(), `{"jsonrpc":"2.0","id":2,"method":"echo"}`, "application/json")
	if code != http.StatusAccepted {
		t.Fatalf("%d", code)
	}
	for _, m := range s.received() {
		if m["method"] == "notifications/cancelled" {
			t.Fatalf("forwarded: %v", m)
		}
	}
}
