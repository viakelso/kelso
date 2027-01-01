package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/browser/internal/cdp"
	"viakelso.com/kelso/browser/internal/journal"
	"viakelso.com/kelso/browser/internal/screen/screentest"
	"viakelso.com/kelso/conformance/browserhost"
	"viakelso.com/kelso/pkg/clock"
)

// fakeCDP is a browser's CDP door: it answers every command with the command itself as its result.
type fakeCDP struct {
	conns  chan net.Conn
	closed chan struct{}

	mu  sync.Mutex
	got []string // every command, in its order
}

func (f *fakeCDP) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

func newFakeCDP(t *testing.T) *fakeCDP {
	f := &fakeCDP{conns: make(chan net.Conn), closed: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"webSocketDebuggerUrl":"ws://127.0.0.1/devtools/browser/b"}`))
	})
	mux.HandleFunc("/devtools/browser/b", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		c.SetReadLimit(-1)
		for {
			_, msg, err := c.Read(r.Context())
			if err != nil {
				return
			}
			f.mu.Lock()
			f.got = append(f.got, string(msg))
			f.mu.Unlock()
			var cmd struct {
				ID int `json:"id"`
			}
			_ = json.Unmarshal(msg, &cmd)
			reply, _ := json.Marshal(map[string]any{"id": cmd.ID, "result": json.RawMessage(msg)})
			if c.Write(r.Context(), websocket.MessageText, reply) != nil {
				return
			}
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(f) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f
}

func (f *fakeCDP) dial() net.Conn {
	a, b := net.Pipe()
	select {
	case f.conns <- b:
	case <-f.closed:
	}
	return a
}

func (f *fakeCDP) Accept() (net.Conn, error) {
	select {
	case c := <-f.conns:
		return c, nil
	case <-f.closed:
		return nil, net.ErrClosed
	}
}

func (f *fakeCDP) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	return nil
}

func (f *fakeCDP) Addr() net.Addr { return &net.UnixAddr{Name: "cdp", Net: "unix"} }

// connected is a host on a real connection to the fake gateway, with browsers that answer CDP.
func connected(t *testing.T, set ...func(*machine)) (*browserhost.FakeGateway, *machine) {
	c := clock.NewFake(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	g := browserhost.NewFakeGateway(t, c)
	m := newMachine(t, c)
	for _, s := range set {
		s(m)
	}
	m.cdp = newFakeCDP(t)
	m.neko = screentest.New(t)
	url, client := g.Address()
	r := &real{m: m, client: browserhostv1connect.NewLinkClient(client, url)}
	m.real = r
	r.boot()
	t.Cleanup(func() { r.hang(); m.crash(r.h) })
	return g, m
}

func until(t *testing.T, g *browserhost.FakeGateway, session string, want browserhost.State) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); g.State(session) != want; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the session is %s, not %s", g.State(session), want)
		}
	}
}

// The agent's commands reach the browser through a stream, and its answers come back, also when they are larger than a
// piece. Nothing of a stream survives a change of number: the stream closes, and a new one works at the new number.
func TestCDPStream(t *testing.T) {
	g, _ := connected(t)
	p, _ := g.Profiles()
	session := g.Open(p)
	until(t, g, session, browserhost.Agent)

	st, err := g.OpenCDP(session)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{10, 3 << 20} {
		cmd := []byte(`{"id":7,"method":"Page.navigate","params":{"url":"https://a.test/","x":"` + strings.Repeat("a", size) + `"}}`)
		if err := st.Send(cmd); err != nil {
			t.Fatal(err)
		}
		reply, err := st.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(reply, []byte(`"id":7`)) || len(reply) < size {
			t.Errorf("the reply to %d bytes has %d", size, len(reply))
		}
	}
	second, err := g.OpenCDP(session)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.OpenCDP(session); !errors.Is(err, browserhost.ErrRefused) || !strings.Contains(err.Error(), "LIMIT") {
		t.Errorf("a third stream of a session: %v", err)
	}

	g.HandBack(session) // a higher number for the same session
	for _, s := range []*browserhost.Stream{st, second} {
		if _, err := s.Receive(); err == nil || !strings.Contains(err.Error(), "NUMBER") {
			t.Errorf("a stream of the earlier number ends with %v", err)
		}
	}
	var again *browserhost.Stream
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if again, err = g.OpenCDP(session); err == nil || time.Now().After(end) {
			break
		}
	}
	if err != nil {
		t.Fatalf("no stream at the new number: %v", err)
	}
	g.End(session)
	if _, err := again.Receive(); err == nil || !strings.Contains(err.Error(), "ENDED") {
		t.Errorf("the stream at the session's end: %v", err)
	}
}

// How long the agent has sent nothing is what the gateway ends an idle session by. Without it, one that is at work would lose
// its browser.
func TestAgentsCommandsAreUse(t *testing.T) {
	g, m := connected(t)
	p, _ := g.Profiles()
	session := g.Open(p)
	until(t, g, session, browserhost.Agent)
	st, err := g.OpenCDP(session)
	if err != nil {
		t.Fatal(err)
	}
	idle := func() time.Duration {
		h := m.real.host()
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.cfg.Now() - h.profiles[p].run.used
	}
	m.clock.Advance(time.Minute)
	if got := idle(); got != time.Minute {
		t.Errorf("idle for %v with a stream that says nothing", got)
	}
	if err := st.Send([]byte(`{"id":1,"method":"Page.enable"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Receive(); err != nil {
		t.Fatal(err)
	}
	if got := idle(); got != 0 {
		t.Errorf("idle for %v after a command", got)
	}
}

// A command that is being written down when control moves never reaches the browser: the hand-over is acknowledged
// only once the old stream can send nothing more, also if the journal lets the command go only after that.
func TestHandOverFencesACommand(t *testing.T) {
	writing, goOn := make(chan struct{}), make(chan struct{})
	g, m := connected(t, func(m *machine) {
		m.journal = func(s *journal.Session) cdp.Journal {
			return &holding{Session: s, at: "Input.insertText", writing: writing, goOn: goOn}
		}
	})
	p, _ := g.Profiles()
	session := g.Open(p)
	until(t, g, session, browserhost.Agent)
	st, err := g.OpenCDP(session)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Send([]byte(`{"id":1,"method":"Input.insertText","params":{"text":"late"}}`)); err != nil {
		t.Fatal(err)
	}
	<-writing
	g.TakeOver(session, "viewer")
	until(t, g, session, browserhost.Person) // the worker has reached the number that gives the viewer control
	close(goOn)
	time.Sleep(200 * time.Millisecond)
	for _, c := range m.cdp.commands() {
		if strings.Contains(c, "insertText") {
			t.Errorf("the browser got %s after the hand-over", c)
		}
	}
}

// Closing a run's streams closes their fences before it returns, not when each relay gets round to it: the hand-over is
// acknowledged right after.
func TestCloseStreamsFences(t *testing.T) {
	r, sts := &run{}, map[uint64]*stream{}
	for id, number := range map[uint64]uint64{1: 1, 2: 2} {
		_, end := context.WithCancelCause(t.Context())
		sts[id] = &stream{id: id, number: number, end: end, fence: &cdp.Fence{}}
		r.add(sts[id])
	}
	r.closeStreams(2, v1.Closed_REASON_NUMBER)
	for id, open := range map[uint64]bool{1: false, 2: true} {
		if passed, _ := sts[id].fence.Pass(func() error { return nil }); passed != open {
			t.Errorf("stream %d passes: %v", id, passed)
		}
	}
}

// A new connection may use a stream id again while the old stream with it is still ending. The old one's end leaves the
// new one where a hand-over finds it: otherwise the agent's commands would pass after the hand-over was acknowledged.
func TestAnOldStreamLeavesTheNewOneWithItsID(t *testing.T) {
	r := &run{}
	stream := func(c *conn) *stream {
		_, end := context.WithCancelCause(t.Context())
		return &stream{id: 1, number: 1, end: end, fence: &cdp.Fence{}, conn: c}
	}
	old, renewed := stream(&conn{}), stream(&conn{})
	r.add(old)
	old.close(v1.Closed_REASON_ENDED) // its connection was lost
	r.add(renewed)
	delete(r.streams, old) // the old stream's relay ends, as in open
	r.closeStreams(2, v1.Closed_REASON_NUMBER)
	if passed, _ := renewed.fence.Pass(func() error { return nil }); passed {
		t.Error("the new stream passes a command after the hand-over")
	}
}

// A lost connection ends its streams before it counts as gone: a command that is being written down then never reaches
// the browser.
func TestLostConnectionFencesACommand(t *testing.T) {
	writing, goOn := make(chan struct{}), make(chan struct{})
	g, m := connected(t, func(m *machine) {
		m.journal = func(s *journal.Session) cdp.Journal {
			return &holding{Session: s, at: "Input.insertText", writing: writing, goOn: goOn}
		}
	})
	p, _ := g.Profiles()
	session := g.Open(p)
	until(t, g, session, browserhost.Agent)
	st, err := g.OpenCDP(session)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Send([]byte(`{"id":1,"method":"Input.insertText","params":{"text":"late"}}`)); err != nil {
		t.Fatal(err)
	}
	<-writing
	g.Restart() // the connection ends
	time.Sleep(200 * time.Millisecond)
	close(goOn)
	time.Sleep(200 * time.Millisecond)
	for _, c := range m.cdp.commands() {
		if strings.Contains(c, "insertText") {
			t.Errorf("the browser got %s after its connection ended", c)
		}
	}
}

// Dropping a connection closes the fences of its streams before it returns, and leaves those of another alone.
func TestDropFences(t *testing.T) {
	c, other := &conn{end: func() {}}, &conn{end: func() {}}
	r, sts := &run{}, map[uint64]*stream{}
	for id, on := range map[uint64]*conn{1: c, 2: other} {
		_, end := context.WithCancelCause(t.Context())
		sts[id] = &stream{id: id, end: end, fence: &cdp.Fence{}, conn: on}
		r.add(sts[id])
	}
	h := &Host{profiles: map[string]*profile{"p": {run: r}}, conn: other}
	h.drop(c)
	for id, open := range map[uint64]bool{1: false, 2: true} {
		if passed, _ := sts[id].fence.Pass(func() error { return nil }); passed != open {
			t.Errorf("stream %d passes: %v", id, passed)
		}
	}
}

// holding is a journal that holds one method while it is written down, until goOn.
type holding struct {
	*journal.Session
	at            string
	writing, goOn chan struct{}
	once          sync.Once
}

func (h *holding) Command(r cdp.Record) (int, error) {
	n, err := h.Session.Command(r)
	if r.Method == h.at {
		h.once.Do(func() { close(h.writing); <-h.goOn })
	}
	return n, err
}

// An Open is refused when the profile isn't at its number, when the agent hasn't control, and on a connection without
// streams; a repeated id is ignored.
func TestOpenRefused(t *testing.T) {
	w := newWire(t, nil)
	w.runs("p", 1, "a")
	open := func(id, number uint64) *v1.GatewayFrame {
		return &v1.GatewayFrame{Frame: &v1.GatewayFrame_Open{Open: &v1.Open{StreamId: id, Kind: v1.Open_KIND_CDP,
			Profile: &v1.Held{ProfileId: "p", Number: number}}}}
	}
	refused := func(want v1.Closed_Reason) {
		t.Helper()
		r := w.next("a refusal", func(f *v1.HostFrame) bool { return f.GetRefused() != nil }).GetRefused()
		if r.GetReason() != want {
			t.Errorf("refused with %v, want %v", r.GetReason(), want)
		}
	}
	w.tell(open(1, 2))
	refused(v1.Closed_REASON_NUMBER)
	w.tell(open(2, 1))
	refused(v1.Closed_REASON_LIMIT) // this connection has no streams
	w.tell(open(2, 1))
	w.tell(open(3, 1))
	refused(v1.Closed_REASON_LIMIT) // 2 was ignored, 3 answered

	viewer := &v1.Want{ProfileId: "p", Number: 2, State: &v1.Want_Running{Running: &v1.Running{SessionId: "a",
		Control: &v1.Running_ViewerId{ViewerId: "v"}, Hosts: []string{"a.test"}}}}
	w.tell(&v1.GatewayFrame{Frame: &v1.GatewayFrame_Want{Want: viewer}})
	w.reached("p", 2, 0)
	w.tell(open(4, 2))
	refused(v1.Closed_REASON_CONTROL)
	w.tell(open(5, 1))
	refused(v1.Closed_REASON_NUMBER)
}
