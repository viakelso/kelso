package browsers

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/routes"
	"viakelso.com/kelso/gateway/internal/stall"
)

// serverLimit is how long the test's server lets a request take to arrive, and a response to be taken.
const serverLimit = 300 * time.Millisecond

// agents serves AgentPath as the gateway's server does, and returns the address of a session's browser.
func (w *world) agents(session string) string {
	w.Helper()
	set := routes.New()
	set.Handle("GET "+AgentPath, openapi.WorkspaceHome, w.s().AgentHandler())
	h, err := set.Handler()
	if err != nil {
		w.Fatal(err)
	}
	guard, err := reqbody.New(reqbody.Limits{Timeout: serverLimit, Max: 1 << 20, Public: 1 << 10, Pending: 10}, slog.New(slog.DiscardHandler))
	if err != nil {
		w.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(guard.Handler(h))
	srv.Config.ReadTimeout = serverLimit
	stall.Limit(srv.Config, serverLimit)
	srv.Start()
	w.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	return srv.URL + strings.Replace(AgentPath, "{session}", session, 1)
}

// agent connects with these headers. The host's side of the stream is nil if the gateway didn't ask for one. The last result is the HTTP status.
func (r *remote) agent(url string, h http.Header) (*websocket.Conn, *carried, int) {
	r.Helper()
	type dialled struct {
		c      *websocket.Conn
		status int
	}
	got := make(chan dialled, 1)
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	r.Cleanup(cancel)
	go func() {
		c, resp, _ := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: h}) //nolint:bodyclose // the library closes it
		d := dialled{c: c}
		if resp != nil {
			d.status = resp.StatusCode
		}
		got <- d
	}()
	var up *carried
	for {
		select {
		case f := <-r.heard:
			if o := f.GetOpen(); o != nil {
				up = r.attach(o.GetStreamId(), o.GetLink())
			}
		case d := <-got:
			if d.c != nil {
				d.c.SetReadLimit(-1)
				r.Cleanup(func() { _ = d.c.CloseNow() })
			}
			if d.status == 0 {
				r.Fatal("no answer")
			}
			return d.c, up, d.status
		}
	}
}

func bearer(token string) http.Header { return http.Header{"Authorization": {"Bearer " + token}} }

// working is an agent that is connected to its browser.
func working(t *testing.T) (r *remote, p core.Principal, session string, agent *websocket.Conn, host *carried) {
	w := testWorld(t)
	con := w.profile("shop")
	p = w.agent(w.owner.ID)
	session = w.ran(p, con)
	r = w.remote(con, nil)
	tok, err := w.s().Token(w.ctx, p, session)
	if err != nil {
		t.Fatal(err)
	}
	agent, host, status := r.agent(w.agents(session), bearer(tok))
	if agent == nil || host == nil {
		t.Fatalf("answered %d", status)
	}
	return r, p, session, agent, host
}

// message is the next one that the host gets, put together from its pieces.
func message(t *testing.T, c *carried) (msg []byte, pieces int) {
	t.Helper()
	for {
		f, err := c.Receive()
		if err != nil || f.GetCdp() == nil {
			t.Fatalf("%v, %v", f, err)
		}
		msg = append(msg, f.GetCdp().GetData()...)
		if pieces++; !f.GetCdp().GetMore() {
			return msg, pieces
		}
	}
}

// An agent's tool and its browser talk through the gateway for as long as they like, in messages of any size that is allowed. The
// session is in use from then on, or it would end as one that nobody used.
func TestAgentDrivesItsBrowser(t *testing.T) {
	r, _, session, agent, host := working(t)
	if b := r.row(session); b.State != stateActive || b.ActiveAt == nil {
		t.Errorf("the session is %s", b.State)
	}
	time.Sleep(3 * serverLimit) // the server's limits are for requests, not for this
	for _, size := range []int{0, 10, piece, 3*piece + 1, maxCommand} {
		want := bytes.Repeat([]byte("a"), size)
		go func() { _ = agent.Write(r.ctx, websocket.MessageText, want) }()
		if got, pieces := message(t, host); !bytes.Equal(got, want) || pieces != max(1, (size+piece-1)/piece) {
			t.Errorf("of %d bytes, %d arrive in %d pieces", size, len(got), pieces)
		}
	}
	// A large answer is passed on while the browser still sends it.
	first := bytes.Repeat([]byte("b"), piece)
	if err := host.Send(up(first, true)); err != nil {
		t.Fatal(err)
	}
	typ, msg, err := agent.Reader(r.ctx)
	if err != nil || typ != websocket.MessageText {
		t.Fatalf("%v, %v", typ, err)
	}
	if _, err := io.ReadFull(msg, make([]byte, piece/2)); err != nil {
		t.Errorf("before the end of the message: %v", err)
	}
	if err := host.Send(up([]byte("c"), false)); err != nil {
		t.Fatal(err)
	}
	if rest, err := io.ReadAll(msg); err != nil || len(rest) != piece/2+1 || rest[len(rest)-1] != 'c' {
		t.Errorf("%d more bytes, %v", len(rest), err)
	}
	if err := agent.Close(websocket.StatusNormalClosure, ""); err != nil {
		t.Error(err)
	}
	if why := r.closed(host); why != v1.Closed_REASON_ENDED {
		t.Errorf("the host's stream is closed because of %v", why)
	}
	for end := time.Now().Add(10 * time.Second); r.logged(EventAgentDisconnected) == 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
	}
	if on, off := r.logged(EventAgentConnected), r.logged(EventAgentDisconnected); on != 1 || off != 1 {
		t.Errorf("the log says %d times connected, %d times disconnected", on, off)
	}
}

func (w *world) logged(event string) (n int) {
	for _, e := range w.audit.Entries() {
		if e.Event == event {
			n++
		}
	}
	return n
}

// Without the token of this moment nobody reaches the browser, and the host isn't even asked. A page doesn't with one either.
func TestAgentWithoutItsToken(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	session := w.ran(p, con)
	r := w.remote(con, nil)
	url := w.agents(session)
	token := func() string {
		tok, err := w.s().Token(w.ctx, p, session)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	old := token()
	tok := token()
	foreign := bearer(tok)
	foreign.Set("Origin", "https://evil.example")
	two := foreign.Clone()
	two["Origin"] = []string{origin, "https://evil.example"}
	no := func(what, url string, h http.Header, want int) {
		t.Helper()
		if c, host, status := r.agent(url, h); c != nil || host != nil || status != want {
			t.Errorf("%s: %d, and the host was asked: %t", what, status, host != nil)
		}
	}
	no("no token", url, nil, http.StatusUnauthorized)
	no("a guess", url, bearer(TokenPrefix+"x"), http.StatusUnauthorized)
	no("a guess in the address", url+"?token=x", nil, http.StatusUnauthorized)
	no("a replaced token", url, bearer(old), http.StatusUnauthorized)
	no("another scheme", url, http.Header{"Authorization": {"Basic " + tok}}, http.StatusUnauthorized)
	no("another session", w.agents("brs_none"), bearer(tok), http.StatusUnauthorized)
	no("another origin", url, foreign, http.StatusForbidden)
	no("another origin beside the gateway's", url, two, http.StatusForbidden)
	resp, err := http.Get(url + "?token=" + tok)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUpgradeRequired {
		t.Errorf("without a WebSocket: %s", resp.Status)
	}
	if b := w.row(session); b.State != stateReady {
		t.Errorf("the session is %s after refusals alone", b.State)
	}
	if c, _, status := r.agent(url+"?token="+tok, nil); c == nil {
		t.Errorf("the token in the address: %d", status)
	}
	own := bearer(tok)
	own.Set("Origin", origin)
	if c, _, status := r.agent(url, own); c == nil {
		t.Errorf("the gateway's own origin: %d", status)
	}
}

// An agent that has lost control is cut off at once and told why, and nothing it sends after that reaches the browser.
func TestAgentLosesControl(t *testing.T) {
	for name, do := range map[string]func(r *remote, p core.Principal, session string) error{
		"a person takes over": func(r *remote, p core.Principal, session string) error {
			return r.s().control(r.ctx, p, session, "viewer")
		},
		"the session ends": func(r *remote, p core.Principal, session string) error { return r.s().Close(r.ctx, p, session) },
	} {
		t.Run(name, func(t *testing.T) {
			r, p, session, agent, host := working(t)
			if err := do(r, p, session); err != nil {
				t.Fatal(err)
			}
			_ = agent.Write(r.ctx, websocket.MessageText, []byte("late"))
			if _, _, err := agent.Read(r.ctx); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
				t.Errorf("the agent hears %v", err)
			}
			for {
				f, err := host.Receive()
				if err != nil {
					break
				}
				if f.GetCdp() != nil {
					t.Errorf("the host got %q", f.GetCdp().GetData())
				}
			}
		})
	}
}

// Control changed on another gateway while the host opened the stream. Nobody here heard of it, and there was no stream yet
// that could have been ended.
func TestControlChangesWhileTheStreamOpens(t *testing.T) {
	for name, sql := range map[string]string{
		"another number":                 `UPDATE browser_profiles SET number = number + 1 WHERE connection_id = '%s'`,
		"a newer connection of its host": `UPDATE browser_hosts SET connection = connection + 1 WHERE id IN (SELECT browser_host_id FROM connections WHERE id = '%s')`,
	} {
		t.Run(name, func(t *testing.T) {
			w := testWorld(t)
			con := w.profile("shop")
			p := w.agent(w.owner.ID)
			session := w.ran(p, con)
			r := w.remote(con, nil)
			tok, err := w.s().Token(w.ctx, p, session)
			if err != nil {
				t.Fatal(err)
			}
			url := w.agents(session)
			got := make(chan *websocket.Conn, 1)
			go func() {
				c, _, _ := websocket.Dial(r.ctx, url, &websocket.DialOptions{HTTPHeader: bearer(tok)}) //nolint:bodyclose // the library closes it
				got <- c
			}()
			o := r.hear().GetOpen()
			if o == nil {
				t.Fatal("the host isn't asked")
			}
			w.exec(sql, con)
			host := r.attach(o.GetStreamId(), o.GetLink())
			if c := <-got; c != nil {
				_ = c.CloseNow()
				t.Error("the agent is connected")
			}
			r.closed(host)
			if n := w.logged(EventAgentConnected); n != 0 {
				t.Error("the log says that it was connected")
			}
		})
	}
}

// What no CDP tool sends ends the agent's own connection, and the browser gets no message of it.
func TestMessagesThatAreNoCDP(t *testing.T) {
	for name, c := range map[string]struct {
		typ  websocket.MessageType
		size int
		want websocket.StatusCode
	}{
		"binary":    {websocket.MessageBinary, 1, websocket.StatusInternalError},
		"too large": {websocket.MessageText, maxCommand + piece, websocket.StatusMessageTooBig},
	} {
		t.Run(name, func(t *testing.T) {
			r, _, _, agent, host := working(t)
			go func() { _ = agent.Write(r.ctx, c.typ, make([]byte, c.size)) }()
			ended := make(chan error, 1)
			go func() { _, _, err := agent.Read(r.ctx); ended <- err }()
			for {
				f, err := host.Receive()
				if err != nil {
					break
				}
				if f.GetCdp() != nil && !f.GetCdp().GetMore() {
					t.Error("the host got a whole message")
				}
			}
			// A reset, because the gateway left the rest of the message unread, can overtake the reason.
			if err := <-ended; websocket.CloseStatus(err) != c.want && !errors.Is(err, io.EOF) {
				t.Errorf("the agent hears %v", err)
			}
		})
	}
}
