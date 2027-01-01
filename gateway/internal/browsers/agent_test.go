package browsers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/ratelimit"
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
func working(t *testing.T, set ...func(*Service)) (r *remote, p core.Principal, session string, agent *websocket.Conn, host *carried) {
	w := testWorld(t)
	for _, f := range set {
		f(w.s())
	}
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
	begun := time.Now()
	var have atomic.Int64
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for i := 1; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(3 * time.Second):
			}
			fmt.Printf("MEASURE after %v: %d bytes\n", time.Since(begun), have.Load())
			if i == 2 || i == 5 {
				b := make([]byte, 4<<20)
				fmt.Printf("%s\n", b[:runtime.Stack(b, true)])
				for _, c := range []string{"ss -tnmio src 127.0.0.1", "nstat -az | grep -iE 'Retrans|Prune|Drop|Collaps|Zero|Timeout'", "uptime; vmstat 1 2; uname -r; sysctl net.ipv4.tcp_rmem net.ipv4.tcp_wmem"} {
					out, err := exec.Command("sh", "-c", c).CombinedOutput()
					fmt.Printf("$ %s\n%s%v\n", c, out, err)
				}
			}
		}
	}()
	defer func() { fmt.Printf("MEASURE %d bytes in %v\n", len(msg), time.Since(begun)) }()
	for {
		f, err := c.Receive()
		if err != nil || f.GetCdp() == nil {
			t.Fatalf("%v, %v", f, err)
		}
		msg = append(msg, f.GetCdp().GetData()...)
		have.Store(int64(len(msg)))
		if pieces++; !f.GetCdp().GetMore() {
			return msg, pieces
		}
	}
}

// An agent's tool and its browser talk through the gateway for as long as they like, in messages of any size that is allowed. The
// session is in use from then on, or it would end as one that nobody used.
func TestAgentDrivesItsBrowser(t *testing.T) {
	t.Error("only for measuring")
	for i := range 4 {
		t.Run(fmt.Sprint(i), drives)
	}
}

func drives(t *testing.T) {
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
	no("another session", w.agents(ids.New(ids.PrefixBrowserSession)), bearer(tok), http.StatusUnauthorized)
	for _, id := range []string{"brs_none", "%00", "%ff"} { // Postgres takes no such text
		no("no id: "+id, w.agents(id), bearer(tok), http.StatusUnauthorized)
	}
	if strings.Contains(w.logs.String(), "level=ERROR") {
		t.Error("anybody can fill the log of errors")
	}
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

// An agent that has lost control is cut off at once, and nothing it sends after that reaches the browser. It is told what
// happened, or it can't know whether to wait for the person, to connect again or to open another session.
func TestAgentLosesControl(t *testing.T) {
	ends := func(reason string) func(r *remote, p core.Principal, session string) error {
		return func(r *remote, _ core.Principal, _ string) error {
			return r.s().change(r.ctx, r.con, func(p *profile) error { return p.end(p.cur, reason) })
		}
	}
	for name, c := range map[string]struct {
		do   func(r *remote, p core.Principal, session string) error
		says string
	}{
		"a person takes over": {func(r *remote, p core.Principal, session string) error {
			return r.s().control(r.ctx, p, session, "viewer")
		}, "a person took over"},
		"a person took over and gave back": {func(r *remote, _ core.Principal, _ string) error {
			return r.s().change(r.ctx, r.con, func(p *profile) error { return errors.Join(p.want("viewer"), p.want("")) })
		}, "control of the browser changed"},
		"the session is closed": {func(r *remote, p core.Principal, session string) error { return r.s().Close(r.ctx, p, session) }, "was closed"},
		"its time is up":        {ends("time_up"), "time is up"},
		"nobody used it":        {ends("idle"), "nobody used it"},
		"its access is gone":    {ends("access_ended"), "access to the browser was taken away"},
		"something else":        {ends("lease_ended"), "the session ended"},
	} {
		t.Run(name, func(t *testing.T) {
			r, p, session, agent, host := working(t)
			if err := c.do(r, p, session); err != nil {
				t.Fatal(err)
			}
			_ = agent.Write(r.ctx, websocket.MessageText, []byte("late"))
			if _, _, err := agent.Read(r.ctx); websocket.CloseStatus(err) != websocket.StatusPolicyViolation || !strings.Contains(err.Error(), c.says) {
				t.Errorf("the agent hears %v, want: %s", err, c.says)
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

// Whoever takes access away tells no gateway about the open connection, and the host hangs. The agent must not click on.
func TestAccessTakenFromAnAgentAtWork(t *testing.T) {
	quick := func(s *Service) { s.recheck = 50 * time.Millisecond }
	for name, c := range map[string]struct {
		do     func(r *remote, p core.Principal)
		reason string
	}{
		"its login is revoked": {func(r *remote, p core.Principal) { r.revoke(p) }, "access_ended"},
		"the connection is disabled": {func(r *remote, _ core.Principal) {
			r.exec(`UPDATE connections SET status = 'disabled' WHERE id = '%s'`, r.con)
		}, "profile_off"},
	} {
		t.Run(name, func(t *testing.T) {
			r, p, session, agent, host := working(t, quick)
			time.Sleep(500 * time.Millisecond) // looks that find nothing end nothing
			if b := r.row(session); b.State != stateActive {
				t.Fatalf("the session is %s", b.State)
			}
			c.do(r, p)
			if _, _, err := agent.Read(r.ctx); websocket.CloseStatus(err) != websocket.StatusPolicyViolation || !strings.Contains(err.Error(), "taken away") {
				t.Errorf("the agent hears %v", err)
			}
			if why := r.closed(host); why != v1.Closed_REASON_NUMBER {
				t.Errorf("closed because of %v", why)
			}
			if b := r.row(session); deref(b.EndReason) != c.reason {
				t.Errorf("the session ended because of %q", deref(b.EndReason))
			}
		})
	}
	t.Run("while the host opens the stream", func(t *testing.T) {
		w := testWorld(t)
		quick(w.s())
		con := w.profile("shop")
		p := w.agent(w.owner.ID)
		w.ran(p, con)
		_, got := w.remote(con, nil).ask(t.Context())
		w.revoke(p)
		w.refused((<-got).err, problem.Conflict)
	})
}

// A request that only looks like a handshake starts no agent's time, and the log has no agent that never came.
func TestAFailedHandshakeIsNoUse(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	session := w.ran(p, con)
	r := w.remote(con, nil)
	tok, err := w.s().Token(w.ctx, p, session)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(r.ctx, http.MethodGet, w.agents(session), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = bearer(tok)
	req.Header.Set("Upgrade", "websocket") // and no Connection, no key
	status := make(chan int, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			status <- 0
			return
		}
		_ = resp.Body.Close()
		status <- resp.StatusCode
	}()
	o := r.hear().GetOpen()
	if o == nil {
		t.Fatal("the host isn't asked")
	}
	r.closed(r.attach(o.GetStreamId(), o.GetLink()))
	if got := <-status; got < 400 || got >= 500 {
		t.Errorf("answered %d", got)
	}
	if b := w.row(session); b.State != stateReady || b.ActiveAt != nil || w.logged(EventAgentConnected)+w.logged(EventAgentDisconnected) != 0 {
		t.Errorf("the session is %s, and the log has %d and %d", b.State, w.logged(EventAgentConnected), w.logged(EventAgentDisconnected))
	}
}

// A tool that connects in a loop is refused before it takes a connection of the database from everybody else.
func TestAgentRequestsAreLimited(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	session := w.ran(p, con)
	r := w.remote(con, nil)
	tok, err := w.s().Token(w.ctx, p, session)
	if err != nil {
		t.Fatal(err)
	}
	get := func(url string) (int, string) {
		c, resp, _ := websocket.Dial(r.ctx, url, &websocket.DialOptions{HTTPHeader: bearer(tok)}) //nolint:bodyclose // the library closes it
		if c != nil {
			_ = c.CloseNow()
		}
		if resp == nil {
			return 0, ""
		}
		return resp.StatusCode, resp.Header.Get("Retry-After")
	}
	url := w.agents(session)
	for range maxAttempts { // the host answers none of them
		go func() { _, _ = get(url) }()
		if r.hear().GetOpen() == nil {
			t.Fatal("the host isn't asked")
		}
	}
	if status, after := get(url); status != http.StatusTooManyRequests || after != "1" {
		t.Errorf("one more at once: %d, Retry-After %q", status, after)
	}
	other := w.agents(ids.New(ids.PrefixBrowserSession))
	if status, _ := get(other); status != http.StatusUnauthorized {
		t.Errorf("another session meanwhile: %d", status)
	}
	w.s().requests = ratelimit.New[netip.Addr](ratelimit.Limit{Burst: 1, Every: time.Hour})
	_, _ = get(other)
	if status, after := get(other); status != http.StatusTooManyRequests || after != "3600" {
		t.Errorf("too many of one address: %d, Retry-After %q", status, after)
	}
}

// A quiet connection says something now and then, or a proxy in between cuts it while the agent thinks. A tool that doesn't
// answer keeps its browser.
func TestAQuietConnectionStays(t *testing.T) {
	w := testWorld(t)
	w.s().ping = 50 * time.Millisecond
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	session := w.ran(p, con)
	r := w.remote(con, nil)
	tok, err := w.s().Token(w.ctx, p, session)
	if err != nil {
		t.Fatal(err)
	}
	url := w.agents(session)
	pings := make(chan struct{}, 100)
	conn := make(chan *websocket.Conn, 1)
	go func() {
		c, _, _ := websocket.Dial(r.ctx, url, &websocket.DialOptions{HTTPHeader: bearer(tok), //nolint:bodyclose // the library closes it
			OnPingReceived: func(context.Context, []byte) bool { pings <- struct{}{}; return false }})
		conn <- c
	}()
	o := r.hear().GetOpen()
	host := r.attach(o.GetStreamId(), o.GetLink())
	agent := <-conn
	if agent == nil {
		t.Fatal("not connected")
	}
	defer func() { _ = agent.CloseNow() }()
	go func() { _, _, _ = agent.Read(r.ctx) }()
	for range 3 {
		select {
		case <-pings:
		case <-time.After(10 * time.Second):
			t.Fatal("no ping")
		}
	}
	if err := agent.Write(r.ctx, websocket.MessageText, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if got, _ := message(t, host); string(got) != "{}" {
		t.Errorf("the host got %q", got)
	}
}

// A gateway that stops tells its agents, and the log has their end. Nobody is let in any more.
func TestAgentsAtShutdown(t *testing.T) {
	r, p, session, agent, _ := working(t)
	heard := make(chan error, 1)
	go func() { _, _, err := agent.Read(r.ctx); heard <- err }()
	ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
	defer cancel()
	r.s().StopAgents(ctx)
	if r.logged(EventAgentDisconnected) != 1 {
		t.Error("the log hasn't the agent's end")
	}
	if err := <-heard; websocket.CloseStatus(err) != websocket.StatusServiceRestart {
		t.Errorf("the agent hears %v", err)
	}
	tok, err := r.s().Token(r.ctx, p, session)
	if err != nil {
		t.Fatal(err)
	}
	if c, _, status := r.agent(r.agents(session), bearer(tok)); c != nil || status != http.StatusServiceUnavailable {
		t.Errorf("afterwards: %d", status)
	}
}
