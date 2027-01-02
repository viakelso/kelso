package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/cli/internal/gwtrust"
	"viakelso.com/kelso/conformance/testkit/canary"
)

// relayTool names the environment variable that makes the test binary a browser tool (TestBrowserRelayTool).
const relayTool = "KELSO_RELAY_TEST_TOOL"

// echoCDP is the gateway's side of a browser: whoever shows the token gets back what they say. It counts who came. The
// address must arrive as the gateway gave it: the relay's own would put its secret in the logs on the way.
func echoCDP(token string, came *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		came.Add(1)
		if at, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr); at == nil || r.Host != at.String() {
			http.Error(w, "not the address that the gateway gave", http.StatusBadRequest)
			return
		}
		if r.URL.RawQuery != "token="+token {
			http.Error(w, "the token opens no browser", http.StatusUnauthorized)
			return
		}
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		_, _ = io.Copy(c, rw)
	})
}

// upgrade connects to address as a browser tool does. An answer that isn't a WebSocket comes back with its body.
func upgrade(address string) (c net.Conn, in *bufio.Reader, status int, body string, err error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, nil, 0, "", err
	}
	if c, err = net.DialTimeout("tcp", u.Host, 5*time.Second); err != nil { //nolint:gosec // G704: the address that the test got
		return nil, nil, 0, "", err
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err = fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n",
		u.RequestURI(), u.Host, base64.StdEncoding.EncodeToString([]byte(rand.Text()[:16]))); err != nil {
		return c, nil, 0, "", err
	}
	in = bufio.NewReader(c)
	r, err := http.ReadResponse(in, nil)
	if err != nil {
		return c, in, 0, "", err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(r.Body)
		_ = c.Close()
		return nil, nil, r.StatusCode, string(b), nil
	}
	return c, in, r.StatusCode, "", nil
}

// echoes reports whether the browser answers on an open connection.
func echoes(c net.Conn, in *bufio.Reader) error {
	if _, err := io.WriteString(c, "ping\n"); err != nil {
		return err
	}
	got, err := in.ReadString('\n')
	if err == nil && got != "ping\n" {
		err = fmt.Errorf("answered %q", got)
	}
	return err
}

// TestBrowserRelayTool is no test but the command that the tests below run: it uses the address that it was given.
func TestBrowserRelayTool(t *testing.T) {
	if os.Getenv(relayTool) == "" {
		t.Skip("only as another test's command")
	}
	address := os.Getenv("KELSO_BROWSER_URL")
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal("no address")
	}
	if u.Scheme != "ws" {
		fmt.Println("direct", u.Host, os.Getenv("NO_PROXY"))
		os.Exit(0)
	}
	c, in, status, _, err := upgrade(address)
	if err == nil && status == http.StatusSwitchingProtocols {
		err = echoes(c, in)
	}
	if file := os.Getenv(relayTool); filepath.IsAbs(file) {
		_ = os.WriteFile(file, []byte(address), 0o600) //nolint:gosec // G703: the file that the test named
	}
	fmt.Println("relay", u.Hostname(), status, err, os.Getenv("NO_PROXY"), os.Getenv("no_proxy"))
	fmt.Println(address)
	os.Exit(0)
}

// A tool reaches the browser of a gateway whose certificate it would refuse, without trusting anything. It gets neither the
// gateway's token nor an address that works after it has ended. With a public certificate it connects itself, as before.
func TestBrowserOpenRelaysForAPrivateCertificate(t *testing.T) {
	for name, c := range map[string]struct {
		cert                func(*fakegw.Gateway)
		bindingOnly, direct bool
		elsewhere           bool
	}{
		"self-signed":                           {cert: (*fakegw.Gateway).SelfSign, bindingOnly: true},
		"a private authority":                   {bindingOnly: true},
		"a private authority the computer has":  {},
		"a public authority":                    {cert: (*fakegw.Gateway).LogCertificate, direct: true},
		"a public one that the CLI didn't test": {cert: (*fakegw.Gateway).LogCertificate, bindingOnly: true},
		"a provider's browser":                  {bindingOnly: true, elsewhere: true, direct: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			if c.cert != nil {
				c.cert(h.g)
			}
			h.environ = func() []string {
				return append(slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(strings.ToUpper(kv), "NO_PROXY=") }),
					relayTool+"=1", "NO_PROXY=corp.example")
			}
			if c.bindingOnly {
				h.client = &http.Client{}
				if r := h.run("login", "--gateway", h.g.URL(), "--tls-binding-only", "--gateway-identity", h.g.Fingerprint()); r.code != 0 {
					t.Fatalf("login: %s", r.err)
				}
			} else {
				h.login()
			}
			token, came := canary.New("browser"), new(atomic.Int32)
			h.g.Browser.CDP = echoCDP(token, came)
			h.g.Browser.Answers = []gen.BrowserSession{shop(gen.BrowserSessionStateReady)}
			host := strings.TrimPrefix(h.g.URL(), "https://")
			if c.elsewhere {
				host = "provider.example"
			}
			h.g.Browser.URL = "wss://" + host + "/v1/browser-sessions/x/cdp?token=" + token
			r := h.run("browser", "open", "shop", "--purpose", "look", "--", os.Args[0], "-test.run=^TestBrowserRelayTool$") // it fails if the token is in the output
			if r.code != 0 {
				t.Fatalf("%d %s", r.code, r.err)
			}
			if c.direct {
				if r.out != "direct "+host+" corp.example\n" || came.Load() != 0 {
					t.Errorf("got %q", r.out)
				}
				return
			}
			first, address, _ := strings.Cut(strings.TrimSpace(r.out), "\n")
			if first != "relay 127.0.0.1 101 <nil> corp.example,127.0.0.1 corp.example,127.0.0.1" {
				t.Errorf("got %q", first)
			}
			if _, _, status, _, err := upgrade(address); err == nil {
				t.Errorf("the address still answers %d after the command", status)
			}
		})
	}
}

// Without a command nothing stays that could relay, so whoever asks for the address reads what to do about the certificate.
func TestBrowserAddressSaysThatAToolMayRefuse(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	h.g.Browser.URL = strings.Replace(h.g.URL(), "https://", "wss://", 1) + "/v1/browser-sessions/x/cdp?token=x"
	if r := h.run("browser", "open", "--purpose", "look"); r.code != 0 || !strings.Contains(r.out, h.g.Browser.URL) || !strings.Contains(r.err, "as a command behind --") {
		t.Errorf("exit %d, %s", r.code, r.err)
	}
	h.g.LogCertificate()
	if r := h.run("browser", "open", "--purpose", "look"); r.code != 0 || strings.Contains(r.err, "certificate") {
		t.Errorf("a public one: exit %d, %s", r.code, r.err)
	}
}

// The relay ends before the session: what the tool said last must arrive while there is still a browser to say it to.
func TestBrowserRelayEndsBeforeItsSession(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	token, file, closed := canary.New("browser"), filepath.Join(t.TempDir(), "address"), 0
	h.g.Browser.CDP = echoCDP(token, new(atomic.Int32))
	h.g.Browser.URL = strings.Replace(h.g.URL(), "https://", "wss://", 1) + "/v1/browser-sessions/x/cdp?token=" + token
	h.g.Browser.OnClose = func() {
		closed++
		address, err := os.ReadFile(file)
		if err != nil {
			t.Error(err)
		}
		if _, _, status, _, err := upgrade(string(address)); err == nil {
			t.Errorf("the relay still answers %d when the session closes", status)
		}
	}
	h.environ = func() []string { return append(os.Environ(), relayTool+"="+file) }
	if r := h.run("browser", "open", "shop", "--purpose", "look", "--", os.Args[0], "-test.run=^TestBrowserRelayTool$"); r.code != 0 || closed != 1 {
		t.Fatalf("%d %s, closed %d times", r.code, r.err, closed)
	}
}

// relayed is a relay to the browser of a fake gateway, for a caller that is never interrupted.
func relayed(t *testing.T) (g *fakegw.Gateway, came *atomic.Int32, address string, stop func()) {
	t.Helper()
	token := canary.New("browser")
	came = new(atomic.Int32)
	g, address, stop = relayedTo(t, t.Context(), token, echoCDP(token, came))
	return g, came, address, stop
}

// relayedTo is a relay for the caller of ctx to cdp at a fake gateway.
func relayedTo(t *testing.T, ctx context.Context, token string, cdp http.Handler) (g *fakegw.Gateway, address string, stop func()) {
	t.Helper()
	g = fakegw.Start(t)
	g.Browser.CDP = cdp
	trust, err := gwtrust.New(g.URL(), nil, gwtrust.Policy{Pinned: g.GID(), BindingOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	address, stop, err = browserRelay(ctx, trust, strings.Replace(g.URL(), "https://", "wss://", 1)+"/v1/browser-sessions/x/cdp?token="+token)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return g, address, stop
}

// Everybody on this computer can connect to the relay's port. Without the secret nothing goes to the gateway.
func TestBrowserRelayIsForItsToolOnly(t *testing.T) {
	_, came, address, _ := relayed(t)
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	if ip := net.ParseIP(u.Hostname()); !ip.IsLoopback() {
		t.Errorf("listens on %s", u.Hostname())
	}
	secret := u.Query().Get("token")
	for name, other := range map[string]string{
		"no secret":            "ws://" + u.Host + relayPath,
		"another secret":       "ws://" + u.Host + relayPath + "?token=" + secret[1:] + "A",
		"only part of it":      "ws://" + u.Host + relayPath + "?token=" + secret[:len(secret)-1],
		"another path":         "ws://" + u.Host + "/v1/me?token=" + secret,
		"the list of browsers": "ws://" + u.Host + "/json/version",
	} {
		if _, _, status, _, err := upgrade(other); err != nil || status != http.StatusNotFound {
			t.Errorf("%s: %d, %v", name, status, err)
		}
	}
	if came.Load() != 0 {
		t.Error("a stranger reached the gateway")
	}
}

// Strangers may connect, but they can't hold what they opened: many of them would leave no room for the tool.
func TestBrowserRelayLetsGoOfStrangers(t *testing.T) {
	_, came, address, _ := relayed(t)
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	tool, in, status, _, err := upgrade(address)
	if err != nil || status != http.StatusSwitchingProtocols {
		t.Fatalf("%d, %v", status, err)
	}
	defer tool.Close()
	var all sync.WaitGroup
	for name, says := range map[string]string{
		"an unfinished request": "GET / HTTP/1.1\r\nHost: x\r\n",
		"an unfinished body":    "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nx",
		"nothing more":          "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
		"nothing":               "",
		"OPTIONS *":             "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n",
		"OPTIONS * and a body":  "OPTIONS * HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nx",
	} {
		all.Go(func() {
			c, err := net.Dial("tcp", u.Host)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(4 * relayPatience))
			_, _ = io.WriteString(c, says)
			if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("%s: the connection stays open", name)
			}
		})
	}
	all.Wait()
	// The limits are for strangers: the tool's connection was silent for as long.
	if err := echoes(tool, in); err != nil || came.Load() != 1 {
		t.Errorf("the tool's own: %v, %d came", err, came.Load())
	}
}

// A tool may say something last and end without waiting. That must still arrive, as it does without a relay.
func TestBrowserRelayDeliversTheLastWord(t *testing.T) {
	const size = 16 << 20 // more than the operating system takes at once, so some of it is always still on its way
	got := make(chan int, 1)
	_, address, stop := relayedTo(t, t.Context(), "x", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		n, buf := 0, make([]byte, 128<<10)
		for err == nil {
			var m int
			m, err = io.ReadFull(rw, buf)
			n += m
			time.Sleep(time.Millisecond)
		}
		got <- n
	}))
	c, _, status, _, err := upgrade(address)
	if err != nil || status != http.StatusSwitchingProtocols {
		t.Fatalf("%d, %v", status, err)
	}
	if _, err := c.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	stop()
	if n := <-got; n != size {
		t.Errorf("%d bytes of %d arrived", n, size)
	}
}

// An interrupted command still has its browser while it stops, to leave it in order.
func TestBrowserRelayOutlivesAnInterruption(t *testing.T) {
	ctx, interrupt := context.WithCancel(t.Context())
	token := canary.New("browser")
	_, address, _ := relayedTo(t, ctx, token, echoCDP(token, new(atomic.Int32)))
	c, in, status, _, err := upgrade(address)
	if err != nil || status != http.StatusSwitchingProtocols {
		t.Fatalf("%d, %v", status, err)
	}
	defer c.Close()
	interrupt()
	time.Sleep(100 * time.Millisecond) // it would be cut in the background
	if err := echoes(c, in); err != nil {
		t.Errorf("cut with the interruption: %v", err)
	}
	if c, _, status, _, err := upgrade(address); err != nil || status != http.StatusSwitchingProtocols {
		t.Errorf("a new connection: %d, %v", status, err)
	} else {
		_ = c.Close()
	}
}

// The end of the command cuts what is open, also for a program that the command left behind.
func TestBrowserRelayEndsWithItsCommand(t *testing.T) {
	_, _, address, stop := relayed(t)
	c, in, status, _, err := upgrade(address)
	if err != nil || status != http.StatusSwitchingProtocols {
		t.Fatalf("%d, %v", status, err)
	}
	defer c.Close()
	if err := echoes(c, in); err != nil {
		t.Fatal(err)
	}
	stop()
	if _, err := in.ReadByte(); err == nil || os.IsTimeout(err) {
		t.Errorf("the connection stays open: %v", err)
	}
	if _, _, status, _, err := upgrade(address); err == nil {
		t.Errorf("still answers %d", status)
	}
}

// A tool learns why it can't connect, without an address or a token in it. The same address works once the gateway is back.
func TestBrowserRelaySaysWhyItCantConnect(t *testing.T) {
	g, came, address, _ := relayed(t)
	refused := func(name string, want int, says string) {
		t.Helper()
		_, _, status, body, err := upgrade(address)
		if err != nil || status != want || !strings.Contains(body, says) {
			t.Errorf("%s: %d %q, %v", name, status, body, err)
		}
		canary.AssertAbsent(t, name, []byte(body))
	}
	// Somebody else answers at the gateway's address: its key isn't the gateway's, and the token isn't sent to it.
	g.RotateTLSKey(false)
	refused("another key", http.StatusBadGateway, "the TLS key the gateway presented is not covered")
	if came.Load() != 0 {
		t.Error("the token went to somebody else")
	}
	g.RotateTLSKey(true)
	c, in, status, _, err := upgrade(address)
	if err != nil || status != http.StatusSwitchingProtocols || echoes(c, in) != nil {
		t.Fatalf("the gateway is back: %d, %v", status, err)
	}
	_ = c.Close()

	g.Browser.CDP = echoCDP("the next session's", came) // this one has ended
	refused("a session that has ended", http.StatusUnauthorized, "the token opens no browser")

	g.Server.Close()
	refused("no gateway", http.StatusBadGateway, "cannot reach the gateway")
}

// While a gateway starts again, something before it may take the connection and close it, as Docker does for a port.
func TestBrowserRelayNamesAGatewayThatDoesntAnswer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Read(make([]byte, 1<<12)) // so that it ends with EOF, not with a reset
			_ = c.Close()
		}
	}()
	trust, err := gwtrust.New("https://"+l.Addr().String(), nil, gwtrust.Policy{Pinned: fakegw.Start(t).GID(), BindingOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	address, stop, err := browserRelay(t.Context(), trust, "wss://"+l.Addr().String()+"/v1/browser-sessions/x/cdp?token=x")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if _, _, status, body, err := upgrade(address); err != nil || status != http.StatusBadGateway ||
		body != "kelso can't connect to the browser: no answer from the gateway\n" {
		t.Errorf("%d %q, %v", status, body, err)
	}
}

// The command keeps its own exceptions, however Windows spells the variable. A wildcard stays as it is: with something
// behind it, programs take it for a name.
func TestWithoutProxyKeepsWhatIsThere(t *testing.T) {
	for _, c := range []struct{ goos, env, want string }{
		{"linux", "NO_PROXY=*", ""},
		{"windows", "No_Proxy=*", ""},
		{"windows", "No_Proxy=corp.example", "corp.example,127.0.0.1"},
		{"linux", "No_Proxy=corp.example", "127.0.0.1"}, // another variable there
	} {
		want := []string{c.env}
		if c.want != "" {
			want = append(want, "NO_PROXY="+c.want, "no_proxy="+c.want)
		}
		got := withoutProxy([]string{c.env}, c.goos)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s, %s: %q", c.goos, c.env, got)
		}
	}
}
