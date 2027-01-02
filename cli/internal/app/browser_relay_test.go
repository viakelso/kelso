package app

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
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

// echoCDP is the gateway's side of a browser: whoever shows the token gets back what they say. It counts who came.
func echoCDP(token string, came *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		came.Add(1)
		if r.URL.Query().Get("token") != token {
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

// relayed is a relay to the browser of a fake gateway.
func relayed(t *testing.T) (g *fakegw.Gateway, came *atomic.Int32, address string, stop func()) {
	t.Helper()
	g = fakegw.Start(t)
	token := canary.New("browser")
	came = new(atomic.Int32)
	g.Browser.CDP = echoCDP(token, came)
	trust, err := gwtrust.New(g.URL(), nil, gwtrust.Policy{Pinned: g.GID(), BindingOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	address, stop, err = browserRelay(t.Context(), trust, strings.Replace(g.URL(), "https://", "wss://", 1)+"/v1/browser-sessions/x/cdp?token="+token)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return g, came, address, stop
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

// A wildcard stays as it is: with something behind it, programs take it for a name.
func TestWithoutProxyKeepsAWildcard(t *testing.T) {
	if got := withoutProxy([]string{"NO_PROXY=*"}); !slices.Equal(got, []string{"NO_PROXY=*"}) {
		t.Errorf("%q", got)
	}
}
