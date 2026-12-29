package mcp

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// authTransport stands in for the SDK's DPoP transport: it adds the relay's identity and refuses other origins.
type authTransport struct{ host string }

func (a authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != a.host {
		return nil, io.ErrUnexpectedEOF
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "DPoP relay-token")
	r.Header.Set("DPoP", "relay-proof")
	return http.DefaultTransport.RoundTrip(r)
}

// seen is what the upstream received.
type seen struct {
	host string
	hdr  http.Header
	body string
}

func startRelay(t *testing.T, h http.HandlerFunc, mutate func(*http.Request)) (*Relay, *httptest.Server) {
	t.Helper()
	up := httptest.NewServer(h)
	t.Cleanup(up.Close)
	target, _ := url.Parse(up.URL + "/mcp")
	r := &Relay{Target: target, Transport: authTransport{host: target.Host}, Mutate: mutate}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, up
}

func post(t *testing.T, u, body string, hdr ...string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, u, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		if strings.EqualFold(hdr[i], "Host") {
			req.Host = hdr[i+1]
			continue
		}
		req.Header.Add(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

// TestRelayChangesOnlyIdentityAndItsOwnAddress: the relay's address stands for the gateway's in Host and Origin;
// any other Host or Origin, the body, the MCP headers and the response pass unchanged; the client's own credentials
// and forwarding headers are dropped and the transport's identity is the only one.
func TestRelayChangesOnlyIdentityAndItsOwnAddress(t *testing.T) {
	var mu sync.Mutex
	var got []seen
	relay, up := startRelay(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, seen{host: r.Host, hdr: r.Header.Clone(), body: string(b)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Upstream", "1")
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}, nil)
	ru, _ := url.Parse(relay.URL())
	gwHost := strings.TrimPrefix(up.URL, "http://")
	gwOrigin := "http://" + gwHost
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for _, tc := range []struct {
		name               string
		hdr                []string
		wantHost, wantOrig string
	}{
		{"own address", []string{"Origin", "http://" + ru.Host}, gwHost, gwOrigin},
		{"own address as 127.0.0.1", []string{"Host", "127.0.0.1:" + ru.Port(), "Origin", "http://127.0.0.1:" + ru.Port()}, gwHost, gwOrigin},
		{"foreign", []string{"Host", "evil.example.com", "Origin", "http://evil.example.com"}, "evil.example.com", "http://evil.example.com"},
		{"foreign port", []string{"Origin", "http://localhost:1"}, gwHost, "http://localhost:1"},
		{"no origin", nil, gwHost, ""},
		{"opaque origin", []string{"Origin", "null"}, gwHost, "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			got = nil
			mu.Unlock()
			hdr := append([]string{"Authorization", "Bearer client", "DPoP", "client-proof", "Cookie", "s=1",
				"X-Forwarded-For", "1.2.3.4", "Forwarded", "for=1.2.3.4", "MCP-Protocol-Version", "2026-07-28",
				"Mcp-Method", "tools/list"}, tc.hdr...)
			res := post(t, relay.URL(), body, hdr...)
			defer res.Body.Close()
			rb, _ := io.ReadAll(res.Body)
			if res.StatusCode != http.StatusTeapot || res.Header.Get("X-Upstream") != "1" || string(rb) != `{"jsonrpc":"2.0","id":1,"result":{}}` {
				t.Fatalf("response %d %v %s", res.StatusCode, res.Header, rb)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(got) != 1 {
				t.Fatalf("upstream saw %d requests", len(got))
			}
			s := got[0]
			if s.host != tc.wantHost || s.hdr.Get("Origin") != tc.wantOrig || len(s.hdr.Values("Origin")) > 1 {
				t.Errorf("host %q origin %v, want %q %q", s.host, s.hdr.Values("Origin"), tc.wantHost, tc.wantOrig)
			}
			if s.body != body || s.hdr.Get("MCP-Protocol-Version") != "2026-07-28" || s.hdr.Get("Mcp-Method") != "tools/list" {
				t.Errorf("body or MCP headers changed: %q %v", s.body, s.hdr)
			}
			if s.hdr.Get("Authorization") != "DPoP relay-token" || s.hdr.Get("DPoP") != "relay-proof" ||
				len(s.hdr.Values("Authorization")) != 1 || s.hdr.Get("Cookie") != "" || s.hdr.Get("X-Forwarded-For") != "" ||
				s.hdr.Get("Forwarded") != "" {
				t.Errorf("identity headers: %v", s.hdr)
			}
		})
	}
}

// TestRelayRetriesRateLimited: a 429 is sent again with the same body after Retry-After, until it isn't refused or
// the retries run out.
func TestRelayRetriesRateLimited(t *testing.T) {
	var n atomic.Int32
	var bodies sync.Map
	relay, _ := startRelay(t, func(w http.ResponseWriter, r *http.Request) {
		i := n.Add(1)
		b, _ := io.ReadAll(r.Body)
		bodies.Store(i, string(b))
		if i <= 2 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}, nil)
	res := post(t, relay.URL(), `{"x":1}`)
	defer res.Body.Close()
	if b, _ := io.ReadAll(res.Body); res.StatusCode != http.StatusOK || string(b) != "ok" || n.Load() != 3 {
		t.Fatalf("%d %s after %d attempts", res.StatusCode, b, n.Load())
	}
	if relay.RateLimited() != 2 {
		t.Fatalf("RateLimited %d, want 2", relay.RateLimited())
	}
	bodies.Range(func(k, v any) bool {
		if v != `{"x":1}` {
			t.Errorf("attempt %v sent %q", k, v)
		}
		return true
	})

	n.Store(0)
	always, _ := startRelay(t, func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}, nil)
	start := time.Now()
	res = post(t, always.URL(), `{}`)
	defer res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests || n.Load() != maxRateRetries+1 {
		t.Fatalf("%d after %d attempts", res.StatusCode, n.Load())
	}
	if time.Since(start) > time.Duration(maxRateRetries+1)*maxRetryAfter {
		t.Fatal("waited past the bound")
	}
}

// TestRelayPaces: requests past the budget wait their turn before they go.
func TestRelayPaces(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(up.Close)
	target, _ := url.Parse(up.URL + "/mcp")
	r := &Relay{Target: target, Transport: authTransport{host: target.Host},
		Budget: Budget{Burst: 1, Every: 150 * time.Millisecond}}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	start := time.Now()
	for range 3 {
		res := post(t, r.URL(), `{}`)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatal(res.Status)
		}
	}
	if d := time.Since(start); d < 300*time.Millisecond {
		t.Fatalf("three requests at a burst of one, one each 150ms, took %v", d)
	}
}

func TestRetryAfterIsBounded(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"": time.Second, "0": minRetryAfter, "1": time.Second, "3": 3 * time.Second, "99999": maxRetryAfter,
		"-1": time.Second, "soon": time.Second, " 2 ": 2 * time.Second,
		"Wed, 21 Oct 2015 07:28:00 GMT": time.Second,
	} {
		if got := retryAfter(in); got != want {
			t.Errorf("retryAfter(%q) = %v, want %v", in, got, want)
		}
	}
}

// TestRelayStreamsEvents: a Server-Sent Events response reaches the client event by event, before it ends.
func TestRelayStreamsEvents(t *testing.T) {
	release := make(chan struct{})
	relay, _ := startRelay(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message\ndata: {\"first\":true}\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "event: message\ndata: {\"last\":true}\n\n")
	}, nil)
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) }) // before the upstream closes, on any failure
	res := post(t, relay.URL(), `{}`)
	defer res.Body.Close()
	sc := bufio.NewScanner(res.Body)
	if !sc.Scan() || sc.Text() != "event: message" || !sc.Scan() || sc.Text() != `data: {"first":true}` {
		t.Fatalf("first event: %q %v", sc.Text(), sc.Err())
	}
	once.Do(func() { close(release) })
	rest, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(rest), `{"last":true}`) {
		t.Fatalf("rest %q", rest)
	}
}

// TestRelayMutateIsLast: the fault hook sees and changes the request after the relay's own rewriting.
func TestRelayMutateIsLast(t *testing.T) {
	var version string
	relay, _ := startRelay(t, func(_ http.ResponseWriter, r *http.Request) { version = r.Header.Get("MCP-Protocol-Version") },
		func(r *http.Request) { r.Header.Set("MCP-Protocol-Version", "1999-01-01") })
	res := post(t, relay.URL(), `{}`, "MCP-Protocol-Version", "2026-07-28")
	_ = res.Body.Close()
	if version != "1999-01-01" {
		t.Fatalf("upstream saw %q", version)
	}
}

func TestRelayNeedsTargetAndTransport(t *testing.T) {
	u, _ := url.Parse("ftp://x/mcp")
	for _, r := range []*Relay{{}, {Target: u, Transport: http.DefaultTransport}, {Target: &url.URL{Scheme: "https", Host: "x"}}} {
		if err := r.Start(); err == nil {
			_ = r.Close()
			t.Errorf("%+v started", r)
		}
	}
	if (&Relay{}).URL() != "" || (&Relay{}).Close() != nil {
		t.Fatal("an unstarted relay")
	}
}

// TestRelayRefusesOversizedBodies: a body over the bound is refused whole (413), never forwarded cut.
func TestRelayRefusesOversizedBodies(t *testing.T) {
	var calls atomic.Int32
	relay, _ := startRelay(t, func(http.ResponseWriter, *http.Request) { calls.Add(1) }, nil)
	res := post(t, relay.URL(), `{"x":"`+strings.Repeat("a", MaxBridgeMessage)+`"}`)
	defer res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge || calls.Load() != 0 {
		t.Fatalf("%d, upstream called %d times", res.StatusCode, calls.Load())
	}
}
