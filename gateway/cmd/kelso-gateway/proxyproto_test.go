package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// proxyV2 is a PROXY protocol v2 header for a TCP over IPv4 connection from src, as `tailscale serve --tcp
// --proxy-protocol=2` sends it ahead of the client's bytes.
func proxyV2(src netip.AddrPort) []byte {
	b := []byte("\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c")
	b = append(b, src.Addr().AsSlice()...)
	b = append(b, 100, 64, 0, 1)
	b = binary.BigEndian.AppendUint16(b, src.Port())
	return binary.BigEndian.AppendUint16(b, 443)
}

// Behind a TCP passthrough proxy (the gateway terminates TLS), every connection comes from the proxy. With
// --proxy-protocol-from naming it, the header's source is the client address the API sees: here the device
// authorization limit, which is per address, so one machine running out of tries doesn't lock out another.
func TestServeTakesTheClientAddressFromAProxyHeader(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	cert, key := certAndKey(t)
	pem, err := os.ReadFile(cert) // #nosec G304 -- the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	addr, release := reserveAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	served := make(chan error, 1)
	t.Setenv("KELSO_PROXY_PROTOCOL_FROM", "127.0.0.1/32")
	release()
	go func() {
		served <- run(ctx, []string{"serve", "--listen", addr, "--tls-cert", cert, "--tls-key", key}, logs, logs)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-served:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("serve did not stop")
		}
		if t.Failed() {
			t.Logf("gateway log (tail):\n%s", tail(logs.String(), 60))
		}
	})

	// post sends one device authorization request over a fresh connection, after pre, and returns the status (0: the
	// connection failed).
	post := func(pre []byte) int {
		t.Helper()
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			return 0
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if len(pre) > 0 {
			if _, err := c.Write(pre); err != nil {
				t.Fatal(err)
			}
		}
		tc := tls.Client(c, &tls.Config{ServerName: "gw.test", RootCAs: roots, MinVersion: tls.VersionTLS12})
		form := url.Values{"client_id": {"kelso-cli"}}.Encode()
		req, _ := http.NewRequest(http.MethodPost, "https://gw.test/oauth2/device_authorization", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Kelso-Client", "cli")
		req.Close = true
		if err := req.Write(tc); err != nil {
			return 0
		}
		res, err := http.ReadResponse(bufio.NewReader(tc), req)
		if err != nil {
			return 0
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	first := proxyV2(netip.MustParseAddrPort("100.101.102.103:51234"))
	deadline := time.Now().Add(30 * time.Second)
	for post(first) == 0 { // the gateway is still starting
		if time.Now().After(deadline) {
			t.Fatal("the gateway did not come up")
		}
		time.Sleep(100 * time.Millisecond)
	}
	limited := false
	for range 20 {
		if post(first) == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("device authorization from one address was never limited")
	}
	if s := post(proxyV2(netip.MustParseAddrPort("100.101.102.104:40000"))); s == http.StatusTooManyRequests || s == 0 {
		t.Fatalf("another tailnet machine got %d: the limit keyed on the proxy, not the header's client", s)
	}
	// A local tool speaks for itself with a LOCAL header (v2) or `curl --haproxy-protocol` (v1): its own address.
	if s := post([]byte("\r\n\r\n\x00\r\nQUIT\n\x20\x00\x00\x00")); s == http.StatusTooManyRequests || s == 0 {
		t.Fatalf("a local connection with a LOCAL header got %d", s)
	}
	if s := post([]byte("PROXY TCP4 127.0.0.1 127.0.0.1 40001 443\r\n")); s == http.StatusTooManyRequests || s == 0 {
		t.Fatalf("a local connection with a v1 header got %d", s)
	}
	// Without a header a trusted peer's connection fails: a proxy that stopped sending one would otherwise pass the
	// client's own header through, naming any address.
	if s := post(nil); s != 0 {
		t.Fatalf("a local connection without a header got %d", s)
	}
	if s := post(proxyV2(netip.MustParseAddrPort("100.101.102.105:40000"))[:20]); s != 0 {
		t.Fatalf("a truncated header got %d", s)
	}
}

func TestServeRefusesABadProxyProtocolPrefix(t *testing.T) {
	t.Setenv("KELSO_PROXY_PROTOCOL_FROM", "")
	t.Setenv("KELSO_STATE_DIR", t.TempDir()) // else run loads the host's gateway.env into this process
	err := run(context.Background(), []string{"serve", "--proxy-protocol-from", "localhost"}, &syncBuffer{}, &syncBuffer{})
	if err == nil || !strings.Contains(err.Error(), "--proxy-protocol-from") {
		t.Fatalf("serve with a bad prefix: %v", err)
	}
}
