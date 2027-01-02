package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"testing"
)

// TestGatewayDialer: with KELSO_BROKER_GATEWAY_HOST an address that leads to loopback alone is dialled at that host, on
// the same port, and looked up anew each time; any other address is dialled as it is.
func TestGatewayDialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	lookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "kelso.example.org":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}, nil
		case "both.example.org":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")}, nil
		case "away.example.org":
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}
		return nil, errors.New("no such host")
	}
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST": true, "localhost.": true, "kelso.localhost": true, "127.0.0.1": true, "127.1.2.3": true, "::1": true,
		"::ffff:127.0.0.1": true, "kelso.example.org": true,
		"both.example.org": false, "away.example.org": false, "unknown.example.org": false, "192.0.2.1": false, "notlocalhost": false,
	} {
		if got := leadsToLoopback(t.Context(), host, lookup); got != want {
			t.Errorf("%s leads to loopback: %v, want %v", host, got, want)
		}
	}
	// 127.0.0.1 stands for the gateway's container here: nothing listens on [::1] with this port.
	addr := net.JoinHostPort("::1", port)
	c, err := gatewayDialerFor("127.0.0.1", "https://"+addr, lookup)(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	// A proxy on loopback, by another port or name, isn't the gateway.
	for _, origin := range []string{"https://[::1]:1", "https://[::1]", "https://localhost:" + port} {
		if c, err := gatewayDialerFor("127.0.0.1", origin, lookup)(t.Context(), "tcp", addr); err == nil {
			_ = c.Close()
			t.Errorf("with the gateway at %s, %s was dialled at the gateway's host", origin, addr)
		}
	}
	if got := hostPort("https://localhost"); got != "localhost:443" {
		t.Errorf("an origin without a port is dialled at %s", got)
	}
	if gatewayDialerFor("", "https://"+addr, lookup) != nil {
		t.Error("without the setting every address is dialled as it is")
	}
}

// TestGatewayHost: where the gateway's address leads to this container itself, the join and then the
// running broker reach the gateway at KELSO_BROKER_GATEWAY_HOST. Here it listens on 127.0.0.1 and its address says [::1].
func TestGatewayHost(t *testing.T) {
	h := newHost(t)
	u, err := url.Parse(h.gw.URL)
	if err != nil {
		t.Fatal(err)
	}
	h.gw.SetOrigin("https://" + net.JoinHostPort("::1", u.Port()))
	t.Setenv("KELSO_BROKER_GATEWAY_HOST", u.Hostname())
	h.join()
	h.run()
}
